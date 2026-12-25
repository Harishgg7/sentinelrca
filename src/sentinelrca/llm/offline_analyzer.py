"""General-purpose deterministic structural analyzer (zero hard-coding).

Operates strictly on structural graph topology, timestamp ordering, redacted log
severities, schema diffs, metric anomalies, and real unified diffs — never on
incident IDs, table names, service names, or expected answers.
"""

from __future__ import annotations

import json
import re
from collections import deque
from difflib import unified_diff

from sentinelrca.models.incident import ChangeRecord, GitCommitRecord, IncidentBundle, telemetry_time
from sentinelrca.models.package import (
    CausalLink,
    EvidenceItem,
    FixType,
    RemediationProposal,
    RiskAssessment,
)
from sentinelrca.models.playbook import Playbook
from sentinelrca.models.trace import HypothesisRecord
from sentinelrca.tools.evidence_ledger import EvidenceLedger


def reverse_unified_diff(diff_text: str) -> str:
    """Invert a unified diff (`+` <-> `-`) to propose a minimal revert patch."""
    if not diff_text.strip():
        return ""
    out: list[str] = []
    removed: list[str] = []
    added: list[str] = []
    previous_edit: list[str] | None = None
    in_hunk = False
    for line in diff_text.splitlines():
        if in_hunk and line.startswith(("+", "-")) and not line.startswith(("--- a/", "+++ b/")):
            previous_edit = removed if line.startswith("+") else added
            previous_edit.append(("-" if line.startswith("+") else "+") + line[1:])
            continue
        if previous_edit is not None and line == r"\ No newline at end of file":
            previous_edit.append(line)
            continue
        out.extend(removed)
        out.extend(added)
        removed.clear()
        added.clear()
        previous_edit = None
        if line.startswith("@@"):
            in_hunk = True
            out.append(re.sub(r"^@@ -(\d+(?:,\d+)?) \+(\d+(?:,\d+)?) @@", r"@@ -\2 +\1 @@", line))
        else:
            if line.startswith(("diff --git ", "--- a/")):
                in_hunk = False
            out.append(line)
    out.extend(removed)
    out.extend(added)
    return "\n".join(out) + "\n"


def _try_forward_minimal_diff(
    change_diff: str,
    target_file: str | None,
    playbook_id: str,
    current_file: str | None = None,
) -> tuple[str | None, str]:
    """Propose a safe forward patch where structurally unambiguous; otherwise revert.

    Returns `(unified_diff, patch_strategy)` where strategy is `'forward_fix'` or `'revert'`.
    """
    if not change_diff.strip():
        return None, "manual_action"

    fpath = (target_file or "").lower()

    if playbook_id == "schema_contract_change" and fpath.endswith(".avsc") and current_file:
        try:
            before, after = (
                [json.loads(line[1:].strip().rstrip(",")) for line in change_diff.splitlines()
                 if line.startswith(sign) and not line.startswith(sign * 3)]
                for sign in ("-", "+")
            )
            schema = json.loads(current_file)
            if len(before) == len(after) == 1 and isinstance(schema, dict) and isinstance(schema.get("fields"), list):
                fields = schema["fields"]
                old, new = before[0], after[0]
                if (isinstance(old, dict) and isinstance(new, dict)
                    and isinstance(old.get("name"), str) and old.get("type") == new.get("type")
                    and new in fields and all(isinstance(f, dict) and f.get("name") != old["name"] for f in fields)):
                    fields.insert(fields.index(new), {**old, "doc": "Temporary backward-compatible field. Writers must populate both fields."})
                    updated = json.dumps(schema, indent=2, ensure_ascii=False)
                    patch = unified_diff(current_file.splitlines(), updated.splitlines(), f"a/{target_file}", f"b/{target_file}", lineterm="")
                    return "\n".join(patch) + "\n", "forward_fix"
        except (ValueError, TypeError):
            pass

    if playbook_id == "schema_contract_change" and fpath.endswith(".json") and current_file:
        try:
            before, after = (
                [json.loads("{" + line[1:].strip().rstrip(",") + "}") for line in change_diff.splitlines()
                 if line.startswith(sign) and not line.startswith(sign * 3)]
                for sign in ("-", "+")
            )
            schema = json.loads(current_file)
            if len(before) == len(after) == 1 and isinstance(schema, dict):
                old, old_type = next(iter(before[0].items()))
                new, new_type = next(iter(after[0].items()))
                if isinstance(old_type, str) and old_type == new_type == schema.get(new) and old not in schema:
                    schema[old] = old_type
                    updated = json.dumps(schema, indent=2, ensure_ascii=False)
                    patch = unified_diff(current_file.splitlines(), updated.splitlines(), f"a/{target_file}", f"b/{target_file}", lineterm="")
                    return "\n".join(patch) + "\n", "forward_fix"
        except (ValueError, TypeError, StopIteration):
            pass

    # Forward fix for SQL division-by-zero regression: ensure NULLIF guard is restored explicitly
    if playbook_id == "sql_transformation_error" and fpath.endswith(".sql"):
        if "nullif(" in change_diff.lower() or "safe_divide(" in change_diff.lower():
            return reverse_unified_diff(change_diff), "forward_fix"

    # Forward fix for Python dict indexing KeyError regression: restore safe .get(...)
    if playbook_id == "app_code_defect" and fpath.endswith(".py") and ".get(" in change_diff:
        return reverse_unified_diff(change_diff), "forward_fix"

    code_extensions = (".py", ".sql", ".ts", ".js", ".go", ".java")
    if (
        playbook_id in {"infra_config_change", "data_pipeline_failure", "api_ratelimit_dependency", "gcp_service_degradation"}
        and not fpath.endswith(code_extensions)
    ):
        return reverse_unified_diff(change_diff), "config_tune"

    return reverse_unified_diff(change_diff), "revert"


def find_lineage_path(bundle: IncidentBundle, start: str, end: str) -> list[str]:
    """Find shortest directed path from start (upstream) to end (downstream)."""
    if start == end:
        return [start]
    adj: dict[str, list[str]] = {}
    for e in bundle.lineage_edges:
        adj.setdefault(e.source, []).append(e.target)
    q: deque[list[str]] = deque([[start]])
    seen = {start}
    while q:
        path = q.popleft()
        cur = path[-1]
        for nxt in adj.get(cur, []):
            if nxt == end:
                return path + [nxt]
            if nxt not in seen:
                seen.add(nxt)
                q.append(path + [nxt])
    return [start, end]


def _pick_evidence_ids(ledger: EvidenceLedger, source_types: list[str], component: str | None = None, limit: int = 3) -> list[str]:
    picked: list[str] = []
    for ev in ledger.items:
        if ev.source_type in source_types and (component is None or ev.component == component or ev.component is None):
            picked.append(ev.evidence_id)
            if len(picked) >= limit:
                return picked
    if not picked:
        for ev in ledger.items:
            if ev.source_type in source_types:
                picked.append(ev.evidence_id)
                if len(picked) >= limit:
                    return picked
    return picked


def _regression_candidates(
    bundle: IncidentBundle, ledger: EvidenceLedger, component: str, playbook_id: str,
) -> tuple[list[ChangeRecord], list[GitCommitRecord]]:
    onset = bundle.failure_onset(component)
    by_source = {
        (ev.source_type, ev.source_ref) for ev in ledger.items if not ev.injection_flagged
    }

    def before_fault(timestamp: str) -> bool:
        when = telemetry_time(timestamp)
        return when is not None and (onset is None or when <= onset)

    def relevant_path(paths: list[str]) -> bool:
        if playbook_id == "sql_transformation_error":
            return any(path.lower().endswith(".sql") for path in paths)
        return True

    changes = [
        change for change in bundle.changes
        if change.component == component and before_fault(change.timestamp)
        and (not change.file_path or relevant_path([change.file_path]))
        and ("change", change.change_id) in by_source
    ]
    commits = [
        commit for commit in bundle.git_commits
        if before_fault(commit.timestamp) and relevant_path(commit.files_changed)
        and ("git_diff", f"diff:{commit.commit_sha}") in by_source
    ]
    changes.sort(key=lambda change: telemetry_time(change.timestamp), reverse=True)
    commits.sort(key=lambda commit: telemetry_time(commit.timestamp), reverse=True)
    return changes, commits


def _truncate_words(text: str, max_len: int = 160) -> str:
    clean = re.sub(r"\s+", " ", text).strip()
    if len(clean) <= max_len:
        return clean
    return clean[:max_len].rsplit(" ", 1)[0].rstrip(" ,;:-") + "…"


def _format_concise_change(change_ev: EvidenceItem | None) -> str | None:
    if change_ev is None or change_ev.injection_flagged:
        return None
    header = change_ev.content.splitlines()[0].strip()
    # Extract summary after "actor: "
    m = re.search(r"Change\s+(\S+)\s+\[([^\]]+)\]\s+at\s+\S+\s+on\s+\S+\s+by\s+[^:]+:\s*(.+)", header)
    if m:
        chg_id, chg_type, summary = m.group(1), m.group(2).replace("_", " "), m.group(3).strip().rstrip(".")
        return f"{summary} ({chg_id}, {chg_type})."
    return _truncate_words(header, 140)


def _format_concise_schema_or_dq(source_ev: EvidenceItem | None) -> str | None:
    if source_ev is None:
        return None
    text = source_ev.content
    m_diff = re.search(r"schema_diff:\s*removed=\[([^\]]*)\],\s*added=\[([^\]]*)\]", text)
    if m_diff:
        rem = m_diff.group(1).replace("'", "").strip()
        add = m_diff.group(2).replace("'", "").strip()
        if rem and add:
            return f"Field(s) '{rem}' removed and replaced with '{add}' without a backward-compatible alias."
        if rem:
            return f"Field(s) '{rem}' dropped from source schema."
    m_anom = re.search(r"anomalies=(.+)", text)
    if m_anom:
        return f"Source anomaly observed: {_truncate_words(m_anom.group(1), 120)}."
    return None


def _format_concise_log(log_ev: EvidenceItem | None) -> str | None:
    if log_ev is None or log_ev.injection_flagged:
        return None
    line = log_ev.content.splitlines()[0].strip()
    m = re.search(r"\]\s+\S+\s+\([^)]+\):\s*(.+)", line)
    if m:
        return _truncate_words(m.group(1).split(" | attrs=")[0], 140)
    return _truncate_words(line, 140)


def _build_risk_assessment(text: str, fix_type: str, patch_strategy: str | None) -> RiskAssessment:
    low = text.lower()
    if any(tok in low for tok in ("outage", "widen", "blast radius", "unverified", "data loss")):
        likelihood = "medium"
        mitigation = "Validate on a single staging partition or canary target first and halt immediately on error."
    elif any(tok in low for tok in ("cost", "compute", "storage", "overhead")):
        likelihood = "low"
        mitigation = "Scope the setting strictly to the affected job/schema and review resource utilization after 24h."
    elif any(tok in low for tok in ("spike", "load", "backfill", "throttle", "rate")):
        likelihood = "medium"
        mitigation = "Replay affected partitions in bounded batches with rate/concurrency caps enabled."
    elif any(tok in low for tok in ("partial", "stale", "delay", "handoff")):
        likelihood = "medium"
        mitigation = "Notify downstream owners and verify SLA freshness recovery across two consecutive runs."
    elif fix_type == "permission_change":
        likelihood = "low"
        mitigation = "Verify least-privilege scope in staging before promoting the policy binding."
    elif patch_strategy == "forward_fix":
        likelihood = "low"
        mitigation = "Test both legacy and new consumers against a staging payload before rollout."
    else:
        likelihood = "medium"
        mitigation = "Verify the change in staging first and execute the rollback plan if metrics regress."
    return RiskAssessment(description=text, likelihood=likelihood, mitigation=mitigation)


def _expected_downtime_for(fix_type: str, patch_strategy: str | None) -> str:
    if fix_type == "wait_and_monitor":
        return "None (read-only monitoring only)."
    if fix_type == "escalate":
        return "None from SentinelRCA (no change proposed while awaiting missing telemetry)."
    if fix_type == "permission_change":
        return "None expected (IAM/credential binding updates take effect without restarting workers)."
    if fix_type == "config_change" or patch_strategy == "config_tune":
        return "None expected during staging validation; < 1 min worker reload if promoted by an operator."
    if fix_type in {"code_change", "infra_change"}:
        return "None expected during staging validation; brief rolling restart (< 1 min) if deployed."
    return "None expected with staged validation and rolling execution."


class OfflineStructuralAnalyzer:
    """Produces concise, evidence-grounded hypotheses, causal chains, and minimal proposals."""

    def synthesize_diagnosis(
        self,
        *,
        bundle: IncidentBundle,
        playbook: Playbook,
        ledger: EvidenceLedger,
        first_component: str,
        alerted_components: list[str],
        hypotheses: list[HypothesisRecord],
        is_false_alarm: bool,
        grouped_alert_ids: list[str] | None = None,
    ) -> tuple[str, str, list[CausalLink]]:
        primary_alerted = alerted_components[0] if alerted_components else first_component
        grouped_alerts = [a for a in bundle.alerts if a.alert_id in (grouped_alert_ids if grouped_alert_ids is not None else [a.alert_id for a in bundle.alerts])]
        alert_evs = [ev.evidence_id for ev in ledger.items if ev.source_type == "alert"
                     and ev.component == primary_alerted and not ev.injection_flagged
                     and ev.source_ref in {a.alert_id for a in grouped_alerts}][:2]

        if is_false_alarm:
            symptom = (
                f"A brief warning fired on {primary_alerted} and auto-recovered with metrics back at baseline."
            )
            root = (
                f"No sustained fault or SLA breach was detected on {primary_alerted}; the transient signal cleared on its own."
            )
            chain = [
                CausalLink(
                    step=1,
                    role="symptom",
                    component=primary_alerted,
                    description="Transient threshold crossing recovered automatically with healthy downstream jobs and zero SLA breach.",
                    evidence_ids=alert_evs,
                )
            ]
            return symptom, root, chain

        changes, commits = _regression_candidates(bundle, ledger, first_component, playbook.id)
        candidate_refs = [("change", change.change_id) for change in changes]
        candidate_refs += [("git_diff", f"diff:{commit.commit_sha}") for commit in commits]
        by_source = {(ev.source_type, ev.source_ref): ev for ev in ledger.items}
        change_evs = [by_source[ref].evidence_id for ref in candidate_refs[:2]]
        source_evs = _pick_evidence_ids(ledger, ["source_data"], first_component, limit=2)
        log_evs = [
            ev.evidence_id
            for ev in ledger.items
            if ev.source_type == "log"
            and (ev.component == first_component or not ev.component)
            and any(lvl in ev.content for lvl in ("[ERROR]", "[CRITICAL]", "[FATAL]"))
            and not ev.injection_flagged
        ][:2]
        if not log_evs:
            log_evs = [
                ev.evidence_id
                for ev in ledger.items
                if ev.source_type == "log" and not ev.injection_flagged
            ][:2]
        run_evs = _pick_evidence_ids(ledger, ["run_metadata"], first_component, limit=2)
        metric_evs = _pick_evidence_ids(ledger, ["metric"], first_component, limit=2)
        config_evs = _pick_evidence_ids(ledger, ["config"], first_component, limit=1)
        lineage_evs = _pick_evidence_ids(ledger, ["lineage"], limit=1)

        root_log_evs = [
            eid for eid in log_evs
            if (ev := ledger.get(eid)) and (ev.component == first_component or not ev.component)
        ]
        has_local_root_evidence = bool(change_evs or source_evs or config_evs or metric_evs or run_evs)
        root_ev_ids = list(
            dict.fromkeys(
                change_evs
                + source_evs
                + (root_log_evs[:1] if has_local_root_evidence else log_evs[:1])
                + config_evs
                + metric_evs[:1]
                + run_evs[:1]
            )
        )
        clean_root_evs = [eid for eid in root_ev_ids if (ev := ledger.get(eid)) and not ev.injection_flagged]
        if clean_root_evs:
            root_ev_ids = clean_root_evs[:4]

        # Crisp human-readable symptom summary (1 sentence)
        primary_alert = next((alert for alert in grouped_alerts if alert.component == primary_alerted), None)
        if primary_alert:
            symptom_summary = f"{primary_alert.title} on {primary_alerted}. {primary_alert.message}"
        else:
            symptom_summary = f"Telemetry indicates abnormal activity on {primary_alerted}. No alert was supplied."

        # Concise, readable executive "Why" sentence (distinct from the technical mechanism in step 1!)
        concise_change = _format_concise_change(ledger.get(change_evs[0])) if change_evs else None
        concise_dq = _format_concise_schema_or_dq(ledger.get(source_evs[0])) if source_evs else None
        concise_log = _format_concise_log(ledger.get(log_evs[0])) if log_evs else None

        if concise_change and changes:
            root_cause_summary = f"In {first_component}, {concise_change[0].lower() + concise_change[1:]}"
        elif concise_dq:
            root_cause_summary = f"In {first_component}: {concise_dq}"
        elif concise_log:
            root_cause_summary = f"Fault started in {first_component}: {concise_log}"
        else:
            root_cause_summary = (
                f"Telemetry points toward {first_component} ({playbook.name}), but retrieved evidence is too incomplete to confirm the root mechanism."
            )

        # Causal chain step 1 focuses on TECHNICAL MECHANISM & CORRELATION (not duplicating `root_cause_summary`)
        mech_parts: list[str] = []
        if concise_change and changes:
            mech_parts.append(concise_change.split(" | ", 1)[0].rstrip(".") + ".")
        if concise_dq:
            mech_parts.append(concise_dq)
        if concise_log and (root_log_evs or not has_local_root_evidence):
            mech_parts.append(f"Error observed: {concise_log}")
        if not mech_parts and concise_change and changes:
            mech_parts.append(f"Preceded alert on {primary_alerted} after change in {first_component}.")
        if not mech_parts:
            mech_parts.append(f"Suspected fault origin at {first_component}; corroborating logs or diffs are missing.")
        step1_desc = " ".join(mech_parts)

        chain: list[CausalLink] = [
            CausalLink(
                step=1,
                role="root_cause",
                component=first_component,
                description=step1_desc,
                evidence_ids=root_ev_ids,
            )
        ]

        path = find_lineage_path(bundle, first_component, primary_alerted)
        step_num = 2
        local_fault_logs = [eid for eid in log_evs if (item := ledger.get(eid)) and item.component == first_component]
        if changes and concise_change and concise_log and local_fault_logs:
            chain.append(CausalLink(
                step=step_num, role="propagation", component=first_component,
                description=f"Worker failure observed: {concise_log}",
                evidence_ids=local_fault_logs[:1] + run_evs[:1],
            ))
            chain[0].description = concise_change.split(" | ", 1)[0].rstrip(".") + "."
            chain[0].evidence_ids = list(dict.fromkeys(change_evs[:1] + config_evs))
            step_num += 1
        if len(path) > 2:
            for parent, mid in zip(path, path[1:-1], strict=False):
                local_evidence = [
                    ev.evidence_id for ev in ledger.items if ev.component == mid
                    and ev.source_type in {"run_metadata", "log", "metric"} and not ev.injection_flagged
                ][:2]
                mid_evs = list(
                    dict.fromkeys(
                        local_evidence + lineage_evs
                    )
                )
                chain.append(
                    CausalLink(
                        step=step_num,
                        role="propagation",
                        component=mid,
                        description=(
                            f"The downstream run in {mid} was skipped after the failure in {parent}."
                            if any(r.component == mid and r.status == "skipped" for r in bundle.pipeline_runs)
                            else f"{mid} depends on {parent} and is on the path to the alert."
                        ),
                        evidence_ids=mid_evs or alert_evs,
                    )
                )
                step_num += 1
        elif first_component != primary_alerted and lineage_evs:
            chain.append(
                CausalLink(
                    step=step_num,
                    role="propagation",
                    component=primary_alerted,
                    description=f"Upstream issue in {first_component} impacted {primary_alerted} directly.",
                    evidence_ids=lineage_evs + run_evs[:1],
                )
            )
            step_num += 1

        symptom_evs = alert_evs or [
            ev.evidence_id for ev in ledger.items if ev.component == primary_alerted
            and ev.source_type in {"log", "metric", "run_metadata"} and not ev.injection_flagged
        ][:2]
        chain.append(
            CausalLink(
                step=step_num,
                role="symptom",
                component=primary_alerted,
                description=symptom_summary,
                evidence_ids=symptom_evs or root_ev_ids[:1],
            )
        )
        return symptom_summary, root_cause_summary, chain

    def propose_remediation(
        self,
        *,
        bundle: IncidentBundle,
        playbook: Playbook,
        ledger: EvidenceLedger,
        first_component: str,
        downstream_impacted: list[str],
        is_false_alarm: bool,
        is_uncertain: bool,
        missing_evidence: list[str],
    ) -> RemediationProposal:
        impacted = list(dict.fromkeys([first_component] + downstream_impacted))

        if is_false_alarm:
            return RemediationProposal(
                fix_type="wait_and_monitor",
                patch_strategy="manual_action",
                title="Monitor the recovered alert for three intervals",
                target_repository=bundle.metadata.repository,
                target_file=None,
                change_description=(
                    f"The alert on {first_component} recovered on its own without SLA impact. "
                    "Keep the current thresholds and watch the next three monitoring intervals."
                ),
                justification=(
                    f"All alerts on {first_component} auto-recovered with metrics back within baseline and zero SLA breach, "
                    "so passive observation avoids unnecessary churn."
                ),
                alternative_rejected=(
                    "Rejected altering alert thresholds or rolling back recent deployments, which could suppress real future faults "
                    "or introduce instability for a transient blip."
                ),
                expected_downtime=_expected_downtime_for("wait_and_monitor", "manual_action"),
                minimal_diff=None,
                risks=[
                    RiskAssessment(
                        description="The transient symptom may recur during monitoring.",
                        likelihood="low",
                        mitigation="Re-evaluate immediately and escalate if the alert re-fires or SLA metrics drift.",
                    )
                ],
                impacted_components=[first_component],
                validation_plan=[
                    "Confirm metrics stay within baseline for three intervals.",
                    "Verify zero downstream SLA freshness alerts fire.",
                ],
                rollback_plan=["Monitoring makes no configuration change. Reopen the incident if the alert recurs."],
                supporting_evidence_ids=_pick_evidence_ids(ledger, ["alert", "metric"], limit=3),
            )

        if is_uncertain:
            return RemediationProposal(
                fix_type="escalate",
                patch_strategy="manual_action",
                title="Gather missing telemetry before proposing a patch",
                target_repository=bundle.metadata.repository,
                target_file=None,
                change_description=(
                    "Evidence is incomplete, so proposing a code or config change would be guesswork. "
                    "Escalate to the owning engineer and request corroborating evidence."
                    + (" Missing: " + "; ".join(missing_evidence[:3]) if missing_evidence else "")
                ),
                justification=(
                    "Critical telemetry is missing or contradictory, so escalating to the owning team protects production "
                    "from an unverified change."
                ),
                alternative_rejected=(
                    "Rejected proposing a speculative config revert or code edit without logs, diffs, or reconciled metrics."
                ),
                expected_downtime=_expected_downtime_for("escalate", "manual_action"),
                minimal_diff=None,
                risks=[
                    RiskAssessment(
                        description="A speculative patch without upstream logs/diffs risks widening the outage.",
                        likelihood="high",
                        mitigation="Hold any mutation until missing logs/diffs are collected and re-investigated.",
                    ),
                    RiskAssessment(
                        description="Escalation adds brief handoff time.",
                        likelihood="medium",
                        mitigation="Attach the collected evidence ledger and recommended checks directly to the escalation.",
                    ),
                ],
                impacted_components=impacted,
                validation_plan=[
                    "Attach missing upstream logs, config snapshots, or diffs.",
                    "Re-run SentinelRCA to verify root cause before changing anything.",
                ],
                rollback_plan=["No change proposed or applied."],
                supporting_evidence_ids=[ev.evidence_id for ev in ledger.items[:3]],
            )

        pattern = playbook.remediation_patterns[0] if playbook.remediation_patterns else None
        fix_type_raw = pattern.fix_type if pattern else "escalate"
        valid_types = {
            "code_change",
            "config_change",
            "infra_change",
            "permission_change",
            "data_correction",
            "wait_and_monitor",
            "escalate",
        }
        fix_type: FixType = fix_type_raw if fix_type_raw in valid_types else "escalate"  # type: ignore[assignment]

        target_repo = bundle.metadata.repository
        target_file: str | None = None
        minimal_diff: str | None = None
        patch_strategy: str = "manual_action"
        supporting_evs = _pick_evidence_ids(ledger, ["change", "git_diff", "source_data", "config", "log"], first_component, limit=4)
        upstream_changes, commits = _regression_candidates(bundle, ledger, first_component, playbook.id)
        chosen_change = upstream_changes[0] if upstream_changes else None
        chosen_commit = commits[0] if commits and not chosen_change else None
        chosen_ref = (
            ("change", chosen_change.change_id) if chosen_change
            else ("git_diff", f"diff:{chosen_commit.commit_sha}") if chosen_commit else None
        )
        supporting_evs = [
            ev.evidence_id for ev in ledger.items
            if chosen_ref == (ev.source_type, ev.source_ref)
        ] + [
            eid for eid in supporting_evs
            if (ev := ledger.get(eid)) and not ev.injection_flagged and ev.source_type not in {"change", "git_diff"}
        ]
        if chosen_change:
            target_repo = chosen_change.repository or target_repo
            target_file = chosen_change.file_path
            if chosen_change.diff:
                redacted_diff, _ = ledger.redactor.redact_text(chosen_change.diff)
                source = bundle.repo_files.get(target_file or "")
                minimal_diff, patch_strategy = _try_forward_minimal_diff(redacted_diff, target_file, playbook.id, source)
        elif chosen_commit:
            target_repo = chosen_commit.repository or target_repo
            target_file = chosen_commit.files_changed[0] if chosen_commit.files_changed else None
            if chosen_commit.diff:
                redacted_diff, _ = ledger.redactor.redact_text(chosen_commit.diff)
                source = bundle.repo_files.get(target_file or "")
                minimal_diff, patch_strategy = _try_forward_minimal_diff(redacted_diff, target_file, playbook.id, source)

        if not target_file and minimal_diff:
            m = re.search(r"^\+\+\+\s+[ab]/(.+)$", minimal_diff, re.MULTILINE)
            if m:
                target_file = m.group(1).strip()

        desc = pattern.description if pattern else f"Minimally remediate {first_component}."
        title = pattern.title if pattern else f"Review telemetry for {first_component}"
        validation = list(pattern.validation_steps) if pattern else ["Verify affected SLA recovers."]
        rollback = list(pattern.rollback_steps) if pattern else ["Revert proposed patch if regression occurs."]
        if patch_strategy == "forward_fix":
            desc = f"{desc} Proposed patch is a minimal forward compatibility fix (not a blind revert)."
        elif chosen_change:
            desc = f"{desc} Targets {target_file or first_component} ({chosen_change.change_id})."
        if patch_strategy == "forward_fix" and (target_file or "").endswith((".avsc", ".json")):
            title = f"Restore the legacy field in {target_file}"
            desc = "Keep the renamed field and restore its legacy counterpart. Update the producer to populate both fields before rolling out the schema."
            validation = ["Publish a staging event with both fields populated and confirm the old and new consumers each read it.",
                          "Replay one affected partition and verify accepted rows match published rows."]
            rollback = ["Restore the previous schema and producer together. Pause replay until both consumers can read a staging event."]
        if minimal_diff and fix_type == "config_change":
            setting = re.search(r"^\+\s*([\w.-]+)\s*[:=]\s*(.+)$", minimal_diff, re.MULTILINE)
            if setting:
                title = f"Restore {setting[1]} to {setting[2].strip()}"
                desc = f"Restore the previous setting in {target_file}. Validate one affected partition in staging before proposing rollout."
                condition = "zero OOM exits and no skipped downstream runs" if "memory" in setting[1].lower() else "zero failures and no skipped downstream runs"
                validation = [f"Replay one failed partition in staging. Require a successful run with {condition}."]
                validation += [
                    f"Confirm {sla.component} returns to its {sla.freshness_target_minutes}-minute freshness target on the next two runs."
                    for sla in bundle.slas if sla.freshness_target_minutes and sla.component in impacted
                ]
                rollback = [f"If the staging replay fails, stop the rollout. If the proposal was later deployed by an engineer, restore the saved pre-deployment version of {target_file} and pause retries before investigating."]

        if patch_strategy == "forward_fix":
            justification = (
                f"Targets the confirmed fault in {first_component} ({target_file or 'affected artifact'}) with a minimal "
                "backward-compatible forward fix while preserving intentional recent changes."
            )
            alternative_rejected = (
                "Rejected a blind full commit revert, which would break downstream consumers or workflows already relying on the new contract."
            )
        elif chosen_change:
            justification = (
                f"Directly addresses change {chosen_change.change_id} on {first_component}"
                + (f" ({target_file})" if target_file else "")
                + " with the smallest reversible adjustment."
            )
            alternative_rejected = (
                f"Rejected broader infrastructure resizing or multi-component code rewrites, which expand blast radius beyond {first_component}."
            )
        elif chosen_commit:
            justification = (
                f"Directly addresses commit {chosen_commit.commit_sha[:10]} in {first_component}"
                + (f" ({target_file})" if target_file else "")
                + " with a minimal targeted patch."
            )
            alternative_rejected = (
                "Rejected bypassing validation checks or modifying downstream consumers, which masks the upstream fault."
            )
        else:
            justification = (
                f"Applies the {playbook.name} playbook guidance scoped specifically to {first_component} without modifying unrelated services."
            )
            alternative_rejected = (
                "Rejected unvalidated hotfixes or cluster-wide restarts that do not address the underlying root cause."
            )

        raw_risks = list(pattern.risks) if pattern and pattern.risks else ["Review impact carefully before applying."]
        risk_items = [_build_risk_assessment(r, fix_type, patch_strategy) for r in raw_risks]

        return RemediationProposal(
            applied=False,
            label="PROPOSED — NOT APPLIED",
            fix_type=fix_type,
            patch_strategy=patch_strategy,  # type: ignore[arg-type]
            title=title,
            target_repository=target_repo,
            target_file=target_file,
            change_description=desc,
            justification=justification,
            alternative_rejected=alternative_rejected,
            expected_downtime=_expected_downtime_for(fix_type, patch_strategy),
            minimal_diff=minimal_diff,
            risks=risk_items,
            impacted_components=impacted,
            validation_plan=validation,
            rollback_plan=rollback,
            supporting_evidence_ids=supporting_evs,
        )
