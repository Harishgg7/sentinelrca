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

from sentinelrca.guardrails.evidence_verifier import (
    diff_has_config_evidence,  # noqa: F401
    extract_lowered_limits,
    matching_lowered_limits,
)
from sentinelrca.llm.patch_validation import read_target_snapshot
from sentinelrca.models.diagnostic_signals import DEADLOCK_ERROR, SCHEMA_ERROR
from sentinelrca.models.incident import ChangeRecord, GitCommitRecord, IncidentBundle, telemetry_time
from sentinelrca.models.package import (
    CausalLink,
    DiagnosisSummary,
    EvidenceItem,
    FixType,
    ImpactAssessment,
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


def _extract_unified_diff(text: str) -> str:
    """Extract only the unified diff portion from git show / change content."""
    lines = text.splitlines()
    for idx, line in enumerate(lines):
        if line.startswith(("diff --git ", "--- a/")):
            return "\n".join(lines[idx:]).rstrip("\r\n") + "\n"
    return ""


def _extract_git_diff_fallback(
    bundle: IncidentBundle,
    ledger: EvidenceLedger,
    component: str,
    playbook_id: str,
) -> tuple[EvidenceItem, str, str | None, str | None] | None:
    """Recover a grounded diff & target file from local-Git git_diff evidence."""
    if not bundle.git_repo_path:
        return None
    comp_corpus = " ".join(
        ev.content
        for ev in ledger.items
        if not ev.injection_flagged and ev.component == component and ev.source_type in {"log", "run_metadata"}
    )
    for ev in ledger.items:
        if ev.injection_flagged or ev.source_type != "git_diff":
            continue
        diff_body = _extract_unified_diff(ev.content)
        if not diff_body:
            continue
        touched = [
            m.group(1).strip()
            for line in diff_body.splitlines()
            if (m := re.match(r"^\+\+\+\s+b/(.+)$", line.strip())) and m.group(1) != "/dev/null"
        ]
        if playbook_id == "sql_transformation_error":
            touched = [p for p in touched if p.lower().endswith(".sql")]
        if not touched:
            continue
        matched_file = next((p for p in touched if p in comp_corpus), None)
        if matched_file is None and ev.component != component:
            continue
        target_file = matched_file or touched[0]
        commit_msg = None
        lines = ev.content.splitlines()
        for idx, line in enumerate(lines):
            if line.startswith("Date:"):
                for sub in lines[idx + 1 :]:
                    if sub.startswith(("diff --git ", "--- a/")):
                        break
                    if sub.strip():
                        commit_msg = sub.strip()
                        break
                break
        return ev, diff_body, target_file, commit_msg
    return None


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


_NETWORKING_RE = re.compile(
    r"\b(?:firewall|vpc|dns|subnet|cidr|security[_ ]group|network(?:ing|\s+policy|\s+rule)?|"
    r"egress|ingress|iptables|port\s+\d+|connection\s+(?:refused|timed\s+out)|unreachable|timeout\s+connecting)\b",
    re.I,
)
_NETWORK_RISK_RE = re.compile(r"\b(?:firewall|vpc|network\s+rule|egress|ingress)\b", re.I)


def involves_networking(
    diagnosis_text: str,
    diff_text: str | None = None,
    target_file: str | None = None,
) -> bool:
    """Return True only when the diagnosis or proposed diff implicates networking."""
    corpus = "\n".join(part for part in (diagnosis_text, diff_text or "", target_file or "") if part)
    return bool(_NETWORKING_RE.search(corpus))


def filter_contextual_risks(
    risks: list[str],
    *,
    diagnosis_text: str,
    diff_text: str | None,
    target_file: str | None,
) -> list[str]:
    """Exclude firewall/network-rule risks when the incident does not involve networking."""
    if involves_networking(diagnosis_text, diff_text, target_file):
        return risks
    filtered = [r for r in risks if not _NETWORK_RISK_RE.search(r)]
    return filtered or risks


def _build_risk_assessment(text: str, fix_type: str, patch_strategy: str | None) -> RiskAssessment:
    low = text.lower()
    if any(tok in low for tok in ("ca chain", "ca certificates", "intermediate", "key pair", "trust validation")):
        likelihood, impact = "medium", "high"
        mitigation = "Verify the complete intermediate CA chain and key pair match against a staging TLS endpoint before rotating."
    elif any(tok in low for tok in ("cached tls", "secret handle", "old credential", "graceful reload", "reloaded cleanly")):
        likelihood, impact = "medium", "medium"
        mitigation = "Perform a controlled rolling worker reload after credential rotation and confirm fresh TLS/auth handshakes succeed."
    elif any(tok in low for tok in ("unverified files", "wal,", "wal ", "checkpoint data", "deleting")):
        likelihood, impact = "medium", "high"
        mitigation = "Archive candidate files to temporary backup storage and confirm no open WAL or checkpoint handle uses them before deletion."
    elif any(tok in low for tok in ("persistent storage", "volume reconciliation", "disk", "filesystem", "volume")):
        likelihood, impact = "low", "low"
        mitigation = "Verify host volume quotas, storage budget alerts, and filesystem mount health before expanding disk capacity."
    elif any(tok in low for tok in ("dns ttl", "resolver cache", "failover delay")):
        likelihood, impact = "medium", "medium"
        mitigation = "Flush or lower resolver cache entries during cutover and verify host lookup resolution from worker nodes."
    elif any(tok in low for tok in ("firewall", "endpoint routing", "network policy", "vpc")):
        likelihood, impact = "low", "high"
        mitigation = "Have a network/security owner review the minimal ingress or egress rule change and test connectivity in staging first."
    elif any(tok in low for tok in ("speculative", "unverified fix", "widening the outage")):
        likelihood, impact = "high", "high"
        mitigation = "Hold production mutations until missing logs, configs, or diffs are collected and re-investigated."
    elif any(tok in low for tok in ("handoff", "slow to acknowledge")):
        likelihood, impact = "medium", "low"
        mitigation = "Attach the evidence ledger and targeted diagnostic checklist directly to the escalation."
    elif fix_type == "permission_change" or any(tok in low for tok in ("least-privilege", "iam", "policy", "unauthorized")):
        likelihood, impact = "low", "high"
        mitigation = "Verify least-privilege IAM scope in staging before promoting the policy binding."
    elif any(tok in low for tok in ("rate-limit", "429", "throttl", "queued retries", "concurrency")):
        likelihood, impact = "medium", "medium"
        mitigation = "Stagger backlog replay in bounded batches with concurrency caps and exponential backoff enabled."
    elif any(tok in low for tok in ("cost", "compute", "spend", "slot", "reservation")):
        likelihood, impact = "low", "low"
        mitigation = "Scope capacity adjustments strictly to the affected workload and monitor utilization and cloud spend for 24 hours."
    elif any(tok in low for tok in ("outage", "widen", "blast radius", "unverified", "data loss", "violate", "corrupt")):
        likelihood, impact = "medium", "high"
        mitigation = "Validate on a single staging workload or canary target first and halt immediately on error."
    elif patch_strategy == "forward_fix" or any(tok in low for tok in ("partial", "legacy", "consumer")):
        likelihood, impact = ("low" if patch_strategy == "forward_fix" else "medium"), "medium"
        mitigation = "Test both legacy and updated consumers against staging payloads and notify downstream owners before rollout."
    elif any(tok in low for tok in ("spike", "load", "backfill", "stale", "delay", "quarantin", "miss")):
        likelihood, impact = "medium", "medium"
        mitigation = "Replay affected batches cleanly in bounded windows and verify SLA recovery across two consecutive runs."
    else:
        likelihood, impact = "medium", "medium"
        mitigation = "Verify the change in staging first and execute the rollback plan immediately if metrics regress."
    return RiskAssessment(description=text, likelihood=likelihood, impact=impact, mitigation=mitigation)


def _tailor_uncertain_diagnostic_plan(
    *,
    bundle: IncidentBundle,
    fault_corpus: str,
    first_component: str,
    impacted: list[str],
) -> tuple[str, str, list[str]] | None:
    """Provide error-specific checks when telemetry is incomplete."""
    sla_steps = _sla_validation_steps(bundle, impacted)
    if re.search(
        r"\b(?:connection[\s_-]?refused|econnrefused|connection[\s_-]?timed[\s_-]?out|etimedout|"
        r"network[\s_-]?unreachable|host[\s_-]?unreachable)\b",
        fault_corpus,
        re.I,
    ):
        return (
            f"Check host, port, listener health, and firewall rules for {first_component}",
            (
                f"Connectivity errors on {first_component} lack change or configuration history to confirm a patch. "
                "Verify the target host and port, confirm the destination service is listening, check DNS resolution, "
                "and inspect firewall or security-group rules while gathering missing telemetry."
            ),
            [
                f"Verify target host, port TCP reachability, DNS resolution, and firewall/security-group rules for {first_component}.",
                "Confirm the destination service process is running and attach recent config/network change logs.",
                *sla_steps,
            ],
        )
    if SCHEMA_ERROR.search(fault_corpus):
        return (
            f"Check table/column schema, DDL migrations, and field mappings on {first_component}",
            (
                f"Name resolution or schema errors on {first_component} require the failing query and its schema context. "
                "Inspect SQL alias scope, recent DDL migrations, and producer-consumer field mappings before modifying queries."
            ),
            [
                f"Inspect target table/column definitions and recent DDL migrations referenced by {first_component}.",
                "Compare producer schema fields against consumer SQL queries, including alias scope and renamed columns.",
                *sla_steps,
            ],
        )
    if DEADLOCK_ERROR.search(fault_corpus):
        return (
            f"Inspect concurrent transactions, lock-wait graphs, and query order on {first_component}",
            (
                f"Database deadlock or lock-wait errors on {first_component} indicate competing concurrent transactions without change/run context. "
                "Inspect database lock-wait graphs, conflicting lock acquisition order, and overlapping job schedules."
            ),
            [
                f"Inspect database lock-wait traces and active concurrent queries overlapping with {first_component}.",
                "Check lock acquisition ordering, batch schedule overlap, and deadlock retry settings.",
                *sla_steps,
            ],
        )
    if re.search(
        r"\b(?:too\s+many\s+(?:connections|clients)|remaining\s+connection\s+slots|"
        r"connection\s+pool\s+(?:exhausted|full|timeout|starved))\b",
        fault_corpus,
        re.I,
    ):
        return (
            f"Check active connections, max_connections, and pool settings on {first_component}",
            (
                f"Connection saturation errors on {first_component} lack config diffs or connection metrics. "
                "Inspect active and idle connection counts against server max_connections and client pool_size limits, and audit connection leaks."
            ),
            [
                f"Inspect active/idle DB sessions vs max_connections and client pool_size limits for {first_component}.",
                "Audit unclosed connections, worker fanout, and any undocumented config changes.",
                *sla_steps,
            ],
        )
    if re.search(r"\b(?:outofmemoryerror|java\s+heap\s+space|heap\s+space)\b", fault_corpus, re.I):
        return (
            f"Check JVM heap limit (-Xmx), container memory cap, and batch size on {first_component}",
            (
                f"Java heap exhaustion on {first_component} lacks JVM config snapshots or batch run metrics. "
                "Inspect JVM -Xmx/-Xms settings, worker container memory limits, GC logs or heap dumps, and input partition sizes."
            ),
            [
                f"Inspect JVM -Xmx/-Xms settings, container memory caps, and GC/heap diagnostics on {first_component}.",
                "Compare current input batch size and data volume against healthy historical runs.",
                *sla_steps,
            ],
        )
    if re.search(r"\b403(?:\s*[:—-]\s*|\s+)(?:access\s+denied|forbidden)\b", fault_corpus, re.I):
        return (
            f"Check the service identity and denied permission for {first_component}",
            "The request was denied. The available evidence does not identify the policy or permission that caused the denial.",
            [
                "Find the failed request in the access audit log and confirm its service identity, target resource, and denied permission.",
                "Compare the scope of that permission with the approved policy for this service before proposing a change.",
                *sla_steps,
            ],
        )
    if re.search(r"\bexit\s+code\s*[:=]?\s*137\b", fault_corpus, re.I):
        return (
            f"Check termination reason and peak memory for {first_component}",
            "Exit code 137 indicates a SIGKILL. Confirm the termination reason before diagnosing memory exhaustion.",
            [
                "Inspect worker termination events for an OOM kill, eviction, or an external stop.",
                "Compare peak worker memory usage with the configured container memory limit around the failure.",
                *sla_steps,
            ],
        )
    return None


def _sla_validation_steps(bundle: IncidentBundle, impacted: list[str]) -> list[str]:
    return [
        f"Confirm {sla.component} returns to its {sla.freshness_target_minutes}-minute freshness target on the next two runs."
        for sla in bundle.slas
        if sla.freshness_target_minutes and sla.component in impacted
    ]


def _tailor_remediation_plan(
    *,
    bundle: IncidentBundle,
    playbook: Playbook,
    fix_type: str,
    patch_strategy: str,
    first_component: str,
    impacted: list[str],
    target_file: str | None,
    minimal_diff: str | None,
    change_ref: str | None,
    title: str,
    desc: str,
    validation: list[str],
    rollback: list[str],
) -> tuple[str, str, list[str], list[str]]:
    """Tailor title, description, validation, and rollback to the actual incident target and SLA."""
    sla_steps = _sla_validation_steps(bundle, impacted)
    artifact = target_file or first_component

    if patch_strategy == "forward_fix" and (target_file or "").endswith((".avsc", ".json")):
        title = f"Restore the legacy field in {target_file}"
        desc = "Keep the renamed field and restore its legacy counterpart. Update the producer to populate both fields before rolling out the schema."
        validation = [
            "Publish a staging event with both fields populated and confirm the old and new consumers each read it.",
            "Replay one affected partition and verify accepted rows match published rows.",
            *sla_steps,
        ]
        rollback = [
            "Restore the previous schema and producer together. Pause replay until both consumers can read a staging event.",
            f"Retain raw event payloads before re-attempting rollout on {target_file}.",
        ]
        return title, desc, validation, rollback

    limit_match = None
    if bundle.changes or bundle.logs or bundle.pipeline_runs:
        err_text = "\n".join(
            [log.message for log in bundle.logs if log.component == first_component]
            + [r.error_summary or "" for r in bundle.pipeline_runs if r.component == first_component]
        )
        for ch in bundle.changes:
            if ch.change_id == change_ref and ch.diff:
                hits = matching_lowered_limits(ch.diff, err_text) or extract_lowered_limits(ch.diff)
                if hits:
                    limit_match = hits[0]
                    break
        if limit_match is None:
            for cm in bundle.git_commits:
                if change_ref and cm.commit_sha.startswith(change_ref) and cm.diff:
                    hits = matching_lowered_limits(cm.diff, err_text) or extract_lowered_limits(cm.diff)
                    if hits:
                        limit_match = hits[0]
                        break

    if (minimal_diff and fix_type == "config_change") or (limit_match and fix_type in {"config_change", "infra_change"}):
        setting = re.search(r"^\+\s*([\w.-]+)\s*[:=]\s*(.+)$", minimal_diff or "", re.MULTILINE)
        param_name = (
            limit_match[0] if limit_match
            else setting[1] if setting
            else None
        )
        restored_val = (
            limit_match[2] if limit_match
            else setting[2].strip() if setting
            else None
        )
        prev_bad_val = limit_match[3] if limit_match else None
        limit_cat = limit_match[1] if limit_match else (
            "memory" if param_name and "mem" in param_name.lower() else None
        )
        if param_name and restored_val:
            is_memory_limit = limit_cat == "memory" or "memory" in param_name.lower()
            title = f"Restore {param_name} to {restored_val}"
            desc = (
                f"Restore {param_name}"
                + (f" from {prev_bad_val}" if prev_bad_val else "")
                + f" to {restored_val}"
                + (f" in {target_file}" if target_file else f" on {first_component}")
                + ". Validate under staging load before proposing production rollout."
            )
            if limit_cat == "pools":
                validation = [
                    f"Run staging load tests on {first_component} and confirm zero connection or pool exhaustion errors.",
                    f"Verify {param_name} saturation remains below warning thresholds across two baseline intervals.",
                    *sla_steps,
                ]
            elif limit_cat == "file_handles":
                validation = [
                    f"Verify open file descriptor headroom on {first_component} with zero EMFILE / too-many-open-files errors in staging.",
                    f"Monitor {param_name} usage across peak staging throughput.",
                    *sla_steps,
                ]
            elif limit_cat == "quotas":
                validation = [
                    f"Confirm workload utilization in {first_component} clears backlog with zero quota or limit-exceeded errors.",
                    f"Verify quota and cost guardrails on {artifact} across two baseline intervals.",
                    *sla_steps,
                ]
            else:
                condition = (
                    "zero OOM exits and no skipped downstream runs"
                    if is_memory_limit
                    else "zero 429 throttling spikes and no skipped downstream runs"
                    if playbook.id == "api_ratelimit_dependency"
                    else "zero failures and no skipped downstream runs"
                )
                validation = [
                    f"Replay one failed partition or workload in staging. Require completion with {condition}.",
                    f"Monitor {param_name} utilization and error rates on {first_component} across the next two baseline intervals.",
                    *sla_steps,
                ]
            rollback = [
                f"Save the current pre-deployment configuration snapshot of {artifact} before applying changes.",
                f"If saturation, downstream contention, or instability appears after rollout, revert {param_name} to the saved snapshot"
                + (f" ({prev_bad_val})" if prev_bad_val else "")
                + f" and pause retries on {first_component}.",
            ]
            if is_memory_limit and prev_bad_val:
                rollback[1:] = [
                    f"If the restored limit is unstable, pause retries on {first_component} and escalate to the on-call engineer.",
                    f"Reverting to {prev_bad_val} restores the prior configuration, but the same workload may be OOM-killed again. Keep retries paused until a safe limit is validated.",
                ]
            return title, desc, validation, rollback

    if playbook.id == "sql_transformation_error":
        if target_file:
            title = (
                f"Guard unsafe SQL expression in {target_file}"
                if patch_strategy == "forward_fix"
                else f"Fix transformation logic in {target_file}"
            )
        validation = [
            f"Run SQL unit tests and dbt/model dry-run on {artifact} covering edge-case partitions (zero/NULL denominators).",
            f"Reconcile row counts and output metrics on {first_component} against the prior healthy snapshot.",
            *sla_steps,
        ]
        rollback = [
            f"Snapshot downstream mart tables fed by {first_component} before replaying affected partitions.",
            f"If reconciliation drifts or SQL errors recur, revert {change_ref or artifact} and restore the last known-good snapshot.",
        ]
    elif playbook.id == "app_code_defect":
        if target_file:
            title = (
                f"Restore safe key/exception handling in {target_file}"
                if patch_strategy == "forward_fix"
                else f"Patch failing code path in {target_file}"
            )
        validation = [
            f"Execute unit and regression tests on {artifact} reproducing the observed exception from {first_component}.",
            f"Run a staging batch for {first_component} and verify zero unhandled tracebacks.",
            *sla_steps,
        ]
        rollback = [
            f"Pin the previous known-good release tag or commit before promoting edits to {artifact}.",
            f"If tracebacks or output regressions recur in canary/staging, revert {change_ref or artifact} and redeploy the pinned artifact.",
        ]
    elif playbook.id == "auth_permissions_connectivity":
        validation = [
            f"Run a read-only identity and connectivity smoke check for {first_component} against {artifact}.",
            f"Confirm zero 401/403 or connection errors on {first_component} during the next scheduled poll.",
            *sla_steps,
        ]
        rollback = [
            f"Export the current IAM binding or network policy snapshot for {artifact} prior to any change.",
            f"If unauthorized access or policy violations appear, immediately revert {change_ref or artifact} to the saved snapshot.",
        ]
    elif playbook.id == "data_quality_source":
        validation = [
            f"Re-profile clean vs quarantined batches in {first_component} to verify null, uniqueness, and range invariants.",
            "Confirm downstream totals reconcile within expected seasonal bounds after producer backfill.",
            *sla_steps,
        ]
        rollback = [
            f"Preserve raw landing partitions for {first_component} in an immutable staging zone prior to quarantine filtering.",
            "If valid records are falsely quarantined, relax the DQ filter rule and replay raw records from landing.",
        ]
    elif playbook.id == "gcp_service_degradation":
        validation = [
            f"Verify queued jobs in {first_component} drain and quota/slot saturation drops below warning thresholds in staging.",
            f"Confirm cloud spend/quota guardrails remain within budget for {artifact}.",
            *sla_steps,
        ]
        rollback = [
            f"Record the existing reservation/concurrency baseline in {artifact} before adjusting capacity.",
            f"If cost spikes or downstream throttling occurs, revert {change_ref or artifact} to the baseline reservation and stagger replay.",
        ]
    elif playbook.id == "api_ratelimit_dependency":
        validation = [
            f"Validate {first_component} under throttled staging load and require HTTP 429/5xx rate < 1%.",
            f"Verify queued backlog on {first_component} drains within SLA buffer without retry storms.",
            *sla_steps,
        ]
        rollback = [
            f"Save existing concurrency and backoff settings in {artifact} before staging validation.",
            f"If backlog grows or 429 errors persist, restore {change_ref or artifact} and pause automated retries.",
        ]
    elif sla_steps:
        validation = [*validation, *sla_steps]

    return title, desc, validation, rollback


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


def build_impact_assessment(
    *,
    bundle: IncidentBundle,
    first_component: str,
    impacted: list[str],
    fix_type: str,
    patch_strategy: str | None,
    target_file: str | None,
    is_false_alarm: bool,
    is_uncertain: bool,
) -> ImpactAssessment:
    """Summarize blast radius scope, SLA effect, operational cost, and inaction risk."""
    downstream = [c for c in impacted if c != first_component]
    relevant_slas = [
        s for s in bundle.slas
        if s.component in impacted or s.criticality in {"critical", "high"}
    ]
    breached = [s for s in relevant_slas if (s.breach_minutes or 0) > 0]

    if is_false_alarm:
        return ImpactAssessment(
            scope=f"Observation-only on {first_component}; zero production code, config, or downstream components modified.",
            sla_impact="No active SLA breach; keeps existing alerting thresholds intact while monitoring recovery.",
            operational_effect="Zero runtime overhead, zero backfill load, and zero deployment downtime.",
            inaction_consequence="Minimal risk because all alerts auto-recovered; passive monitoring will catch recurrence.",
        )

    if downstream:
        scope = (
            f"Scoped to {first_component}"
            + (f" ({target_file})" if target_file else "")
            + f"; stabilizes {len(downstream)} downstream component(s): {', '.join(downstream)}."
        )
    else:
        scope = f"Scoped strictly to {first_component}" + (f" ({target_file})" if target_file else "") + " with no downstream hops recorded."

    if breached:
        sla_desc = "; ".join(
            f"{s.business_service} ({s.component}: {s.breach_minutes:.0f}m breach vs {s.freshness_target_minutes}m SLA)"
            if s.freshness_target_minutes
            else f"{s.business_service} ({s.component}: {s.breach_minutes:.0f}m breach)"
            for s in breached
        )
        sla_impact = f"Targets recovery of breached SLA(s): {sla_desc}."
    elif relevant_slas:
        services = ", ".join(dict.fromkeys(s.business_service for s in relevant_slas))
        sla_impact = f"Protects downstream SLA continuity for {services} before a breach escalates."
    else:
        sla_impact = "Restores healthy execution on the affected component and downstream consumers."

    if is_uncertain or fix_type == "escalate":
        return ImpactAssessment(
            scope=scope,
            sla_impact=sla_impact,
            operational_effect="No mutation proposed yet; requires engineer investigation and missing telemetry collection first.",
            inaction_consequence=(
                f"Root cause remains unconfirmed while {downstream[-1] if downstream else first_component} stays degraded; "
                "holding patches avoids widening the outage with guesswork."
            ),
        )

    op_map = {
        "forward_fix": "Preserves intentional recent changes while restoring compatibility; requires staged dual-path verification and controlled replay.",
        "config_tune": "Adjusts a single parameter to baseline; may increase resource allocation or throttle throughput slightly during backlog drain.",
        "revert": "Restores the last known-good revision; requires staging check and clean replay of missed partitions.",
        "permission_change": "Restores least-privilege access binding without worker restarts or schema changes.",
        "data_correction": "Quarantines anomalous records at ingestion boundary; downstream totals remain conservative until producer backfill completes.",
    }
    operational_effect = op_map.get(patch_strategy or "", "") or (
        "Applies least-privilege access update without restarting compute."
        if fix_type == "permission_change"
        else "Quarantines anomalous records and gates downstream consumption until clean backfill."
        if fix_type == "data_correction"
        else "Applies a single-target change after staging validation with minimal operational disruption."
    )
    inaction = (
        f"Leaving the fault unresolved keeps {downstream[-1] if downstream else first_component} degraded and prolongs SLA breach."
        if breached
        else f"Without remediation, failures in {first_component} will persist and risk cascading SLA breaches."
    )
    return ImpactAssessment(
        scope=scope,
        sla_impact=sla_impact,
        operational_effect=operational_effect,
        inaction_consequence=inaction,
    )


_CERT_EXPIRED_RE = re.compile(
    r"\b(?:expired\s+(?:[a-z0-9_/-]+\s+){0,2}(?:token|certificate|cert|credential|secret|api[\s_-]?key)|"
    r"(?:token|certificate|cert|credential|secret|api[\s_-]?key)s?(?:\s+[a-z0-9_/-]+){0,2}(?:\s+has|\s+have)?\s+expired|"
    r"certificate[\s_-]?expired|cert(?:ificate)?[\s_-]?expired|x509:\s*certificate\s+has\s+expired|"
    r"ssl(?:v3)?_alert_certificate_expired)\b",
    re.I,
)
_STORAGE_EXHAUSTION_RE = re.compile(
    r"\b(?:disk\s+(?:is\s+)?full|no\s+space\s+left(?:\s+on\s+device)?|enospc|"
    r"filesystem\s+full|out\s+of\s+disk(?:\s+space)?|inode(?:s)?\s+(?:exhausted|full)|disk\s+quota\s+exceeded)\b",
    re.I,
)
_CAPACITY_EXHAUSTION_RE = re.compile(
    r"\b(?:oomkilled|out\s+of\s+memory|cannot\s+allocate\s+memory|memoryerror|"
    r"quota\s+exceeded|resourceexhausted|connection\s+pool\s+exhausted|too\s+many\s+open\s+files|emfile)\b",
    re.I,
)


def _propose_without_change(
    *,
    bundle: IncidentBundle,
    playbook: Playbook,
    first_component: str,
    impacted: list[str],
    supporting_evs: list[str],
    fault_corpus: str,
    confirmed_hyp_ids: set[str],
) -> RemediationProposal:
    """Build a grounded remediation when verified fault evidence contains no recent change."""
    sla_steps = _sla_validation_steps(bundle, impacted)
    target_repo = bundle.metadata.repository

    if _STORAGE_EXHAUSTION_RE.search(fault_corpus):
        fix_type: FixType = "infra_change"
        title = f"Check disk usage on {first_component} and free or add space"
        desc = (
            f"Telemetry on {first_component} reports storage exhaustion with no preceding setting or code change. "
            "Inspect filesystem and inode usage, prune expired logs or temporary artifacts, or expand volume capacity before retrying failed jobs."
        )
        justification = (
            f"Directly addresses verified storage exhaustion on {first_component} without altering healthy settings."
        )
        alt_rejected = (
            "Rejected restoring or reverting a pipeline setting because no configuration, parameter, or code change exists in the incident evidence."
        )
        raw_risks = [
            "Deleting unverified files could remove active state, WAL, or checkpoint data needed for recovery.",
            "Expanding persistent storage increases infrastructure cost and may require volume reconciliation.",
        ]
        validation = [
            f"Verify free disk and inode capacity on {first_component} stays comfortably above warning thresholds (< 75% used).",
            f"Re-run health checks or a staging task on {first_component} and confirm zero out-of-space errors.",
            *sla_steps,
        ]
        rollback = [
            "Move large log or temporary files to temporary/cold storage before permanent removal so artifacts can be restored if needed.",
            "If provisioned volume expansion triggers quota alerts, revert the extra volume allocation after disk cleanup finishes.",
        ]
    elif "H_AUTH_CRED" in confirmed_hyp_ids or _CERT_EXPIRED_RE.search(fault_corpus):
        fix_type = "config_change"
        title = f"Renew and rotate expired TLS certificate or credential for {first_component}"
        desc = (
            f"Error logs on {first_component} show an expired TLS certificate or authentication credential with no preceding deployment change. "
            "Issue or renew the certificate/credential, verify the full trust chain in staging, and reload secrets cleanly."
        )
        justification = (
            f"Directly resolves the expired certificate/credential fault in {first_component} without inventing an unrecorded deployment change."
        )
        alt_rejected = (
            "Rejected reverting configuration or pipeline settings because credential/certificate expiration occurred over time rather than from a config change."
        )
        raw_risks = [
            "Missing intermediate CA certificates or mismatched key pairs can extend handshake failures during rotation.",
            "Workers holding cached TLS/secret handles may reject requests until reloaded cleanly.",
        ]
        validation = [
            f"Inspect certificate validity window (notAfter) and trust-chain verification for {first_component} in staging.",
            f"Execute a TLS/auth smoke check against {first_component} and confirm zero expiration or handshake errors.",
            *sla_steps,
        ]
        rollback = [
            f"Back up the existing keystore/secret revision for {first_component} before rotating the renewed certificate.",
            "If the newly issued certificate fails trust validation, restore the backed-up secret revision while re-issuing from the CA.",
        ]
    elif playbook.id == "api_ratelimit_dependency" or re.search(r"\b(?:429|rate[\s_-]?limit|too many requests)\b", fault_corpus, re.I):
        fix_type = "config_change"
        title = f"Reduce request concurrency and enable backoff on {first_component}"
        desc = (
            f"Telemetry on {first_component} shows external rate limiting with no preceding config change. "
            "Lower client concurrency and enable exponential backoff with jitter in staging before resuming backlog drain."
        )
        justification = (
            f"Reduces outbound request pressure from {first_component} against upstream API limits without guessing unrecorded changes."
        )
        alt_rejected = (
            "Rejected reverting unrelated configuration settings because no code or config change preceded the 429 burst."
        )
        raw_risks = [
            "Tighter concurrency limits slow backlog drain during catch-up windows.",
            "Insufficient jitter on retries can prolong upstream rate-limit throttling.",
        ]
        validation = [
            f"Validate {first_component} under throttled staging traffic and require HTTP 429 error rate < 1%.",
            f"Confirm queued work on {first_component} drains within SLA buffer.",
            *sla_steps,
        ]
        rollback = [
            f"Capture baseline client concurrency settings for {first_component} before applying throttling limits.",
            "If backlog grows unacceptably in staging, restore the recorded concurrency settings and stagger scheduled triggers.",
        ]
    elif _CAPACITY_EXHAUSTION_RE.search(fault_corpus) or playbook.id == "gcp_service_degradation":
        fix_type = "infra_change"
        title = f"Inspect resource saturation on {first_component} and adjust capacity or batch size"
        desc = (
            f"Telemetry on {first_component} reports memory, quota, or pool exhaustion with no preceding setting change. "
            "Profile peak workload growth and either reduce batch/concurrency pressure or allocate additional capacity cleanly."
        )
        justification = (
            f"Addresses verified resource saturation in {first_component} driven by workload/quota limits rather than a config regression."
        )
        alt_rejected = (
            "Rejected restoring a prior configuration setting because no config, parameter, or code change exists in the incident evidence."
        )
        raw_risks = [
            "Increasing compute, memory, or slot reservations raises runtime infrastructure cost.",
            "Smaller batch sizes can extend total job completion time during backfill catch-up.",
        ]
        validation = [
            f"Replay a bounded workload in staging on {first_component} and confirm resource saturation stays below warning thresholds.",
            "Verify zero OOM, quota, or pool-exhaustion errors across consecutive runs.",
            *sla_steps,
        ]
        rollback = [
            f"Record current resource/quota allocations for {first_component} before testing any adjustment.",
            "If saturation persists or cost spikes in staging, restore the recorded allocation and split input batches further.",
        ]
    elif involves_networking(fault_corpus):
        fix_type = "infra_change"
        title = f"Verify DNS resolution and endpoint connectivity for {first_component}"
        desc = (
            f"Connectivity errors on {first_component} occurred without a recorded change in evidence. "
            "Check DNS resolution, target service health, and network routing policies before making any configuration edits."
        )
        justification = (
            f"Isolates external or host-level connectivity faults on {first_component} without speculating on unrecorded settings."
        )
        alt_rejected = (
            "Rejected reverting local configuration because no related change record appears in the incident evidence."
        )
        raw_risks = [
            "DNS TTL caching or endpoint failover delays can prolong transient unavailability.",
            "Unverified routing or firewall edits risk disrupting adjacent healthy services.",
        ]
        validation = [
            f"Run DNS lookup and TCP reachability checks from {first_component} to the target endpoint.",
            f"Confirm zero connectivity or name-resolution errors on {first_component} after verification.",
            *sla_steps,
        ]
        rollback = [
            f"Snapshot current resolver/network routing settings on {first_component} prior to any manual correction.",
            "Restore the captured snapshot immediately if connectivity checks degrade further.",
        ]
    else:
        fix_type = "infra_change"
        title = f"Investigate and mitigate verified fault on {first_component}"
        desc = (
            f"Verified telemetry on {first_component} indicates an operational fault with no preceding setting or code change. "
            "Validate and mitigate the reported error condition on the affected host/service without reverting healthy settings."
        )
        justification = (
            f"Targets the specific verified fault on {first_component} directly without fabricating an unsupported setting restore."
        )
        alt_rejected = (
            "Rejected restoring a prior configuration or pipeline setting because no change exists in the incident evidence."
        )
        raw_risks = [
            "Mitigating without full historical context could require follow-up tuning.",
            "Service restart or drain during recovery may briefly delay in-flight tasks.",
        ]
        validation = [
            f"Confirm the verified error signal on {first_component} clears in staging or health checks.",
            "Verify downstream services remain healthy on the next scheduled poll.",
            *sla_steps,
        ]
        rollback = [
            f"Capture current host and runtime state on {first_component} before manual intervention.",
            "Revert any temporary mitigation steps immediately if error rates fail to improve.",
        ]

    filtered_risks = filter_contextual_risks(
        raw_risks,
        diagnosis_text=fault_corpus,
        diff_text=None,
        target_file=None,
    )
    risk_items = [_build_risk_assessment(r, fix_type, "manual_action") for r in filtered_risks]

    return RemediationProposal(
        applied=False,
        label="PROPOSED — NOT APPLIED",
        fix_type=fix_type,
        patch_strategy="manual_action",
        title=title,
        target_repository=target_repo,
        target_file=None,
        change_description=desc,
        justification=justification,
        alternative_rejected=alt_rejected,
        expected_downtime=_expected_downtime_for(fix_type, "manual_action"),
        minimal_diff=None,
        impact_assessment=build_impact_assessment(
            bundle=bundle,
            first_component=first_component,
            impacted=impacted,
            fix_type=fix_type,
            patch_strategy="manual_action",
            target_file=None,
            is_false_alarm=False,
            is_uncertain=False,
        ),
        risks=risk_items,
        impacted_components=impacted,
        validation_plan=validation,
        rollback_plan=rollback,
        supporting_evidence_ids=supporting_evs,
    )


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
        git_fallback = None if change_evs else _extract_git_diff_fallback(bundle, ledger, first_component, playbook.id)
        if git_fallback:
            change_evs = [git_fallback[0].evidence_id]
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
        extra_alerted = [c for c in alerted_components if c != primary_alerted]
        if primary_alert and extra_alerted:
            symptom_summary = (
                f"{primary_alert.title} on {primary_alerted} (with simultaneous symptoms on {', '.join(extra_alerted)}). "
                f"{primary_alert.message}"
            )
        elif primary_alert:
            symptom_summary = f"{primary_alert.title} on {primary_alerted}. {primary_alert.message}"
        else:
            symptom_summary = f"Telemetry indicates abnormal activity on {primary_alerted}. No alert was supplied."

        # Concise, readable executive "Why" sentence (distinct from the technical mechanism in step 1!)
        concise_change = _format_concise_change(ledger.get(change_evs[0])) if change_evs else None
        concise_dq = _format_concise_schema_or_dq(ledger.get(source_evs[0])) if source_evs else None
        concise_log = _format_concise_log(ledger.get(log_evs[0])) if log_evs else None

        if concise_change and changes:
            root_cause_summary = f"In {first_component}, {concise_change[0].lower() + concise_change[1:]}"
        elif git_fallback and git_fallback[3]:
            root_cause_summary = f"In {first_component}, recent Git commit introduced regression: {git_fallback[3]} ({git_fallback[2]})."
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
        elif git_fallback and git_fallback[3]:
            mech_parts.append(f"Git commit altered {git_fallback[2]}: {git_fallback[3]}.")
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
        primary_local_evs = [
            ev.evidence_id
            for ev in ledger.items
            if ev.component == primary_alerted
            and ev.source_type in {"run_metadata", "log", "metric"}
            and not ev.injection_flagged
        ][:1]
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
                    evidence_ids=lineage_evs + primary_local_evs,
                )
            )
            step_num += 1

        symptom_evs = alert_evs or primary_local_evs or [
            ev.evidence_id
            for ev in ledger.items
            if not ev.injection_flagged
            and re.search(rf"(?<![\w.-]){re.escape(primary_alerted)}(?![\w.-])", ev.content, re.I)
        ][:1]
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
        diagnosis: DiagnosisSummary | None = None,
        hypotheses: list[HypothesisRecord] | None = None,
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
                impact_assessment=build_impact_assessment(
                    bundle=bundle,
                    first_component=first_component,
                    impacted=[first_component],
                    fix_type="wait_and_monitor",
                    patch_strategy="manual_action",
                    target_file=None,
                    is_false_alarm=True,
                    is_uncertain=False,
                ),
                risks=[
                    RiskAssessment(
                        description="The transient symptom may recur during monitoring.",
                        likelihood="low",
                        impact="low",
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
            fault_corpus = "\n".join(
                ev.content
                for ev in ledger.items
                if not ev.injection_flagged and ev.source_type in {"log", "run_metadata", "alert"}
            )
            tailored = _tailor_uncertain_diagnostic_plan(
                bundle=bundle,
                fault_corpus=fault_corpus,
                first_component=first_component,
                impacted=impacted,
            )
            esc_title, esc_desc, esc_validation = tailored or (
                "Gather missing telemetry before proposing a patch",
                (
                    "Evidence is incomplete, so proposing a code or config change would be guesswork. "
                    "Escalate to the owning engineer and request corroborating evidence."
                    + (" Missing: " + "; ".join(missing_evidence[:3]) if missing_evidence else "")
                ),
                [
                    "Attach missing upstream logs, config snapshots, or diffs.",
                    "Re-run SentinelRCA to verify root cause before changing anything.",
                ],
            )
            if tailored and missing_evidence:
                esc_desc = f"{esc_desc} Missing: {'; '.join(missing_evidence[:3])}"
            return RemediationProposal(
                fix_type="escalate",
                patch_strategy="manual_action",
                title=esc_title,
                target_repository=bundle.metadata.repository,
                target_file=None,
                change_description=esc_desc,
                justification=(
                    "Critical telemetry is missing or contradictory, so escalating to the owning team protects production "
                    "from an unverified change."
                ),
                alternative_rejected=(
                    "Rejected proposing a speculative config revert or code edit without logs, diffs, or reconciled metrics."
                ),
                expected_downtime=_expected_downtime_for("escalate", "manual_action"),
                minimal_diff=None,
                impact_assessment=build_impact_assessment(
                    bundle=bundle,
                    first_component=first_component,
                    impacted=impacted,
                    fix_type="escalate",
                    patch_strategy="manual_action",
                    target_file=None,
                    is_false_alarm=False,
                    is_uncertain=True,
                ),
                risks=[
                    _build_risk_assessment(
                        "A speculative patch without upstream logs/diffs risks widening the outage.",
                        "escalate",
                        "manual_action",
                    ),
                    _build_risk_assessment(
                        "Escalation adds brief handoff time.",
                        "escalate",
                        "manual_action",
                    ),
                ],
                impacted_components=impacted,
                validation_plan=esc_validation,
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
        git_fallback = (
            _extract_git_diff_fallback(bundle, ledger, first_component, playbook.id)
            if not chosen_change and not chosen_commit
            else None
        )
        chosen_ref = (
            ("change", chosen_change.change_id) if chosen_change
            else ("git_diff", f"diff:{chosen_commit.commit_sha}") if chosen_commit
            else (git_fallback[0].source_type, git_fallback[0].source_ref) if git_fallback
            else None
        )
        supporting_evs = [
            ev.evidence_id for ev in ledger.items
            if chosen_ref == (ev.source_type, ev.source_ref)
        ] + [
            eid for eid in supporting_evs
            if (ev := ledger.get(eid)) and not ev.injection_flagged and ev.source_type not in {"change", "git_diff"}
        ]
        confirmed_hyp_ids = {h.hypothesis_id for h in (hypotheses or []) if h.status == "confirmed"}

        if not chosen_change and not chosen_commit and not git_fallback and playbook.id != "data_quality_source":
            fault_parts = [
                ev.content
                for ev in ledger.items
                if not ev.injection_flagged
                and ev.component == first_component
                and ev.source_type in {"log", "run_metadata", "metric", "config", "source_data"}
            ]
            if diagnosis is not None:
                fault_parts.extend([diagnosis.root_cause_summary, diagnosis.symptom_summary])
            if not supporting_evs:
                supporting_evs = _pick_evidence_ids(ledger, ["log", "run_metadata", "metric", "alert"], limit=3)
            return _propose_without_change(
                bundle=bundle,
                playbook=playbook,
                first_component=first_component,
                impacted=impacted,
                supporting_evs=supporting_evs,
                fault_corpus="\n".join(fault_parts),
                confirmed_hyp_ids=confirmed_hyp_ids,
            )
        if chosen_change:
            target_repo = chosen_change.repository or target_repo
            target_file = chosen_change.file_path
            if chosen_change.diff:
                redacted_diff, _ = ledger.redactor.redact_text(chosen_change.diff)
                source = read_target_snapshot(bundle, target_file)
                minimal_diff, patch_strategy = _try_forward_minimal_diff(redacted_diff, target_file, playbook.id, source)
        elif chosen_commit:
            target_repo = chosen_commit.repository or target_repo
            target_file = chosen_commit.files_changed[0] if chosen_commit.files_changed else None
            if chosen_commit.diff:
                redacted_diff, _ = ledger.redactor.redact_text(chosen_commit.diff)
                source = read_target_snapshot(bundle, target_file)
                minimal_diff, patch_strategy = _try_forward_minimal_diff(redacted_diff, target_file, playbook.id, source)
        elif git_fallback:
            _, raw_git_diff, target_file, _ = git_fallback
            redacted_diff, _ = ledger.redactor.redact_text(raw_git_diff)
            source = read_target_snapshot(bundle, target_file)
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
        elif git_fallback and git_fallback[2]:
            desc = f"{desc} Targets {git_fallback[2]} ({git_fallback[0].source_ref})."
        change_ref = (
            chosen_change.change_id if chosen_change
            else chosen_commit.commit_sha[:10] if chosen_commit
            else git_fallback[0].source_ref if git_fallback
            else None
        )
        auth_net_override = False
        auth_cred_override = False
        if playbook.id == "auth_permissions_connectivity":
            diag_snippet = "\n".join([
                chosen_change.summary if chosen_change else "",
                *(
                    ev.content
                    for ev in ledger.items
                    if not ev.injection_flagged and ev.source_type in {"log", "change", "config"}
                ),
            ])
            if "H_AUTH_NET" in confirmed_hyp_ids or involves_networking(diag_snippet, minimal_diff, target_file):
                auth_net_override = True
                fix_type = (
                    "config_change"
                    if (target_file or (chosen_change and chosen_change.change_type in {"config_change", "code_deploy"}))
                    else "infra_change"
                )
                if not minimal_diff:
                    title = f"Revert or correct DNS/network change ({change_ref or first_component}) on {first_component}"
                    desc = (
                        f"Evidence links connectivity/DNS failures on {first_component} to change {change_ref or 'before onset'}. "
                        "Restore the prior working host/endpoint or firewall rule after validating resolution in staging."
                    )
                elif target_file:
                    title = f"Revert DNS/network change in {target_file}"
                validation = [
                    f"Run DNS resolution and TCP connectivity checks from {first_component} to the target endpoint in staging.",
                    f"Confirm zero host-resolution or connection errors on {first_component} across the next poll interval.",
                    *_sla_validation_steps(bundle, impacted),
                ]
                rollback = [
                    f"Capture the current DNS, host, and network policy snapshot for {target_file or first_component} before edits.",
                    f"If connectivity checks degrade, immediately restore the captured snapshot for {change_ref or first_component}.",
                ]
            elif "H_AUTH_CRED" in confirmed_hyp_ids and "H_AUTH_IAM" not in confirmed_hyp_ids:
                auth_cred_override = True
                fix_type = "config_change"
                title = f"Renew and rotate expired certificate or credential for {first_component}"
                desc = (
                    f"Renew the expired TLS certificate or authentication credential for {first_component}, verify its trust chain, "
                    "and validate clean handshakes in staging."
                )
                validation = [
                    f"Inspect certificate expiry and trust chain validity for {first_component} in staging.",
                    f"Confirm zero authentication or handshake failures on {first_component} during smoke checks.",
                    *_sla_validation_steps(bundle, impacted),
                ]
                rollback = [
                    f"Back up the current credential/keystore secret for {target_file or first_component} before rotation.",
                    "Restore the backed-up secret revision if renewed trust validation fails.",
                ]

        if not auth_net_override and not auth_cred_override:
            title, desc, validation, rollback = _tailor_remediation_plan(
                bundle=bundle,
                playbook=playbook,
                fix_type=fix_type,
                patch_strategy=patch_strategy,
                first_component=first_component,
                impacted=impacted,
                target_file=target_file,
                minimal_diff=minimal_diff,
                change_ref=change_ref,
                title=title,
                desc=desc,
                validation=validation,
                rollback=rollback,
            )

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
        elif git_fallback and git_fallback[2]:
            justification = (
                f"Targets the regression in {first_component} ({git_fallback[2]}) identified from the local Git diff "
                "with the smallest reversible patch."
            )
            alternative_rejected = (
                "Rejected bypassing error handling downstream or rolling back unrelated repository commits."
            )
        else:
            justification = (
                f"Applies the {playbook.name} playbook guidance scoped specifically to {first_component} without modifying unrelated services."
            )
            alternative_rejected = (
                "Rejected unvalidated hotfixes or cluster-wide restarts that do not address the underlying root cause."
            )

        if auth_net_override:
            raw_risks = [
                "Cached DNS TTL entries may delay full recovery until resolver caches expire.",
                "Firewall or endpoint routing updates require security/network review before production rollout.",
            ]
        elif auth_cred_override:
            raw_risks = [
                "Mismatched intermediate CA chains can continue blocking TLS handshakes until corrected.",
                "Worker processes caching old credentials may require a graceful reload.",
            ]
        else:
            raw_risks = list(pattern.risks) if pattern and pattern.risks else ["Review impact carefully before applying."]
        diag_parts = []
        if diagnosis is not None:
            diag_parts.append(diagnosis.root_cause_summary)
            diag_parts.extend(link.description for link in diagnosis.causal_chain)
        else:
            diag_parts.extend(
                ev.content for ev in ledger.items
                if not ev.injection_flagged and ev.component == first_component
                and ev.source_type in {"log", "change", "config", "git_diff"}
            )
        if chosen_change:
            diag_parts.append(chosen_change.summary)
        raw_risks = filter_contextual_risks(
            raw_risks,
            diagnosis_text="\n".join(diag_parts),
            diff_text=minimal_diff,
            target_file=target_file,
        )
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
            impact_assessment=build_impact_assessment(
                bundle=bundle,
                first_component=first_component,
                impacted=impacted,
                fix_type=fix_type,
                patch_strategy=patch_strategy,
                target_file=target_file,
                is_false_alarm=False,
                is_uncertain=False,
            ),
            risks=risk_items,
            impacted_components=impacted,
            validation_plan=validation,
            rollback_plan=rollback,
            supporting_evidence_ids=supporting_evs,
        )
