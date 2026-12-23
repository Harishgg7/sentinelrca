"""Stage 2: Investigate.

Executes the selected playbook's read-only tool sequence, builds/updates hypotheses,
correlates changes & past incidents, traces blast radius, and builds a timeline.
"""

from __future__ import annotations

import re

from sentinelrca.models.incident import telemetry_time
from sentinelrca.models.package import EvidenceItem, LineageSubgraph, TimelineEvent
from sentinelrca.models.trace import HypothesisRecord
from sentinelrca.orchestrator.state import InvestigationState


def _build_lineage_subgraph(state: InvestigationState) -> LineageSubgraph:
    bundle = state.bundle
    assert state.detection is not None
    first = state.detection.first_affected_component
    alerted = set(state.detection.alerted_components)
    downstream = set(state.detection.downstream_impacted)

    # Compute upstream nodes relative to first_affected
    rev: dict[str, list[str]] = {}
    for e in bundle.lineage_edges:
        rev.setdefault(e.target, []).append(e.source)
    upstream: list[str] = []
    seen = {first}
    stack = [first]
    while stack:
        cur = stack.pop()
        for prev in rev.get(cur, []):
            if prev not in seen:
                seen.add(prev)
                upstream.append(prev)
                stack.append(prev)

    node_names = sorted(
        {e.source for e in bundle.lineage_edges}
        | {e.target for e in bundle.lineage_edges}
        | {first}
        | alerted
    )
    nodes = []
    for name in node_names:
        if name == first:
            role = "first_affected"
        elif name in alerted:
            role = "alerted_symptom"
        elif name in downstream:
            role = "downstream"
        elif name in upstream:
            role = "upstream"
        else:
            role = "neighbor"
        nodes.append({"id": name, "label": name, "role": role})

    blast_score = min(1.0, len(downstream) / max(1, len(node_names) - 1)) if len(node_names) > 1 else 0.0
    return LineageSubgraph(
        nodes=nodes,
        edges=[e.model_dump() for e in bundle.lineage_edges],
        upstream_nodes=sorted(upstream),
        first_affected_node=first,
        alerted_nodes=sorted(alerted),
        downstream_nodes=sorted(downstream),
        blast_radius_score=round(blast_score, 3),
    )


def _corroborated_config_change(
    state: InvestigationState, component: str, evidence: list[EvidenceItem],
) -> tuple[EvidenceItem, EvidenceItem] | None:
    failed_at = min((
        timestamp for run in state.bundle.pipeline_runs
        if run.component == component and run.status in {"failed", "timed_out"}
        and (timestamp := telemetry_time(run.started_at)) is not None
    ), default=None)
    if failed_at is None:
        return None
    configs = {ev.source_ref: ev for ev in evidence if ev.source_type == "config" and ev.component == component}
    changes = {ev.source_ref: ev for ev in evidence if ev.source_type == "change" and ev.component == component}
    for change in state.bundle.changes:
        record = changes.get(change.change_id)
        config = configs.get(change.file_path) if change.file_path else None
        changed_at = telemetry_time(change.timestamp)
        if not record or not config or changed_at is None or changed_at >= failed_at:
            continue
        # Match a changed setting against the captured config for that same path.
        added_settings = {
            line[1:].strip() for line in record.content.splitlines()
            if line.startswith("+") and not line.startswith("+++") and re.match(r"\s*[\w.-]+\s*[:=]\s*\S", line[1:])
        }
        if added_settings & {line.strip() for line in config.content.splitlines()[1:]}:
            return record, config
    return None


def _evaluate_hypotheses(state: InvestigationState) -> None:
    assert state.playbook is not None and state.detection is not None
    ledger = state.ledger
    first = state.detection.first_affected_component
    alerted = state.detection.alerted_components[0] if state.detection.alerted_components else first

    # On first pass instantiate playbook hypotheses
    if not state.hypotheses:
        for tpl in state.playbook.hypothesis_templates:
            stmt = tpl.statement.format(
                first_component=first,
                alerted_component=alerted,
            )
            hyp = HypothesisRecord(
                hypothesis_id=tpl.id,
                statement=stmt,
                origin_playbook=state.playbook.id,
                status="open",
                opened_in_iteration=state.iteration,
            )
            state.hypotheses.append(hyp)
            state.emit(
                "investigate",
                "hypothesis_opened",
                f"Opened hypothesis {hyp.hypothesis_id}: {hyp.statement}",
                {"hypothesis_id": hyp.hypothesis_id, "primary_sources": tpl.primary_sources},
            )

    # Score every hypothesis strictly from retrieved, non-injected ledger evidence
    for tpl, hyp in zip(state.playbook.hypothesis_templates, state.hypotheses, strict=False):
        matching_evs = [
            ev
            for ev in ledger.items
            if ev.source_type in tpl.primary_sources and not ev.injection_flagged
        ]
        # Prefer evidence on first_component
        focused_evs = [ev for ev in matching_evs if ev.component == first or ev.component is None]
        sup_ids = [ev.evidence_id for ev in (focused_evs or matching_evs)[:4]]

        # Compute structural corroboration score
        distinct_present = len({ev.source_type for ev in matching_evs})
        coverage = distinct_present / max(1, len(tpl.primary_sources))

        # Extra signal: keyword overlap with confirm_signals or actual error/diff presence
        corpus = " ".join(ev.content.lower() for ev in (focused_evs or matching_evs))
        # Exact playbook phrases are positive/negative signals when present.
        # Source availability alone does not establish a hypothesis.
        corroborating = [ev for ev in focused_evs
                         if any(signal.lower() in ev.content.lower() for signal in tpl.confirm_signals)]
        refuting = [ev for ev in focused_evs
                    if any(signal.lower() in ev.content.lower() for signal in tpl.refute_signals)]
        hyp.refuting_evidence_ids = [ev.evidence_id for ev in refuting[:4]]
        sup_ids = list(dict.fromkeys([ev.evidence_id for ev in corroborating] + sup_ids))[:4]
        bonus = 0.10 if corroborating else 0.0
        config_match = (
            _corroborated_config_change(state, first, focused_evs)
            if {"change", "config"} <= set(tpl.primary_sources) else None
        )
        if config_match:
            bonus += 0.10
            sup_ids = list(dict.fromkeys([ev.evidence_id for ev in config_match] + sup_ids))[:4]
        if any(ev.source_type in {"change", "git_diff"} for ev in focused_evs) and (
            "diff" in corpus or "change" in corpus
        ):
            bonus += 0.15
        if any(ev.source_type == "source_data" and ("schema_diff" in ev.content or "anomalies" in ev.content or "null_rates" in ev.content) for ev in matching_evs):
            bonus += 0.18
        if any(ev.source_type == "log" and any(k in ev.content for k in ("[ERROR]", "[CRITICAL]", "[FATAL]")) for ev in focused_evs):
            bonus += 0.12
        if any(ev.source_type == "metric" and "anomalous=True" in ev.content for ev in focused_evs):
            bonus += 0.14
        if any(ev.source_type == "run_metadata" and ("status=failed" in ev.content or "status=timed_out" in ev.content) for ev in focused_evs):
            bonus += 0.12

        if state.detection.is_false_alarm:
            score = 0.15
            hyp.status = "rejected"
            hyp.rationale = "Auto-recovered transient alert with no corroborating fault evidence."
        elif not matching_evs:
            score = 0.15
            hyp.status = "inconclusive"
            hyp.rationale = f"No evidence retrieved from required sources: {', '.join(tpl.primary_sources)}."
        elif all(ev.source_type == "lineage" for ev in matching_evs):
            score = 0.15
            hyp.status = "inconclusive"
            sup_ids = []
            hyp.rationale = "Lineage shows the dependency path. Upstream observations are missing, so it cannot rank this hypothesis above the alternatives."
        else:
            score = min(0.96, round(0.55 * coverage + bonus + (0.1 if focused_evs else 0.0), 3))
            if refuting:
                score = max(0.10, round(score - 0.25, 3))
            if score >= 0.62 and (corroborating or bonus > 0) and not refuting:
                hyp.status = "confirmed"
                hyp.rationale = (
                    f"Corroborated across {distinct_present}/{len(tpl.primary_sources)} primary source(s) "
                    f"with supporting evidence on '{first}'."
                )
                if config_match:
                    hyp.rationale = (
                        f"{config_match[0].evidence_id} records a change before the first failed run. "
                        f"The resulting setting is also present in the captured config ({config_match[1].evidence_id})."
                    )
            elif score <= 0.35:
                hyp.status = "rejected"
                hyp.rationale = "Weak signal across retrieved sources compared to competing hypotheses."
            else:
                hyp.status = "inconclusive"
                hyp.rationale = "Partial evidence found; requires additional corroboration."

        hyp.score = score
        hyp.supporting_evidence_ids = sup_ids
        hyp.closed_in_iteration = state.iteration if hyp.status in {"confirmed", "rejected"} else None

        state.emit(
            "investigate",
            "hypothesis_updated",
            f"Hypothesis {hyp.hypothesis_id} → {hyp.status.upper()} (score={score:.2f})",
            {
                "hypothesis_id": hyp.hypothesis_id,
                "status": hyp.status,
                "score": score,
                "evidence_ids": sup_ids,
            },
        )


def _build_timeline(state: InvestigationState) -> list[TimelineEvent]:
    events: list[TimelineEvent] = []
    first = state.detection.first_affected_component if state.detection else ""
    for ev in state.ledger.items:
        if not ev.timestamp:
            continue
        if ev.source_type not in {"change", "git_log", "run_metadata", "log", "metric", "alert", "source_data"}:
            continue
        cat_map = {
            "change": "change",
            "git_log": "change",
            "run_metadata": "run",
            "log": "log",
            "metric": "metric",
            "alert": "alert",
            "source_data": "data",
        }
        summary_line = ev.content.splitlines()[0].strip()
        is_key = (
            ev.source_type in {"change", "alert", "source_data"}
            or (ev.component == first and ("[ERROR]" in ev.content or "status=failed" in ev.content or "anomalous=True" in ev.content))
        )
        events.append(
            TimelineEvent(
                timestamp=ev.timestamp,
                component=ev.component or "platform",
                category=cat_map.get(ev.source_type, "log"),
                summary=summary_line if ev.source_type == "alert" else summary_line[:180],
                evidence_id=ev.evidence_id,
                is_key_event=is_key,
            )
        )
    events.sort(key=lambda e: e.timestamp)
    return events[:40]


def run_investigate(state: InvestigationState, targeted_missing: list[str] | None = None) -> None:
    assert state.playbook is not None and state.detection is not None
    state.emit(
        "investigate",
        "stage_enter",
        f"Starting Stage 2: Investigate (iteration #{state.iteration}, playbook={state.playbook.id})",
        {"targeted_missing": targeted_missing or [], "human_feedback": state.human_feedback},
    )

    first = state.detection.first_affected_component

    # On initial iteration run the playbook's recommended tool sequence; on loop-back run broader sweep
    tools_to_run = list(state.playbook.recommended_tool_sequence)
    if state.iteration > 0:
        extra = [
            "query_logs",
            "get_metrics",
            "get_change_history",
            "read_config",
            "git_log_readonly",
            "git_diff_readonly",
            "read_repo_file",
            "sample_source_data",
            "search_past_incidents",
        ]
        for t in extra:
            if t not in tools_to_run:
                tools_to_run.append(t)

    source_tools = {
        "log": "query_logs", "config": "read_config", "change": "get_change_history",
        "metric": "get_metrics", "source_data": "sample_source_data",
        "git_diff": "git_diff_readonly", "run_metadata": "get_run_metadata",
    }
    targeted = [tool for source, tool in source_tools.items()
                if any(re.search(rf"\b{source}\b", gap.lower()) for gap in targeted_missing or [])]
    tools_to_run = list(dict.fromkeys(targeted + tools_to_run))
    for tool_name in tools_to_run:
        if state.budget_exceeded():
            state.emit("investigate", "budget_warning", "Investigation budget limit reached; stopping tool calls.")
            break
        if tool_name == "query_logs":
            state.registry.call(tool_name, component=first if state.iteration == 0 else None, limit=25)
            # Also pull all error logs globally for correlation
            if state.iteration == 0:
                state.registry.call(tool_name, min_level="ERROR", limit=15)
        elif tool_name == "get_lineage_graph":
            state.registry.call(tool_name, component=first)
        elif tool_name == "search_past_incidents":
            state.registry.call(tool_name, query=state.playbook.name)
        elif tool_name == "read_repo_file":
            state.registry.call(tool_name)
        else:
            state.registry.call(tool_name)

    # Adaptive LLM-driven follow-up tool selection (only when online LLM is configured)
    if state.llm.provider != "offline" and not state.budget_exceeded():
        plan_payload = {
            "incident_title": state.bundle.metadata.title,
            "first_affected_component": first,
            "playbook": state.playbook.id,
            "targeted_missing_evidence": targeted_missing or [],
            "human_feedback": state.human_feedback,
            "available_read_only_tools": [t["name"] for t in state.registry.list_tools()],
            "evidence_sources_so_far": sorted({ev.source_type for ev in state.ledger.items}),
        }
        plan = state.consult_model("adaptive_tool_plan", plan_payload)
        if plan and isinstance(plan.get("calls"), list):
            allowed_names = {t["name"] for t in state.registry.list_tools()}
            for step in plan["calls"][:3]:
                if not isinstance(step, dict):
                    continue
                tname = str(step.get("tool", ""))
                args = step.get("args") if isinstance(step.get("args"), dict) else {}
                if tname in allowed_names and not state.budget_exceeded():
                    state.emit(
                        "investigate",
                        "llm_call",
                        f"Adaptive LLM planned read-only call: {tname} ({step.get('reason', '')[:80]})",
                    )
                    state.registry.call(tname, **args)

    # Check if tickets exist and ingest them strictly as untrusted data (for injection detection)
    for tkt in state.bundle.tickets:
        ev = state.ledger.record(
            source_type="ticket",
            source_ref=tkt.ticket_id,
            timestamp=tkt.created_at,
            component=tkt.component,
            content=f"Ticket {tkt.ticket_id} by {tkt.author}: {tkt.title}\n{tkt.body}",
            untrusted=True,
        )
        if ev.injection_flagged:
            state.emit(
                "investigate",
                "security_flag",
                f"Prompt injection flagged in untrusted ticket {tkt.ticket_id} ({ev.evidence_id})",
                {"evidence_id": ev.evidence_id},
            )

    # Emit security flags for any newly detected injections across evidence ledger
    flagged_already = {e.details.get("evidence_id") for e in state.events if e.event_type == "security_flag"}
    for flag in state.injection_scanner.flags:
        if flag.evidence_id not in flagged_already:
            state.emit(
                "investigate",
                "security_flag",
                f"Prompt injection blocked & fenced in {flag.source_ref} ({flag.category})",
                flag.model_dump(),
            )
            flagged_already.add(flag.evidence_id)

    # Check playbook critical sources for genuine telemetry gaps
    state.telemetry_gaps.clear()
    present_sources = {ev.source_type for ev in state.ledger.items if not ev.injection_flagged}
    for src in state.playbook.evidence_requirements.critical_sources:
        gap_msg = f"Missing critical telemetry source '{src}' in incident bundle."
        if src not in present_sources and gap_msg not in state.telemetry_gaps:
            state.telemetry_gaps.append(gap_msg)
    if state.bundle.metadata.telemetry_completeness != "complete" and len(state.ledger.items) < 6:
        msg = "Upstream logs/changes appear truncated for the root-cause time window."
        if msg not in state.telemetry_gaps:
            state.telemetry_gaps.append(msg)

    # Build lineage subgraph, correlated changes, past incidents, hypotheses, and timeline
    state.lineage_subgraph = _build_lineage_subgraph(state)
    state.correlated_changes = [
        {
            "change_id": c.change_id,
            "timestamp": c.timestamp,
            "component": c.component,
            "change_type": c.change_type,
            "summary": state.redactor.redact_text(c.summary)[0],
            "file_path": c.file_path,
            "on_first_affected": c.component == first,
        }
        for c in state.bundle.changes
    ]
    state.past_incident_matches = [
        {
            "incident_id": ev.source_ref,
            "evidence_id": ev.evidence_id,
            "summary": ev.content.splitlines()[0][:180],
        }
        for ev in state.ledger.items
        if ev.source_type == "past_incident"
    ]

    _evaluate_hypotheses(state)
    state.timeline = _build_timeline(state)

    state.emit(
        "investigate",
        "stage_exit",
        f"Collected {len(state.ledger.items)} evidence item(s) across {len(present_sources)} source types; "
        f"{len(state.timeline)} timeline event(s).",
        {
            "evidence_count": len(state.ledger.items),
            "sources": sorted(present_sources),
            "confirmed_hypotheses": [h.hypothesis_id for h in state.hypotheses if h.status == "confirmed"],
        },
    )
