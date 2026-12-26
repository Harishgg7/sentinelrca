"""Stage 2: Investigate.

Chooses read-only evidence checks, updates hypotheses,
correlates changes & past incidents, traces blast radius, and builds a timeline.
"""

from __future__ import annotations

from sentinelrca.guardrails.evidence_verifier import effective_evidence_sources
from sentinelrca.models.package import LineageSubgraph, TimelineEvent
from sentinelrca.models.trace import HypothesisRecord
from sentinelrca.orchestrator.stages.hypothesis_checks import hypothesis_checks
from sentinelrca.orchestrator.stages.tool_selection import gather_evidence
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

    # Coverage adjusts the strength of actual observations. Merely retrieving
    # a source is neither corroboration nor a contradiction.
    checks_by_metric = {}
    for tpl, hyp in zip(state.playbook.hypothesis_templates, state.hypotheses, strict=True):
        metric_names = tuple(tpl.metric_name_contains)
        if metric_names not in checks_by_metric:
            checks_by_metric[metric_names] = hypothesis_checks(state, metric_names)
        facts = checks_by_metric[metric_names]
        supporting = [check for check in tpl.confirm_checks if facts.get(check)]
        refuting = [check for check in tpl.refute_checks if facts.get(check)]
        hyp.supporting_evidence_ids = list(dict.fromkeys(
            citation for check in supporting for citation in facts[check]
        ))
        hyp.refuting_evidence_ids = list(dict.fromkeys(
            citation for check in refuting for citation in facts[check]
        ))
        has_config_diff = any(
            ev.component == first and not ev.injection_flagged and ev.source_type in {"change", "git_diff"}
            and "config" in effective_evidence_sources([ev])
            for ev in ledger.items
        )
        first_sources = {
            ev.source_type for ev in ledger.items
            if ev.component == first and not ev.injection_flagged
        }
        if has_config_diff:
            first_sources.add("config")
        coverage = len(first_sources & set(tpl.primary_sources)) / max(1, len(tpl.primary_sources))
        observed = [
            f"{check.replace('_', ' ')} ({', '.join(facts[check])})"
            for check in supporting + refuting
        ]
        if state.detection.is_false_alarm:
            hyp.score, hyp.status = 0.15, "rejected"
            hyp.rationale = "The observed alert recovered with no corroborating incident."
        elif supporting and refuting:
            hyp.score, hyp.status = 0.45, "inconclusive"
            hyp.rationale = "Conflicting observations: " + "; ".join(observed) + "."
        elif supporting:
            hyp.score = round(min(0.96, 0.65 + 0.25 * coverage + 0.06 * (len(supporting) - 1)), 3)
            hyp.status = "confirmed"
            hyp.rationale = "Supporting observations: " + "; ".join(observed) + "."
        elif refuting:
            hyp.score, hyp.status = 0.10, "rejected"
            hyp.rationale = "Contradicting observations: " + "; ".join(observed) + "."
        else:
            hyp.score, hyp.status = 0.15, "inconclusive"
            hyp.rationale = "No retrieved observation supports or contradicts this hypothesis."
        hyp.closed_in_iteration = state.iteration if hyp.status in {"confirmed", "rejected"} else None

        state.emit(
            "investigate",
            "hypothesis_updated",
            f"Hypothesis {hyp.hypothesis_id} → {hyp.status.upper()} (score={hyp.score:.2f})",
            {
                "hypothesis_id": hyp.hypothesis_id,
                "status": hyp.status,
                "score": hyp.score,
                "evidence_ids": hyp.supporting_evidence_ids,
                "refuting_evidence_ids": hyp.refuting_evidence_ids,
            },
        )


def _build_timeline(state: InvestigationState) -> list[TimelineEvent]:
    events: list[TimelineEvent] = []
    first = state.detection.first_affected_component if state.detection else ""
    excluded_alert_ids = (
        set(state.detection.duplicate_alert_ids) | set(state.detection.suppressed_noise_ids)
        if state.detection
        else set()
    )
    for ev in state.ledger.items:
        if not ev.timestamp:
            continue
        if ev.source_type not in {"change", "git_log", "run_metadata", "log", "metric", "alert", "source_data"}:
            continue
        if ev.source_type == "alert" and ev.source_ref in excluded_alert_ids:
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
    gather_evidence(state, targeted_missing or [])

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
    present_sources = effective_evidence_sources(state.ledger.items)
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
