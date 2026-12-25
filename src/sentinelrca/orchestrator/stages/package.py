"""Stage 5: Prepare Approval Package (JSON + HTML + Trace + Usage + Security Audit)."""

from __future__ import annotations

import json
import uuid
from pathlib import Path

from sentinelrca.llm.prompts import PROMPT_BUNDLE_SHA256, PROMPT_VERSIONS
from sentinelrca.models.package import (
    DECISION_STATUS_MAP,
    ApprovalPackage,
    ConfidenceLabel,
    EvidenceItem,
    HumanGateInfo,
    InvestigationSummary,
    PackageStatus,
    PackageSummary,
    ReproducibilityInfo,
    SecurityAuditSummary,
    UsageSummary,
)
from sentinelrca.models.trace import ReasoningTrace, TraceEvent
from sentinelrca.orchestrator.decision_store import DecisionStore
from sentinelrca.orchestrator.state import InvestigationState, utc_now
from sentinelrca.renderers.html_report import render_approval_package_html

_INVESTIGATION_STEP_TYPES = {
    "stage_enter",
    "tool_selected",
    "tool_call",
    "tool_blocked",
    "hypothesis_updated",
    "verification_check",
    "loop_recorded",
    "security_flag",
}

_LIMITATIONS = [
    "Confidence score is a heuristic and is not calibrated against production incidents.",
    (
        "Pattern-based prompt-injection detection and secret masking will never catch every wording; "
        "defense-in-depth relies on <untrusted_data> fencing, read-only tool enforcement, and the "
        "mandatory human gate so neither flagged nor unflagged logs can trigger any action."
    ),
    "Tools operate strictly read-only over the supplied incident bundle and optional local Git.",
]


def _project_initial_signal(
    evidence_catalog: list[EvidenceItem],
    grouped_alert_ids: list[str],
) -> list[EvidenceItem]:
    grouped_set = set(grouped_alert_ids)
    return [
        ev
        for ev in evidence_catalog
        if ev.source_type == "alert" and ev.source_ref in grouped_set
    ]


def _project_investigation_steps(events: list[TraceEvent]) -> list[dict[str, object]]:
    return [
        {
            "event_id": ev.event_id,
            "stage": ev.stage,
            "event_type": ev.event_type,
            "summary": ev.summary,
            "timestamp": ev.timestamp,
        }
        for ev in events
        if ev.event_type in _INVESTIGATION_STEP_TYPES
    ]


def _confidence_label(score: float) -> ConfidenceLabel:
    if score >= 0.78:
        return "high"
    if score >= 0.55:
        return "medium"
    return "low"


def build_diagnosis_export(package: ApprovalPackage) -> dict[str, object]:
    """Project canonical ApprovalPackage into the Level 1 diagnosis.json view."""
    cited_set = set(package.diagnosis.evidence_ids_cited)
    for hyp in package.investigation.hypotheses:
        cited_set.update(hyp.supporting_evidence_ids)
        cited_set.update(hyp.refuting_evidence_ids)
    for tev in package.investigation.timeline:
        if tev.evidence_id:
            cited_set.add(tev.evidence_id)
    for sig_ev in package.initial_signal:
        cited_set.add(sig_ev.evidence_id)
    return {
        "schema_version": package.schema_version,
        "incident_id": package.incident_id,
        "run_id": package.run_id,
        "status": package.status,
        "summary": package.summary.model_dump(),
        "initial_signal": [ev.model_dump() for ev in package.initial_signal],
        "detection": package.detection.model_dump(),
        "dependencies": {
            "upstream_nodes": package.investigation.lineage_subgraph.upstream_nodes,
            "first_affected_node": package.investigation.lineage_subgraph.first_affected_node,
            "alerted_nodes": package.investigation.lineage_subgraph.alerted_nodes,
            "downstream_nodes": package.investigation.lineage_subgraph.downstream_nodes,
            "blast_radius_score": package.investigation.lineage_subgraph.blast_radius_score,
        },
        "timeline": [ev.model_dump() for ev in package.investigation.timeline],
        "investigation_steps": package.investigation_steps,
        "sources_consulted": package.investigation.sources_consulted,
        "hypotheses": [h.model_dump() for h in package.investigation.hypotheses],
        "diagnosis": package.diagnosis.model_dump(),
        "limitations": package.limitations,
        "evidence_catalog": [ev.model_dump() for ev in package.evidence_catalog if ev.evidence_id in cited_set],
    }


def run_package(
    state: InvestigationState,
    decision_store: DecisionStore,
    *,
    comparison_run_id: str | None = None,
) -> tuple[ApprovalPackage, ReasoningTrace, Path]:
    assert state.playbook is not None and state.detection is not None and state.diagnosis is not None
    state.emit("package", "stage_enter", "Starting Stage 5: Prepare Approval Package")

    score = state.diagnosis.confidence_breakdown.final_score
    is_fa = state.detection.is_false_alarm
    if state.outcome_target == "outcome_01":
        status: PackageStatus = "CLOSED_FALSE_ALARM" if is_fa else "DIAGNOSIS_COMPLETE"
        rec_action = "Outcome 01 scope ends at RCA diagnosis. Re-run with Outcome 02 for remediation recommendation."
    else:
        status = "CLOSED_FALSE_ALARM" if is_fa else "AWAITING_HUMAN_APPROVAL"
        rec_action = (
            f"{state.remediation.title} (PROPOSED — NOT APPLIED)"
            if state.remediation
            else "Review RCA diagnosis."
        )

    headline = (
        f"[FALSE ALARM] {state.bundle.metadata.title}"
        if is_fa
        else f"[{state.detection.severity}] {state.detection.failure_class} in {state.detection.first_affected_component}"
    )

    summary = PackageSummary(
        headline=headline,
        what_went_wrong=state.diagnosis.symptom_summary,
        where_it_happened=(
            f"Origin: {state.detection.first_affected_component} → "
            f"Alerted: {', '.join(state.detection.alerted_components) or 'n/a'}"
            + (
                " (no SLA or downstream impact)"
                if is_fa
                else (
                    f" ({len(state.detection.downstream_impacted)} downstream impacted)"
                    if state.detection.downstream_impacted
                    else ""
                )
            )
        ),
        why_it_happened=state.diagnosis.root_cause_summary,
        recommended_action=rec_action,
        confidence=score,
        confidence_label="low" if state.diagnosis.honest_uncertainty.is_uncertain else _confidence_label(score),
        is_false_alarm=is_fa,
    )

    security_audit = SecurityAuditSummary(
        read_only_enforced=True,
        read_only_violations_blocked=list(state.enforcer.violations),
        secrets_redacted_count=state.redactor.report.total_redactions,
        redaction_categories=dict(state.redactor.report.categories),
        prompt_injections_detected=list(state.injection_scanner.flags),
        untrusted_data_fenced=True,
        notes=[
            "All external data sources were fenced in <untrusted_data> blocks.",
            "Secret/PII masking ran prior to LLM egress and prior to artifact persistence.",
        ],
    )

    usage = UsageSummary(
        provider=state.llm.provider,
        model=state.llm.usage.model,
        llm_calls=state.llm.usage.llm_calls,
        llm_attempts=state.llm.usage.attempted_calls,
        prompt_tokens=state.llm.usage.prompt_tokens,
        completion_tokens=state.llm.usage.completion_tokens,
        total_tokens=state.llm.usage.total_tokens,
        estimated_cost_usd=state.llm.usage.estimated_cost_usd,
        tool_calls=state.registry.calls_made,
        blocked_tool_calls=state.registry.blocked_calls,
        wall_clock_seconds=state.elapsed_seconds(),
        wall_clock_budget_seconds=state.settings.wall_clock_budget_seconds,
        budget_exceeded=state.budget_exceeded(),
        external_services_used=list(state.llm.usage.external_services),
    )

    repro = ReproducibilityInfo(
        provider=state.llm.provider,
        model_name=state.llm.usage.model,
        model_version=state.llm.usage.model_version,
        temperature=state.settings.temperature,
        seed=state.settings.seed,
        playbook_id=state.playbook.id,
        playbook_version=state.playbook.version,
        prompt_bundle_sha256=PROMPT_BUNDLE_SHA256,
        prompt_versions=dict(PROMPT_VERSIONS),
        config_snapshot=state.settings.config_snapshot(),
    )

    decisions = decision_store.list_decisions(state.bundle.bundle_id)
    latest_decision = next((d for d in reversed(decisions) if d.run_id == state.run_id), None)
    if latest_decision is not None:
        status = DECISION_STATUS_MAP[latest_decision.action]
    human_gate = HumanGateInfo(
        latest_decision=latest_decision,
        decision_history=decisions,
    )

    investigation = InvestigationSummary(
        iterations_completed=state.iteration + 1,
        hypotheses=list(state.hypotheses),
        timeline=list(state.timeline),
        lineage_subgraph=state.lineage_subgraph,
        correlated_changes=state.correlated_changes,
        past_incident_matches=state.past_incident_matches,
        sources_consulted=sorted({ev.source_type for ev in state.ledger.items}),
        loop_history=list(state.loops),
    )

    # Compute compact run-to-run diff if a previous run exists for this incident
    prev_diff: dict[str, object] | None = None
    latest_pointer = state.settings.artifacts_dir / "runs" / state.bundle.bundle_id / "latest.json"
    if comparison_run_id or latest_pointer.exists():
        try:
            baseline_id = comparison_run_id or json.loads(latest_pointer.read_text(encoding="utf-8"))["run_id"]
            prev_pkg_path = latest_pointer.parent / baseline_id / "approval_package.json"
            if prev_pkg_path.exists():
                prev_raw = json.loads(prev_pkg_path.read_text(encoding="utf-8"))
                prev_ev_ids = {(ev.get("source_type"), ev.get("source_ref"), ev.get("sha256"))
                    for ev in prev_raw.get("evidence_catalog", [])}
                cur_ev_ids = {(ev.source_type, ev.source_ref, ev.sha256) for ev in state.ledger.items}
                prev_conf = float(prev_raw.get("summary", {}).get("confidence", 0.0))
                prev_loops = len(prev_raw.get("investigation", {}).get("loop_history", []))
                prev_diff = {
                    "previous_run_id": prev_raw.get("run_id"),
                    "previous_confidence": prev_conf,
                    "confidence_delta": round(score - prev_conf, 3),
                    "new_evidence_count": len(cur_ev_ids - prev_ev_ids),
                    "previous_loops": prev_loops,
                    "current_loops": len(state.loops),
                    "status_changed": prev_raw.get("status") != status,
                    "previous_status": prev_raw.get("status"),
                    "human_feedback_applied": state.human_feedback,
                }
        except Exception:
            prev_diff = None

    completed_at = utc_now()
    package = ApprovalPackage(
        package_id=f"PKG-{uuid.uuid4().hex[:8].upper()}",
        incident_id=state.bundle.bundle_id,
        run_id=state.run_id,
        title=state.bundle.metadata.title,
        generated_at=completed_at,
        outcome_level=state.outcome_target,
        status=status,
        summary=summary,
        detection=state.detection,
        investigation=investigation,
        diagnosis=state.diagnosis,
        remediation=state.remediation if state.outcome_target == "outcome_02" else None,
        evidence_catalog=state.ledger.items,
        security_audit=security_audit,
        usage_summary=usage,
        reproducibility=repro,
        human_gate=human_gate,
        previous_run_diff=prev_diff,
        initial_signal=_project_initial_signal(state.ledger.items, state.detection.grouped_alert_ids),
        investigation_steps=_project_investigation_steps(state.events),
        limitations=list(_LIMITATIONS),
    )

    # Final output redaction sweep (Rule 7 defense-in-depth)
    redacted_dict = state.redactor.redact_obj(package.model_dump())
    package = ApprovalPackage.model_validate(redacted_dict)
    package.security_audit.secrets_redacted_count = state.redactor.report.total_redactions
    package.security_audit.redaction_categories = dict(state.redactor.report.categories)

    state.emit(
        "package",
        "human_gate",
        f"Approval package {package.package_id} ready. Hard stop at human approval gate (applied=False).",
        {"status": package.status, "package_id": package.package_id},
    )

    trace = ReasoningTrace(
        incident_id=state.bundle.bundle_id,
        run_id=state.run_id,
        outcome_level=state.outcome_target,
        started_at=state.started_at,
        completed_at=completed_at,
        events=list(state.events),
        hypotheses=list(state.hypotheses),
        loops=list(state.loops),
    )

    trace = ReasoningTrace.model_validate(state.redactor.redact_obj(trace.model_dump()))

    # Persist all deliverables for this run
    out_dir = state.settings.artifacts_dir / "runs" / state.bundle.bundle_id / state.run_id
    out_dir.mkdir(parents=True, exist_ok=True)
    diagnosis_export = build_diagnosis_export(package)
    (out_dir / "diagnosis.json").write_text(
        json.dumps(diagnosis_export, indent=2),
        encoding="utf-8",
    )
    (out_dir / "approval_package.json").write_text(
        json.dumps(package.model_dump(), indent=2),
        encoding="utf-8",
    )
    (out_dir / "reasoning_trace.json").write_text(
        json.dumps(trace.model_dump(), indent=2),
        encoding="utf-8",
    )
    (out_dir / "usage_report.json").write_text(
        json.dumps(
            {
                "incident_id": package.incident_id,
                "run_id": package.run_id,
                "usage": usage.model_dump(),
                "reproducibility": repro.model_dump(),
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    (out_dir / "security_audit.json").write_text(
        json.dumps(package.security_audit.model_dump(), indent=2),
        encoding="utf-8",
    )
    html_content = render_approval_package_html(package, trace)
    (out_dir / "approval_package.html").write_text(html_content, encoding="utf-8")

    # Update 'latest' pointer file for easy lookup
    latest_dir = state.settings.artifacts_dir / "runs" / state.bundle.bundle_id
    (latest_dir / "latest.json").write_text(
        json.dumps({"run_id": state.run_id}, indent=2),
        encoding="utf-8",
    )

    return package, trace, out_dir
