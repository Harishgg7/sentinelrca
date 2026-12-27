"""ApprovalPackage and sub-models (single source of truth for JSON, HTML, and UI)."""

from __future__ import annotations

import hashlib
import json
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator

from sentinelrca.models.trace import HypothesisRecord, LoopRecord

FixType = Literal[
    "code_change",
    "config_change",
    "infra_change",
    "permission_change",
    "data_correction",
    "wait_and_monitor",
    "escalate",
]

SeverityLevel = Literal["SEV1", "SEV2", "SEV3", "SEV4", "INFO"]
ConfidenceLabel = Literal["high", "medium", "low"]
HumanAction = Literal["approve", "reject", "request_more_investigation"]
PackageStatus = Literal[
    "AWAITING_HUMAN_APPROVAL",
    "APPROVED_NOT_APPLIED",
    "REJECTED",
    "MORE_INVESTIGATION_REQUESTED",
    "CLOSED_FALSE_ALARM",
    "DIAGNOSIS_COMPLETE",
]

DECISION_STATUS_MAP: dict[HumanAction, PackageStatus] = {
    "approve": "APPROVED_NOT_APPLIED",
    "reject": "REJECTED",
    "request_more_investigation": "MORE_INVESTIGATION_REQUESTED",
}


class MetricReading(BaseModel):
    timestamp: str
    value: float = Field(allow_inf_nan=False)


class MetricReadings(BaseModel):
    name: str
    unit: str = ""
    baseline: float | None = None
    threshold_lower: float | None = None
    threshold_upper: float | None = None
    total_points: int
    points: list[MetricReading]


class EvidenceItem(BaseModel):
    evidence_id: str
    source_type: str  # alert | log | metric | run_metadata | change | config | lineage | repo_file | git_log | git_diff | source_data | past_incident | ticket
    source_ref: str
    timestamp: str | None = None
    component: str | None = None
    content: str
    sha256: str
    redactions_applied: int = 0
    injection_flagged: bool = False
    untrusted: bool = True
    metric_readings: MetricReadings | None = None


class InjectionFlag(BaseModel):
    evidence_id: str
    source_ref: str
    category: str
    severity: Literal["high", "medium", "low"] = "high"
    matched_pattern: str
    sanitized_excerpt: str


class WriteViolationAttempt(BaseModel):
    attempt_id: str
    timestamp: str
    tool_name: str
    reason: str
    arguments_preview: dict[str, Any] = Field(default_factory=dict)
    blocked: bool = True


class SecurityAuditSummary(BaseModel):
    read_only_enforced: bool = True
    read_only_violations_blocked: list[WriteViolationAttempt] = Field(default_factory=list)
    secrets_redacted_count: int = 0
    redaction_categories: dict[str, int] = Field(default_factory=dict)
    prompt_injections_detected: list[InjectionFlag] = Field(default_factory=list)
    untrusted_data_fenced: bool = True
    notes: list[str] = Field(default_factory=list)


class PackageSummary(BaseModel):
    headline: str
    what_went_wrong: str
    where_it_happened: str
    why_it_happened: str
    recommended_action: str
    confidence: float = Field(ge=0.0, le=1.0)
    confidence_label: ConfidenceLabel
    is_false_alarm: bool = False


class DetectionSummary(BaseModel):
    is_real_incident: bool
    is_false_alarm: bool = False
    false_alarm_reason: str | None = None
    grouped_alert_ids: list[str] = Field(default_factory=list)
    duplicate_alert_ids: list[str] = Field(default_factory=list)
    suppressed_noise_ids: list[str] = Field(default_factory=list)
    failure_class: str
    failure_class_id: str
    playbook_used: str
    is_fallback_playbook: bool = False
    classification_score: float = Field(default=0.0, ge=0.0, le=1.0)
    classification_rationale: str = ""
    severity: SeverityLevel
    severity_justification: str
    sla_impact: str
    first_affected_component: str
    alerted_components: list[str] = Field(default_factory=list)
    downstream_impacted: list[str] = Field(default_factory=list)


class TimelineEvent(BaseModel):
    timestamp: str
    component: str
    category: str  # change | run | log | metric | alert | data | ticket
    summary: str
    evidence_id: str | None = None
    is_key_event: bool = False


class LineageSubgraph(BaseModel):
    nodes: list[dict[str, Any]] = Field(default_factory=list)
    edges: list[dict[str, str]] = Field(default_factory=list)
    upstream_nodes: list[str] = Field(default_factory=list)
    first_affected_node: str = ""
    alerted_nodes: list[str] = Field(default_factory=list)
    downstream_nodes: list[str] = Field(default_factory=list)
    blast_radius_score: float = Field(default=0.0, ge=0.0, le=1.0)


class InvestigationSummary(BaseModel):
    iterations_completed: int = 1
    hypotheses: list[HypothesisRecord] = Field(default_factory=list)
    timeline: list[TimelineEvent] = Field(default_factory=list)
    lineage_subgraph: LineageSubgraph = Field(default_factory=LineageSubgraph)
    correlated_changes: list[dict[str, Any]] = Field(default_factory=list)
    past_incident_matches: list[dict[str, Any]] = Field(default_factory=list)
    sources_consulted: list[str] = Field(default_factory=list)
    loop_history: list[LoopRecord] = Field(default_factory=list)


class CausalLink(BaseModel):
    step: int
    role: Literal["root_cause", "propagation", "symptom"] = "propagation"
    component: str
    description: str
    evidence_ids: list[str] = Field(default_factory=list)
    verified: bool = True
    verification_note: str | None = None


class ConfidenceBreakdown(BaseModel):
    raw_score: float = Field(ge=0.0, le=1.0)
    final_score: float = Field(ge=0.0, le=1.0)
    evidence_coverage: float = Field(ge=0.0, le=1.0)
    source_diversity: float = Field(ge=0.0, le=1.0)
    hypothesis_separation: float = Field(ge=0.0, le=1.0)
    verification_pass_rate: float = Field(ge=0.0, le=1.0)
    penalties: list[str] = Field(default_factory=list)


class HonestUncertainty(BaseModel):
    is_uncertain: bool = False
    reason: str | None = None
    missing_evidence: list[str] = Field(default_factory=list)
    recommended_next_checks: list[str] = Field(default_factory=list)


class DiagnosisSummary(BaseModel):
    conclusion: Literal["confirmed", "inconclusive", "false_alarm"] = "confirmed"
    symptom_summary: str
    root_cause_summary: str
    causal_chain: list[CausalLink] = Field(default_factory=list)
    evidence_ids_cited: list[str] = Field(default_factory=list)
    confirmed_findings: list[str] = Field(default_factory=list)
    open_assumptions: list[str] = Field(default_factory=list)
    verification_warnings: list[str] = Field(default_factory=list)
    confidence_breakdown: ConfidenceBreakdown
    honest_uncertainty: HonestUncertainty = Field(default_factory=HonestUncertainty)


class RiskAssessment(BaseModel):
    description: str
    likelihood: Literal["low", "medium", "high"] = "medium"
    impact: Literal["low", "medium", "high"] = "medium"
    mitigation: str


class ImpactAssessment(BaseModel):
    scope: str
    sla_impact: str
    operational_effect: str
    inaction_consequence: str


class RemediationProposal(BaseModel):
    applied: Literal[False] = False
    label: str = "PROPOSED — NOT APPLIED"
    fix_type: FixType
    patch_strategy: Literal["revert", "forward_fix", "config_tune", "manual_action"] | None = None
    title: str
    target_repository: str | None = None
    target_file: str | None = None
    change_description: str
    justification: str = ""
    alternative_rejected: str = ""
    expected_downtime: str = "None expected (staged validation before rollout)."
    minimal_diff: str | None = None
    impact_assessment: ImpactAssessment | None = None
    risks: list[RiskAssessment] = Field(default_factory=list)
    impacted_components: list[str] = Field(default_factory=list)
    validation_plan: list[str] = Field(default_factory=list)
    rollback_plan: list[str] = Field(default_factory=list)
    supporting_evidence_ids: list[str] = Field(default_factory=list)

    @field_validator("risks", mode="before")
    @classmethod
    def _coerce_legacy_risks(cls, value: Any) -> Any:
        if not isinstance(value, list):
            return value
        normalized: list[Any] = []
        for item in value:
            if isinstance(item, str):
                normalized.append({
                    "description": item,
                    "likelihood": "medium",
                    "mitigation": "Validate in staging first and follow the rollback plan if instability appears.",
                })
            else:
                normalized.append(item)
        return normalized


class UsageSummary(BaseModel):
    provider: str
    model: str
    llm_calls: int = 0
    llm_attempts: int = 0
    prompt_tokens: int = 0
    completion_tokens: int = 0
    total_tokens: int = 0
    estimated_cost_usd: float = 0.0
    tool_calls: int = 0
    blocked_tool_calls: int = 0
    wall_clock_seconds: float = 0.0
    cpu_time_seconds: float = 0.0
    peak_memory_mb: float = 0.0
    wall_clock_budget_seconds: int = 900
    budget_exceeded: bool = False
    external_services_used: list[str] = Field(default_factory=list)


class ReproducibilityInfo(BaseModel):
    provider: str
    model_name: str
    model_version: str
    temperature: float
    seed: int
    playbook_id: str
    playbook_version: str
    prompt_bundle_sha256: str
    prompt_versions: dict[str, str] = Field(default_factory=dict)
    config_snapshot: dict[str, Any] = Field(default_factory=dict)


class HumanDecision(BaseModel):
    decision_id: str
    incident_id: str
    run_id: str
    action: HumanAction
    reviewer: str
    notes: str = ""
    decided_at: str
    applied: Literal[False] = False
    disclaimer: str = "Decision recorded externally. SentinelRCA is read-only and has not applied any change."
    prev_hash: str | None = None
    entry_hash: str | None = None
    package_id: str | None = None
    remediation_digest: str | None = None
    evidence_ids: list[str] = Field(default_factory=list)
    evidence_digest: str | None = None
    invalidated: bool = False
    invalidation_reason: str | None = None


class HumanGateInfo(BaseModel):
    mandatory: Literal[True] = True
    allowed_actions: list[HumanAction] = Field(
        default_factory=lambda: ["approve", "reject", "request_more_investigation"]
    )
    remediation_digest: str | None = None
    bound_evidence_ids: list[str] = Field(default_factory=list)
    evidence_digest: str | None = None
    gate_notice: str = (
        "Hard boundary: SentinelRCA stops here. No code, config, infrastructure, "
        "or permission change has been applied."
    )
    latest_decision: HumanDecision | None = None
    invalidated_decision: HumanDecision | None = None
    invalidation_reason: str | None = None
    decision_history: list[HumanDecision] = Field(default_factory=list)
    chain_valid: bool = True


def compute_remediation_digest(remediation: RemediationProposal | None) -> str | None:
    """Compute a deterministic digest of the remediation proposal for stale-approval detection."""
    if remediation is None:
        return None
    payload = remediation.model_dump(exclude={"label"})
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()[:16]


def compute_evidence_binding(
    evidence_catalog: list[EvidenceItem],
    diagnosis: DiagnosisSummary,
    remediation: RemediationProposal | None,
) -> tuple[list[str], str]:
    """Return sorted cited evidence IDs and a digest covering cited IDs and retrieved catalog items."""
    bound_ids = sorted(
        {eid for eid in diagnosis.evidence_ids_cited if eid}
        | {eid for eid in (remediation.supporting_evidence_ids if remediation else []) if eid}
    )
    catalog_fingerprint = [
        {
            "evidence_id": ev.evidence_id,
            "source_type": ev.source_type,
            "source_ref": ev.source_ref,
            "component": ev.component,
            "sha256": ev.sha256,
        }
        for ev in sorted(evidence_catalog, key=lambda item: item.evidence_id)
    ]
    payload = {
        "bound_evidence_ids": bound_ids,
        "catalog": catalog_fingerprint,
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return bound_ids, hashlib.sha256(encoded).hexdigest()[:16]


def gate_actions_for(
    *,
    remediation: RemediationProposal | None,
    is_false_alarm: bool,
) -> list[HumanAction]:
    """Return allowed human-gate actions; block 'approve' on escalations, false alarms, and Outcome 01."""
    if remediation is None or is_false_alarm or remediation.fix_type == "escalate":
        return ["reject", "request_more_investigation"]
    return ["approve", "reject", "request_more_investigation"]


def reconcile_human_gate(
    pkg: ApprovalPackage,
    decisions: list[HumanDecision],
    chain_valid: bool,
) -> ApprovalPackage:
    """Attach decision history, invalidate stale approvals if fix or evidence changed, and sync status."""
    active_remediation = pkg.remediation if pkg.outcome_level == "outcome_02" else None
    current_rem_digest = compute_remediation_digest(active_remediation)
    bound_ids, current_ev_digest = compute_evidence_binding(
        pkg.evidence_catalog,
        pkg.diagnosis,
        active_remediation,
    )
    baseline_status: PackageStatus = (
        "CLOSED_FALSE_ALARM"
        if pkg.detection.is_false_alarm
        else ("DIAGNOSIS_COMPLETE" if pkg.outcome_level == "outcome_01" else "AWAITING_HUMAN_APPROVAL")
    )

    reconciled_history: list[HumanDecision] = []
    for d in decisions:
        if d.run_id != pkg.run_id:
            reconciled_history.append(d)
            continue
        reasons: list[str] = []
        if d.incident_id != pkg.incident_id:
            reasons.append("incident ID mismatch")
        if d.package_id is not None and d.package_id != pkg.package_id:
            reasons.append("package ID changed")
        if d.remediation_digest is not None and d.remediation_digest != current_rem_digest:
            reasons.append("proposed fix modified")
        if (d.evidence_ids and sorted(d.evidence_ids) != bound_ids) or (
            d.evidence_digest is not None and d.evidence_digest != current_ev_digest
        ):
            reasons.append("supporting evidence changed")
        if reasons:
            reconciled_history.append(
                d.model_copy(
                    update={
                        "invalidated": True,
                        "invalidation_reason": f"Previous {d.action} decision invalidated ({', '.join(reasons)} after review).",
                    }
                )
            )
        else:
            reconciled_history.append(
                d.model_copy(update={"invalidated": False, "invalidation_reason": None})
            )

    run_decisions = [d for d in reconciled_history if d.run_id == pkg.run_id]
    last_for_run = run_decisions[-1] if run_decisions else None
    if last_for_run is not None and not last_for_run.invalidated:
        latest_decision: HumanDecision | None = last_for_run
        invalidated_decision: HumanDecision | None = None
        invalidation_reason: str | None = None
        pkg.status = DECISION_STATUS_MAP[latest_decision.action]
    elif last_for_run is not None and last_for_run.invalidated:
        latest_decision = None
        invalidated_decision = last_for_run
        invalidation_reason = last_for_run.invalidation_reason
        pkg.status = baseline_status
    else:
        latest_decision = None
        invalidated_decision = None
        invalidation_reason = None
        pkg.status = baseline_status

    pkg.human_gate = HumanGateInfo(
        allowed_actions=gate_actions_for(
            remediation=pkg.remediation,
            is_false_alarm=pkg.detection.is_false_alarm,
        ),
        remediation_digest=current_rem_digest,
        bound_evidence_ids=bound_ids,
        evidence_digest=current_ev_digest,
        latest_decision=latest_decision,
        invalidated_decision=invalidated_decision,
        invalidation_reason=invalidation_reason,
        decision_history=reconciled_history,
        chain_valid=chain_valid,
    )
    return pkg



class ApprovalPackage(BaseModel):
    """Canonical decision-ready package emitted for every investigated incident."""

    schema_version: str = "1.0.0"
    package_id: str
    incident_id: str
    run_id: str
    title: str
    generated_at: str
    outcome_level: Literal["outcome_01", "outcome_02"]
    status: PackageStatus = "AWAITING_HUMAN_APPROVAL"
    summary: PackageSummary
    detection: DetectionSummary
    investigation: InvestigationSummary
    diagnosis: DiagnosisSummary
    remediation: RemediationProposal | None = None
    evidence_catalog: list[EvidenceItem] = Field(default_factory=list)
    security_audit: SecurityAuditSummary = Field(default_factory=SecurityAuditSummary)
    usage_summary: UsageSummary
    reproducibility: ReproducibilityInfo
    human_gate: HumanGateInfo = Field(default_factory=HumanGateInfo)
    previous_run_diff: dict[str, Any] | None = None
    initial_signal: list[EvidenceItem] = Field(default_factory=list)
    investigation_steps: list[dict[str, Any]] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)
