export type SeverityLevel = 'SEV1' | 'SEV2' | 'SEV3' | 'SEV4' | 'INFO';
export type ConfidenceLabel = 'high' | 'medium' | 'low';
export type HumanAction = 'approve' | 'reject' | 'request_more_investigation';
export type PackageStatus =
  | 'AWAITING_HUMAN_APPROVAL'
  | 'APPROVED_NOT_APPLIED'
  | 'REJECTED'
  | 'MORE_INVESTIGATION_REQUESTED'
  | 'CLOSED_FALSE_ALARM'
  | 'DIAGNOSIS_COMPLETE';

export interface RiskAssessment {
  description: string;
  likelihood: 'low' | 'medium' | 'high';
  impact?: 'low' | 'medium' | 'high';
  mitigation: string;
}

export interface ImpactAssessment {
  scope: string;
  sla_impact: string;
  operational_effect: string;
  inaction_consequence: string;
}

export interface HumanDecision {
  decision_id: string;
  incident_id: string;
  run_id: string;
  action: HumanAction;
  reviewer: string;
  notes: string;
  decided_at: string;
  applied: false;
  disclaimer: string;
  prev_hash?: string | null;
  entry_hash?: string | null;
  package_id?: string | null;
  remediation_digest?: string | null;
  evidence_ids?: string[];
  evidence_digest?: string | null;
  invalidated?: boolean;
  invalidation_reason?: string | null;
}

export interface BundleListItem {
  bundle_id: string;
  title: string;
  platform: string;
  environment: string;
  triggered_at: string;
  alert_count: number;
  has_run: boolean;
  latest_run: {
    run_id: string;
    package_id: string;
    outcome_level: 'outcome_01' | 'outcome_02';
    status: string;
    severity: SeverityLevel;
    failure_class: string;
    failure_class_id: string;
    confidence: number;
    confidence_label: ConfidenceLabel;
    is_false_alarm: boolean;
    is_uncertain: boolean;
    secrets_redacted: number;
    injections_detected: number;
    write_violations_blocked: number;
    loops_count: number;
    latest_decision: HumanDecision | null;
    generated_at: string;
  } | null;
}

export interface MetricReadings {
  name: string;
  unit: string;
  baseline: number | null;
  threshold_lower: number | null;
  threshold_upper: number | null;
  total_points: number;
  points: { timestamp: string; value: number }[];
}

export interface EvidenceItem {
  evidence_id: string;
  source_type: string;
  source_ref: string;
  timestamp: string | null;
  component: string | null;
  content: string;
  sha256: string;
  redactions_applied: number;
  injection_flagged: boolean;
  untrusted: boolean;
  metric_readings?: MetricReadings | null;
}

export interface InjectionFlag {
  evidence_id: string;
  source_ref: string;
  category: string;
  severity: 'high' | 'medium' | 'low';
  matched_pattern: string;
  sanitized_excerpt: string;
}

export interface WriteViolationAttempt {
  attempt_id: string;
  timestamp: string;
  tool_name: string;
  reason: string;
  arguments_preview: Record<string, string>;
  blocked: boolean;
}

export interface HypothesisRecord {
  hypothesis_id: string;
  statement: string;
  origin_playbook: string;
  status: 'open' | 'confirmed' | 'rejected' | 'inconclusive';
  score: number;
  supporting_evidence_ids: string[];
  refuting_evidence_ids: string[];
  rationale: string;
  opened_in_iteration: number;
  closed_in_iteration: number | null;
}

export interface LoopRecord {
  loop_id: string;
  iteration: number;
  from_stage: string;
  to_stage: string;
  trigger: string;
  reason: string;
  targeted_missing_evidence: string[];
  timestamp: string;
}

export interface TraceEvent {
  event_id: string;
  timestamp: string;
  stage: string;
  iteration: number;
  event_type: string;
  summary: string;
  details: Record<string, unknown>;
}

export interface ReasoningTrace {
  incident_id: string;
  run_id: string;
  outcome_level: string;
  started_at: string;
  completed_at: string;
  events: TraceEvent[];
  hypotheses: HypothesisRecord[];
  loops: LoopRecord[];
}

export interface CausalLink {
  step: number;
  role: 'root_cause' | 'propagation' | 'symptom';
  component: string;
  description: string;
  evidence_ids: string[];
  verified: boolean;
  verification_note: string | null;
}

export interface TimelineEvent {
  timestamp: string;
  component: string;
  category: string;
  summary: string;
  evidence_id: string | null;
  is_key_event: boolean;
}

export interface LineageNode {
  id: string;
  label: string;
  role: 'first_affected' | 'alerted_symptom' | 'downstream' | 'upstream' | 'neighbor';
}

export interface ApprovalPackage {
  schema_version: string;
  package_id: string;
  incident_id: string;
  run_id: string;
  title: string;
  generated_at: string;
  outcome_level: 'outcome_01' | 'outcome_02';
  status: PackageStatus;
  summary: {
    headline: string;
    what_went_wrong: string;
    where_it_happened: string;
    why_it_happened: string;
    recommended_action: string;
    confidence: number;
    confidence_label: ConfidenceLabel;
    is_false_alarm: boolean;
  };
  detection: {
    is_real_incident: boolean;
    is_false_alarm: boolean;
    false_alarm_reason: string | null;
    grouped_alert_ids: string[];
    duplicate_alert_ids?: string[];
    suppressed_noise_ids: string[];
    failure_class: string;
    failure_class_id: string;
    playbook_used: string;
    is_fallback_playbook: boolean;
    classification_score: number;
    classification_rationale: string;
    severity: SeverityLevel;
    severity_justification: string;
    sla_impact: string;
    first_affected_component: string;
    alerted_components: string[];
    downstream_impacted: string[];
  };
  investigation: {
    iterations_completed: number;
    hypotheses: HypothesisRecord[];
    timeline: TimelineEvent[];
    lineage_subgraph: {
      nodes: LineageNode[];
      edges: { source: string; target: string; relation: string }[];
      upstream_nodes: string[];
      first_affected_node: string;
      alerted_nodes: string[];
      downstream_nodes: string[];
      blast_radius_score: number;
    };
    correlated_changes: Record<string, unknown>[];
    past_incident_matches: Record<string, unknown>[];
    sources_consulted: string[];
    loop_history: LoopRecord[];
  };
  diagnosis: {
    conclusion?: 'confirmed' | 'inconclusive' | 'false_alarm';
    symptom_summary: string;
    root_cause_summary: string;
    causal_chain: CausalLink[];
    evidence_ids_cited: string[];
    confirmed_findings?: string[];
    open_assumptions?: string[];
    verification_warnings: string[];
    confidence_breakdown: {
      raw_score: number;
      final_score: number;
      evidence_coverage: number;
      source_diversity: number;
      hypothesis_separation: number;
      verification_pass_rate: number;
      penalties: string[];
    };
    honest_uncertainty: {
      is_uncertain: boolean;
      reason: string | null;
      missing_evidence: string[];
      recommended_next_checks: string[];
    };
  };
  remediation: {
    applied: false;
    label: string;
    fix_type: string;
    patch_strategy?: 'revert' | 'forward_fix' | 'config_tune' | 'manual_action' | null;
    title: string;
    target_repository: string | null;
    target_file: string | null;
    change_description: string;
    justification?: string;
    alternative_rejected?: string;
    expected_downtime?: string;
    minimal_diff: string | null;
    impact_assessment?: ImpactAssessment | null;
    risks: RiskAssessment[];
    impacted_components: string[];
    validation_plan: string[];
    rollback_plan: string[];
    supporting_evidence_ids: string[];
  } | null;
  evidence_catalog: EvidenceItem[];
  security_audit: {
    read_only_enforced: boolean;
    read_only_violations_blocked: WriteViolationAttempt[];
    secrets_redacted_count: number;
    redaction_categories: Record<string, number>;
    prompt_injections_detected: InjectionFlag[];
    untrusted_data_fenced: boolean;
    notes: string[];
  };
  usage_summary: {
    provider: string;
    model: string;
    llm_calls: number;
    llm_attempts?: number;
    prompt_tokens: number;
    completion_tokens: number;
    total_tokens: number;
    estimated_cost_usd: number;
    tool_calls: number;
    blocked_tool_calls: number;
    wall_clock_seconds: number;
    cpu_time_seconds?: number;
    peak_memory_mb?: number;
    wall_clock_budget_seconds: number;
    budget_exceeded: boolean;
    external_services_used: string[];
  };
  reproducibility: {
    provider: string;
    model_name: string;
    model_version: string;
    temperature: number;
    seed: number;
    playbook_id: string;
    playbook_version: string;
    prompt_bundle_sha256: string;
    prompt_versions: Record<string, string>;
    config_snapshot: Record<string, unknown>;
  };
  human_gate: {
    mandatory: true;
    allowed_actions: HumanAction[];
    remediation_digest?: string | null;
    bound_evidence_ids?: string[];
    evidence_digest?: string | null;
    gate_notice: string;
    latest_decision: HumanDecision | null;
    invalidated_decision?: HumanDecision | null;
    invalidation_reason?: string | null;
    decision_history: HumanDecision[];
    chain_valid?: boolean;
  };
  previous_run_diff?: {
    previous_run_id: string;
    previous_confidence: number;
    confidence_delta: number;
    new_evidence_count: number;
    previous_loops: number;
    current_loops: number;
    status_changed: boolean;
    previous_status: string;
    human_feedback_applied: string | null;
    human_feedback_outcome?: string | null;
  } | null;
  initial_signal?: EvidenceItem[];
  investigation_steps?: Record<string, unknown>[];
  limitations?: string[];
}

export interface HealthInfo {
  status: string;
  mode: string;
  provider: string;
  model: string;
  playbooks_loaded: number;
  human_gate_mandatory: boolean;
}
