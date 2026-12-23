# Adding a New Failure Class (Zero Code Changes)

SentinelRCA's investigation framework is fully declarative. To add a new failure class without touching any Python code:

## Step 1: Create a YAML file in `playbooks/`

Create `playbooks/ml_model_drift.yaml` (any filename ending in `.yaml` not starting with `_`):

```yaml
id: ml_model_drift
class_number: 10
name: ML Model Drift & Feature Skew
version: "1.0.0"
is_fallback: false
description: >
  Statistical drift between training and serving feature distributions causing
  degraded model accuracy or biased downstream predictions.
domain_keywords:
  - model drift
  - feature skew
  - psi
  - distribution shift
  - prediction drift
signal_indicators:
  - Prediction confidence or accuracy drops while pipeline jobs succeed
  - Population stability index exceeds warning threshold
default_severity_hint: SEV2
confidence_cap: 0.94
recommended_tool_sequence:
  - list_alerts
  - get_lineage_graph
  - get_metrics
  - sample_source_data
  - query_logs
  - get_change_history
hypothesis_templates:
  - id: H_DRIFT_SOURCE
    statement: "Upstream feature distribution shifted prior to prediction degradation in {first_component}."
    primary_sources: [metric, source_data]
    confirm_checks: [metric_breach]
    refute_checks: [metric_normal]
    metric_name_contains: [psi]
correlation_checks:
  - id: C_DRIFT_TIMELINE
    description: "Align feature distribution shift timestamp with prediction score drop."
    sources: [metric, source_data, alert]
evidence_requirements:
  min_evidence_items: 3
  min_distinct_sources: 2
  critical_sources: [metric, source_data]
remediation_patterns:
  - fix_type: escalate
    title: "Escalate drift report for retraining and feature validation"
    description: "Freeze automated model promotion and share feature profile with ML owning team."
    risks:
      - "Delayed model update may prolong degraded predictions"
    validation_steps:
      - "Recompute PSI/KS-statistic on latest clean holdout partition"
    rollback_steps:
      - "Pin serving endpoint to previous validated model version if needed"
```

## Step 2: Validate Playbooks

Use the supported predicates from [the playbook model](../src/sentinelrca/models/playbook.py) in
each hypothesis. For example, the metric checks use timestamped samples and a declared threshold
or baseline, filtered by the optional metric-name fragments. Omit checks for claims the available
telemetry cannot test. Older custom playbooks can replace free-text signals with these predicates.

```powershell
uv run sentinelrca validate-playbooks
```

You should see `[CLASS 10] ml_model_drift v1.0.0` listed with zero errors.

## Step 3: Run on Any Incident Bundle

No restart or rebuild of the agent engine is required — `PlaybookLoader` automatically discovers, validates, and scores the new class on the next run.
