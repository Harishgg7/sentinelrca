"""Tests for declarative playbook registry and zero-code-change extensibility."""

import shutil
from pathlib import Path

from sentinelrca.playbooks.loader import PlaybookLoader


def test_all_nine_classes_plus_fallback_loaded():
    loader = PlaybookLoader(Path("playbooks"))
    pbs = loader.list_playbooks()
    non_fallback = [p for p in pbs if not p.is_fallback]
    fallbacks = [p for p in pbs if p.is_fallback]
    assert len(non_fallback) == 9
    assert len(fallbacks) == 1
    assert fallbacks[0].id == "generic_fallback"
    for pb in pbs:
        assert pb.remediation_patterns, f"Playbook {pb.id} missing remediation_patterns"
        pat = pb.remediation_patterns[0]
        assert len(pat.risks) >= 2, f"Playbook {pb.id} should define >= 2 risks"
        assert len(pat.validation_steps) >= 2, f"Playbook {pb.id} should define >= 2 validation steps"
        assert len(pat.rollback_steps) >= 2, f"Playbook {pb.id} should define >= 2 rollback steps"


def test_dynamic_new_playbook_without_code_changes(tmp_path: Path):
    pb_copy = tmp_path / "playbooks"
    shutil.copytree(Path("playbooks"), pb_copy)
    (pb_copy / "ml_model_drift.yaml").write_text(
        """id: ml_model_drift
class_number: 10
name: ML Model Drift & Feature Skew
version: "1.0.0"
is_fallback: false
description: Training-serving skew or population stability degradation.
domain_keywords:
  - model drift
  - psi
  - feature skew
  - prediction drift
recommended_tool_sequence:
  - list_alerts
  - get_metrics
  - sample_source_data
hypothesis_templates:
  - id: H_DRIFT
    statement: "Feature distribution drift degraded {first_component}."
    primary_sources: [metric, source_data]
evidence_requirements:
  min_evidence_items: 2
  min_distinct_sources: 2
  critical_sources: [metric]
remediation_patterns:
  - fix_type: escalate
    title: "Trigger model retraining review"
    description: "Escalate drift report to ML owner."
""",
        encoding="utf-8",
    )
    loader = PlaybookLoader(pb_copy)
    assert "ml_model_drift" in loader.playbooks
    assert len(loader.list_playbooks()) == 11
