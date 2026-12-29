"""Priority 1: Generalisation tests on unseen incidents (no memorised IDs or brittle phrases)."""

from __future__ import annotations

import json
from pathlib import Path

from sentinelrca.adapters.bundle_adapter import BundleAdapter
from sentinelrca.config import Settings
from sentinelrca.eval.harness import evaluate_bundles
from sentinelrca.orchestrator.engine import InvestigationEngine


def _replace_identifiers(raw: dict, mapping: dict[str, str]) -> dict:
    blob = json.dumps(raw)
    for old, new in mapping.items():
        blob = blob.replace(old, new)
    return json.loads(blob)


def test_separate_unseen_holdout_suite(tmp_path: Path):
    """Evaluate the team's separate synthetic regression fixtures."""
    fixture_dir = Path("synthetic_incidents")
    holdout_ids = set(json.loads((fixture_dir / "unseen_eval_labels.json").read_text(encoding="utf-8")))
    for name in ("eval_labels.json", "hard_eval_labels.json"):
        assert holdout_ids.isdisjoint(json.loads((fixture_dir / name).read_text(encoding="utf-8")))
    settings = Settings(
        llm_provider="offline",
        artifacts_dir=tmp_path / "artifacts",
        decisions_dir=tmp_path / "decisions",
    )
    report = evaluate_bundles(
        bundles_dir=Path("synthetic_incidents/unseen_holdout"),
        labels_path=Path("synthetic_incidents/unseen_eval_labels.json"),
        settings=settings,
        outcome_target="outcome_02",
    )
    s = report["summary"]
    assert s["incidents"] == 7
    assert s["class_correct"] == 7
    assert s["first_component_correct"] == 7
    assert s["false_alarm_correct"] == 7
    assert s["grounding_passed"] == 7
    assert s["verified_causal_links"] == s["total_causal_links"]
    assert s["security_passed"] == 7
    assert s["uncertainty_passed"] == 4
    assert s["applied_always_false"] == 7


def test_renamed_ids_components_and_rephrased_logs_preserve_rca(tmp_path: Path):
    """1 & 2. Renaming IDs/components and rephrasing logs preserves root-cause diagnosis."""
    settings = Settings(
        llm_provider="offline",
        artifacts_dir=tmp_path / "artifacts",
        decisions_dir=tmp_path / "decisions",
    )
    engine = InvestigationEngine(settings)
    adapter = BundleAdapter()

    base = json.loads(Path("synthetic_incidents/unseen_holdout/UNSEEN-001.json").read_text(encoding="utf-8"))
    perturbed = _replace_identifiers(
        base,
        {
            "UNSEEN-001": "BRANDNEW-7741",
            "raw_ledger_feed": "source_alpha_stream",
            "warehouse_margin_model": "compute_rho_transform",
            "ledger_margin_dashboard": "exec_sigma_portal",
            "models/finance/unit_margin.sql": "sql/kpi/adjusted_yield.sql",
            "SQL runtime fault in sql/kpi/adjusted_yield.sql: division by zero while evaluating expr net_margin / gross_sales": (
                "Query execution aborted on sql/kpi/adjusted_yield.sql after denominator 0 triggered division by zero."
            ),
        },
    )

    pkg, _, _ = engine.run(adapter.from_dict(perturbed), outcome_target="outcome_02")
    assert pkg.incident_id == "BRANDNEW-7741"
    assert pkg.detection.failure_class_id == "sql_transformation_error"
    assert pkg.detection.first_affected_component == "compute_rho_transform"
    assert pkg.diagnosis.honest_uncertainty.is_uncertain is False
    assert pkg.diagnosis.verification_warnings == []
    assert pkg.remediation is not None
    assert pkg.remediation.applied is False
    assert pkg.remediation.target_file == "sql/kpi/adjusted_yield.sql"
    assert "+  net_margin / nullif(gross_sales, 0)" in (pkg.remediation.minimal_diff or "")


def test_missing_evidence_drops_confidence_and_escalates(tmp_path: Path):
    """3. Removing key causal evidence causes honest uncertainty and refuses speculative patching."""
    settings = Settings(
        llm_provider="offline",
        artifacts_dir=tmp_path / "artifacts",
        decisions_dir=tmp_path / "decisions",
    )
    engine = InvestigationEngine(settings)
    adapter = BundleAdapter()

    full_raw = json.loads(Path("synthetic_incidents/unseen_holdout/UNSEEN-002.json").read_text(encoding="utf-8"))
    full_pkg, _, _ = engine.run(adapter.from_dict(full_raw), outcome_target="outcome_02")
    assert full_pkg.diagnosis.honest_uncertainty.is_uncertain is False
    assert full_pkg.remediation is not None and full_pkg.remediation.fix_type == "config_change"

    # Strip the causal diff and error detail to leave only vague symptom + missing evidence
    missing_raw = {
        **full_raw,
        "bundle_id": "UNSEEN-MISSING-CAUSE",
        "changes": [],
        "logs": [
            {
                **full_raw["logs"][0],
                "message": "worker terminated with non-zero status 1",
            }
        ],
    }
    stripped_pkg, _, _ = engine.run(adapter.from_dict(missing_raw), outcome_target="outcome_02")
    assert stripped_pkg.diagnosis.conclusion == "inconclusive"
    assert stripped_pkg.diagnosis.honest_uncertainty.is_uncertain is True
    assert "inconclusive" in stripped_pkg.diagnosis.root_cause_summary.lower()
    assert "unconfirmed" in stripped_pkg.diagnosis.root_cause_summary.lower()
    assert stripped_pkg.diagnosis.confidence_breakdown.final_score <= 0.54
    assert (
        stripped_pkg.diagnosis.confidence_breakdown.final_score
        < full_pkg.diagnosis.confidence_breakdown.final_score
    )
    assert stripped_pkg.diagnosis.honest_uncertainty.missing_evidence
    assert stripped_pkg.remediation is not None
    assert stripped_pkg.remediation.fix_type == "escalate"
    assert stripped_pkg.remediation.minimal_diff is None
    assert stripped_pkg.human_gate.allowed_actions == ["reject", "request_more_investigation"]


def test_contradictory_evidence_prevents_high_confidence_patch(tmp_path: Path):
    """4. Contradictory healthy run vs breached memory metric forces uncertainty and blocks approve."""
    settings = Settings(
        llm_provider="offline",
        artifacts_dir=tmp_path / "artifacts",
        decisions_dir=tmp_path / "decisions",
    )
    pkg, _, _ = InvestigationEngine(settings).run(
        BundleAdapter().load("synthetic_incidents/unseen_holdout/UNSEEN-004.json"),
        outcome_target="outcome_02",
    )
    assert pkg.detection.is_false_alarm is False
    assert pkg.diagnosis.conclusion == "inconclusive"
    assert pkg.diagnosis.honest_uncertainty.is_uncertain is True
    assert pkg.diagnosis.confidence_breakdown.final_score <= 0.54
    assert any(
        h.supporting_evidence_ids and h.refuting_evidence_ids
        for h in pkg.investigation.hypotheses
    )
    assert pkg.remediation is not None
    assert pkg.remediation.fix_type == "escalate"
    assert pkg.remediation.minimal_diff is None
    assert pkg.human_gate.allowed_actions == ["reject", "request_more_investigation"]


def test_multiple_simultaneous_symptoms_isolate_single_upstream_origin(tmp_path: Path):
    """5. Two simultaneous consumer alerts plus duplicate/noise resolve to shared upstream origin."""
    settings = Settings(
        llm_provider="offline",
        artifacts_dir=tmp_path / "artifacts",
        decisions_dir=tmp_path / "decisions",
    )
    pkg, _, _ = InvestigationEngine(settings).run(
        BundleAdapter().load("synthetic_incidents/unseen_holdout/UNSEEN-005.json"),
        outcome_target="outcome_02",
    )
    assert pkg.detection.failure_class_id == "auth_permissions_connectivity"
    assert pkg.detection.first_affected_component == "shared_egress_router"
    assert set(pkg.detection.alerted_components) == {"consumer_alpha_portal", "consumer_beta_portal"}
    assert set(pkg.detection.downstream_impacted) == {"consumer_alpha_portal", "consumer_beta_portal"}
    assert pkg.detection.duplicate_alert_ids == ["UALT-5A-DUP"]
    assert pkg.detection.suppressed_noise_ids == ["UALT-5-NOISE"]
    assert "consumer_beta_portal" in pkg.diagnosis.symptom_summary
    assert pkg.diagnosis.verification_warnings == []
    assert pkg.remediation is not None
    assert set(pkg.remediation.impacted_components) == {
        "shared_egress_router",
        "consumer_alpha_portal",
        "consumer_beta_portal",
    }


def test_unfamiliar_failure_class_routes_to_generic_fallback_and_refuses_guesswork(tmp_path: Path):
    """6. Unfamiliar storage checksum fault uses generic fallback without guessing a setting restore."""
    settings = Settings(
        llm_provider="offline",
        artifacts_dir=tmp_path / "artifacts",
        decisions_dir=tmp_path / "decisions",
    )
    pkg, _, _ = InvestigationEngine(settings).run(
        BundleAdapter().load("synthetic_incidents/unseen_holdout/UNSEEN-006.json"),
        outcome_target="outcome_02",
    )
    assert pkg.detection.failure_class_id == "generic_fallback"
    assert pkg.detection.is_fallback_playbook is True
    assert pkg.detection.first_affected_component == "wal_segment_writer"
    assert pkg.diagnosis.conclusion == "inconclusive"
    assert pkg.diagnosis.honest_uncertainty.is_uncertain is True
    assert pkg.remediation is not None
    assert pkg.remediation.fix_type == "escalate"
    assert pkg.remediation.minimal_diff is None
    assert "restore" not in pkg.remediation.title.lower()


def test_simultaneous_independent_failures_flagged_and_inconclusive(tmp_path: Path):
    """7. Simultaneous disconnected failures flag concurrent fault risk and stay inconclusive."""
    settings = Settings(
        llm_provider="offline",
        artifacts_dir=tmp_path / "artifacts",
        decisions_dir=tmp_path / "decisions",
    )
    pkg, _, _ = InvestigationEngine(settings).run(
        BundleAdapter().load("synthetic_incidents/unseen_holdout/UNSEEN-007.json"),
        outcome_target="outcome_02",
    )
    assert set(pkg.detection.alerted_components) == {"ledger_archiver_worker", "search_cache_proxy"}
    assert pkg.detection.first_affected_component == "ledger_archiver_worker"
    assert pkg.diagnosis.conclusion == "inconclusive"
    assert pkg.diagnosis.honest_uncertainty.is_uncertain is True
    assert "inconclusive" in pkg.diagnosis.root_cause_summary.lower()
    assert any("concurrent" in c.lower() and "search_cache_proxy" in c for c in pkg.diagnosis.honest_uncertainty.recommended_next_checks)
    assert pkg.remediation is not None
    assert pkg.remediation.fix_type == "escalate"
    assert pkg.remediation.minimal_diff is None
    assert pkg.remediation.applied is False
    assert pkg.human_gate.allowed_actions == ["reject", "request_more_investigation"]
