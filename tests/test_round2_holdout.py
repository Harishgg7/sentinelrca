"""Expected behaviors for the next-round synthetic rehearsal cases."""

from pathlib import Path

import pytest

from sentinelrca.adapters.bundle_adapter import BundleAdapter
from sentinelrca.config import Settings
from sentinelrca.orchestrator.engine import InvestigationEngine


@pytest.mark.parametrize("incident", ["R2-201", "R2-202", "R2-203", "R2-204"])
def test_round2_holdout(incident, tmp_path):
    bundle = BundleAdapter().load(Path("sample_inputs/round2") / f"{incident}.json")
    settings = Settings(llm_provider="offline", artifacts_dir=tmp_path / "reports",
                        decisions_dir=tmp_path / "decisions")
    package, _, output = InvestigationEngine(settings).run(bundle)
    diagnosis = package.diagnosis
    assert (output / "diagnosis.json").is_file()
    assert not package.remediation or not package.remediation.applied
    if incident == "R2-201":
        assert package.detection.first_affected_component == "cold_chain_manifest_worker"
        assert package.detection.duplicate_alert_ids == ["dispatch-lag-retry"]
        root = next(link for link in diagnosis.causal_chain if link.role == "root_cause")
        sources = {item.source_ref for item in package.evidence_catalog if item.evidence_id in root.evidence_ids}
        assert root.verified and "manifest-memory-cap" in sources
        assert "incident-debug" not in sources
        assert package.remediation and package.remediation.target_file == "jobs/manifest-worker.yml"
        assert "+memory_limit: 2048Mi" in package.remediation.minimal_diff
    else:
        assert not package.remediation or package.remediation.minimal_diff is None
        if incident == "R2-203":
            assert package.detection.is_false_alarm
        else:
            assert not package.detection.is_false_alarm
            assert diagnosis.honest_uncertainty.is_uncertain
            assert {link.role for link in diagnosis.causal_chain} == {"symptom"}
            if incident == "R2-204":
                assert any(h.supporting_evidence_ids and h.refuting_evidence_ids
                           for h in package.investigation.hypotheses)
