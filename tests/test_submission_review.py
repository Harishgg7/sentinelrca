"""Regression checks for the submission's reviewer feedback."""

from pathlib import Path

from sentinelrca.adapters.bundle_adapter import BundleAdapter
from sentinelrca.config import Settings
from sentinelrca.llm.patch_validation import validate_proposed_patch
from sentinelrca.orchestrator.engine import InvestigationEngine


def run(incident: str, tmp_path: Path):
    settings = Settings(artifacts_dir=tmp_path, decisions_dir=tmp_path / "decisions")
    bundle = BundleAdapter().load(Path("synthetic_incidents/bundles") / f"{incident}.json")
    package, _, _ = InvestigationEngine(settings).run(bundle)
    return bundle, package


def test_orders_sequence_excludes_recovered_ping(tmp_path):
    _, pkg = run("INC-001", tmp_path)
    chain = pkg.diagnosis.causal_chain
    assert len(chain) == 4
    assert "Reduced Airflow worker memory" in chain[0].description
    assert "OOMKilled" in chain[1].description
    assert "skipped" in chain[2].description
    assert "SLA: 60 min" in chain[3].description
    assert "EV-002" not in pkg.diagnosis.evidence_ids_cited
    assert "1 correlated alert" in pkg.detection.severity_justification


def test_schema_patches_are_valid_json_with_captured_preimages(tmp_path):
    for incident in ("INC-002", "INC-011"):
        bundle, pkg = run(incident, tmp_path)
        assert pkg.remediation and pkg.remediation.minimal_diff
        validate_proposed_patch(bundle, pkg.remediation.target_file, pkg.remediation.minimal_diff)


def test_thin_telemetry_does_not_rank_lineage_as_a_cause(tmp_path):
    _, pkg = run("INC-013", tmp_path)
    hypotheses = pkg.investigation.hypotheses
    assert len({hyp.score for hyp in hypotheses}) == 1
    assert all(hyp.status == "inconclusive" for hyp in hypotheses)
    assert not any(hyp.refuting_evidence_ids for hyp in hypotheses)
    assert pkg.diagnosis.honest_uncertainty.is_uncertain
    assert pkg.remediation and pkg.remediation.minimal_diff is None
