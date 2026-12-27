"""Offline demo checks using independently authored, previously unseen bundles."""

import shutil
import subprocess
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from sentinelrca.api import routes
from sentinelrca.api.app import create_app
from sentinelrca.config import Settings

FIXTURES = Path("synthetic_incidents/demo_holdout")


@pytest.mark.parametrize(("incident", "failure_class", "target_file"), [
    ("DEMO-101", "data_pipeline_failure", "workers/settlement.yaml"),
    ("DEMO-102", "generic_fallback", None),
    ("DEMO-103", "data_quality_source", None),
    ("DEMO-104", "sql_transformation_error", "models/rainfall_ratio.sql"),
])
def test_unseen_incident_through_review(incident, failure_class, target_file, tmp_path, monkeypatch):
    settings = Settings(llm_provider="offline", artifacts_dir=tmp_path / "artifacts", decisions_dir=tmp_path / "decisions")
    monkeypatch.setattr(routes, "_get_settings", lambda: settings)
    source = FIXTURES / f"{incident}.json"
    client = TestClient(create_app())
    imported = client.post("/api/bundles/upload", files={"file": (source.name, source.read_bytes(), "application/json")})
    assert imported.status_code == 200, imported.text
    base = f"/api/incidents/{incident}"
    result = imported.json()
    pkg = result["package"]
    assert pkg["detection"]["failure_class_id"] == failure_class
    assert not pkg["detection"]["is_false_alarm"]
    assert pkg["remediation"]["target_file"] == target_file
    assert pkg["remediation"]["applied"] is False
    assert result["trace"]["run_id"] == pkg["run_id"]
    assert all(
        event["evidence_id"] in {item["evidence_id"] for item in pkg["evidence_catalog"]}
        for event in pkg["investigation"]["timeline"]
    )

    if incident == "DEMO-102":
        assert pkg["summary"]["confidence_label"] == "low"
        assert pkg["diagnosis"]["honest_uncertainty"]["missing_evidence"]
        assert pkg["remediation"]["fix_type"] == "escalate"
        assert pkg["remediation"]["minimal_diff"] is None
        action = "request_more_investigation"
    else:
        assert not pkg["diagnosis"]["honest_uncertainty"]["is_uncertain"]
        if target_file:
            assert pkg["remediation"]["minimal_diff"]
        action = "approve"

    fixture_contents = {
        "DEMO-101": b"memory_limit: 512Mi",
        "DEMO-104": b"select readings / sensors\n",
    }
    if target_file and shutil.which("git"):
        path = tmp_path / "worktree" / target_file
        path.parent.mkdir(parents=True)
        path.write_bytes(fixture_contents[incident])
        probe = subprocess.run(
            ["git", "apply", "--check", "-"], cwd=tmp_path / "worktree",
            input=pkg["remediation"]["minimal_diff"].encode(), capture_output=True, check=False,
        )
        assert probe.returncode == 0, probe.stderr.decode()
        assert path.read_bytes() == fixture_contents[incident]

    review = client.post(f"{base}/decision", json={
        "run_id": pkg["run_id"], "action": action, "reviewer": "Demo QA",
        "package_id": pkg["package_id"], "remediation_digest": pkg["human_gate"]["remediation_digest"],
        "notes": "Look for upstream worker logs and change records.",
    })
    assert review.status_code == 200, review.text
    reviewed = review.json()
    assert reviewed["decision"]["applied"] is False
    assert reviewed["package"]["remediation"]["applied"] is False
    if action == "request_more_investigation":
        assert reviewed["reinvestigated"]
        assert reviewed["package"]["previous_run_diff"]["previous_run_id"] == pkg["run_id"]
        assert reviewed["package"]["remediation"]["minimal_diff"] is None
    report = client.get(f"{base}/report.html", params={"run_id": reviewed["package"]["run_id"]})
    assert report.status_code == 200
    assert "No changes applied." in report.text
