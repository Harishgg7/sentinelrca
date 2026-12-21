"""Regressions for run-bound reviews and sanitized investigation outputs."""

from pathlib import Path

from fastapi.testclient import TestClient

from sentinelrca.adapters.bundle_adapter import BundleAdapter
from sentinelrca.api import routes
from sentinelrca.api.app import create_app
from sentinelrca.config import Settings
from sentinelrca.llm.provider_adapter import HttpJSONLLMClient
from sentinelrca.orchestrator.engine import InvestigationEngine


def test_import_review_reinvestigate_and_export(tmp_path, monkeypatch):
    settings = Settings(artifacts_dir=tmp_path / "runs-data", decisions_dir=tmp_path / "decisions")
    monkeypatch.setattr(routes, "_get_settings", lambda: settings)
    bundle = BundleAdapter().load(Path("synthetic_incidents/bundles/INC-001.json"))
    bundle.bundle_id = "QA-IMPORT"
    client = TestClient(create_app())
    imported = client.post(
        "/api/bundles/upload",
        files={"file": ("fixture.json", bundle.model_dump_json(), "application/json")},
    )
    assert imported.status_code == 200, imported.text
    base = "/api/incidents/QA-IMPORT"
    first = imported.json()["package"]
    metric = next(item for item in first["evidence_catalog"] if item["metric_readings"] and item["metric_readings"]["name"] == "worker_memory_pct")
    assert metric["metric_readings"]["threshold_upper"] == 85.0
    assert max(point["value"] for point in metric["metric_readings"]["points"]) == 100.0
    assert any(event["evidence_id"] == metric["evidence_id"] for event in first["investigation"]["timeline"])
    response = client.post(f"{base}/decision", json={
        "run_id": first["run_id"],
        "action": "request_more_investigation",
        "reviewer": "qa-reviewer",
        "notes": "Check configuration and logs.",
    })
    assert response.status_code == 200, response.text
    new_run = response.json()["package"]
    assert response.json()["reinvestigated"]
    assert new_run["run_id"] != first["run_id"]
    assert new_run["previous_run_diff"]["previous_run_id"] == first["run_id"]
    assert response.json()["trace"]["run_id"] == new_run["run_id"]
    assert new_run["human_gate"]["latest_decision"] is None
    assert new_run["human_gate"]["decision_history"][0]["run_id"] == first["run_id"]
    approval = {"run_id": first["run_id"], "action": "approve", "reviewer": "qa-reviewer"}
    assert client.post(f"{base}/decision", json=approval).status_code == 409
    approval["run_id"] = new_run["run_id"]
    reviewed = client.post(f"{base}/decision", json=approval)
    assert reviewed.status_code == 200, reviewed.text
    assert reviewed.json()["decision"]["applied"] is False
    current = client.get(f"{base}/snapshot").json()
    assert current["package"]["remediation"]["applied"] is False
    assert current["package"]["human_gate"]["latest_decision"]["action"] == "approve"
    assert current["trace"]["run_id"] == new_run["run_id"]
    assert current["trace"]["loops"][0]["trigger"] == "human_requested_more_investigation"
    archived = client.get(f"{base}/package", params={"run_id": first["run_id"]})
    assert archived.status_code == 200
    assert archived.json()["run_id"] == first["run_id"]
    assert archived.json()["human_gate"]["latest_decision"]["action"] == "request_more_investigation"
    assert client.get(f"{base}/package", params={"run_id": "missing-run"}).status_code == 404
    assert client.get("/api/incidents/INC-001/package", params={"run_id": first["run_id"]}).status_code == 404
    report = client.get(f"{base}/report.html", params={"run_id": new_run["run_id"]})
    assert report.status_code == 200
    assert "Review: approve" in report.text
    assert "No changes applied." in report.text


def test_model_payloads_stream_and_exports_mask_incident_context(tmp_path, monkeypatch):
    secret = "review-canary@example.test"
    bundle = BundleAdapter().load("synthetic_incidents/bundles/INC-001.json")
    bundle.metadata.title += f" {secret}"
    calls = []
    streamed = []

    def complete(self, prompt_name, user_payload):
        calls.append((prompt_name, user_payload))
        return None

    monkeypatch.setattr(HttpJSONLLMClient, "complete_json", complete)
    settings = Settings(llm_provider="openai", artifacts_dir=tmp_path, decisions_dir=tmp_path / "decisions")
    _, _, output = InvestigationEngine(settings).run(
        bundle, human_feedback=f"Check worker logs with {secret}", event_callback=streamed.append
    )
    assert {"diagnose_rca", "adaptive_tool_plan"} <= {name for name, _ in calls}
    assert all(secret not in payload and "<untrusted_data" in payload for _, payload in calls)
    assert all(secret not in event.model_dump_json() for event in streamed)
    assert all(secret not in path.read_text(encoding="utf-8") for path in output.iterdir())


def test_failed_run_without_alerts_is_not_closed(tmp_path):
    bundle = BundleAdapter().load("synthetic_incidents/bundles/INC-001.json")
    bundle.alerts.clear()
    settings = Settings(artifacts_dir=tmp_path, decisions_dir=tmp_path / "decisions")
    pkg, _, _ = InvestigationEngine(settings).run(bundle)
    assert pkg.status != "CLOSED_FALSE_ALARM"
    assert "alert triggered" not in pkg.summary.what_went_wrong.lower()
