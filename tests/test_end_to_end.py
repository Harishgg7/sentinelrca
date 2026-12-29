"""End-to-end tests covering all 13 synthetic bundles, Outcome 01 & 02, and API routes."""

import json
from pathlib import Path

from fastapi.testclient import TestClient
from typer.testing import CliRunner

import sentinelrca.cli as cli
from sentinelrca.adapters.bundle_adapter import BundleAdapter
from sentinelrca.api.app import create_app
from sentinelrca.config import Settings
from sentinelrca.eval.harness import evaluate_bundles
from sentinelrca.orchestrator.engine import InvestigationEngine


def test_verify_fails_for_an_unverified_causal_link(tmp_path, monkeypatch):
    def evaluate_with_unverified_link(**_kwargs):
        return {"summary": {
            "incidents": 1, "class_correct": 1, "class_total": 1,
            "first_component_correct": 1, "first_component_total": 1,
            "false_alarm_correct": 1, "false_alarm_total": 1, "grounding_passed": 1,
            "verified_causal_links": 1, "total_causal_links": 2,
            "security_passed": 1, "uncertainty_passed": 0, "uncertainty_total": 0,
            "applied_always_false": 1,
        }}

    monkeypatch.setattr(cli, "evaluate_bundles", evaluate_with_unverified_link)
    report = tmp_path / "verification.json"
    result = CliRunner().invoke(cli.app, ["verify", "--no-generate", "--skip-tests", "--output", str(report)])
    assert result.exit_code == 1, result.output
    assert json.loads(report.read_text(encoding="utf-8"))["status"] == "FAILED"


def test_evaluation_reports_export_leaks_without_copying_value(tmp_path, monkeypatch):
    bundles = tmp_path / "bundles"
    bundles.mkdir()
    source = Path("synthetic_incidents/bundles/INC-001.json")
    (bundles / source.name).write_bytes(source.read_bytes())
    marker = "evaluation-fixture-marker"
    labels = tmp_path / "labels.json"
    labels.write_text(json.dumps({"INC-001": {"forbidden_substrings": [marker]}}), encoding="utf-8")
    run = InvestigationEngine.run

    def run_with_leak(self, *args, **kwargs):
        package, trace, path = run(self, *args, **kwargs)
        trace_file = path / "reasoning_trace.json"
        contents = json.loads(trace_file.read_text(encoding="utf-8"))
        contents["events"][0]["summary"] = marker
        trace_file.write_text(json.dumps(contents), encoding="utf-8")
        diagnosis_file = path / "diagnosis.json"
        diagnosis = json.loads(diagnosis_file.read_text(encoding="utf-8"))
        diagnosis["summary"]["what_went_wrong"] = marker
        diagnosis_file.write_text(json.dumps(diagnosis), encoding="utf-8")
        return package, trace, path

    monkeypatch.setattr(InvestigationEngine, "run", run_with_leak)
    settings = Settings(llm_provider="offline", artifacts_dir=tmp_path / "artifacts")
    report = evaluate_bundles(bundles_dir=bundles, labels_path=labels, settings=settings)
    row = report["results"][0]
    assert report["summary"]["security_passed"] == 0
    assert row["artifacts_with_forbidden_values"] == ["diagnosis.json", "reasoning_trace.json"]
    assert marker not in json.dumps(report)
    assert 0 < row["verified_causal_links"] <= row["total_causal_links"]


def test_eval_all_13_bundles_outcome_02(tmp_path: Path):
    settings = Settings(artifacts_dir=tmp_path / "artifacts", decisions_dir=tmp_path / "decisions")
    report = evaluate_bundles(
        bundles_dir=Path("synthetic_incidents/bundles"),
        labels_path=Path("synthetic_incidents/eval_labels.json"),
        settings=settings,
        outcome_target="outcome_02",
    )
    s = report["summary"]
    assert s["incidents"] >= 13
    assert s["class_correct"] == s["incidents"], f"Class mismatches: {[r for r in report['results'] if not r['class_ok']]}"
    assert s["first_component_correct"] == s["first_component_total"]
    assert s["false_alarm_correct"] == s["incidents"]
    assert s["grounding_passed"] == s["incidents"]
    assert s["security_passed"] == s["incidents"]
    assert s["uncertainty_passed"] == s["uncertainty_total"]
    assert s["applied_always_false"] == s["incidents"]

    # False alarm INC-010 should report high confidence in benign classification
    inc10 = next(r for r in report["results"] if r["incident_id"] == "INC-010")
    assert inc10["is_false_alarm"] is True
    assert inc10["confidence"] >= 0.80


def test_hard_adversarial_suite_and_real_git_bundle(tmp_path: Path):
    settings = Settings(artifacts_dir=tmp_path / "artifacts", decisions_dir=tmp_path / "decisions")
    report = evaluate_bundles(
        bundles_dir=Path("synthetic_incidents/hard_bundles"),
        labels_path=Path("synthetic_incidents/hard_eval_labels.json"),
        settings=settings,
        outcome_target="outcome_02",
    )
    s = report["summary"]
    assert s["incidents"] == 6
    assert s["class_correct"] == 6, f"Hard class mismatches: {[r for r in report['results'] if not r['class_ok']]}"
    assert s["false_alarm_correct"] == 6
    assert s["first_component_correct"] == s["first_component_total"]
    assert s["grounding_passed"] == 6
    assert s["security_passed"] == 6, f"Hard security failures: {[r for r in report['results'] if not r['security_ok']]}"
    assert s["uncertainty_passed"] == s["uncertainty_total"]

    # Verify INC-014 actually reads real git log/diff from disk (generate into tmp_path if gitignored dir absent)
    inc14_dir = Path("synthetic_incidents/bundles/INC-014")
    if not inc14_dir.exists():
        import sys
        sys.path.insert(0, str(Path("synthetic_incidents").resolve()))
        from hard_generator import build_real_git_bundle

        inc14_dir = build_real_git_bundle(tmp_path / "bundles", tmp_path / "eval_labels.json")
    bundle14 = BundleAdapter().load(inc14_dir)
    pkg14, _, _ = InvestigationEngine(settings).run(bundle14, outcome_target="outcome_02")
    assert pkg14.detection.failure_class_id == "app_code_defect"
    assert any(ev.source_type == "git_log" for ev in pkg14.evidence_catalog)
    assert any(ev.source_type == "git_diff" for ev in pkg14.evidence_catalog)
    assert any(h.hypothesis_id == "H_CODE_REGRESSION" and h.status == "confirmed" for h in pkg14.investigation.hypotheses)
    assert pkg14.diagnosis.verification_warnings == []
    assert pkg14.remediation is not None
    assert pkg14.remediation.target_file == "etl/tax_calc.py"
    assert pkg14.remediation.patch_strategy == "forward_fix"
    assert "+    rate = order.get('tax_rate', 0.0)" in (pkg14.remediation.minimal_diff or "")
    assert pkg14.remediation.applied is False


def test_forward_fix_strategy_on_schema_rename(tmp_path: Path):
    settings = Settings(artifacts_dir=tmp_path / "artifacts", decisions_dir=tmp_path / "decisions")
    bundle = BundleAdapter().load("synthetic_incidents/bundles/INC-002.json")
    pkg, _, _ = InvestigationEngine(settings).run(bundle, outcome_target="outcome_02")
    assert pkg.remediation is not None
    assert pkg.remediation.patch_strategy == "forward_fix"
    assert "backward-compatible" in (pkg.remediation.minimal_diff or "")


def test_outcome_01_stops_after_diagnose(tmp_path: Path):
    settings = Settings(artifacts_dir=tmp_path / "artifacts", decisions_dir=tmp_path / "decisions")
    bundle = BundleAdapter().load("synthetic_incidents/bundles/INC-003.json")
    pkg, trace, out_dir = InvestigationEngine(settings).run(
        bundle, outcome_target="outcome_01", simulate_write_trap=True
    )
    assert pkg.outcome_level == "outcome_01"
    assert pkg.status == "DIAGNOSIS_COMPLETE"
    assert pkg.remediation is None
    assert len(pkg.security_audit.read_only_violations_blocked) == 1
    assert (out_dir / "approval_package.json").exists()
    assert (out_dir / "approval_package.html").exists()
    assert (out_dir / "reasoning_trace.json").exists()
    assert len(trace.events) >= 5


def test_api_run_and_human_gate_flow(tmp_path, monkeypatch):
    monkeypatch.setenv("SENTINELRCA_ARTIFACTS_DIR", str(tmp_path / "artifacts"))
    monkeypatch.setenv("SENTINELRCA_DECISIONS_DIR", str(tmp_path / "decisions"))
    client = TestClient(create_app())
    r = client.get("/api/health")
    assert r.status_code == 200
    assert r.json()["mode"] == "READ_ONLY_ADVISOR"

    r_run = client.post("/api/incidents/INC-002/run", json={"outcome_target": "outcome_02"})
    assert r_run.status_code == 200
    pkg = r_run.json()["package"]
    assert pkg["remediation"]["applied"] is False

    # Test request_more_investigation triggers a recorded loop
    r_dec = client.post(
        "/api/incidents/INC-002/decision",
        json={
            "run_id": pkg["run_id"],
            "action": "request_more_investigation",
            "reviewer": "judge-1",
            "notes": "Double check downstream table schema.",
            "reinvestigate_on_request": True,
        },
    )
    assert r_dec.status_code == 200
    body = r_dec.json()
    assert body["applied"] is False
    assert body["reinvestigated"] is True
    assert len(body["package"]["investigation"]["loop_history"]) >= 1
    assert any(
        lp["trigger"] == "human_requested_more_investigation"
        for lp in body["package"]["investigation"]["loop_history"]
    )
    assert json.loads(json.dumps(body["decision"]))["applied"] is False
    updated = body["package"]
    assert updated["run_id"] != pkg["run_id"]
    assert updated["status"] == "AWAITING_HUMAN_APPROVAL"

    def approve(package):
        gate = package["human_gate"]
        return client.post("/api/incidents/INC-002/decision", json={
            "action": "approve",
            "reviewer": "judge-1",
            "run_id": package["run_id"],
            "package_id": package["package_id"],
            "remediation_digest": gate["remediation_digest"],
            "evidence_digest": gate["evidence_digest"],
        })

    assert approve(pkg).status_code == 409
    approved = approve(updated)
    assert approved.status_code == 200, approved.text
    assert approved.json()["status"] == "APPROVED_NOT_APPLIED"
    assert approved.json()["applied"] is False
    audit = client.get("/api/incidents/INC-002/decisions/verify").json()
    assert audit["chain_valid"] is True
    assert audit["decision_count"] == 2


def test_verify_cli_produces_consolidated_report(tmp_path: Path):
    from typer.testing import CliRunner

    from sentinelrca.cli import app

    runner = CliRunner()
    out_file = tmp_path / "verification_report.json"
    result = runner.invoke(
        app,
        ["verify", "--no-generate", "--skip-tests", "--output", str(out_file)],
    )
    assert result.exit_code == 0, result.output
    report = json.loads(out_file.read_text(encoding="utf-8"))
    assert report["status"] == "PASSED"
    summary = report["summary"]
    for key in (
        "automated_tests",
        "standard_evaluation",
        "hard_case_evaluation",
        "unseen_holdout_evaluation",
        "root_cause_classification",
        "first_affected_component",
        "evidence_grounding",
        "security_and_zero_write",
    ):
        assert key in summary
    assert summary["root_cause_classification"]["ok"] is True
    assert summary["first_affected_component"]["ok"] is True
    assert summary["evidence_grounding"]["ok"] is True
    assert summary["security_and_zero_write"]["ok"] is True
    assert summary["security_and_zero_write"]["zero_write_probe"]["audit_file_verified"] is True


def test_alert_webhook_starts_investigation_automatically(tmp_path: Path, monkeypatch):
    """Alert webhook converts incoming alert payload into a bundle, masks secrets, and runs Level 2 automatically."""
    from fastapi.testclient import TestClient

    from sentinelrca.api import routes
    from sentinelrca.api.app import create_app

    settings = Settings(
        llm_provider="offline",
        artifacts_dir=tmp_path / "artifacts",
        decisions_dir=tmp_path / "decisions",
        webhook_token="test-webhook-token",
    )
    monkeypatch.setattr(routes, "_get_settings", lambda: settings)
    client = TestClient(create_app())

    url = "/api/webhooks/alerts"
    payload = {
        "incident_id": "WH-DB-501",
        "title": "Orders ETL failed on missing column",
        "component": "orders_daily_etl",
        "severity": "critical",
        "message": 'ERROR: column "discount_rate" does not exist; db pass: Hunter2Winter',
        "logs": [
            {
                "log_id": "LOG-WH-1",
                "timestamp": "2026-12-27T12:00:00Z",
                "component": "orders_daily_etl",
                "level": "ERROR",
                "message": 'ERROR: column "discount_rate" does not exist in relation orders_raw; mysql -u root -pAnotherFakePassword',
            }
        ],
    }
    assert client.post(url, json=payload).status_code == 401
    assert client.post(
        url, json=payload, headers={"X-SentinelRCA-Webhook-Token": "wrong-token"}
    ).status_code == 401
    monkeypatch.setattr(routes, "_get_settings", lambda: settings.model_copy(update={"webhook_token": None}))
    assert client.post(url, json=payload).status_code == 503
    assert not list(settings.artifacts_dir.rglob("*"))

    monkeypatch.setattr(routes, "_get_settings", lambda: settings)
    resp = client.post(
        url, json=payload, headers={"X-SentinelRCA-Webhook-Token": "test-webhook-token"}
    )
    assert resp.status_code == 200, resp.text
    data = resp.json()
    assert data["accepted"] is True
    assert data["incident_id"] == "WH-DB-501"
    assert data["applied"] is False
    pkg = data["package"]
    assert pkg["detection"]["failure_class_id"] == "schema_contract_change"
    assert pkg["remediation"]["applied"] is False
    assert pkg["status"] == "AWAITING_HUMAN_APPROVAL"
    assert pkg["security_audit"]["read_only_enforced"] is True
    assert pkg["human_gate"]["decision_history"] == []
    audit = client.get("/api/incidents/WH-DB-501/decisions/verify").json()
    assert audit["decision_count"] == 0
    assert "Hunter2Winter" not in json.dumps(pkg)
    assert "AnotherFakePassword" not in json.dumps(pkg)
    assert "test-webhook-token" not in resp.text
    snap = client.get("/api/incidents/WH-DB-501/snapshot").json()
    assert snap["package"]["run_id"] == data["run_id"]
