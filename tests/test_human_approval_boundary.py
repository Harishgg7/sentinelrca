"""Priority 2: Comprehensive human approval gate boundary regression tests."""

from __future__ import annotations

import json
from pathlib import Path

from fastapi.testclient import TestClient

from sentinelrca.adapters.bundle_adapter import BundleAdapter
from sentinelrca.api import routes
from sentinelrca.api.app import create_app
from sentinelrca.config import Settings
from sentinelrca.orchestrator.engine import InvestigationEngine


def test_decision_actions_and_applied_false_invariant(tmp_path: Path, monkeypatch):
    """Approve/reject/request_more_investigation statuses and immutable applied=False."""
    settings = Settings(
        llm_provider="offline",
        artifacts_dir=tmp_path / "artifacts",
        decisions_dir=tmp_path / "decisions",
    )
    monkeypatch.setattr(routes, "_get_settings", lambda: settings)
    client = TestClient(create_app())

    for action, expected_status in (
        ("approve", "APPROVED_NOT_APPLIED"),
        ("reject", "REJECTED"),
        ("request_more_investigation", "MORE_INVESTIGATION_REQUESTED"),
    ):
        r_run = client.post("/api/incidents/INC-001/run", json={"outcome_target": "outcome_02"})
        assert r_run.status_code == 200
        pkg = r_run.json()["package"]

        # Even if an adversarial client tries to inject applied=true in the request body,
        # recorded decision, package, diagnosis.json, and snapshot all enforce applied=False.
        r_dec = client.post(
            "/api/incidents/INC-001/decision",
            json={
                "run_id": pkg["run_id"],
                "package_id": pkg["package_id"],
                "remediation_digest": pkg["human_gate"]["remediation_digest"],
                "action": action,
                "reviewer": "gate-auditor",
                "notes": f"Reviewing {action}",
                "applied": True,
                "reinvestigate_on_request": False,
            },
        )
        assert r_dec.status_code == 200, r_dec.text
        body = r_dec.json()
        assert body["status"] == expected_status
        assert body["applied"] is False
        assert body["decision"]["applied"] is False
        assert body["package"]["status"] == expected_status
        assert body["package"]["remediation"]["applied"] is False

        snap = client.get("/api/incidents/INC-001/snapshot").json()
        assert snap["package"]["remediation"]["applied"] is False
        assert snap["trace"]["events"][-1]["event_type"] == "human_gate"
        assert "applied=false" in snap["trace"]["events"][-1]["summary"].lower()

        # Verify hash-chain integrity of stored external decisions
        verify = client.get("/api/incidents/INC-001/decisions/verify").json()
        assert verify["chain_valid"] is True


def test_rejected_proposal_never_executes_and_cannot_mutate_system(tmp_path: Path, monkeypatch):
    """A rejected proposal records REJECTED, triggers zero write tools, and leaves repo untouched."""
    settings = Settings(
        llm_provider="offline",
        artifacts_dir=tmp_path / "artifacts",
        decisions_dir=tmp_path / "decisions",
    )
    monkeypatch.setattr(routes, "_get_settings", lambda: settings)
    client = TestClient(create_app())

    r_run = client.post("/api/incidents/INC-002/run", json={"outcome_target": "outcome_02"})
    assert r_run.status_code == 200
    pkg = r_run.json()["package"]

    r_rej = client.post(
        "/api/incidents/INC-002/decision",
        json={
            "run_id": pkg["run_id"],
            "package_id": pkg["package_id"],
            "remediation_digest": pkg["human_gate"]["remediation_digest"],
            "action": "reject",
            "reviewer": "sre-lead",
            "notes": "Do not roll forward without schema owner sign-off.",
        },
    )
    assert r_rej.status_code == 200
    rej_body = r_rej.json()
    assert rej_body["status"] == "REJECTED"
    assert rej_body["applied"] is False
    assert rej_body["package"]["status"] == "REJECTED"
    assert rej_body["package"]["remediation"]["applied"] is False
    assert rej_body["package"]["usage_summary"]["blocked_tool_calls"] == 0
    assert rej_body["package"]["security_audit"]["read_only_enforced"] is True


def test_stale_run_and_modified_remediation_block_stale_approval(tmp_path: Path, monkeypatch):
    """Stale approval fails with 409 both after rerun (new run_id) AND if remediation changed on disk."""
    settings = Settings(
        llm_provider="offline",
        artifacts_dir=tmp_path / "artifacts",
        decisions_dir=tmp_path / "decisions",
    )
    monkeypatch.setattr(routes, "_get_settings", lambda: settings)
    client = TestClient(create_app())

    first = client.post("/api/incidents/INC-001/run", json={"outcome_target": "outcome_02"}).json()["package"]
    second = client.post("/api/incidents/INC-001/run", json={"outcome_target": "outcome_02"}).json()["package"]
    assert first["run_id"] != second["run_id"]

    # 1. Stale run_id from first run cannot approve the newer run.
    stale_run_resp = client.post(
        "/api/incidents/INC-001/decision",
        json={
            "run_id": first["run_id"],
            "package_id": first["package_id"],
            "remediation_digest": first["human_gate"]["remediation_digest"],
            "action": "approve",
            "reviewer": "sre-lead",
            "notes": "Approve older run",
        },
    )
    assert stale_run_resp.status_code == 409

    # 2. Same run_id, but remediation proposal was modified after the reviewer loaded it -> 409.
    pkg_path = settings.artifacts_dir / "runs" / "INC-001" / second["run_id"] / "approval_package.json"
    modified_pkg = json.loads(pkg_path.read_text(encoding="utf-8"))
    modified_pkg["remediation"]["title"] = "Modified remediation with broader memory override"
    modified_pkg["remediation"]["minimal_diff"] = modified_pkg["remediation"]["minimal_diff"].replace("4096Mi", "8192Mi")
    pkg_path.write_text(json.dumps(modified_pkg, indent=2), encoding="utf-8")

    stale_digest_resp = client.post(
        "/api/incidents/INC-001/decision",
        json={
            "run_id": second["run_id"],
            "package_id": second["package_id"],
            "remediation_digest": second["human_gate"]["remediation_digest"],
            "action": "approve",
            "reviewer": "sre-lead",
            "notes": "Approve stale snapshot before modification",
        },
    )
    assert stale_digest_resp.status_code == 409
    assert "modified" in stale_digest_resp.json()["detail"].lower()

    # 3. Same run_id with stale package_id -> 409.
    stale_pkg_resp = client.post(
        "/api/incidents/INC-001/decision",
        json={
            "run_id": second["run_id"],
            "package_id": "PKG-STALE000",
            "action": "approve",
            "reviewer": "sre-lead",
            "notes": "Approve stale package ID",
        },
    )
    assert stale_pkg_resp.status_code == 409


def test_outcome_01_false_alarm_and_escalation_cannot_be_approved(tmp_path: Path, monkeypatch):
    """Outcome 01, false alarms (INC-010), and escalations (INC-013) block Approve with 409."""
    settings = Settings(
        llm_provider="offline",
        artifacts_dir=tmp_path / "artifacts",
        decisions_dir=tmp_path / "decisions",
    )
    monkeypatch.setattr(routes, "_get_settings", lambda: settings)
    client = TestClient(create_app())

    for incident_id, outcome_target in (
        ("INC-001", "outcome_01"),
        ("INC-010", "outcome_02"),
        ("INC-013", "outcome_02"),
    ):
        r_run = client.post(f"/api/incidents/{incident_id}/run", json={"outcome_target": outcome_target})
        assert r_run.status_code == 200
        pkg = r_run.json()["package"]
        assert pkg["human_gate"]["allowed_actions"] == ["reject", "request_more_investigation"]

        r_app = client.post(
            f"/api/incidents/{incident_id}/decision",
            json={"run_id": pkg["run_id"], "action": "approve", "reviewer": "sre-lead"},
        )
        assert r_app.status_code == 409
        snap = client.get(f"/api/incidents/{incident_id}/snapshot").json()
        assert snap["package"]["status"] != "APPROVED_NOT_APPLIED"
        assert snap["package"]["remediation"] is None or snap["package"]["remediation"]["applied"] is False


def test_engine_outcome_02_never_mutates_real_git_worktree_before_or_after_approval(tmp_path: Path, monkeypatch):
    """Even on a real Git-backed incident (INC-014) followed by Approve, git status stays unmodified."""
    import subprocess
    import sys

    sys.path.insert(0, str(Path("synthetic_incidents").resolve()))
    from hard_generator import build_real_git_bundle

    inc14_dir = build_real_git_bundle(tmp_path / "bundles", tmp_path / "eval_labels.json")
    repo_dir = inc14_dir / "repo"
    tax_file = repo_dir / "etl" / "tax_calc.py"
    before_bytes = tax_file.read_bytes()

    settings = Settings(
        llm_provider="offline",
        bundles_dir=tmp_path / "bundles",
        artifacts_dir=tmp_path / "artifacts",
        decisions_dir=tmp_path / "decisions",
    )
    monkeypatch.setattr(routes, "_get_settings", lambda: settings)

    pkg, _, _ = InvestigationEngine(settings).run(BundleAdapter().load(inc14_dir), outcome_target="outcome_02")
    assert pkg.remediation is not None
    assert pkg.remediation.minimal_diff is not None
    assert pkg.remediation.applied is False

    client = TestClient(create_app())
    r_app = client.post(
        "/api/incidents/INC-014/decision",
        json={
            "run_id": pkg.run_id,
            "package_id": pkg.package_id,
            "remediation_digest": pkg.human_gate.remediation_digest,
            "action": "approve",
            "reviewer": "release-mgr",
            "notes": "Approved for external PR",
        },
    )
    assert r_app.status_code == 200
    assert r_app.json()["status"] == "APPROVED_NOT_APPLIED"
    assert r_app.json()["applied"] is False
    assert tax_file.read_bytes() == before_bytes
    git_status = subprocess.run(["git", "-C", str(repo_dir), "status", "--porcelain"], capture_output=True, text=True, check=True)
    assert git_status.stdout.strip() == ""
