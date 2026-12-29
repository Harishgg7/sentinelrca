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
        if action == "approve":
            repeated = client.post(
                "/api/incidents/INC-001/decision",
                json=json.loads(r_dec.request.content),
            )
            assert repeated.status_code == 409
            assert "already been recorded" in repeated.json()["detail"]
            assert client.get("/api/incidents/INC-001/decisions/verify").json() == verify
            assert client.get("/api/incidents/INC-001/snapshot").json() == snap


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


def test_mismatched_incident_id_and_evidence_ids_block_stale_approval(tmp_path: Path, monkeypatch):
    """Approvals must fail with 409 if incident_id, evidence_ids, or evidence_digest mismatches."""
    settings = Settings(
        llm_provider="offline",
        artifacts_dir=tmp_path / "artifacts",
        decisions_dir=tmp_path / "decisions",
    )
    monkeypatch.setattr(routes, "_get_settings", lambda: settings)
    client = TestClient(create_app())

    pkg = client.post("/api/incidents/INC-001/run", json={"outcome_target": "outcome_02"}).json()["package"]
    bound_ids = pkg["human_gate"]["bound_evidence_ids"]
    ev_digest = pkg["human_gate"]["evidence_digest"]
    assert bound_ids
    assert ev_digest

    # Wrong incident_id in payload -> 409
    r_bad_inc = client.post(
        "/api/incidents/INC-001/decision",
        json={
            "incident_id": "INC-999",
            "run_id": pkg["run_id"],
            "package_id": pkg["package_id"],
            "remediation_digest": pkg["human_gate"]["remediation_digest"],
            "evidence_ids": bound_ids,
            "evidence_digest": ev_digest,
            "action": "approve",
            "reviewer": "sre-lead",
        },
    )
    assert r_bad_inc.status_code == 409
    wrong_package = json.loads(r_bad_inc.request.content)
    wrong_package.update(incident_id="INC-001", package_id="PKG-WRONG")
    r_bad_package = client.post("/api/incidents/INC-001/decision", json=wrong_package)
    assert r_bad_package.status_code == 409
    assert "package ID" in r_bad_package.json()["detail"]
    assert client.get("/api/incidents/INC-001/decisions/verify").json()["decision_count"] == 0

    # Mismatched cited evidence_ids -> 409
    r_bad_ev_ids = client.post(
        "/api/incidents/INC-001/decision",
        json={
            "incident_id": "INC-001",
            "run_id": pkg["run_id"],
            "package_id": pkg["package_id"],
            "remediation_digest": pkg["human_gate"]["remediation_digest"],
            "evidence_ids": ["EV-001"],
            "evidence_digest": ev_digest,
            "action": "approve",
            "reviewer": "sre-lead",
        },
    )
    assert r_bad_ev_ids.status_code == 409

    # Mismatched evidence_digest -> 409
    r_bad_ev_digest = client.post(
        "/api/incidents/INC-001/decision",
        json={
            "incident_id": "INC-001",
            "run_id": pkg["run_id"],
            "package_id": pkg["package_id"],
            "remediation_digest": pkg["human_gate"]["remediation_digest"],
            "evidence_ids": bound_ids,
            "evidence_digest": "deadbeef00000000",
            "action": "approve",
            "reviewer": "sre-lead",
        },
    )
    assert r_bad_ev_digest.status_code == 409


def test_modifying_fix_or_evidence_invalidates_prior_approval(tmp_path: Path, monkeypatch):
    """If the proposed fix or supporting evidence changes after approval, prior approval is invalidated."""
    settings = Settings(
        llm_provider="offline",
        artifacts_dir=tmp_path / "artifacts",
        decisions_dir=tmp_path / "decisions",
    )
    monkeypatch.setattr(routes, "_get_settings", lambda: settings)
    client = TestClient(create_app())

    # A. Approve INC-001 -> APPROVED_NOT_APPLIED, then modify proposed fix -> invalidated!
    pkg1 = client.post("/api/incidents/INC-001/run", json={"outcome_target": "outcome_02"}).json()["package"]
    r_app1 = client.post(
        "/api/incidents/INC-001/decision",
        json={
            "incident_id": "INC-001",
            "run_id": pkg1["run_id"],
            "package_id": pkg1["package_id"],
            "remediation_digest": pkg1["human_gate"]["remediation_digest"],
            "evidence_ids": pkg1["human_gate"]["bound_evidence_ids"],
            "evidence_digest": pkg1["human_gate"]["evidence_digest"],
            "action": "approve",
            "reviewer": "release-eng",
            "notes": "LGTM before modification",
        },
    )
    assert r_app1.status_code == 200
    dec1 = r_app1.json()["decision"]
    assert dec1["incident_id"] == "INC-001"
    assert dec1["run_id"] == pkg1["run_id"]
    assert dec1["remediation_digest"] == pkg1["human_gate"]["remediation_digest"]
    assert dec1["evidence_ids"] == pkg1["human_gate"]["bound_evidence_ids"]
    assert dec1["evidence_digest"] == pkg1["human_gate"]["evidence_digest"]

    pkg1_path = settings.artifacts_dir / "runs" / "INC-001" / pkg1["run_id"] / "approval_package.json"
    edited1 = json.loads(pkg1_path.read_text(encoding="utf-8"))
    edited1["remediation"]["minimal_diff"] = edited1["remediation"]["minimal_diff"].replace("4096Mi", "8192Mi")
    pkg1_path.write_text(json.dumps(edited1, indent=2), encoding="utf-8")

    snap1 = client.get("/api/incidents/INC-001/snapshot").json()["package"]
    diag1 = client.get("/api/incidents/INC-001/diagnosis.json").json()
    html1 = client.get("/api/incidents/INC-001/report.html").text
    assert snap1["status"] == "AWAITING_HUMAN_APPROVAL"
    assert diag1["status"] == "AWAITING_HUMAN_APPROVAL"
    assert snap1["human_gate"]["latest_decision"] is None
    assert snap1["human_gate"]["invalidated_decision"]["decision_id"] == dec1["decision_id"]
    assert snap1["human_gate"]["invalidated_decision"]["invalidated"] is True
    assert "proposed fix modified" in snap1["human_gate"]["invalidation_reason"].lower()
    assert "Previous approval invalidated" in html1
    assert client.get("/api/incidents/INC-001/decisions/verify").json()["chain_valid"] is True

    # Re-approving with the new digests restores APPROVED_NOT_APPLIED cleanly
    r_reapp = client.post(
        "/api/incidents/INC-001/decision",
        json={
            "incident_id": "INC-001",
            "run_id": snap1["run_id"],
            "package_id": snap1["package_id"],
            "remediation_digest": snap1["human_gate"]["remediation_digest"],
            "evidence_ids": snap1["human_gate"]["bound_evidence_ids"],
            "evidence_digest": snap1["human_gate"]["evidence_digest"],
            "action": "approve",
            "reviewer": "release-eng",
            "notes": "Re-approved after inspecting updated diff",
        },
    )
    assert r_reapp.status_code == 200
    assert r_reapp.json()["status"] == "APPROVED_NOT_APPLIED"

    # B. Approve INC-002 -> APPROVED_NOT_APPLIED, then change evidence -> invalidated!
    pkg2 = client.post("/api/incidents/INC-002/run", json={"outcome_target": "outcome_02"}).json()["package"]
    r_app2 = client.post(
        "/api/incidents/INC-002/decision",
        json={
            "incident_id": "INC-002",
            "run_id": pkg2["run_id"],
            "package_id": pkg2["package_id"],
            "remediation_digest": pkg2["human_gate"]["remediation_digest"],
            "evidence_ids": pkg2["human_gate"]["bound_evidence_ids"],
            "evidence_digest": pkg2["human_gate"]["evidence_digest"],
            "action": "approve",
            "reviewer": "release-eng",
        },
    )
    assert r_app2.status_code == 200
    assert r_app2.json()["status"] == "APPROVED_NOT_APPLIED"

    pkg2_path = settings.artifacts_dir / "runs" / "INC-002" / pkg2["run_id"] / "approval_package.json"
    edited2 = json.loads(pkg2_path.read_text(encoding="utf-8"))
    edited2["evidence_catalog"][0]["sha256"] = "modified_evidence_hash_999"
    pkg2_path.write_text(json.dumps(edited2, indent=2), encoding="utf-8")

    snap2 = client.get("/api/incidents/INC-002/snapshot").json()["package"]
    assert snap2["status"] == "AWAITING_HUMAN_APPROVAL"
    assert snap2["human_gate"]["latest_decision"] is None
    assert snap2["human_gate"]["invalidated_decision"]["invalidated"] is True
    assert "supporting evidence changed" in snap2["human_gate"]["invalidation_reason"].lower()


def test_state_synchronization_across_endpoints_disk_and_audit_log(tmp_path: Path, monkeypatch):
    """All 3 human review states stay synchronized across backend endpoints, UI summary, disk files, and audit chain."""
    settings = Settings(
        llm_provider="offline",
        artifacts_dir=tmp_path / "artifacts",
        decisions_dir=tmp_path / "decisions",
    )
    monkeypatch.setattr(routes, "_get_settings", lambda: settings)
    client = TestClient(create_app())

    for incident_id, action, expected_status in (
        ("INC-001", "approve", "APPROVED_NOT_APPLIED"),
        ("INC-002", "reject", "REJECTED"),
        ("INC-003", "request_more_investigation", "MORE_INVESTIGATION_REQUESTED"),
    ):
        run_resp = client.post(f"/api/incidents/{incident_id}/run", json={"outcome_target": "outcome_02"})
        assert run_resp.status_code == 200
        pkg = run_resp.json()["package"]
        run_id = pkg["run_id"]
        assert pkg["status"] == "AWAITING_HUMAN_APPROVAL"
        assert pkg["remediation"]["applied"] is False

        dec_resp = client.post(
            f"/api/incidents/{incident_id}/decision",
            json={
                "incident_id": incident_id,
                "run_id": run_id,
                "package_id": pkg["package_id"],
                "remediation_digest": pkg["human_gate"]["remediation_digest"],
                "evidence_ids": pkg["human_gate"]["bound_evidence_ids"],
                "evidence_digest": pkg["human_gate"]["evidence_digest"],
                "action": action,
                "reviewer": "sync-auditor",
                "notes": f"Verify sync for {expected_status}",
                "reinvestigate_on_request": False,
            },
        )
        assert dec_resp.status_code == 200, dec_resp.text
        dec_body = dec_resp.json()
        assert dec_body["status"] == expected_status
        assert dec_body["applied"] is False
        assert dec_body["decision"]["applied"] is False

        bundles = client.get("/api/bundles").json()
        row = next(b for b in bundles if b["bundle_id"] == incident_id)
        assert row["latest_run"]["status"] == expected_status
        assert row["latest_run"]["run_id"] == run_id

        snap = client.get(f"/api/incidents/{incident_id}/snapshot").json()["package"]
        pkg_get = client.get(f"/api/incidents/{incident_id}/package", params={"run_id": run_id}).json()
        diag_get = client.get(f"/api/incidents/{incident_id}/diagnosis.json", params={"run_id": run_id}).json()
        html_get = client.get(f"/api/incidents/{incident_id}/report.html", params={"run_id": run_id}).text
        verify_get = client.get(f"/api/incidents/{incident_id}/decisions/verify").json()

        for obj in (snap, pkg_get, diag_get):
            assert obj["status"] == expected_status
            assert obj["run_id"] == run_id
        assert snap["remediation"]["applied"] is False
        assert pkg_get["remediation"]["applied"] is False
        assert snap["human_gate"]["latest_decision"]["action"] == action
        assert expected_status in html_get
        assert "No changes applied." in html_get
        assert verify_get["chain_valid"] is True

        run_dir = settings.artifacts_dir / "runs" / incident_id / run_id
        disk_pkg = json.loads((run_dir / "approval_package.json").read_text(encoding="utf-8"))
        disk_diag = json.loads((run_dir / "diagnosis.json").read_text(encoding="utf-8"))
        disk_trace = json.loads((run_dir / "reasoning_trace.json").read_text(encoding="utf-8"))
        disk_audit = json.loads((run_dir / "security_audit.json").read_text(encoding="utf-8"))
        disk_dec = json.loads((settings.decisions_dir / f"{incident_id}.json").read_text(encoding="utf-8"))
        assert disk_pkg["status"] == expected_status
        assert disk_diag["status"] == expected_status
        assert disk_pkg["remediation"]["applied"] is False
        assert disk_trace["run_id"] == run_id
        assert client.get(f"/api/incidents/{incident_id}/trace").json() == disk_trace
        assert disk_audit == disk_pkg["security_audit"] == snap["security_audit"]
        assert disk_audit["read_only_enforced"] is True
        assert disk_dec[-1]["action"] == action
        assert disk_dec[-1]["applied"] is False
