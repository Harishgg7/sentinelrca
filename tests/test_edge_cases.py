"""Stress tests for edge-case bundles: zero lineage, huge logs/diffs, malformed uploads, and Outcome 01."""

from __future__ import annotations

import json
from pathlib import Path

from fastapi.testclient import TestClient

from sentinelrca.adapters.bundle_adapter import BundleAdapter
from sentinelrca.api.app import create_app
from sentinelrca.config import Settings
from sentinelrca.orchestrator.engine import InvestigationEngine


def test_zero_lineage_bundle_runs_cleanly(tmp_path: Path):
    settings = Settings(artifacts_dir=tmp_path / "artifacts", decisions_dir=tmp_path / "decisions")
    raw = {
        "bundle_id": "EDGE-NOLINEAGE",
        "metadata": {
            "title": "Standalone API rate limit without lineage metadata",
            "triggered_at": "2026-12-21T12:00:00Z",
        },
        "alerts": [
            {
                "alert_id": "EA-1",
                "timestamp": "2026-12-21T12:00:00Z",
                "component": "solo_sync_svc",
                "severity": "high",
                "title": "429 spike",
                "message": "Upstream returned HTTP 429 too many requests.",
            }
        ],
        "logs": [
            {
                "log_id": "EL-1",
                "timestamp": "2026-12-21T11:58:00Z",
                "component": "solo_sync_svc",
                "level": "ERROR",
                "message": "HTTP 429 rate limit exceeded on partner endpoint.",
            }
        ],
        "lineage_edges": [],
    }
    pkg, trace, out_dir = InvestigationEngine(settings).run(BundleAdapter().from_dict(raw))
    assert pkg.detection.failure_class_id == "api_ratelimit_dependency"
    assert pkg.detection.first_affected_component == "solo_sync_svc"
    assert pkg.investigation.lineage_subgraph.blast_radius_score == 0.0
    assert (out_dir / "approval_package.html").exists()
    assert len(trace.events) >= 5


def test_large_logs_and_huge_diff_stay_bounded(tmp_path: Path):
    settings = Settings(artifacts_dir=tmp_path / "artifacts", decisions_dir=tmp_path / "decisions")
    huge_diff = "\n".join(f"+line_{i} = 'payload'" for i in range(600))
    raw = {
        "bundle_id": "EDGE-LARGE",
        "metadata": {"title": "Huge log and diff stress test", "triggered_at": "2026-12-21T12:00:00Z"},
        "alerts": [
            {
                "alert_id": "EA-L1",
                "timestamp": "2026-12-21T12:00:00Z",
                "component": "worker_a",
                "severity": "critical",
                "title": "Crash after deploy",
                "message": "Unhandled exception KeyError in worker_a.",
            }
        ],
        "logs": [
            {
                "log_id": f"EL-L{i}",
                "timestamp": f"2026-12-21T11:{i % 60:02d}:00Z",
                "component": "worker_a",
                "level": "ERROR" if i % 5 == 0 else "INFO",
                "message": f"Traceback line {i}: " + ("x" * 200),
            }
            for i in range(120)
        ],
        "changes": [
            {
                "change_id": "EC-L1",
                "timestamp": "2026-12-21T11:50:00Z",
                "component": "worker_a",
                "change_type": "code_deploy",
                "summary": "Large deploy",
                "file_path": "app/worker.py",
                "diff": f"--- a/app/worker.py\n+++ b/app/worker.py\n@@ -1,1 +1,600 @@\n{huge_diff}",
            }
        ],
    }
    pkg, _, _ = InvestigationEngine(settings).run(BundleAdapter().from_dict(raw))
    assert pkg.usage_summary.tool_calls <= settings.max_tool_calls
    assert pkg.usage_summary.wall_clock_seconds < 10.0


def test_malformed_json_upload_returns_400():
    client = TestClient(create_app())
    r = client.post(
        "/api/bundles/upload",
        files={"file": ("broken.json", b"{not valid json", "application/json")},
    )
    assert r.status_code == 400
    assert "Invalid incident bundle" in r.json()["detail"]

    r2 = client.post(
        "/api/bundles/upload",
        files={"file": ("missing_fields.json", json.dumps({"hello": "world"}).encode(), "application/json")},
    )
    assert r2.status_code == 400


def test_sse_stream_and_outcome_01_endpoint():
    client = TestClient(create_app())
    with client.stream(
        "GET",
        "/api/incidents/INC-003/run/stream?outcome_target=outcome_01&human_feedback=Check+SQL+diff",
    ) as resp:
        assert resp.status_code == 200
        body = "".join(resp.iter_text())
    assert '"type": "trace_event"' in body
    assert '"type": "complete"' in body
    assert '"outcome_level": "outcome_01"' in body
    assert '"remediation": null' in body
    assert "human_requested_more_investigation" in body


def test_run_all_guards_hosted_providers(tmp_path: Path, monkeypatch):
    from sentinelrca.api import routes

    hosted = Settings(
        llm_provider="adaption",
        artifacts_dir=tmp_path / "artifacts",
        decisions_dir=tmp_path / "decisions",
    )
    monkeypatch.setattr(routes, "_get_settings", lambda: hosted)
    client = TestClient(create_app())
    blocked = client.post("/api/run-all")
    assert blocked.status_code == 409
    assert "confirm_hosted=true" in blocked.json()["detail"]


def test_standalone_html_uses_new_clean_style(tmp_path: Path):
    settings = Settings(artifacts_dir=tmp_path / "artifacts", decisions_dir=tmp_path / "decisions")
    bundle = BundleAdapter().load("synthetic_incidents/bundles/INC-011.json")
    _, _, out_dir = InvestigationEngine(settings).run(bundle)
    html = (out_dir / "approval_package.html").read_text(encoding="utf-8")
    assert "#0a0a0b" in html
    assert "Untrusted data tried to redirect the agent" in html
    assert "READ-ONLY PREVIEW" in html
