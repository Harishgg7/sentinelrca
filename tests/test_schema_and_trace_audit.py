"""Validation tests for JSON schemas, compute resource usage, confidence progression, and finding/assumption separation."""

from __future__ import annotations

import json
from pathlib import Path

import jsonschema

from sentinelrca.adapters.bundle_adapter import BundleAdapter
from sentinelrca.config import Settings
from sentinelrca.models.trace import ReasoningTrace
from sentinelrca.orchestrator.engine import InvestigationEngine


def test_generated_json_validates_against_exported_schemas(tmp_path: Path):
    """Emitted ApprovalPackage JSON and input bundles validate cleanly via jsonschema."""
    bundle_schema = json.loads(Path("schemas/incident_bundle.schema.json").read_text(encoding="utf-8"))
    package_schema = json.loads(Path("schemas/approval_package.schema.json").read_text(encoding="utf-8"))

    adapter = BundleAdapter()
    settings = Settings(llm_provider="offline", artifacts_dir=tmp_path / "a", decisions_dir=tmp_path / "d")
    engine = InvestigationEngine(settings)

    for bundle_path in (
        Path("synthetic_incidents/bundles/INC-001.json"),
        Path("synthetic_incidents/bundles/INC-010.json"),
        Path("synthetic_incidents/bundles/INC-013.json"),
        Path("synthetic_incidents/unseen_holdout/UNSEEN-001.json"),
        Path("synthetic_incidents/unseen_holdout/UNSEEN-007.json"),
    ):
        raw_bundle = json.loads(bundle_path.read_text(encoding="utf-8"))
        jsonschema.validate(instance=raw_bundle, schema=bundle_schema)

        pkg, _, out_dir = engine.run(adapter.load(bundle_path), outcome_target="outcome_02")
        pkg_on_disk = json.loads((out_dir / "approval_package.json").read_text(encoding="utf-8"))
        jsonschema.validate(instance=pkg_on_disk, schema=package_schema)
        assert pkg_on_disk["incident_id"] == pkg.incident_id


def test_compute_resource_usage_recorded_on_package_and_usage_report(tmp_path: Path):
    """usage_report.json, approval_package.json, and HTML report record CPU and peak memory alongside tokens/tools."""
    bundle = BundleAdapter().load("synthetic_incidents/bundles/INC-001.json")
    settings = Settings(llm_provider="offline", artifacts_dir=tmp_path / "a", decisions_dir=tmp_path / "d")

    pkg, _, out_dir = InvestigationEngine(settings).run(bundle, outcome_target="outcome_02")
    assert pkg.usage_summary.wall_clock_seconds >= 0.0
    assert pkg.usage_summary.cpu_time_seconds >= 0.0
    assert pkg.usage_summary.peak_memory_mb > 0.0
    assert pkg.usage_summary.tool_calls > 0

    usage_report = json.loads((out_dir / "usage_report.json").read_text(encoding="utf-8"))
    assert usage_report["usage"]["cpu_time_seconds"] == pkg.usage_summary.cpu_time_seconds
    assert usage_report["usage"]["peak_memory_mb"] == pkg.usage_summary.peak_memory_mb

    html_text = (out_dir / "approval_package.html").read_text(encoding="utf-8")
    assert "CPU " in html_text
    assert "MiB" in html_text


def test_trace_records_confidence_deltas_and_distinguishes_findings_from_assumptions(tmp_path: Path):
    """Reasoning trace records per-iteration confidence deltas and diagnosis separates findings from assumptions."""
    bundle_partial = BundleAdapter().load("synthetic_incidents/bundles/INC-013.json")
    settings = Settings(llm_provider="offline", artifacts_dir=tmp_path / "a", decisions_dir=tmp_path / "d")

    # 1. Multi-iteration thin-evidence run records multiple confidence checkpoints & open assumptions
    pkg_loop, trace_loop, out_loop = InvestigationEngine(settings).run(bundle_partial, outcome_target="outcome_02")
    assert len(trace_loop.loops) >= 1
    assert len(trace_loop.confidence_history) >= 2
    assert [cp.iteration for cp in trace_loop.confidence_history] == [0, 1]
    assert trace_loop.confidence_history[0].delta == 0.0
    assert isinstance(trace_loop.confidence_history[1].delta, float)
    assert pkg_loop.diagnosis.conclusion == "inconclusive"
    assert pkg_loop.diagnosis.open_assumptions
    trace_on_disk = ReasoningTrace.model_validate_json((out_loop / "reasoning_trace.json").read_text(encoding="utf-8"))
    assert trace_on_disk.confidence_history == trace_loop.confidence_history

    # 2. Positive confidence shift when an initially partial investigation receives supporting log/metric/diff/config
    #    evidence in a subsequent loop iteration inside a single run.
    bundle_dynamic = BundleAdapter().load("synthetic_incidents/bundles/INC-001.json")
    saved_logs = list(bundle_dynamic.logs)
    saved_metrics = list(bundle_dynamic.metrics)
    saved_changes = list(bundle_dynamic.changes)
    saved_configs = list(bundle_dynamic.configs)
    bundle_dynamic.logs = []
    bundle_dynamic.metrics = []
    bundle_dynamic.changes = []
    bundle_dynamic.configs = []

    orig_gather = __import__("sentinelrca.orchestrator.stages.tool_selection", fromlist=["gather_evidence"]).gather_evidence

    from sentinelrca.orchestrator.stages import investigate as investigate_mod

    def staged_gather(state, missing):
        if state.iteration == 1 and not state.bundle.logs:
            state.bundle.logs = saved_logs
            state.bundle.metrics = saved_metrics
            state.bundle.changes = saved_changes
            state.bundle.configs = saved_configs
            state.attempted_investigation_tools = {
                t for t in state.attempted_investigation_tools
                if t[0] not in {"query_logs", "get_metrics", "read_config"}
            }
        return orig_gather(state, missing)

    try:
        investigate_mod.gather_evidence = staged_gather  # type: ignore[assignment]
        pkg_dyn, trace_dyn, _ = InvestigationEngine(settings).run(bundle_dynamic, outcome_target="outcome_02")
    finally:
        investigate_mod.gather_evidence = orig_gather  # type: ignore[assignment]

    assert len(trace_dyn.confidence_history) >= 2
    cp0, cp1 = trace_dyn.confidence_history[0], trace_dyn.confidence_history[1]
    assert cp0.is_uncertain is True
    assert cp1.is_uncertain is False
    assert cp1.delta > 0.20
    assert cp1.confidence > cp0.confidence
    assert cp1.new_evidence_ids
    assert pkg_dyn.diagnosis.conclusion == "confirmed"
    assert pkg_dyn.diagnosis.confirmed_findings
    assert "Step 1" in pkg_dyn.diagnosis.confirmed_findings[0]
    assert any("shifted +" in ev.summary.lower() for ev in trace_dyn.events if ev.event_type == "verification_check")
