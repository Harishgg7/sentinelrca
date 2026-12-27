"""Regression coverage for telemetry-driven hypotheses and sequential tool choices."""

import pytest

from sentinelrca.adapters.bundle_adapter import BundleAdapter
from sentinelrca.config import Settings
from sentinelrca.llm.provider_adapter import HttpJSONLLMClient
from sentinelrca.models.incident import PipelineRunRecord
from sentinelrca.orchestrator.engine import InvestigationEngine


@pytest.mark.parametrize(("finished", "expected"), [
    ("2026-12-20T09:55:00+08:00", "rejected"),
    ("2026-12-20T10:05:00+08:00", "confirmed"),
    (None, "inconclusive"),
])
def test_pipeline_dependency_uses_the_upstream_run_and_not_a_phrase(finished, expected, tmp_path):
    bundle = BundleAdapter().load("synthetic_incidents/bundles/INC-001.json")
    if finished:
        bundle.pipeline_runs.append(PipelineRunRecord(
            run_id="upstream-evidence", pipeline="raw-ingestion", component="orders_raw_ingest",
            status="succeeded", started_at="2026-12-20T01:40:00Z", ended_at=finished,
            rows_processed=480000, expected_rows=480000,
        ))
    settings = Settings(llm_provider="offline", artifacts_dir=tmp_path)
    package, _, _ = InvestigationEngine(settings).run(bundle)
    hypotheses = {hyp.hypothesis_id: hyp for hyp in package.investigation.hypotheses}
    evidence = {ev.evidence_id: ev.source_ref for ev in package.evidence_catalog}
    execution = hypotheses["H_PIPE_EXEC"]
    assert execution.status == "confirmed"
    assert bundle.metrics[0].metric_id in {evidence[id_] for id_ in execution.supporting_evidence_ids}
    dependency = hypotheses["H_PIPE_DEPENDENCY"]
    assert dependency.status == expected
    citations = dependency.supporting_evidence_ids + dependency.refuting_evidence_ids
    assert ("upstream-evidence" in {evidence[id_] for id_ in citations}) == (finished is not None)


def test_model_sees_previous_tool_result_and_never_gets_bundle_title(tmp_path, monkeypatch):
    bundle = BundleAdapter().load("synthetic_incidents/bundles/INC-001.json")
    bundle.metadata.title = "TITLE_CANARY"
    plans = []
    prompts = []

    def complete(self, prompt_name, payload):
        self.usage.attempted_calls += 1
        prompts.append(payload)
        if prompt_name == "adaptive_tool_plan":
            plans.append(payload)
            return {"choice": 0} if len(plans) == 1 else {"choice": 999}
        return None

    monkeypatch.setattr(HttpJSONLLMClient, "complete_json", complete)
    settings = Settings(llm_provider="adaption", artifacts_dir=tmp_path, max_tool_calls=9)
    package, trace, _ = InvestigationEngine(settings).run(bundle)
    assert len(plans) == 2
    assert '"last_result": null' in plans[0]
    assert '"last_result": {"tool": "query_logs"' in plans[1]
    assert '"new_evidence_ids":' in plans[1]
    assert all("TITLE_CANARY" not in payload for payload in prompts)
    assert package.usage_summary.tool_calls == 9
    assert any(event.event_type == "tool_selected" for event in trace.events)


def test_tool_selection_records_sources_reasons_and_discovers_cause_without_hints(tmp_path):
    """Agent queries sources progressively, logs source+reason per call, and discovers cause without hints."""
    bundle = BundleAdapter().load("synthetic_incidents/bundles/INC-001.json")
    bundle.metadata.title = "Automated monitor detected anomalous delay"
    bundle.tickets = []
    settings = Settings(llm_provider="offline", artifacts_dir=tmp_path)

    pkg, trace, _ = InvestigationEngine(settings).run(bundle)
    selected_events = [ev for ev in trace.events if ev.event_type == "tool_selected"]
    assert selected_events
    assert all(ev.details.get("source_type") and ev.details.get("reason") for ev in selected_events)
    assert pkg.detection.first_affected_component == "orders_airflow_dag"
    assert "1024Mi" in pkg.diagnosis.root_cause_summary
    assert pkg.remediation is not None and "4096Mi" in (pkg.remediation.minimal_diff or "")
