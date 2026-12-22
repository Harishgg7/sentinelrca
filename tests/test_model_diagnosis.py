"""Regression coverage for the model's numbered evidence citations."""

import re

import pytest

from sentinelrca.adapters.bundle_adapter import BundleAdapter
from sentinelrca.config import Settings
from sentinelrca.llm.provider_adapter import HttpJSONLLMClient
from sentinelrca.orchestrator.engine import InvestigationEngine


@pytest.mark.parametrize("case", ["grounded", "bad_line", "late_change", "missing"])
def test_numbered_model_evidence(case, tmp_path, monkeypatch):
    filename = "DEMO-102" if case == "missing" else "DEMO-101"
    bundle = BundleAdapter().load(f"synthetic_incidents/demo_holdout/{filename}.json")

    def respond(self, prompt_name, payload):
        if prompt_name != "diagnose_rca":
            return None

        def source(kind, text):
            return next(index for index, label, body in re.findall(
                r'\[(EV-\d+) \| type=([^ ]+) \|[^\n]*\]\n([^\n]*)', payload,
            ) if label == kind and text in body)

        symptom = {
            "role": "symptom",
            "component": bundle.alerts[0].component,
            "description": "Model observation: the report is late.",
            "citations": [{"evidence_id": source("alert", "alert-freshness"), "line": 1}],
        }
        if case == "missing":
            return {"causal_chain": [symptom]}
        change = "change-after" if case == "late_change" else "change-before"
        root = {
            "role": "root_cause", "component": "toll_settlement_loader",
            "description": "Model finding: worker memory was reduced before the settlement failure.",
            "citations": [
                {"evidence_id": source("change", change), "line": 99 if case == "bad_line" else 1},
                {"evidence_id": source("log", "OOM killed"), "line": 1},
            ],
        }
        return {"causal_chain": [root, symptom]}

    monkeypatch.setattr(HttpJSONLLMClient, "complete_json", respond)
    settings = Settings(llm_provider="adaption", artifacts_dir=tmp_path, decisions_dir=tmp_path / "decisions")
    pkg, trace, _ = InvestigationEngine(settings).run(bundle)
    accepted = any("model finding(s) with numbered evidence citations" in event.summary for event in trace.events)
    assert accepted == (case in {"grounded", "missing"})
    if case == "grounded":
        assert pkg.diagnosis.causal_chain[0].description.startswith("Model finding")
        assert all(link.verified for link in pkg.diagnosis.causal_chain)
    if case == "missing":
        assert [link.role for link in pkg.diagnosis.causal_chain] == ["symptom"]
        assert pkg.summary.confidence_label == "low"
        assert pkg.diagnosis.honest_uncertainty.missing_evidence
        assert pkg.remediation is not None and pkg.remediation.minimal_diff is None
