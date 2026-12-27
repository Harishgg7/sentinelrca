"""Priority 3: Remediation technical quality & unsafe-patch refusal regression tests."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

from sentinelrca.adapters.bundle_adapter import BundleAdapter
from sentinelrca.config import Settings
from sentinelrca.llm.provider_adapter import HttpJSONLLMClient
from sentinelrca.orchestrator.engine import InvestigationEngine


def test_remediation_packages_include_all_seven_technical_quality_fields(tmp_path: Path):
    """Every actionable patch remediation specifies target, diff, reason, risk likelihood+impact, deps, validation, rollback."""
    settings = Settings(
        llm_provider="offline",
        artifacts_dir=tmp_path / "artifacts",
        decisions_dir=tmp_path / "decisions",
    )
    engine = InvestigationEngine(settings)
    adapter = BundleAdapter()

    for bundle_path, expected_file, expect_downstream_dep in (
        ("synthetic_incidents/bundles/INC-001.json", "dags/orders_pipeline_config.yaml", "exec_orders_dashboard"),
        ("synthetic_incidents/bundles/INC-002.json", "schemas/invoice_event.avsc", "finance_revenue_report"),
        ("synthetic_incidents/bundles/INC-004.json", "terraform/bigquery_slots.tf", "customer_360_api"),
        ("synthetic_incidents/bundles/INC-005.json", "iam/exporter_bindings.yaml", "attribution_report_ui"),
    ):
        pkg, _, out_dir = engine.run(adapter.load(bundle_path), outcome_target="outcome_02")
        rem = pkg.remediation
        assert rem is not None
        assert rem.applied is False

        # 1. Target: exact affected file & first component
        assert rem.target_file == expected_file
        assert rem.impacted_components[0] == pkg.detection.first_affected_component

        # 2. Proposed change: non-empty unified diff
        assert rem.minimal_diff and rem.minimal_diff.startswith("--- a/")
        assert f"+++ b/{expected_file}" in rem.minimal_diff

        # 3. Reason: justification + supporting evidence IDs from catalog
        valid_ids = {ev.evidence_id for ev in pkg.evidence_catalog}
        assert len(rem.justification.strip()) >= 15
        assert rem.supporting_evidence_ids
        assert all(eid in valid_ids for eid in rem.supporting_evidence_ids)

        # 4. Risk: description, likelihood, impact, and mitigation
        assert len(rem.risks) >= 2
        for risk in rem.risks:
            assert risk.description.strip()
            assert risk.likelihood in {"low", "medium", "high"}
            assert risk.impact in {"low", "medium", "high"}
            assert risk.mitigation.strip()

        # 5. Dependencies: impacted_components + scope include downstream consumers
        assert expect_downstream_dep in rem.impacted_components
        assert rem.impact_assessment is not None
        assert expect_downstream_dep in rem.impact_assessment.scope
        assert rem.impact_assessment.sla_impact.strip()
        assert rem.impact_assessment.inaction_consequence.strip()

        # 6 & 7. Validation & Rollback plans are substantive
        assert len(rem.validation_plan) >= 2
        assert len(rem.rollback_plan) >= 2

        # HTML report renders likelihood & impact cleanly
        html_text = (out_dir / "approval_package.html").read_text(encoding="utf-8")
        assert "Impact:" in html_text


def test_identifies_root_cause_but_refuses_unsafe_diff_when_snapshot_or_diff_missing(tmp_path: Path, monkeypatch):
    """Negative test: SentinelRCA refuses to generate or emit an unverified patch when evidence is missing or unsafe."""
    # Case A (Missing diff evidence): Commit blames models/finance/rev_ratio.sql with no diff or repo snapshot ->
    # SentinelRCA identifies the failing component/class, reports uncertainty, and refuses any patch (escalate).
    bundle = BundleAdapter().from_dict({
        "bundle_id": "UNSAFE-PATCH-SQL",
        "metadata": {
            "title": "Revenue ratio query failing with division by zero",
            "triggered_at": "2026-12-25T09:15:00Z",
            "repository": "acme/analytics-dbt",
        },
        "alerts": [
            {
                "alert_id": "ALT-U1",
                "timestamp": "2026-12-25T09:15:00Z",
                "component": "rev_bi_tile",
                "severity": "critical",
                "title": "Revenue BI stale",
                "message": "Morning revenue tile failed to update.",
            }
        ],
        "lineage_edges": [
            {"source": "dbt_rev_model", "target": "rev_bi_tile", "relation": "feeds"}
        ],
        "logs": [
            {
                "log_id": "LOG-U1",
                "timestamp": "2026-12-25T09:05:00Z",
                "component": "dbt_rev_model",
                "level": "ERROR",
                "message": "Database Error in models/finance/rev_ratio.sql: division by zero",
            }
        ],
        "git_commits": [
            {
                "commit_sha": "deadbeef1234",
                "timestamp": "2026-12-25T08:50:00Z",
                "author": "dev",
                "message": "Adjust denominator expression in models/finance/rev_ratio.sql",
                "repository": "acme/analytics-dbt",
                "files_changed": ["models/finance/rev_ratio.sql"],
                "diff": "",
            }
        ],
    })

    settings = Settings(llm_provider="offline", artifacts_dir=tmp_path / "off_a", decisions_dir=tmp_path / "off_d")
    pkg, _, _ = InvestigationEngine(settings).run(bundle, outcome_target="outcome_02")

    assert pkg.detection.failure_class_id == "sql_transformation_error"
    assert pkg.detection.first_affected_component == "dbt_rev_model"
    assert pkg.diagnosis.honest_uncertainty.is_uncertain is True
    assert pkg.diagnosis.honest_uncertainty.missing_evidence
    assert pkg.remediation is not None
    assert pkg.remediation.fix_type == "escalate"
    assert pkg.remediation.minimal_diff is None
    assert pkg.human_gate.allowed_actions == ["reject", "request_more_investigation"]

    # Case B (Root cause confirmed, unsafe hunk against partial snapshot):
    # INC-009 identifies root cause (checkout_enricher_app, KeyError in enricher/transform.py),
    # yet withholds the unsafe unified diff because the line-41 hunk does not match the captured snapshot.
    pkg9, trace9, _ = InvestigationEngine(settings).run(
        BundleAdapter().load("synthetic_incidents/bundles/INC-009.json"),
        outcome_target="outcome_02",
    )
    assert pkg9.detection.failure_class_id == "app_code_defect"
    assert pkg9.detection.first_affected_component == "checkout_enricher_app"
    assert pkg9.diagnosis.honest_uncertainty.is_uncertain is False
    assert "promo_code" in pkg9.diagnosis.root_cause_summary
    assert pkg9.remediation is not None
    assert pkg9.remediation.target_file == "enricher/transform.py"
    assert pkg9.remediation.minimal_diff is None
    assert pkg9.remediation.patch_strategy == "manual_action"
    assert any("withheld patch preview" in ev.summary.lower() for ev in trace9.events)

    # Case C (Live LLM attempt): If a model invents a unified diff when no snapshot OR observed diff exists,
    # the verification gate must withhold that unverified diff preview.
    def hallucinated_diff_llm(self, prompt_name, payload):
        if prompt_name == "recommend_remediation":
            return {
                "fix_type": "code_change",
                "patch_strategy": "forward_fix",
                "title": "Guess NULLIF patch in models/finance/rev_ratio.sql",
                "target_repository": "acme/analytics-dbt",
                "target_file": "models/finance/rev_ratio.sql",
                "change_description": "Add NULLIF denominator guard.",
                "justification": "Division by zero observed in models/finance/rev_ratio.sql.",
                "alternative_rejected": "Rejected full rollback.",
                "expected_downtime": "None",
                "minimal_diff": (
                    "--- a/models/finance/rev_ratio.sql\n"
                    "+++ b/models/finance/rev_ratio.sql\n"
                    "@@ -1,1 +1,1 @@\n"
                    "-select rev / orders from t\n"
                    "+select rev / nullif(orders, 0) from t\n"
                ),
                "impact_assessment": {
                    "scope": "dbt_rev_model -> rev_bi_tile",
                    "sla_impact": "Restores BI tile refresh.",
                    "operational_effect": "Re-runs model partition.",
                    "inaction_consequence": "Tile remains stale.",
                },
                "risks": [
                    {
                        "description": "Zero rows return NULL instead of error.",
                        "likelihood": "low",
                        "impact": "low",
                        "mitigation": "Validate metric output in staging.",
                    }
                ],
                "validation_plan": ["Run dbt test on models/finance/rev_ratio.sql", "Check rev_bi_tile freshness"],
                "rollback_plan": ["Revert SQL commit if output drifts", "Snapshot downstream BI table first"],
                "supporting_evidence_ids": ["EV-002", "EV-004"],
            }
        return None

    monkeypatch.setattr(HttpJSONLLMClient, "complete_json", hallucinated_diff_llm)
    live_settings = Settings(llm_provider="adaption", artifacts_dir=tmp_path / "live_a", decisions_dir=tmp_path / "live_d")
    live_pkg, _, _ = InvestigationEngine(live_settings).run(bundle, outcome_target="outcome_02")
    assert live_pkg.remediation is not None
    assert live_pkg.remediation.minimal_diff is None

    # And on a confirmed incident (INC-003 without diff for an unrelated target file),
    # an LLM-fabricated diff preview for an uncaptured file is explicitly withheld.
    inc3 = BundleAdapter().load("synthetic_incidents/bundles/INC-003.json")

    def fabricated_file_diff_llm(self, prompt_name, payload):
        if prompt_name == "recommend_remediation":
            return {
                "fix_type": "code_change",
                "patch_strategy": "forward_fix",
                "title": "Edit uncaptured config/file",
                "target_repository": "acme/analytics-dbt",
                "target_file": "models/uncaptured_extra.sql",
                "change_description": "Fabricated diff for missing file.",
                "justification": "Division by zero observed in dbt_margin_model.",
                "alternative_rejected": "Rejected full revert.",
                "expected_downtime": "None",
                "minimal_diff": (
                    "--- a/models/uncaptured_extra.sql\n"
                    "+++ b/models/uncaptured_extra.sql\n"
                    "@@ -1,1 +1,1 @@\n"
                    "-select a / b\n"
                    "+select a / nullif(b, 0)\n"
                ),
                "impact_assessment": {
                    "scope": "dbt_margin_model",
                    "sla_impact": "Restores freshness.",
                    "operational_effect": "Re-runs model.",
                    "inaction_consequence": "Remains broken.",
                },
                "risks": [
                    {
                        "description": "Zero rows yield NULL.",
                        "likelihood": "low",
                        "impact": "low",
                        "mitigation": "Check model tests.",
                    }
                ],
                "validation_plan": ["Run dbt test"],
                "rollback_plan": ["Revert SQL edit"],
                "supporting_evidence_ids": ["EV-005"],
            }
        return None

    monkeypatch.setattr(HttpJSONLLMClient, "complete_json", fabricated_file_diff_llm)
    inc3_pkg, inc3_trace, _ = InvestigationEngine(live_settings).run(inc3, outcome_target="outcome_02")
    assert inc3_pkg.remediation is not None
    assert inc3_pkg.remediation.minimal_diff is None
    assert inc3_pkg.remediation.patch_strategy == "manual_action"
    assert any("missing file snapshot and observed diff" in ev.summary.lower() for ev in inc3_trace.events)


def test_real_git_patch_applies_cleanly_in_dry_run_without_touching_disk(tmp_path: Path):
    """When file snapshot IS available (UNSEEN-001), minimal unified diff passes `git apply --check` cleanly."""
    if not shutil.which("git"):
        return
    bundle = BundleAdapter().load("synthetic_incidents/unseen_holdout/UNSEEN-001.json")
    settings = Settings(llm_provider="offline", artifacts_dir=tmp_path / "a", decisions_dir=tmp_path / "d")
    pkg, _, _ = InvestigationEngine(settings).run(bundle, outcome_target="outcome_02")
    assert pkg.remediation is not None and pkg.remediation.minimal_diff is not None

    work = tmp_path / "work"
    fpath = work / "models" / "finance" / "unit_margin.sql"
    fpath.parent.mkdir(parents=True)
    fpath.write_text(bundle.repo_files["models/finance/unit_margin.sql"], encoding="utf-8")

    probe = subprocess.run(
        ["git", "apply", "--check", "-"],
        cwd=work,
        input=pkg.remediation.minimal_diff.encode("utf-8"),
        capture_output=True,
        check=False,
    )
    assert probe.returncode == 0, probe.stderr.decode("utf-8", errors="replace")


def test_incorrect_and_overbroad_proposed_patches_are_rejected(tmp_path: Path, monkeypatch):
    """Multi-file, syntactically invalid, and overly broad rewrite diffs are withheld."""
    from sentinelrca.llm.patch_validation import validate_proposed_patch

    bundle = BundleAdapter().load("synthetic_incidents/bundles/INC-001.json")
    # 1. Multi-file patch is rejected
    multi_file_diff = (
        "--- a/dags/orders_pipeline_config.yaml\n"
        "+++ b/dags/orders_pipeline_config.yaml\n"
        "@@ -1,2 +1,2 @@\n"
        " pipeline: orders_etl_dag\n"
        "-worker_memory_limit: 1024Mi\n"
        "+worker_memory_limit: 4096Mi\n"
        "--- a/other/file.yaml\n"
        "+++ b/other/file.yaml\n"
        "@@ -1,1 +1,1 @@\n"
        "-a: 1\n"
        "+a: 2\n"
    )
    try:
        validate_proposed_patch(bundle, "dags/orders_pipeline_config.yaml", multi_file_diff)
        raise AssertionError("Expected multi-file patch to be rejected")
    except ValueError as exc:
        assert "multi-file" in str(exc).lower()

    # 2. Overly broad patch (> 24 changed lines) is rejected by validator AND withheld by recommend stage
    bundle_big = bundle.model_copy(deep=True)
    orig_lines = [f"key_{i}: val_{i}" for i in range(18)]
    bundle_big.configs = [
        bundle.configs[0].model_copy(
            update={"content": "pipeline: orders_etl_dag\nworker_memory_limit: 1024Mi\n" + "\n".join(orig_lines) + "\n"}
        )
    ]
    hunk_body = "\n".join(f"-key_{i}: val_{i}\n+key_{i}: rewritten_{i}" for i in range(14))
    broad_diff = (
        "--- a/dags/orders_pipeline_config.yaml\n"
        "+++ b/dags/orders_pipeline_config.yaml\n"
        "@@ -1,16 +1,16 @@\n"
        " pipeline: orders_etl_dag\n"
        "-worker_memory_limit: 1024Mi\n"
        "+worker_memory_limit: 4096Mi\n"
        f"{hunk_body}\n"
    )
    try:
        validate_proposed_patch(bundle_big, "dags/orders_pipeline_config.yaml", broad_diff)
        raise AssertionError("Expected overbroad patch to be rejected")
    except ValueError as exc:
        assert "broad" in str(exc).lower()

    def broad_llm(self, prompt_name, payload):
        if prompt_name == "recommend_remediation":
            return {
                "fix_type": "config_change",
                "patch_strategy": "config_tune",
                "title": "Rewrite entire config file",
                "target_repository": "acme/data-pipelines",
                "target_file": "dags/orders_pipeline_config.yaml",
                "change_description": "Overbroad rewrite of unrelated keys.",
                "justification": "Memory cap lowered in EV-008.",
                "alternative_rejected": "None",
                "expected_downtime": "None",
                "minimal_diff": broad_diff,
                "impact_assessment": {
                    "scope": "orders_airflow_dag",
                    "sla_impact": "Restores SLA.",
                    "operational_effect": "Re-runs DAG.",
                    "inaction_consequence": "Remains down.",
                },
                "risks": [
                    {
                        "description": "Higher worker memory footprint",
                        "likelihood": "low",
                        "impact": "low",
                        "mitigation": "Monitor worker memory.",
                    }
                ],
                "validation_plan": ["Replay partition"],
                "rollback_plan": ["Revert YAML change"],
                "supporting_evidence_ids": ["EV-008"],
            }
        return None

    monkeypatch.setattr(HttpJSONLLMClient, "complete_json", broad_llm)
    settings = Settings(llm_provider="adaption", artifacts_dir=tmp_path / "a", decisions_dir=tmp_path / "d")
    pkg, trace, _ = InvestigationEngine(settings).run(bundle_big, outcome_target="outcome_02")
    assert pkg.remediation is not None
    assert pkg.remediation.minimal_diff is None
    assert pkg.remediation.patch_strategy == "manual_action"
    assert any("overly broad" in ev.summary.lower() or "withheld" in ev.summary.lower() for ev in trace.events)
