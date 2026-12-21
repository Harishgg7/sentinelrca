"""Anti-hardcoding perturbation test: renaming all IDs/services/tables must preserve RCA."""

import json
from pathlib import Path

from sentinelrca.adapters.bundle_adapter import BundleAdapter
from sentinelrca.config import Settings
from sentinelrca.orchestrator.engine import InvestigationEngine


def _perturb_bundle(raw: dict, mapping: dict[str, str]) -> dict:
    blob = json.dumps(raw)
    for old, new in mapping.items():
        blob = blob.replace(old, new)
    return json.loads(blob)


def test_perturbation_invariance_schema_and_auth(tmp_path: Path):
    settings = Settings(artifacts_dir=tmp_path / "artifacts", decisions_dir=tmp_path / "decisions")
    engine = InvestigationEngine(settings)
    adapter = BundleAdapter()

    # Perturb INC-002 (schema contract change) with completely unseen names & IDs
    raw_schema = json.loads(Path("synthetic_incidents/bundles/INC-002.json").read_text(encoding="utf-8"))
    perturbed_schema = _perturb_bundle(
        raw_schema,
        {
            "INC-002": "HIDDEN-X99",
            "billing_event_producer": "zeta_stream_emitter",
            "invoice_kafka_loader": "omega_event_sink",
            "fct_invoices": "mart_zeta_ledger",
            "finance_revenue_report": "exec_gamma_sheet",
            "customer_tier": "region_bucket_code",
            "account_segment": "geo_partition_tag",
        },
    )
    pkg, _, _ = engine.run(adapter.from_dict(perturbed_schema), outcome_target="outcome_02")
    assert pkg.detection.failure_class_id == "schema_contract_change"
    assert pkg.detection.first_affected_component == "zeta_stream_emitter"
    assert pkg.remediation is not None and pkg.remediation.applied is False

    # Perturb INC-005 (auth/IAM) with completely unseen names & IDs
    raw_auth = json.loads(Path("synthetic_incidents/bundles/INC-005.json").read_text(encoding="utf-8"))
    perturbed_auth = _perturb_bundle(
        raw_auth,
        {
            "INC-005": "HIDDEN-Y42",
            "gcs_export_sa_policy": "alpha_identity_gate",
            "attribution_exporter": "beta_file_pusher",
            "attribution_report_ui": "delta_portal_view",
        },
    )
    pkg2, _, _ = engine.run(adapter.from_dict(perturbed_auth), outcome_target="outcome_02")
    assert pkg2.detection.failure_class_id == "auth_permissions_connectivity"
    assert pkg2.detection.first_affected_component == "alpha_identity_gate"
