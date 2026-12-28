# Sample Output Schema

The [Round 2 results](round2/RESULTS.md) link to the newer holdout runs, including their expanded diagnosis exports.

Each directory is organized by incident ID and run ID. The diagnosis export is a projection of the same run's approval package.

| File | Contents |
| --- | --- |
| diagnosis.json | 15 top-level fields: `schema_version`, `incident_id`, `run_id`, `status`, `summary`, `initial_signal`, `detection` (including `duplicate_alert_ids`), `dependencies`, `timeline`, `investigation_steps`, `sources_consulted`, `hypotheses`, `diagnosis`, `limitations`, and the cited `evidence_catalog` subset. |
| approval_package.json | [Canonical approval package](../schemas/approval_package.schema.json) with the investigation, diagnosis (`conclusion`, `confirmed_findings`, `open_assumptions`), remediation, evidence catalog, usage (`cpu_time_seconds`, `peak_memory_mb`), security and human gate (`allowed_actions` blocks `approve` on escalations, false alarms, and Level 1). |
| approval_package.html | Point-in-time report for a human engineer. |
| reasoning_trace.json | Recorded stage and tool events, evidence, hypothesis updates, loops, and per-iteration `confidence_history`. |
| usage_report.json | Wall time, CPU time, peak memory (MiB), request counts, read-only tool calls, tokens and configuration metadata. |
| security_audit.json | Redaction and guardrail audit events. |

Resolve evidence IDs against the same run's catalog. Saved proposals remain unapplied. A missing-evidence case produces an escalation with `allowed_actions: ["reject", "request_more_investigation"]` and a null patch. Human review decisions are recorded separately from run snapshots.

> **Snapshot note:** All saved offline and live Adaption runs under `generated_outputs/` were regenerated on the current codebase and emit the full 15-field `diagnosis.json` export, `detection.duplicate_alert_ids`, structured `remediation` fields (`impact_assessment`, `justification`, `alternative_rejected`, `expected_downtime`, per-risk `likelihood`/`mitigation`), `usage_summary` CPU/memory metrics, `human_gate.bound_evidence_ids`/`evidence_digest`, `human_gate.allowed_actions` (blocking `approve` on escalations and false alarms), and `human_gate.chain_valid`.

| Input | Mode and saved run |
| --- | --- |
| [INC-001](../sample_inputs/INC-001.json) | [Offline run-c8a7fcba](INC-001/run-c8a7fcba/) offline package with the revised memory-limit rollback |
| [INC-010](../sample_inputs/INC-010.json) | [Offline run-52cf905f](INC-010/run-52cf905f/) false alarm (`approve` blocked) |
| [INC-013](../sample_inputs/INC-013.json) | [Offline run-8cf12598](INC-013/run-8cf12598/) missing evidence escalation (`approve` blocked) |
| [DEMO-101](../sample_inputs/DEMO-101.json) | [Adaption run-7aa626e8](DEMO-101/run-7aa626e8/) cited diagnosis and proposed 1536Mi restore patch |
| [DEMO-102](../sample_inputs/DEMO-102.json) | [Adaption run-293f28b5](DEMO-102/run-293f28b5/) cited symptom escalation (`approve` blocked) |
| Novel cert phrasing (`server cert past its validity date`) | [Adaption run-2e95c758](LIVE-CERT-VALIDITY/run-2e95c758/) live model cert-renewal diagnosis and proposal (offline safely escalates) |
| Lowered pool limit without `configs` (`pool_size: 40 -> 2`) | [Adaption run-e930ac7b](LIVE-POOL-LIMIT/run-e930ac7b/) live diagnosis (`0.65`) and config restore diff |
