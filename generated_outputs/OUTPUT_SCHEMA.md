# Sample Output Schema

The [Round 2 results](round2/RESULTS.md) link to the newer holdout runs, including their expanded diagnosis exports.

Each directory is organized by incident ID and run ID. The diagnosis export is a projection of the same run's approval package.

| File | Contents |
| --- | --- |
| diagnosis.json | 15 top-level fields: `schema_version`, `incident_id`, `run_id`, `status`, `summary`, `initial_signal`, `detection` (including `duplicate_alert_ids`), `dependencies`, `timeline`, `investigation_steps`, `sources_consulted`, `hypotheses`, `diagnosis`, `limitations`, and the cited `evidence_catalog` subset. |
| approval_package.json | [Canonical approval package](../schemas/approval_package.schema.json) with the investigation, diagnosis, remediation, evidence catalog, usage, security and human gate (`allowed_actions` blocks `approve` on escalations, false alarms, and Outcome 01). |
| approval_package.html | Point-in-time report for a human engineer. |
| reasoning_trace.json | Recorded stage and tool events, evidence, hypothesis updates and loops. |
| usage_report.json | Wall time, request counts, read-only tool calls, tokens and configuration metadata. |
| security_audit.json | Redaction and guardrail audit events. |

Resolve evidence IDs against the same run's catalog. Saved proposals remain unapplied. A missing-evidence case produces an escalation with `allowed_actions: ["reject", "request_more_investigation"]` and a null patch. Human review decisions are recorded separately from run snapshots.

> **Snapshot note:** All saved offline and live Adaption runs under `generated_outputs/` were regenerated on the current codebase and emit the full 15-field `diagnosis.json` export, `detection.duplicate_alert_ids`, structured `remediation` fields (`impact_assessment`, `justification`, `alternative_rejected`, `expected_downtime`, per-risk `likelihood`/`mitigation`), `human_gate.allowed_actions` (blocking `approve` on escalations and false alarms), and `human_gate.chain_valid`.

| Input | Mode and saved run |
| --- | --- |
| [INC-001](../sample_inputs/INC-001.json) | [Offline run-d2f0f5c2](INC-001/run-d2f0f5c2/) regenerated offline package |
| [INC-010](../sample_inputs/INC-010.json) | [Offline run-146e3ae8](INC-010/run-146e3ae8/) false alarm (`approve` blocked) |
| [INC-013](../sample_inputs/INC-013.json) | [Offline run-1c157ac8](INC-013/run-1c157ac8/) missing evidence escalation (`approve` blocked) |
| [DEMO-101](../sample_inputs/DEMO-101.json) | [Adaption run-969a0bb3](DEMO-101/run-969a0bb3/) cited diagnosis and proposed 1536Mi restore patch |
| [DEMO-102](../sample_inputs/DEMO-102.json) | [Adaption run-fc90d843](DEMO-102/run-fc90d843/) cited symptom escalation (`approve` blocked) |
| Novel cert phrasing (`server cert past its validity date`) | [Adaption run-9c620f85](LIVE-CERT-VALIDITY/run-9c620f85/) live model cert-renewal diagnosis and proposal (offline safely escalates) |
