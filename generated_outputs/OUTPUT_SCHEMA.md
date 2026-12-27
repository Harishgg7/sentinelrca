# Sample Output Schema

The [Round 2 results](round2/RESULTS.md) link to the newer holdout runs, including their expanded diagnosis exports.

Each directory is organized by incident ID and run ID. The diagnosis export is a projection of the same run's approval package.

| File | Contents |
| --- | --- |
| diagnosis.json | 15 top-level fields: `schema_version`, `incident_id`, `run_id`, `status`, `summary`, `initial_signal`, `detection` (including `duplicate_alert_ids`), `dependencies`, `timeline`, `investigation_steps`, `sources_consulted`, `hypotheses`, `diagnosis`, `limitations`, and the cited `evidence_catalog` subset. |
| approval_package.json | [Canonical approval package](../schemas/approval_package.schema.json) with the investigation, diagnosis, remediation, evidence catalog, usage, security and human gate. |
| approval_package.html | Point-in-time report for a human engineer. |
| reasoning_trace.json | Recorded stage and tool events, evidence, hypothesis updates and loops. |
| usage_report.json | Wall time, request counts, read-only tool calls, tokens and configuration metadata. |
| security_audit.json | Redaction and guardrail audit events. |

Resolve evidence IDs against the same run's catalog. Saved proposals remain unapplied. A missing-evidence case can produce an escalation with a null patch. Human review decisions are recorded separately from run snapshots.

> **Snapshot note:** All saved **offline** runs under `generated_outputs/` (`INC-001/run-d2f0f5c2/`, `INC-010/run-146e3ae8/`, `INC-013/run-1c157ac8/`, and the Round 2 offline captures) were regenerated on the current codebase and emit the full 15-field `diagnosis.json` export, `detection.duplicate_alert_ids`, structured `remediation` fields (`impact_assessment`, `justification`, `alternative_rejected`, `expected_downtime`, per-risk `likelihood`/`mitigation`), `human_gate.allowed_actions` (blocking `approve` on escalations and false alarms), and `human_gate.chain_valid`. The checked-in live Adaption captures (`DEMO-101/run-896ee77b/`, `DEMO-102/run-ab6415a7/`, and `R2-201/run-86a84994/`) remain preserved historical API snapshots pending local live replay with an Adaption key.

| Input | Mode and saved run |
| --- | --- |
| [INC-001](../sample_inputs/INC-001.json) | [Offline run-d2f0f5c2](INC-001/run-d2f0f5c2/) regenerated offline package |
| [INC-010](../sample_inputs/INC-010.json) | [Offline run-146e3ae8](INC-010/run-146e3ae8/) false alarm |
| [INC-013](../sample_inputs/INC-013.json) | [Offline run-1c157ac8](INC-013/run-1c157ac8/) missing evidence escalation (`approve` blocked) |
| [DEMO-101](../sample_inputs/DEMO-101.json) | [Adaption run-896ee77b](DEMO-101/run-896ee77b/) historical live capture (proposed patch) |
| [DEMO-102](../sample_inputs/DEMO-102.json) | [Adaption run-ab6415a7](DEMO-102/run-ab6415a7/) historical live capture (symptom, no patch) |
