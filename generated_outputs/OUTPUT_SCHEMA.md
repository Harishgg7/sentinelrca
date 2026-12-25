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

> **Snapshot note:** The checked-in saved runs under `generated_outputs/` (especially the live Adaption runs `DEMO-101` and `DEMO-102`) are point-in-time captures from the recorded runs and predate the expanded 15-field `diagnosis.json` export, `detection.duplicate_alert_ids`, structured `remediation` fields (`justification`, `alternative_rejected`, `expected_downtime`, and per-risk `likelihood`/`mitigation`), and decision statuses (`APPROVED_NOT_APPLIED`, `REJECTED`, `MORE_INVESTIGATION_REQUESTED`). Re-running the CLI or API emits the full current schema.

| Input | Mode and saved run |
| --- | --- |
| [INC-001](../sample_inputs/INC-001.json) | [Offline run-9399af7f](INC-001/run-9399af7f/) shown in the recorded demo |
| [INC-010](../sample_inputs/INC-010.json) | [Offline run-60fb9e6e](INC-010/run-60fb9e6e/) false alarm |
| [INC-013](../sample_inputs/INC-013.json) | [Offline run-bfac70ee](INC-013/run-bfac70ee/) missing evidence |
| [DEMO-101](../sample_inputs/DEMO-101.json) | [Adaption run-896ee77b](DEMO-101/run-896ee77b/) cited diagnosis and proposed patch |
| [DEMO-102](../sample_inputs/DEMO-102.json) | [Adaption run-ab6415a7](DEMO-102/run-ab6415a7/) cited symptom and no patch |
