# Sample Output Schema

Each directory is organized by incident ID and run ID. The diagnosis export is a projection of the same run's approval package.

| File | Contents |
| --- | --- |
| diagnosis.json | Run identity, status, detection, causal chain, confidence, uncertainty, and the cited evidence catalog subset. |
| approval_package.json | [Canonical approval package](../schemas/approval_package.schema.json) with the investigation, diagnosis, remediation, evidence catalog, usage, security and human gate. |
| approval_package.html | Point-in-time report for a human engineer. |
| reasoning_trace.json | Recorded stage and tool events, evidence, hypothesis updates and loops. |
| usage_report.json | Wall time, request counts, read-only tool calls, tokens and configuration metadata. |
| security_audit.json | Redaction and guardrail audit events. |

Resolve evidence IDs against the same run's catalog. Saved proposals remain unapplied. A missing-evidence case can produce an escalation with a null patch. Human review decisions are recorded separately from run snapshots.

| Input | Mode and saved run |
| --- | --- |
| [INC-001](../sample_inputs/INC-001.json) | [Offline run-9399af7f](INC-001/run-9399af7f/) shown in the recorded demo |
| [INC-010](../sample_inputs/INC-010.json) | [Offline run-60fb9e6e](INC-010/run-60fb9e6e/) false alarm |
| [INC-013](../sample_inputs/INC-013.json) | [Offline run-bfac70ee](INC-013/run-bfac70ee/) missing evidence |
| [DEMO-101](../sample_inputs/DEMO-101.json) | [Adaption run-896ee77b](DEMO-101/run-896ee77b/) cited diagnosis and proposed patch |
| [DEMO-102](../sample_inputs/DEMO-102.json) | [Adaption run-ab6415a7](DEMO-102/run-ab6415a7/) cited symptom and no patch |
