# Sample Input Schema

Supply one UTF-8 JSON object per incident. The [canonical schema](../schemas/incident_bundle.schema.json) defines the complete fields and types.

| Field | Format and purpose |
| --- | --- |
| bundle_id | Required identifier using letters, numbers, underscores or hyphens, up to 100 characters. |
| metadata | Required object with symptom-only title and ISO 8601 triggered_at timestamp. It can record environment, platform and observation window. |
| alerts | Alert IDs, time, component and message. Optional metric values, thresholds and recovery times help assess the signal. |
| logs, metrics, pipeline_runs | Timestamped observations, metric samples and run states. Include baselines, thresholds and expected output when available. |
| changes, configs, lineage_edges | Captured changes, configurations and upstream-to-downstream dependency edges. Use consistent component names. |
| git_commits, repo_files, source_data_samples, past_incidents, tickets, slas | Optional supporting evidence. Omit missing optional telemetry or use empty lists where allowed. Keep credentials and evaluation labels outside bundles. |

| Bundle | Demonstrates |
| --- | --- |
| [INC-001](INC-001.json) | Stale dashboard and worker configuration regression |
| [INC-010](INC-010.json) | Recovered alert classified as a false alarm |
| [INC-013](INC-013.json) | Missing telemetry and low confidence |
| [DEMO-101](DEMO-101.json) | Settlement worker regression used in live Adaption |
| [DEMO-102](DEMO-102.json) | Missing-evidence case used in live Adaption |
