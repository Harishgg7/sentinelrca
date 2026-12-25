# Round 2 synthetic holdout inputs

These bundles were authored for the next-round rehearsal. They were held out from the preceding development suite and now serve as regression cases. See the [input schema](../INPUT_SCHEMA.md).

| Case | Expected behavior |
| --- | --- |
| [R2-201](R2-201.json) | Deduplicate the retransmitted alert, identify the manifest worker as the origin, cite the earlier memory reduction, exclude the later debug change from the diagnosis, and propose restoring 2048Mi. |
| [R2-202](R2-202.json) | Report a stale readings dashboard and missing telemetry. Leave the cause unconfirmed and withhold a patch. |
| [R2-203](R2-203.json) | Close the recovered cache latency alert as a false alarm. The run succeeded and there was no SLA breach. |
| [R2-204](R2-204.json) | Surface the conflict between worker memory saturation and a healthy batch record. Leave the cause unconfirmed and withhold a patch. |

Replay an individual case in offline mode using the repository [README](../../README.md#reproduce-the-submitted-offline-sample). Replace the sample path with the chosen JSON file.
