# Round 2 rehearsal results

Four new synthetic cases exercised the behaviors in the [holdout inputs](../../sample_inputs/round2/). The cases were authored for this rehearsal and are now regression fixtures. Scores describe these examples.

| Case | Saved offline run | Observed outcome |
| --- | --- | --- |
| R2-201 | [run-f5b43053](R2-201/run-f5b43053/) | Deduplicated the alert and cited the pre-failure memory change. Proposed restoring 2048Mi and excluded the later debug change from the root cause. |
| R2-202 | [run-4d292cc5](R2-202/run-4d292cc5/) | Missing logs and change history, 21% confidence, symptom only, no patch. |
| R2-203 | [run-4afd48ba](R2-203/run-4afd48ba/) | False alarm after recovery, 87% confidence, no patch. |
| R2-204 | [run-a539c42f](R2-204/run-a539c42f/) | The hypothesis records retain supporting and contradicting evidence. The diagnosis shows the symptom at 54% confidence and no patch. |

## Live Adaption

- [run-2813f67e](R2-201/run-2813f67e/) used Adaption for three sequential tool selections. Diagnosis and recommendation hit the completion limit and fell back to the local engine.
- [run-c1226037](R2-201/run-c1226037/) retried the same bundle on the final build. Planning, diagnosis, and recommendation all hit the completion limit. The local engine completed the package.

Both live packages retained the duplicate-alert decision, the correct origin, and the validated 2048Mi restore diff. All proposals remained unapplied. No live model diagnosis was accepted in these two rehearsals. The [usage declaration](../../docs/USAGE_DECLARATION.md) records exact calls, time, and token counts.
