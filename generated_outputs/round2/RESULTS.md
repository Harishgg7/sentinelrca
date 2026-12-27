# Round 2 rehearsal results

Four new synthetic cases exercised the behaviors in the [holdout inputs](../../sample_inputs/round2/). The cases were authored for this rehearsal and are now regression fixtures. Scores describe these examples.

| Case | Saved offline run | Observed outcome |
| --- | --- | --- |
| R2-201 | [run-fbaf1499](R2-201/run-fbaf1499/) | Deduplicated the alert and cited the pre-failure memory change. Proposed restoring 2048Mi with Impact/Risks/Validation/Rollback and excluded the later debug change from the root cause. |
| R2-202 | [run-37276a6c](R2-202/run-37276a6c/) | Missing logs and change history, 39% confidence, symptom only, escalation (`approve` blocked; only `reject` or `request_more_investigation`), no patch. |
| R2-203 | [run-1bbd5fdd](R2-203/run-1bbd5fdd/) | False alarm after recovery, 87% confidence, no patch. |
| R2-204 | [run-917fdd5f](R2-204/run-917fdd5f/) | The hypothesis records retain supporting and contradicting evidence. The diagnosis shows the symptom at 54% confidence and escalates (`approve` blocked) without a patch. |

## Live Adaption

- [run-2813f67e](R2-201/run-2813f67e/) used Adaption for three sequential tool selections. Diagnosis and recommendation hit the completion limit and fell back to the local engine.
- [run-c1226037](R2-201/run-c1226037/) retried the same bundle on the final build. Planning, diagnosis, and recommendation all hit the completion limit. The local engine completed the package.

Both earlier live packages retained the duplicate-alert decision, the correct origin, and the validated 2048Mi restore diff through local fallback.

- [run-86a84994](R2-201/run-86a84994/) used schema-constrained replies and a larger completion budget for diagnosis and remediation. Adaption returned three findings, all accepted with numbered evidence citations and verified in the published chain. The root cause cites the earlier memory reduction and captured config (EV-007 and EV-008). The validated proposal restores 2048Mi and remains unapplied. One planner request hit its separate smaller limit, so later tool selection continued locally. Diagnosis and remediation completed with model output.

Adaption counts reasoning tokens toward the completion cap. A live probe of the old cap measured 2,048 reasoning tokens and no visible answer. The [usage declaration](../../docs/USAGE_DECLARATION.md) records calls, time, and token counts.
