# Round 2 rehearsal results

Four new synthetic cases exercised the behaviors in the [holdout inputs](../../sample_inputs/round2/). The cases were authored for this rehearsal and are now regression fixtures. Scores describe these examples.

| Case | Saved offline run | Observed outcome |
| --- | --- | --- |
| R2-201 | [run-fbaf1499](R2-201/run-fbaf1499/) | Deduplicated the alert and cited the pre-failure memory change. Proposed restoring 2048Mi with Impact/Risks/Validation/Rollback and excluded the later debug change from the root cause. |
| R2-202 | [run-37276a6c](R2-202/run-37276a6c/) | Missing logs and change history, 39% confidence, symptom only, escalation (`approve` blocked; only `reject` or `request_more_investigation`), no patch. |
| R2-203 | [run-1bbd5fdd](R2-203/run-1bbd5fdd/) | False alarm after recovery, 87% confidence, no patch (`approve` blocked). |
| R2-204 | [run-917fdd5f](R2-204/run-917fdd5f/) | The hypothesis records retain supporting and contradicting evidence. The diagnosis shows the symptom at 54% confidence and escalates (`approve` blocked) without a patch. |

## Live Adaption

- [run-c2549bd4](R2-201/run-c2549bd4/) ran R2-201 live through Adaption (`glm-5.3-flash`, `115.485 s`, 5 model calls, `19,189` tokens) on the current build. All five model calls (`adaptive_tool_plan`, `diagnose_rca`, and `recommend_remediation`) completed and passed validation with zero fallbacks: 3/3 causal links verified (`90%` confidence) citing the earlier memory reduction and captured config (`EV-007`, `EV-008`), and proposed restoring `memory_limit` to `2048Mi` with `applied: false`.

The [usage declaration](../../docs/USAGE_DECLARATION.md) records calls, time, and token counts across all regenerated offline and live Adaption runs.
