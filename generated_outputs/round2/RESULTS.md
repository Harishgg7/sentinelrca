# Round 2 rehearsal results

Four new synthetic cases exercised the behaviors in the [holdout inputs](../../sample_inputs/round2/). The cases were authored for this rehearsal and are now regression fixtures. Scores describe these examples.

| Case | Saved offline run | Observed outcome |
| --- | --- | --- |
| R2-201 | [run-a2522821](R2-201/run-a2522821/) | Deduplicated the alert and cited the pre-failure memory change. Proposed restoring 2048Mi with Impact/Risks/Validation/Rollback and excluded the later debug change from the root cause. |
| R2-202 | [run-89bb1ade](R2-202/run-89bb1ade/) | Missing logs and change history, 39% confidence (`inconclusive`), symptom only, escalation (`approve` blocked; only `reject` or `request_more_investigation`), no patch. |
| R2-203 | [run-5c40a092](R2-203/run-5c40a092/) | False alarm after recovery, 87% confidence, no patch (`approve` blocked). |
| R2-204 | [run-d44c989b](R2-204/run-d44c989b/) | The hypothesis records retain supporting and contradicting evidence. The diagnosis shows the symptom at 54% confidence (`inconclusive`) and escalates (`approve` blocked) without a patch. |

## Live Adaption

- [run-b34ad0dc](R2-201/run-b34ad0dc/) ran R2-201 live through Adaption (`glm-5.3-flash`, `116.063 s` wall, `4.1406 s` CPU, `55.72 MiB` peak RSS, 5 model calls, `17,987` tokens) on the current build. All five model calls (`adaptive_tool_plan`, `diagnose_rca`, and `recommend_remediation`) completed and passed validation with zero fallbacks: 4/4 causal links verified (`90%` confidence) citing the earlier memory reduction and captured config (`EV-007`, `EV-008`), and proposed restoring `memory_limit` to `2048Mi` with `applied: false`.

The [usage declaration](../../docs/USAGE_DECLARATION.md) records calls, time, and token counts across all regenerated offline and live Adaption runs.
