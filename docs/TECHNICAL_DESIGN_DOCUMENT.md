# SentinelRCA Technical Design

Team Tafuna Yatsura · SHAASTRA 2027 · Harish GG and Harshini Arun

## Architecture and workflow

The CLI and FastAPI dashboard use a common investigation engine. A bundle adapter loads the JSON incident and captured telemetry. The engine gathers evidence and emits structured JSON, a standalone HTML report, and a trace.

1. **Observe.** Read the alert and initial telemetry, including run history, logs, lineage and changes.
2. **Detect.** Group related alerts, deduplicate repeated alerts, suppress recovered noise, distinguish incidents from false alarms, and assign failure domain and severity. Identify the first affected component and downstream impact.
3. **Investigate.** Open playbook hypotheses. Select one read-only check at a time, update the available evidence and gaps after each result, and reconstruct the timeline and dependency graph.
4. **Diagnose.** Separate symptom and cause, verify the cited causal chain, and report confidence and missing evidence. Thin evidence can trigger bounded re-investigation. Outcome 01 stops here.
5. **Recommend and package.** Outcome 02 adds a proposed change (`PROPOSED — NOT APPLIED`) with structured **Impact**, **Risks** (likelihood + mitigation), **Validation approach**, and **Rollback considerations**, plus a read-only unified diff validated in memory (JSON/Avro, YAML, Python AST) across captured snapshots and read-only local Git repos. A human can approve (`APPROVED_NOT_APPLIED`), reject (`REJECTED`), or send the run back (`MORE_INVESTIGATION_REQUESTED`). Every decision is recorded in a SHA-256 hash-chained decision store tied to the run ID.

**Read-only boundary.** All source access passes through a registry of read-only tools. Local Git commands are checked before execution. The application writes local artifacts and review records. The agent cannot apply the proposal, restart jobs, or change production state.

## Example evidence trail

INC-001 starts with a 135-minute dashboard freshness lag against a 60-minute SLA. The recorded run shows the 4096Mi-to-1024Mi worker memory change (EV-008 and EV-009), an out-of-memory failure (EV-006 and EV-003), a skipped downstream run, and a stale dashboard. The proposal restores 4096Mi and calls for staging validation. The sample includes the package and trace for that exact run.

<!-- pagebreak -->

## Investigation engine and YAML playbooks

The registry provides twelve read-only tools for alerts, logs, metrics, runs, changes, lineage, configs, source samples, past incidents and Git or repository reads. The evidence ledger redacts records and assigns run-specific evidence IDs. Correlation uses component names, dependency relationships, timestamps and observed change records.

Nine declarative YAML failure classes and a fallback define tool candidates, hypotheses, structured checks, required telemetry, confidence caps and remediation patterns. For example, the pipeline playbook checks when an upstream run completed and how many rows it produced, and compares measured memory to a configured threshold. Missing observations leave hypotheses inconclusive.

### Execution modes

- **Offline (offline-structural-v1).** Local deterministic rules prioritize missing evidence and unresolved hypotheses, then build a diagnosis and proposal. This mode uses zero external requests, credentials, or model tokens.
- **Adaption (glm-5.3-flash).** The hosted Chat Completions API can choose up to three sequential read-only checks from the registered candidates, using the previous result. It can draft findings with numbered citations and suggest remediation. Provider failures or rejected model outputs fall back to local analysis.

Both modes emit tool calls, evidence IDs, hypothesis updates and loops in the trace. Usage reports record request counts, tokens and elapsed time.

## Add a failure class

1. Add a YAML file to the playbooks directory with a unique ID and class number.
2. Define the matching signals, tool candidates, hypotheses, supported checks, critical evidence and remediation pattern.
3. Run **uv run sentinelrca validate-playbooks** and replay a bundle for the new class, including one with incomplete evidence.

The loader discovers the file automatically. Existing tools and checks can be reused without changing the orchestration engine. New telemetry formats or predicates require an adapter or check implementation. See [Adding a Failure Class](ADDING_A_FAILURE_CLASS.md).

<!-- pagebreak -->

## Guardrails and failure handling

| Control | Enforcement |
| --- | --- |
| Read-only tools | Dispatch and local Git checks block mutations. Blocked calls are traced and audited. |
| Secret and PII redaction | Pattern and entropy checks mask recognized values before model requests and export. |
| Prompt injection | Pattern-based flagging and untrusted-data fencing. Flagged evidence is excluded from hypothesis checks and diagnosis citations. |
| Evidence checks | Citations resolve to retrieved evidence. Model findings use nonempty numbered lines. Root and symptom links are checked for component relevance (including touched Git paths), and later changes cannot explain earlier faults. |
| Patch validation | Proposed diffs are applied in memory only and syntax-checked (JSON/Avro, YAML, Python AST) against captured snapshots or read-only local Git paths. |
| Human review | A reviewer can approve (`APPROVED_NOT_APPLIED`), reject (`REJECTED`) or send back (`MORE_INVESTIGATION_REQUESTED`). Decisions are SHA-256 hash-chained and verified; proposals stay unapplied after approval, while escalations (`fix_type == "escalate"`), false alarms and Outcome 01 runs block `approve` and allow only `reject` or `request_more_investigation`. |
| Budgets | Defaults are 40 tool calls, 20 model requests, 120,000 tokens and 900 seconds. Automatic re-investigation is bounded. |

## Confidence and limitations

The heuristic combines coverage (25%), diversity (20%), hypothesis separation (30%) and citation pass rate (25%). Missing critical sources, telemetry gaps, verification warnings and conflicting hypotheses reduce the score. Playbooks cap confidence, and uncertain diagnoses (thin or contradictory evidence) are capped at 0.54. False alarms use a separate score based on healthy signals.

- The shipped adapters read captured JSON telemetry and optional local Git. Live production connectors are outside this build.
- Synthetic evaluation measures the included scenarios. Confidence is uncalibrated on production incidents. Incomplete or contradictory telemetry leaves the root cause unconfirmed. The published causal chain then shows cited symptoms, while the investigation preserves competing hypotheses and contradicting records. The agent withholds the patch.
- Pattern-based redaction and injection scanning will always miss some phrasings and will never catch every wording; `<untrusted_data>` fencing, read-only tool enforcement, citation checks, and the mandatory human gate ensure neither flagged nor unflagged logs can trigger any action. Reviewers judge whether the cited evidence supports the proposal.
- Adaption runs depend on provider availability and may vary. Backend hardware is unreported.

The repository preserves the original submission runs and adds four newly authored synthetic holdouts. They exercise a duplicate alert and a late change, missing telemetry, an auto-recovered alert, and contradictory observations. The usage declaration records the offline and Adaption rehearsals.
