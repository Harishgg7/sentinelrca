# SentinelRCA build review

Reviewed 21 December 2026 against the supplied SHAASTRA 2027 Self Healing Platform problem statement.

This is an assessment and implementation backlog. Application source has not been changed by this review. Requirements in the PDF were treated as acceptance criteria, not as instructions authorizing unrelated actions.

## Assessment

The project has the right foundation for Outcome 02: a reusable playbook framework, nine failure classes plus fallback, read-only tools, hypotheses, investigation loops, causal chains, proposed remediation, approval controls, JSON/HTML packages, traces, and usage records. Keep that architecture.

The biggest risks are correctness and trust at the boundaries. The present tests establish success on the project's own synthetic suites; they do not establish general RCA accuracy, semantic evidence support, live connector reliability, or successful use of an external model.

The UI is already restrained. Its main weakness is information hierarchy: a large summary followed by approval controls consumes nearly the entire first viewport, while the actual investigation is below the fold. Many labels and timeline summaries expose internal serialization instead of communicating an incident clearly.

## Verification performed

- Read all five PDF pages; rendered the document and visually inspected its deliverables page.
- Read implementation, playbooks/framework interfaces, guardrails, API, evaluation logic, and frontend components.
- Ran the existing Python suite: **18 passed**, with one Starlette/httpx deprecation warning.
- Built the frontend successfully with TypeScript and Vite.
- Visually inspected the running dashboard, proposed-change content, dependency graph, and timeline.
- Reproduced false-alarm misclassification locally: removing alerts from the failed INC-001 bundle makes `_is_false_alarm` return true despite its other failure evidence.
- Used a mocked model adapter with a synthetic email canary in the incident title. The canary reached both `adaptive_tool_plan` and `diagnose_rca` payloads without redaction. No external model request was made.
- Did not run a clean-machine setup, Docker build, real cloud connector, or live external-model integration. Existing browser service was used for visual inspection.

## Must fix before a serious demo

| Priority | Finding and owning code | Required change / acceptance condition |
|---|---|---|
| P0 | Metadata bypasses the evidence redaction boundary. `stages/investigate.py` and `stages/diagnose.py` send the raw title and other fields beside fenced evidence. `provider_adapter.py` has no final payload sanitizer. | Apply redaction and untrusted-data handling to the entire outbound payload, including metadata, feedback and derived summaries. Centralize this at the model boundary. Test synthetic canaries across all fields and all prompt types. Preserve trusted tool definitions separately. |
| P0 | Final redaction covers the package, but `stages/package.py` builds/persists the trace from raw events. SSE callbacks also receive events before a final sweep. Uploads and reviewer decisions are persisted independently. | Sanitize events before streaming and persistence, and reviewer notes before persistence. Define a deliberate protected-local-input policy for raw bundles; do not claim every artifact is masked while upload storage retains raw input. Verify JSON, HTML, traces, decisions, errors and streamed events. |
| P0 | Decisions are selected by incident, not current run. Both `_attach_decisions` in `api/routes.py` and package generation use the incident's last decision. Decision requests contain no expected run ID. | Bind each decision to the exact reviewed run/package, reject stale submissions, and show older decisions explicitly as historical. A new investigation must require a new review. Use an atomic store for concurrent decisions. |
| P0 | `App.tsx` changes the selected ID without immediately invalidating the prior package; asynchronous responses have no selection guard. Actions then use `selectedId`. | Clear or gate the previous view, distinguish loading/error/not-investigated, cancel or ignore stale responses, and bind review actions to the displayed package ID/run ID. Rapid switching must never show or act on another incident's package. Close old evidence drawers on selection changes. |
| P1 | `EvidenceVerifier` establishes ID existence and limited quote overlap; unquoted claims can receive `verified=true` without substantive support. Summary claims are outside that verifier. | Separate citation validity from claim support. Require supporting spans and relevant component/time context; check factual statements in summaries and proposed fixes too. Change UI wording to accurately name what was checked. Test real citations attached to unrelated claims, contradictory evidence and unsupported causal assertions. |
| P1 | `_is_false_alarm` returns true immediately if alerts are absent; recovery checks ignore lower metric thresholds and treat some missing collections as healthy. | Evaluate all available fault signals. Missing telemetry is unknown, not proof of recovery. Require affirmative recovery evidence; test missing alerts, empty metrics, lower-bound breaches, failed runs and incomplete telemetry. |
| P1 | Hypothesis scoring in `stages/investigate.py` relies heavily on source availability and generic fault markers. It does not build meaningful refuting evidence, and `targeted_missing` does little to specialize offline follow-up. Telemetry gaps accumulate across passes. | Score explicit supporting and refuting observations, apply temporal checks and inspect actual confirm/refute signals. Recompute outstanding gaps after each pass. Each loop should explain its next query, what was learned and why it stops. Stop repetitive loops when the immutable bundle cannot provide anything new. |
| P1 | Model failures silently fall back to structural analysis in `provider_adapter.py`; call counts update after successful responses and cost defaults to zero. Budget checks do not gate every diagnosis/recommendation call. | Display actual execution mode and fallback reason. Count attempts separately from successful calls; report unknown costs as unknown. Check remaining budget before every model call, cap response tokens and timeouts, and stop gracefully with a partial package. |
| P1 | The benchmark's grounding score checks only whether cited IDs exist; empty citation lists can pass. Missing class/false-alarm labels default to success. | Exclude unlabeled examples from those denominators. Require nonempty support for relevant claims and score support, contradictions, origin, fix correctness and uncertainty separately. Add held-out scenarios independently of the generators and report their provenance. |

These fixes protect explicit PDF requirements: evidence grounding, sensitive-data handling, honest uncertainty, a mandatory gate, and accurate usage declarations.

## Must add or make demonstrable

1. **A credible agentic run.** Keep offline mode for reproducibility, but label it as deterministic analysis. Demonstrate a tested model-driven investigation in an approved environment, including adaptive tool choices and honest fallback. Multi-provider adapter code alone is not evidence that those integrations work.
2. **A signal-to-investigation demo.** Bundle ingestion is useful and the brief explicitly asks for arbitrary-bundle execution. Add one small read-only telemetry adapter or a clearly labelled local demo service whose logs, metrics and config are collected after an alert. This strengthens the live-platform story; do not imply all nine domains have live connectors.
3. **Readable impact.** Surface existing SLA breach, first affected component, alerted symptom and downstream impact in the first viewport. Explain severity with actual measured values. Do not invent affected-user or financial-impact numbers.
4. **Review-state semantics.** Distinguish awaiting review, approved proposal, rejected proposal and investigation requested from operational recovery. Approval never means applied or resolved. For diagnosis-only and false-alarm packages, make the review action fit the package rather than suggesting a nonexistent patch can be applied.
5. **One exportable review snapshot.** Keep JSON, HTML and the on-screen package consistent for a named run and decision snapshot. The current HTML is generated before later decisions, whereas the API attaches fresh decision history. Include the run identifier in exports.
6. **A submission-ready design document.** Existing Markdown is useful, but the PDF requires a document up to four pages. Render it, verify the actual page count, and include limitations. Synchronize README's 13-bundle wording with the current 14 standard scenarios and additional hard suite.

## UI direction: a deliberate incident workbench

Keep the restrained typography, neutral surfaces, narrow borders and semantic severity colors. Build visual character through useful incident information and consistent proportions. Avoid adding decorative charts, glowing effects, a large hero or a chat panel that obscures the review task.

### Desktop layout

```text
SentinelRCA / Incidents                 Offline analysis   Import   Export
----------------------------------------------------------------------
Incident queue      | INC-001  SEV1  Awaiting review          Run again
Search + filters    | Orders dashboard stale
                    | SLA +75 min | Origin: orders DAG | 2 downstream
Status + severity   | Root cause: worker memory reduced 4096 -> 1024 Mi
Two-line title      | Suggested change: restore worker memory
Time + component    | Confidence: high [Why?]  Evidence: logs/config/run
                    |-------------------------------------------------
                    | Findings | Proposed change | Impact | Activity
                    | Active investigation / patch / lineage content
                    | Supporting evidence opens in a side drawer
                    |-------------------------------------------------
                    | Review this run: Approve proposal / Reject /
                    | Request evidence          No change will be applied
```

- Use a fixed-height desktop shell with an independently scrolling incident queue and investigation pane. In the current view, scrolling the page can leave a large empty sidebar beneath the queue.
- Make the queue approximately 300-320 px wide, with two-line titles, explicit severity text, review state and timestamp. The current percentage is less useful than status for triage. Provide severity, awaiting-review and uncertain filters.
- Compress the summary into a short incident brief and factual impact strip. At 1280 x 720, the title, cause, impact, tabs and beginning of findings should be visible together.
- Put `Run investigation` / `Run again` in the incident header. Keep batch execution and write-trap demonstrations in secondary actions. Rename `Full (02)` and `RCA (01)` to `Diagnosis + recommendation` and `Diagnosis only`; stage numbers can remain in demo documentation.
- Place review controls near the recommendation or in a compact review footer that reserves its own layout space. Show the exact run, visible reviewer field and rationale. Requesting more evidence should invite a specific question rather than silently repeating an analysis.
- Use 14-15 px body text and 12-13 px metadata. Reserve monospace for IDs, code and technical values; much of the current interface uses 10-12 px text.
- Keep the existing font direction, but bundle fonts locally for offline demos. Use warm light surfaces or charcoal dark surfaces with clear elevation; the current near-black surfaces merge together. Persist the selected theme.

### Views to improve

| View | Specific improvement |
|---|---|
| Findings | Lead with the causal explanation and linked evidence. Add competing hypotheses with supporting/refuting facts. Make confidence breakdown available beside the score and describe it as a heuristic score until empirically calibrated. |
| Proposed change | Show repository/file, proposed diff, risks, validation and rollback as one review flow. Keep the non-applied label. Validate patch syntax and old-file context without applying it; where context is unavailable, label the proposal as descriptive/unvalidated. |
| Impact | Use a layered graph that supports branching and preserves readable node sizes. The current graph puts all nodes on one row and shrinks the SVG as the graph grows. Add keyboard-accessible node inspection and a textual dependency fallback. |
| Timeline | Replace serialized source strings with concise events such as `01:20 UTC - Worker memory reduced to 1 GiB`. Put raw evidence behind the link. Show timezone, baseline/incident windows, and change-before-failure ordering. |
| Metrics | Add small incident-window charts only where real metric points exist. Plot baseline, observed values, threshold and relevant change markers; show missing telemetry explicitly. Current evidence text describes metrics, but there is no metric chart. |
| Evidence drawer | Highlight the supporting span, expose source and timestamp clearly, support copy/link, trap focus and restore focus on close. Add modal semantics. Preserve scroll and context. |
| Activity | Show actual stage progress, tool outcomes, loops and fallback state. Separate concise investigation activity from raw trace details. Avoid presenting a synthetic animation as live work. |
| Failure states | Separate API failure from an uninvestigated incident. Add empty search results, retry, upload validation and analysis errors. Announce progress/status accessibly and prevent duplicate submissions. |

### Responsive and interaction acceptance

- Desktop: no accidental page-wide horizontal scrolling; queue and content scroll independently.
- Small screens: queue becomes a selectable incident list; tabs and review actions remain readable without overlaps.
- Keyboard: clear focus, accessible tab selection, labelled search, focus-managed evidence dialog, no shortcut interference with editable fields.
- During analysis: prevent selection/action confusion; close and clean up streams on navigation. The current SSE failure fallback can start another run without knowing whether the first completed. Prefer a job ID with status/reconnect semantics and an idempotent start operation.

## Useful additions after the fixes

- Historical run selector with source-content comparisons. Current run delta compares local evidence IDs, which restart each run, so it cannot reliably identify new or changed evidence. Compare stable source identity and content fingerprints.
- Evidence coverage matrix showing available, missing and contradictory sources.
- Reviewer questions that become targeted, recorded investigation tasks.
- Proposed-patch checks in an isolated disposable workspace, always read-only against the investigated repository.
- Demo presets for a clear RCA, an ambiguous case, a false alarm, an injection-bearing bundle and a request-for-more-evidence loop.

Do not prioritize automatic execution, notifications, a large connector marketplace, a generic AI chat feature, or multiple themes before correctness and the core review experience.

## Before exposing the service beyond a local demo

Add authenticated reviewer identity, authorization, upload size/schema limits, safe path containment and allowlisted repository roots, bounded job concurrency, atomic run/decision persistence and explicit CORS policy. Uploaded bundle identifiers currently feed run-directory construction, and uploaded bundles can name local repositories; treat uploaded content as data, not authority to access arbitrary host paths. These are engineering review findings, not claims of a verified exploit.

## Suggested implementation order

1. Close the redaction, run-binding, stale-view and false-alarm gaps; add focused regression coverage.
2. Strengthen evidence support, hypotheses, budget enforcement and evaluation denominators.
3. Rework the incident shell, compact summary, queue and review placement.
4. Improve timelines, branching lineage, evidence navigation and real metric visualization.
5. Demonstrate one model-backed investigation and one fresh signal collection path; verify exports and submission documents.

The strongest demo is: a downstream symptom arrives, the agent traces an upstream cause using multiple sources, proposes a minimal change with risks, answers a reviewer follow-up, and stops with the exact reviewed proposal recorded as not applied.
