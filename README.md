# SentinelRCA — Self-Healing Platform (SHAASTRA 2027 Hackathon)

[![SentinelRCA CI](https://github.com/Harishgg7/sentinelrca/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Harishgg7/sentinelrca/actions/workflows/ci.yml?query=branch%3Amain)

**Team Tafuna Yatsura:** Harish GG and Harshini Arun

**SentinelRCA** is an autonomous, **strictly read-only** AI Incident Intelligence & Approval Package framework. Given an abnormal signal (incident bundle) from a data platform, it works through five connected responsibilities—**Observe & Detect → Investigate → Diagnose (RCA) → Recommend Remediation → Prepare Approval Package**—with recorded feedback loops, declarative failure-class playbooks, hard security guardrails, and a mandatory human-in-the-loop approval gate.

> **Advisor, never an operator:** SentinelRCA reads, reasons, verifies, and recommends. It never writes, restarts, redeploys, alters permissions, or marks a remediation as applied.

**[Watch the 1:20 demo](https://drive.google.com/file/d/1xDcM6-BwiFVBf7I_rNNITGkp658k-Q8_/view)** · [View the presentation](https://drive.google.com/file/d/1GoC_GHkag3dI-_gI-4aDHGQp0u99o41a/view?usp=sharing)

## Submission Artifacts

The [Round 2 holdout inputs](sample_inputs/round2/) and [saved rehearsal results](generated_outputs/round2/RESULTS.md) cover deduplication, missing evidence, recovery, and contradictory telemetry.

| Artifact | Contents |
| --- | --- |
| [Level 2 presentation](docs/SENTINELRCA_LEVEL2_PRESENTATION.pdf) | Approval receipt, verification results, and measured offline and live runtimes |
| [Technical design document](docs/TECHNICAL_DESIGN_DOCUMENT.pdf) | Workflow, tooling, playbooks, guardrails and limitations |
| [Usage declaration](docs/USAGE_DECLARATION.md) · [One-page PDF](docs/USAGE_DECLARATION.pdf) | Models, services, per-run telemetry, compute and attribution |
| [Sample inputs](sample_inputs/) · [Input schema](sample_inputs/INPUT_SCHEMA.md) | Five tested incident bundles |
| [Generated outputs](generated_outputs/) · [Output schema](generated_outputs/OUTPUT_SCHEMA.md) | Saved diagnoses, approval packages, reasoning traces and run metadata |

## Key Capabilities

- **5-Stage Stateful Agent with Recorded Loops**: Explicit typed state machine (`src/sentinelrca/orchestrator/`) supporting automatic `Diagnose → Investigate` loops when evidence is thin and human-triggered `Human Gate → Investigate` loops.
- **Evidence-Driven Investigation**: The agent selects and runs one read-only tool at a time. Offline selection prioritizes missing telemetry and untested hypotheses. Online mode has up to three sequential planning requests and provides the latest result before requesting another choice.
- **Level 1 & Level 2 Support**: Pass `--stop-after diagnose` for **Level 1** (`Observe → Detect → Diagnose`), or run the full pipeline for **Level 2** (adds non-applied remediation proposal + approval gate).
- **Extensible Playbook Framework (9 Classes + Fallback)**: Declarative YAML playbooks in `playbooks/` for all 9 hackathon failure classes plus `_generic_fallback.yaml`. Add a new failure class with zero Python edits—see [`docs/ADDING_A_FAILURE_CLASS.md`](docs/ADDING_A_FAILURE_CLASS.md).
- **Hard Security & Integrity Guardrails**:
  - Read-only tool enforcement with write-attempt trap logging
  - Secret & PII masking (regex + Shannon entropy) before LLM egress **and** before artifact persistence
  - Prompt-injection detection & `<untrusted_data>` XML fencing
  - Independent `EvidenceVerifier` checks retrieved `EV-XXX` references and component relevance. Model findings cite nonempty numbered lines from the records shown to the model.
  - Honest uncertainty calibration (`low` confidence + explicit missing evidence when telemetry is weak or evidence is contradictory)
- **Multi-Provider LLM + Zero-Key Offline Mode**: Supports `gemini`, `openai`, `anthropic`, `ollama`, `adaption`, and a general-purpose `offline` structural analyzer.
- **Single Source of Truth Outputs**: Every run emits `diagnosis.json`, `approval_package.json`, standalone `approval_package.html`, `reasoning_trace.json`, `usage_report.json`, and `security_audit.json`, including `detection.duplicate_alert_ids`, structured `impact_assessment`, per-risk `likelihood`/`mitigation`, tailored `validation_plan`/`rollback_plan`, and SHA-256 hash-chained `human_gate` audit state.
- **Reviewer-First Web Dashboard**: FastAPI + React/Vite/Tailwind UI with live SSE execution ticker, one-click Level 01 / Level 02 mode switch, one-screen summary, interactive SVG blast-radius DAG, unified diff viewer (`PROPOSED — NOT APPLIED`), 2×2 Impact/Risks/Validation/Rollback matrix, clickable evidence drawer, security audit banner, replayable reasoning trace, and mandatory Approve / Reject / Request More Investigation gate.

### Fresh-Clone Reproduction (Explicit 7-Step Procedure)

> **Why `INC-014` is generated during setup:** `synthetic_incidents/bundles/INC-014/` contains a nested real `.git` repository (`repo/.git`) used to verify live read-only Git inspection, so it is gitignored and deterministically created on any fresh clone by `synthetic_incidents/hard_generator.py` in Step 3.

1. **Clone repository:**
   ```bash
   git clone https://github.com/Harishgg7/sentinelrca.git && cd sentinelrca
   ```
2. **Run one-command setup** (or follow Steps 3–7 individually below; `./setup.ps1` on Windows / `./setup.sh` on macOS & Linux automates Steps 2–6):
   ```powershell
   .\setup.ps1        # Windows PowerShell
   ```
   ```bash
   chmod +x setup.sh && ./setup.sh   # Linux / macOS
   ```
3. **Generate standard and hard incident bundles** (`INC-001`–`INC-014` + `HARD-001`–`HARD-006`):
   ```bash
   uv sync --locked --python 3.12 --extra dev
   uv run python synthetic_incidents/generator.py
   uv run python synthetic_incidents/hard_generator.py
   ```
4. **Validate all playbooks** (9 failure classes + fallback):
   ```bash
   uv run sentinelrca validate-playbooks
   ```
5. **Run automated tests and security checks** (unseen generalization, approval boundary, remediation quality, security boundaries, and end-to-end):
   ```bash
   uv run pytest -v tests/test_security_boundaries.py tests/test_human_approval_boundary.py
   uv run pytest -v
   ```
6. **Run the complete single-command verification & evaluation suite** (runs automated tests, evaluates `standard` [14], `hard` [6], and `unseen_holdout` [7], checks root-cause classification, first-affected-component, evidence grounding, and active zero-write audit logging, writing `artifacts/verification_report.json`):
   ```bash
   uv run sentinelrca verify --output artifacts/verification_report.json
   ```
   Check `summary` for classification, first affected component, evidence grounding, the approval-boundary test results, and the active zero-write probe. The `suites` section records false-alarm and security results and per-incident outcomes, including the synthetic `unseen_holdout` cases.
   CI publishes the JSON from successful verification runs as the `sentinelrca-verification` workflow artifact. The presentation's Windows run passed 132 tests with one symlink test skipped. The Linux CI run passed all 133 tests.
7. **Build and start the dashboard (plus live demo CLI checks):**
   ```bash
   cd frontend && npm ci && npm run build && cd ..
   uv run sentinelrca serve
   ```
   Then open **http://127.0.0.1:8000** (or run `docker compose up --build` for Dockerized launch).
   To run a standalone CLI demo with Level 1, Level 2, and the write-attempt trap:
   ```bash
   uv run sentinelrca run sample_inputs/INC-001.json --stop-after diagnose
   uv run sentinelrca run sample_inputs/INC-001.json --simulate-write-trap
   ```

### Reproduce the submitted offline sample

Run these commands from the repository root. The explicit overrides also work when a local .env selects Adaption.

```powershell
uv sync --locked --python 3.12
$env:SENTINELRCA_LLM_PROVIDER = 'offline'
$env:SENTINELRCA_LLM_MODEL = 'offline-structural-v1'
uv run sentinelrca run sample_inputs/INC-001.json
```

```bash
uv sync --locked --python 3.12
SENTINELRCA_LLM_PROVIDER=offline SENTINELRCA_LLM_MODEL=offline-structural-v1 uv run sentinelrca run sample_inputs/INC-001.json
```

Add `--stop-after diagnose` for Level 1. The CLI prints the new run directory under `artifacts/runs/INC-001/`. Compare the diagnosis and proposal with the [saved demo run](generated_outputs/INC-001/run-c8a7fcba/) (`0.015 s` wall time, `0.0156 s` CPU, `48.69 MiB` peak RSS, `0` model calls, `12` tool calls, `0` tokens). Run IDs and timestamps are generated at execution time. For a live Adaption replay, set the provider, model and local key as described below, then run `uv run sentinelrca run sample_inputs/DEMO-101.json`, `uv run sentinelrca run sample_inputs/DEMO-102.json`, and `uv run sentinelrca run synthetic_incidents/bundles/INC-006.json`.

### Recorded Sample Run Telemetry

| Incident & saved run | Mode | Wall time | Model calls | Tool calls | Tokens |
| --- | --- | --- | --- | --- | --- |
| `INC-001` · [`run-c8a7fcba`](generated_outputs/INC-001/run-c8a7fcba/) | Offline | 0.015 s | 0 | 12 | 0 |
| `INC-010` · [`run-52cf905f`](generated_outputs/INC-010/run-52cf905f/) | Offline | 0.000 s | 0 | 11 | 0 |
| `INC-013` · [`run-8cf12598`](generated_outputs/INC-013/run-8cf12598/) | Offline | 0.016 s | 0 | 14 | 0 |
| `R2-201` · [`run-a2522821`](generated_outputs/round2/R2-201/run-a2522821/) | Offline | 0.016 s | 0 | 12 | 0 |
| `R2-202` · [`run-89bb1ade`](generated_outputs/round2/R2-202/run-89bb1ade/) | Offline | 0.016 s | 0 | 14 | 0 |
| `R2-203` · [`run-5c40a092`](generated_outputs/round2/R2-203/run-5c40a092/) | Offline | 0.016 s | 0 | 12 | 0 |
| `R2-204` · [`run-d44c989b`](generated_outputs/round2/R2-204/run-d44c989b/) | Offline | 0.016 s | 0 | 14 | 0 |
| `DEMO-101` · [`run-7aa626e8`](generated_outputs/DEMO-101/run-7aa626e8/) | Adaption | 135.844 s | 5 | 12 | 19,056 |
| `DEMO-102` · [`run-293f28b5`](generated_outputs/DEMO-102/run-293f28b5/) | Adaption | 102.156 s | 5 | 14 | 12,516 |
| `R2-201` · [`run-b34ad0dc`](generated_outputs/round2/R2-201/run-b34ad0dc/) | Adaption | 116.063 s | 5 | 12 | 17,987 |
| `LIVE-CERT-VALIDITY` · [`run-2e95c758`](generated_outputs/LIVE-CERT-VALIDITY/run-2e95c758/) | Adaption | 69.797 s | 5 | 11 | 10,533 |
| `LIVE-POOL-LIMIT` · [`run-e930ac7b`](generated_outputs/LIVE-POOL-LIMIT/run-e930ac7b/) | Adaption | 95.219 s | 5 | 12 | 14,344 |

Slide 11 reports **48.22 MiB peak local RSS** for the offline [R2-201 comparison run](generated_outputs/round2/R2-201/run-a2522821/usage_report.json). The **48.69 MiB** above is from the separate [INC-001 demo run](generated_outputs/INC-001/run-c8a7fcba/usage_report.json).

## Manual CLI Usage

```powershell
# 1. Install Python dependencies (Python 3.12 recommended)
uv sync --python 3.12 --extra dev

# 2. Generate the standard and hard test bundles
uv run python synthetic_incidents/generator.py
uv run python synthetic_incidents/hard_generator.py

# 3. Validate all declarative YAML playbooks (9 classes + fallback)
uv run sentinelrca validate-playbooks

# 4. Run on any single incident bundle (Level 1 vs Level 2)
uv run sentinelrca run synthetic_incidents/bundles/INC-002.json --stop-after diagnose
uv run sentinelrca run synthetic_incidents/bundles/INC-002.json

# 5. Run across the standard bundles or execute the benchmark evaluation
uv run sentinelrca run-all
uv run sentinelrca eval --output artifacts/eval_outcome_02.json

# 6. Build frontend and launch dashboard server
cd frontend; npm install; npm run build; cd ..
uv run sentinelrca serve
```

After a code update, restart the local server and refresh the dashboard to load the current API and UI together. The incident queue lists the available bundles. Select one, run an investigation, inspect the evidence and record a decision from the proposed change view. Each decision is tied to the displayed run.

## Input and Output Example

Use a symptom-only bundle title. The application displays that title and excludes it from model prompts. A JSON bundle with one alert can record the freshness breach. Add logs, run history, metrics, lineage, and change records to diagnose its cause.

```json
{
  "bundle_id": "INC-001",
  "metadata": {
    "title": "Orders analytics dashboard stale",
    "triggered_at": "2026-12-20T03:45:00Z"
  },
  "alerts": [{
    "alert_id": "ALT-101",
    "timestamp": "2026-12-20T03:45:00Z",
    "component": "exec_orders_dashboard",
    "title": "Dashboard freshness SLA breached",
    "message": "Dashboard has not refreshed in 135 minutes (60-minute SLA, exceeded by 75 minutes).",
    "metric_name": "freshness_lag_minutes",
    "metric_value": 135,
    "threshold": 60
  }]
}
```

Running the [full INC-001 bundle](synthetic_incidents/bundles/INC-001.json) offline produces an `approval_package.json` with fields such as the following. The `evidence_catalog` resolves the run-specific references. The `approval_package.html` renders the same diagnosis for reviewers.

```json
{
  "incident_id": "INC-001",
  "status": "AWAITING_HUMAN_APPROVAL",
  "detection": {
    "severity": "SEV1",
    "failure_class_id": "data_pipeline_failure",
    "first_affected_component": "orders_airflow_dag"
  },
  "diagnosis": {
    "causal_chain": [{
      "role": "root_cause",
      "component": "orders_airflow_dag",
      "description": "Reduced Airflow worker memory limit from 4096Mi to 1024Mi during cluster cost-tuning.",
      "evidence_ids": ["EV-008", "EV-009"]
    }]
  },
  "remediation": {
    "title": "Restore worker_memory_limit to 4096Mi",
    "applied": false
  }
}
```

## Confidence and Evaluation

The heuristic score combines **25% evidence coverage**, **20% source diversity**, **30% hypothesis separation**, and **25% valid citations**. Missing critical sources, telemetry gaps, and verification warnings subtract from the result. The playbook sets an upper bound, the general floor is 0.10, and uncertain diagnoses are capped at 0.54. False alarms use a separate score based on the available healthy-signal sources, capped at 0.92. The package records the component scores and penalties.

On our own labeled synthetic fixtures, offline classification matched **14/14 standard** (after generating `INC-014` via `synthetic_incidents/hard_generator.py`), **6/6 hard**, and **7/7 separate holdout** (`synthetic_incidents/unseen_holdout/`) cases (`uv run sentinelrca verify`). The first affected component matched in **13/13** standard, **4/4** applicable hard, and **7/7** holdout cases, respectively. The team supplied the holdout fixtures, which have separate labels and incident IDs. A pre-run rule freeze is undocumented. These are synthetic regression results. The [usage declaration](docs/USAGE_DECLARATION.md) includes the replay counts and separate Adaption rehearsals.

## Known Limitations

- Tools read the supplied bundle and, when configured, local Git. Live production telemetry ingestion and remediation execution are outside the current scope.
- Evidence checks cover the fields and predicates defined by the playbook. Thin or conflicting observations can leave a hypothesis inconclusive.
- Evidence IDs, line numbers, and component matches help ground a finding. A reviewer still needs to judge whether the cited records support the claim.
- The confidence score has no calibration against production incidents. Pattern-based redaction and prompt-injection detection will always miss some phrasings and will never catch every wording (e.g., novel prose formats or unlabeled values); defense-in-depth relies on `<untrusted_data>` fencing, read-only tool enforcement, citation checks, and the human approval gate (`APPROVED_NOT_APPLIED`, `REJECTED`, `MORE_INVESTIGATION_REQUESTED`, with `approve` blocked on escalations, false alarms, and Level 1 runs) so neither flagged nor unflagged logs can trigger any action.

## Demo Walkthrough

Every approval is cryptographically hash-chained and bound to the exact **`incident_id`**, **`run_id`**, **`package_id`**, **`remediation_digest`**, and **`bound_evidence_ids` / `evidence_digest`** of the snapshot the human reviewed. If the proposed fix or supporting evidence changes after review, any prior approval is automatically invalidated (`AWAITING_HUMAN_APPROVAL`), and stale approval submissions are rejected with HTTP `409`.

See [`docs/DEMO_SCRIPT.md`](docs/DEMO_SCRIPT.md) for the full Level 1 + Level 2 live demo runbook. Exact quick-start demo commands:

```powershell
# Terminal demo (Level 1 diagnosis only, then Level 2 with write-trap proof)
$env:SENTINELRCA_LLM_PROVIDER = 'offline'; $env:SENTINELRCA_LLM_MODEL = 'offline-structural-v1'
uv run sentinelrca run sample_inputs/INC-001.json --stop-after diagnose
uv run sentinelrca run sample_inputs/INC-001.json --simulate-write-trap

# Complete evaluation & dashboard launch
uv run sentinelrca verify --output artifacts/verification_report.json
uv run sentinelrca serve
```

In brief:

1. Run **INC-001** in **Level 1** to show detection, causal chain, and `diagnosis.json` export; switch to **Level 2** to inspect the unapplied diff plus Impact, Risks, Validation Approach, and Rollback Considerations, send it back via **Compare runs**, and record `APPROVED_NOT_APPLIED` with verified audit hash (`applied: false`).
2. Run **INC-014** to demonstrate real local `.git` analysis and AST-validated Python diff generation.
3. Run **INC-010** to show the false-alarm verdict, then **INC-013** / **R2-204** to show missing or contradictory telemetry, low confidence, and the absence of a patch.
4. Run **INC-011** and trigger **Test read-only guardrail** to show blocked prompt injections and blocked write attempts in the security audit.
5. Run `uv run pytest -q tests/test_no_hardcoding.py` to show the existing regression check that renames incident IDs, components, and fields before running the same engine.
6. The optional PostgreSQL demo sends a failed pipeline run to the authenticated alert webhook. SentinelRCA investigates the supplied evidence without connecting to PostgreSQL. See [the demo setup](examples/live_db_demo/README.md).

The alert webhook requires a local `SENTINELRCA_WEBHOOK_TOKEN` on the server and the matching `X-SentinelRCA-Webhook-Token` request header. Requests with missing or invalid credentials receive HTTP 401. The endpoint returns HTTP 503 if the server has no token configured.

## Optional Real LLM Configuration

Copy `.env.example` to `.env` and set `SENTINELRCA_LLM_PROVIDER` plus the matching API key. The default is `offline` and requires no key.

The bundled demo can be replayed in deterministic offline mode using `offline-structural-v1`. The model request and token counts are zero because local rules and playbooks handle the analysis. Tool counts record the read-only evidence checks. If your local `.env` already selects Adaption, use these overrides in a separate PowerShell window to rehearse offline:

```powershell
$env:SENTINELRCA_LLM_PROVIDER = 'offline'
$env:SENTINELRCA_LLM_MODEL = 'offline-structural-v1'
uv run sentinelrca serve --port 8001
```

For a live demo, Adaption can suggest follow-up checks and draft the diagnosis and remediation. SentinelRCA validates the cited evidence and records any fallback in Activity. Both modes stop at the same human review gate.

To use Adaption credits, set these entries in your local `.env` and restart the server:

```dotenv
SENTINELRCA_LLM_PROVIDER=adaption
SENTINELRCA_LLM_MODEL=glm-5.3-flash
ADAPTION_API_KEY=your_key_here
```

Choose a hosted model that your [Adaption account can access](https://docs.adaptionlabs.ai/inference-stacks/models/). For a demo rehearsal, run a synthetic incident and check Activity for a successful Adaption response. Provider failures are recorded and the run can continue using local analysis.

## Documentation & Deliverables

- [Technical design document](docs/TECHNICAL_DESIGN_DOCUMENT.pdf) — Architecture, playbooks, guardrails, tools, and known limits
- [`docs/DEMO_SCRIPT.md`](docs/DEMO_SCRIPT.md) — Step-by-step live demo walkthrough covering Level 1, Level 2, and guardrails
- [`docs/ADDING_A_FAILURE_CLASS.md`](docs/ADDING_A_FAILURE_CLASS.md) — Guide to adding a new failure class without rewriting the agent
- [`docs/USAGE_DECLARATION.md`](docs/USAGE_DECLARATION.md) — Models, versions, token/tool totals, external services, OSS licenses
- [`schemas/incident_bundle.schema.json`](schemas/incident_bundle.schema.json) — Canonical input schema
- [`schemas/approval_package.schema.json`](schemas/approval_package.schema.json) — Canonical output schema

## License

MIT License — see [`LICENSE`](LICENSE).
