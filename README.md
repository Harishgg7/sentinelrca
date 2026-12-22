# SentinelRCA — Self-Healing Platform (SHAASTRA 2027 Hackathon)

**SentinelRCA** is an autonomous, **strictly read-only** AI Incident Intelligence & Approval Package framework. Given an abnormal signal (incident bundle) from a data platform, it works through five connected responsibilities—**Observe & Detect → Investigate → Diagnose (RCA) → Recommend Remediation → Prepare Approval Package**—with recorded feedback loops, declarative failure-class playbooks, hard security guardrails, and a mandatory human-in-the-loop approval gate.

> **Advisor, never an operator:** SentinelRCA reads, reasons, verifies, and recommends. It never writes, restarts, redeploys, alters permissions, or marks a remediation as applied.

## Key Capabilities

- **5-Stage Stateful Agent with Recorded Loops**: Explicit typed state machine (`src/sentinelrca/orchestrator/`) supporting automatic `Diagnose → Investigate` loops when evidence is thin and human-triggered `Human Gate → Investigate` loops.
- **Outcome 01 & Outcome 02 Support**: Pass `--stop-after diagnose` for **Outcome 01** (`Observe → Detect → Diagnose`), or run the full pipeline for **Outcome 02** (adds non-applied remediation proposal + approval gate).
- **Extensible Playbook Framework (9 Classes + Fallback)**: Declarative YAML playbooks in `playbooks/` for all 9 hackathon failure classes plus `_generic_fallback.yaml`. Add a new failure class with zero Python edits—see [`docs/ADDING_A_FAILURE_CLASS.md`](docs/ADDING_A_FAILURE_CLASS.md).
- **Hard Security & Integrity Guardrails**:
  - Read-only tool enforcement with write-attempt trap logging
  - Secret & PII masking (regex + Shannon entropy) before LLM egress **and** before artifact persistence
  - Prompt-injection detection & `<untrusted_data>` XML fencing
  - Independent `EvidenceVerifier` checking retrieved `EV-XXX` references and component relevance, with verbatim excerpts required for model-generated findings
  - Honest uncertainty calibration (`low` confidence + explicit missing evidence when telemetry is weak)
- **Multi-Provider LLM + Zero-Key Offline Mode**: Supports `gemini`, `openai`, `anthropic`, `ollama`, `adaption`, and a general-purpose `offline` structural analyzer.
- **Single Source of Truth Outputs**: Every run emits `approval_package.json`, standalone `approval_package.html`, `reasoning_trace.json`, `usage_report.json`, and `security_audit.json`.
- **Reviewer-First Web Dashboard**: FastAPI + React/Vite/Tailwind UI with one-screen summary, interactive SVG blast-radius DAG, unified diff viewer (`PROPOSED — NOT APPLIED`), clickable evidence drawer, security audit banner, replayable reasoning trace, and mandatory Approve / Reject / Request More Investigation gate.

## Quickstart (One-Command Setup)

### Windows (PowerShell)
```powershell
.\setup.ps1
```

### Linux / macOS
```bash
chmod +x setup.sh && ./setup.sh
```

### Docker Compose
```bash
docker compose up --build
```
Then open **http://127.0.0.1:8000**.

## Manual CLI Usage

```powershell
# 1. Install Python dependencies (Python 3.12 recommended)
uv sync --python 3.12 --extra dev

# 2. Generate the standard and hard test bundles
uv run python synthetic_incidents/generator.py
uv run python synthetic_incidents/hard_generator.py

# 3. Validate all declarative YAML playbooks (9 classes + fallback)
uv run sentinelrca validate-playbooks

# 4. Run on any single incident bundle (Outcome 01 vs Outcome 02)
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

- [`docs/DESIGN.md`](docs/DESIGN.md) — Architecture, playbooks, guardrails, tools, and known limits (≤ 4 pages)
- [`docs/ADDING_A_FAILURE_CLASS.md`](docs/ADDING_A_FAILURE_CLASS.md) — Guide to adding a new failure class without rewriting the agent
- [`docs/USAGE_DECLARATION.md`](docs/USAGE_DECLARATION.md) — Models, versions, token/tool totals, external services, OSS licenses
- [`schemas/incident_bundle.schema.json`](schemas/incident_bundle.schema.json) — Canonical input schema
- [`schemas/approval_package.schema.json`](schemas/approval_package.schema.json) — Canonical output schema

## License

MIT License — see [`LICENSE`](LICENSE).
