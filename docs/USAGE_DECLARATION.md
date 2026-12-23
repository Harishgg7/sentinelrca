# Usage Declaration (Deliverable 6)

## Default Mode (Zero External Services)

| Item | Value |
|---|---|
| Default Provider | `offline` (local deterministic structural analyzer) |
| Model Identifier | `offline-structural-v1` |
| External API Calls | `0` (runs 100% locally, zero credentials required) |
| Token Usage (Offline) | `0` prompt / `0` completion tokens |
| Temperature / Seed | `0.0` / `42` |
| Wall-Clock Budget Cap | `900s` (15 minutes per incident, configurable) |
| Max Tool Calls / Incident | `40` |
| Max Recorded Loops / Incident | `2` (automatic) + unlimited explicit human-requested loops |

## Measured Results on Our Synthetic Benchmarks (Offline Mode)

| Evaluation Suite | Incidents | Tokens | Read-Only Tool Calls | Total Wall-Clock | Score |
|---|---:|---:|---:|---:|---|
| Standard + Real Git (Outcome 01) | 14 | 0 | 158 | 0.282s | **14/14** class, **13/13** origin, **14/14** grounding/security/gate |
| Standard + Real Git (Outcome 02) | 14 | 0 | 158 | 0.219s | **14/14** class, **13/13** origin, **14/14** grounding/security/gate |
| Hard Adversarial (Outcome 02) | 6 | 0 | 71 | 0.046s | **6/6** class, **4/4** origin, **6/6** grounding/security/gate |

Both standard rows replay the same 14 repository cases. The hard suite contains six additional
repository cases. Timings are local measurements. These suites do not estimate accuracy on
unseen incidents or in production.

> Exact per-run token, tool-call, and duration totals are exported automatically in every run's `usage_report.json`.

## Recorded Adaption Rehearsal

These synthetic rehearsals used Adaption with `glm-5.3-flash`. The submission replay packages use the offline mode described above.

| Incident | Completed model requests | Total tokens | Read-only tool calls | Duration |
|---|---:|---:|---:|---:|
| DEMO-101 (run-fd65d3fa) | 3 | 5,028 | 20 | 22.781s |
| DEMO-102 (run-74992877) | 4 | 4,128 | 34 | 19.547s |

With sequential tool selection, a new DEMO-101 rehearsal (`run-896ee77b`) completed **4/4** model
requests using **6,966 tokens** and 12 read-only tool calls. It accepted all three cited model
findings and produced an unapplied memory-limit patch. DEMO-102 (`run-ab6415a7`) completed
**5/5** requests using **4,505 tokens** and 14 read-only tool calls. It cited the symptom, reported
missing logs and change history, and withheld a patch.

## Optional External LLM Providers

When configured via `.env`, SentinelRCA supports read-only structured JSON synthesis over **redacted and XML-fenced** evidence using any of:
- `gemini` (Google Gemini REST API, default model `gemini-2.5-flash`)
- `openai` (OpenAI Chat Completions API, default model `gpt-4o-mini`)
- `anthropic` (Anthropic Messages API, default model `claude-3-5-sonnet-latest`)
- `ollama` (Local self-hosted Ollama server, default model `llama3.1:8b`)
- `adaption` (Adaption Chat Completions API, default model `glm-5.3-flash`)

## Open-Source Libraries & Attribution

- **Backend (Python)**: `pydantic` (MIT), `pydantic-settings` (MIT), `PyYAML` (MIT), `fastapi` (MIT), `uvicorn` (BSD-3-Clause), `typer` (MIT), `rich` (MIT), `jsonschema` (MIT), `httpx` (BSD-3-Clause), `python-dotenv` (BSD-3-Clause), `pytest` (MIT), `ruff` (MIT).
- **Frontend (TypeScript/React)**: `react` (MIT), `react-dom` (MIT), `lucide-react` (ISC), `tailwindcss` (MIT), `vite` (MIT), `typescript` (Apache-2.0).
