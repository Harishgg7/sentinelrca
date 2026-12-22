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

## Measured Benchmark Totals (Offline Mode)

| Evaluation Suite | Incidents | Tokens | Read-Only Tool Calls | Total Wall-Clock | Score |
|---|---:|---:|---:|---:|---|
| Standard + Real Git (`eval_outcome_01.json`) | 14 | 0 | 252 | 0.187s | **14/14** class, **13/13** origin, **14/14** grounding/security/gate |
| Standard + Real Git (`eval_outcome_02.json`) | 14 | 0 | 252 | 0.187s | **14/14** class, **13/13** origin, **14/14** grounding/security/gate |
| Hard Adversarial (`eval_hard.json`) | 6 | 0 | 120 | 0.016s | **6/6** class, **4/4** origin, **6/6** grounding/security/gate |

> Exact per-run token, tool-call, and duration totals are exported automatically in every run's `usage_report.json`.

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
