# SentinelRCA Usage Declaration

Team Tafuna Yatsura · SHAASTRA 2027 · Harish GG and Harshini Arun

## Models, APIs and compute

- **Offline:** offline-structural-v1 is the team's deterministic Python analyzer. It uses local CPU, zero model requests, zero tokens, no API key and no external inference service.
- **Live:** glm-5.3-flash through the Adaption Chat Completions API. Local CPU handles evidence and validation. Adaption runs hosted inference. Its accelerator type and compute time are not exposed by the API. The recorded local host used Windows and an Intel Core i5-13450HX with 16 logical processors. No local GPU inference or model training was used.
- **Other supported adapters:** Google Gemini REST (gemini-2.5-flash), OpenAI Chat Completions (gpt-4o-mini), Anthropic Messages (claude-3-5-sonnet-latest) and local Ollama (llama3.1:8b). These are configured alternatives. The submitted runs use offline or Adaption only.
- **Software and services:** Python 3.12, FastAPI, Uvicorn, Pydantic/settings, PyYAML, Typer, Rich, jsonschema, HTTPX, python-dotenv and python-multipart. The dashboard uses React, TypeScript, Vite, Tailwind CSS and Lucide. Git, uv, npm and Docker Compose support replay or setup. Pytest and Ruff support development. GitHub hosts the code and Google Drive hosts the presentation and video. Dependency versions are in the lockfiles.

## Measured run telemetry

| Incident and run | Mode | Wall time | Model calls | Tool calls | Tokens |
| --- | --- | --- | --- | --- | --- |
| INC-001 · run-d2f0f5c2 | Offline | 0.035 s | 0 | 12 | 0 |
| INC-010 · run-146e3ae8 | Offline | 0.009 s | 0 | 11 | 0 |
| INC-013 · run-1c157ac8 | Offline | 0.013 s | 0 | 14 | 0 |
| DEMO-101 · run-896ee77b | Adaption | 26.766 s | 4 | 12 | 6,966 |
| DEMO-102 · run-ab6415a7 | Adaption | 12.140 s | 5 | 14 | 4,505 |
| DEMO-101 · run-fd65d3fa (earlier) | Adaption | 22.781 s | 3 | 20 | 5,028 |
| DEMO-102 · run-74992877 (earlier) | Adaption | 19.547 s | 4 | 34 | 4,128 |
| R2-201 · run-fbaf1499 | Offline | 0.017 s | 0 | 12 | 0 |
| R2-202 · run-37276a6c | Offline | 0.024 s | 0 | 14 | 0 |
| R2-203 · run-1bbd5fdd | Offline | 0.009 s | 0 | 12 | 0 |
| R2-204 · run-917fdd5f | Offline | 0.016 s | 0 | 14 | 0 |
| R2-201 · run-2813f67e | Adaption | 56.750 s | 5 | 12 | 14,135 |
| R2-201 · run-c1226037 | Adaption | 35.984 s | 3 | 12 | 10,788 |
| R2-201 · run-86a84994 | Adaption | 91.985 s | 5 | 12 | 15,282 |

The seven offline rows reflect runs regenerated on the current codebase (`0.009`–`0.035 s`, `0` model calls, `0` tokens). The two earlier DEMO rehearsals are historical measurements without saved output snapshots, and the saved Adaption snapshots remain earlier captures pending live `.env` replay.

Times are recorded wall clock. Model calls count completed requests, including capped responses. The first two R2-201 rehearsals fell back for diagnosis and remediation. In run-86a84994, three model findings passed the evidence checks. One planner request still reached its separate cap. The saved usage reports split input and completion tokens. All cases use synthetic data.

## Originality and attribution

The team built the orchestrator, YAML playbooks, evidence ledger and citation checks, guardrails, review console and synthetic fixtures. The pretrained Adaption model and third-party libraries are external dependencies. The team did not train or fine-tune a model. Codex assisted with development, testing and submission preparation.
