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
| INC-001 · run-6928670a | Offline | 0.016 s | 0 | 12 | 0 |
| INC-010 · run-230eb295 | Offline | 0.000 s | 0 | 11 | 0 |
| INC-013 · run-aed687a7 | Offline | 0.000 s | 0 | 14 | 0 |
| R2-201 · run-e60841fe | Offline | 0.015 s | 0 | 12 | 0 |
| R2-202 · run-832531ff | Offline | 0.000 s | 0 | 14 | 0 |
| R2-203 · run-2bc68abc | Offline | 0.016 s | 0 | 12 | 0 |
| R2-204 · run-52460969 | Offline | 0.000 s | 0 | 14 | 0 |
| DEMO-101 · run-969a0bb3 | Adaption | 137.750 s | 5 | 12 | 21,060 |
| DEMO-102 · run-fc90d843 | Adaption | 55.938 s | 5 | 14 | 10,273 |
| R2-201 · run-c2549bd4 | Adaption | 115.485 s | 5 | 12 | 19,189 |
| LIVE-CERT-VALIDITY · run-9c620f85 | Adaption | 58.985 s | 5 | 11 | 10,149 |
| LIVE-POOL-LIMIT · run-926f60ea (unsaved) | Adaption | 86.188 s | 5 | 12 | 12,006 |

All seven offline rows (`0.000`–`0.016 s` per Windows timer resolution, `0` model calls, `0` tokens) were regenerated on the final build, and the saved live Adaption snapshots were validated against the current schema. Times are recorded wall clock. Model calls count completed requests, including capped planner replies (`DEMO-101` hit one planner completion cap and continued tool planning locally, while diagnosis and remediation completed via Adaption). `LIVE-CERT-VALIDITY` (`server cert past its validity date`) passed in live Adaption mode (`0.70` confidence, cert renewal proposed) while offline mode (`run-7df88d52`, unsaved) safely escalated with `approve` blocked. `LIVE-POOL-LIMIT` resolved lowered `pool_size` (`40` to `2`) without a `configs` snapshot at `0.91` confidence. The saved usage reports split input and completion tokens. All cases use synthetic data.

## Originality and attribution

The team built the orchestrator, YAML playbooks, evidence ledger and citation checks, guardrails, review console and synthetic fixtures. The pretrained Adaption model and third-party libraries are external dependencies. The team did not train or fine-tune a model. AI coding tools assisted with development, testing and submission preparation.
