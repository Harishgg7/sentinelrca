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
| INC-001 · run-9399af7f | Offline | 0.015 s | 0 | 12 | 0 |
| INC-010 · run-60fb9e6e | Offline | 0.000 s | 0 | 11 | 0 |
| INC-013 · run-bfac70ee | Offline | 0.000 s | 0 | 14 | 0 |
| DEMO-101 · run-896ee77b | Adaption | 26.766 s | 4 | 12 | 6,966 (5,024 prompt + 1,942 completion) |
| DEMO-102 · run-ab6415a7 | Adaption | 12.140 s | 5 | 14 | 4,505 (4,108 prompt + 397 completion) |
| DEMO-101 · run-fd65d3fa (earlier)* | Adaption | 22.781 s | 3 | 20 | 5,028 |
| DEMO-102 · run-74992877 (earlier)* | Adaption | 19.547 s | 4 | 34 | 4,128 |

\*Historical rehearsal measurements not saved in `generated_outputs/`.

Times are the recorded per-run wall clock. A reported 0.000 s reflects timer resolution. Model calls are completed requests. All requests in the two latest live runs completed. Prompt and completion token counts above match each saved `usage_report.json`. Benchmarks were evaluated on the team's synthetic cases.

## Originality and attribution

The team built the orchestrator, YAML playbooks, evidence ledger and citation checks, guardrails, review console and synthetic fixtures. The pretrained Adaption model and third-party libraries are external dependencies. The team did not train or fine-tune a model. Codex assisted with development, testing and submission preparation.
