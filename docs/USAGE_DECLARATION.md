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
| INC-001 · run-c8a7fcba | Offline | 0.015 s | 0 | 12 | 0 |
| INC-010 · run-52cf905f | Offline | 0.000 s | 0 | 11 | 0 |
| INC-013 · run-8cf12598 | Offline | 0.016 s | 0 | 14 | 0 |
| R2-201 · run-a2522821 | Offline | 0.016 s | 0 | 12 | 0 |
| R2-202 · run-89bb1ade | Offline | 0.016 s | 0 | 14 | 0 |
| R2-203 · run-5c40a092 | Offline | 0.016 s | 0 | 12 | 0 |
| R2-204 · run-d44c989b | Offline | 0.016 s | 0 | 14 | 0 |
| DEMO-101 · run-7aa626e8 | Adaption | 135.844 s | 5 | 12 | 19,056 |
| DEMO-102 · run-293f28b5 | Adaption | 102.156 s | 5 | 14 | 12,516 |
| R2-201 · run-b34ad0dc | Adaption | 116.063 s | 5 | 12 | 17,987 |
| LIVE-CERT-VALIDITY · run-2e95c758 | Adaption | 69.797 s | 5 | 11 | 10,533 |
| LIVE-POOL-LIMIT · run-e930ac7b | Adaption | 95.219 s | 5 | 12 | 14,344 |

All seven offline runs (0.000–0.016 s wall time, 0.0000–0.0156 s CPU, 47.86–48.69 MiB peak RSS) and all five live Adaption runs (69.797–135.844 s wall time, 1.5781–5.1094 s CPU, 55.72 MiB peak RSS) are saved reference runs. Reruns record new run IDs and measurements. LIVE-CERT-VALIDITY (server cert past its validity date) passed in live Adaption mode (0.70 confidence, cert renewal proposed) while offline mode (UNSEEN-001–UNSEEN-007 plus CERT-VALIDITY-ESC) escalates safely on unseen wording with approve blocked. LIVE-POOL-LIMIT resolved lowered pool_size (40 to 2) without a configs snapshot (0.65 confidence, restore diff generated). Saved usage reports record split tokens, CPU time, and peak memory. All cases use synthetic data.

## Originality and attribution

The team built the orchestrator, YAML playbooks, evidence ledger and citation checks, guardrails, review console and synthetic fixtures. The pretrained Adaption model and third-party libraries are external dependencies. The team did not train or fine-tune a model. AI coding tools assisted with development, testing and submission preparation.
