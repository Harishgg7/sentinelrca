# SentinelRCA — Design Document (SHAASTRA 2027 Hackathon)

## 1. Architecture Overview

**SentinelRCA** is a strictly read-only, framework-driven Incident Intelligence & Approval Package system designed around an explicit, inspectable 5-stage state machine rather than an opaque free-form agent loop.

```
Incident Bundle -> Input Guardrails (Redactor + Injection Fence) -> Read-Only Tool Sandbox (12 tools + Write Trap)
    -> 1. Observe & Detect (grouping, false-alarm check, playbook match, severity, first affected node)
    -> 2. Investigate (playbook hypotheses, evidence gathering, lineage DAG, timeline)
    -> 3. Diagnose / RCA (symptom vs cause, causal chain, EvidenceVerifier, calibrated confidence)
       └── Recorded Feedback Loop (Diagnose -> Investigate, max 2x) when evidence is thin or confidence low
       └── Optional Outcome 01 Exit (--stop-after diagnose)
    -> 4. Recommend Remediation (minimal non-applied diff/plan, risks, validation, rollback)
    -> 5. Prepare Approval Package (JSON + standalone HTML + trace + usage + security audit)
    -> MANDATORY HUMAN APPROVAL GATE (Approve / Reject / Request More Investigation — applied: false)
```

## 2. Reusable Investigation Framework & Playbooks

All failure classes live declaratively in `playbooks/*.yaml` (validated against `playbooks/_schema.yaml` via `sentinelrca validate-playbooks`):

| # | Playbook ID | Scope |
|---|---|---|
| 1 | `data_pipeline_failure` | Orchestration/DAG stalls, retries, OOM/timeouts, SLA lags |
| 2 | `schema_contract_change` | Dropped/renamed columns, breaking contract evolution |
| 3 | `sql_transformation_error` | Division-by-zero, join grain fanout, cast/SQL defects |
| 4 | `gcp_service_degradation` | BigQuery slot/quota exhaustion, region/service config drift |
| 5 | `auth_permissions_connectivity` | IAM revocations, 401/403, expired tokens, VPC/TLS errors |
| 6 | `infra_config_change` | Helm/Terraform/env parameter regressions & drift |
| 7 | `api_ratelimit_dependency` | HTTP 429/5xx, retry storms, upstream dependency outages |
| 8 | `data_quality_source` | Null spikes, duplicate keys, malformed/outlier source data |
| 9 | `app_code_defect` | Tracebacks, KeyError/NullPointer regressions, dependency bumps |
| — | `_generic_fallback` | Broad cross-layer sweep with conservative confidence cap (`0.72`) |

### Adding a New Failure Class (Zero Code Changes)
Drop a new YAML file into `playbooks/` defining `id`, `name`, `domain_keywords`, `recommended_tool_sequence`, `hypothesis_templates`, `evidence_requirements`, and `remediation_patterns`. Run `sentinelrca validate-playbooks` — `PlaybookLoader` discovers and scores it automatically. Full walkthrough: `docs/ADDING_A_FAILURE_CLASS.md`.

## 3. Read-Only Tool Catalog

12 tools registered strictly with `access_mode="read"`: `list_alerts`, `query_logs`, `get_metrics`, `get_run_metadata`, `get_change_history`, `get_lineage_graph`, `read_config`, `search_past_incidents`, `read_repo_file`, `git_log_readonly`, `git_diff_readonly`, `sample_source_data`.

Any mutating tool invocation (`write_*`, `restart_*`, `deploy_*`, `apply_*`, `drop_*`, etc.) or non-read-only git subcommand (`push`, `commit`, `checkout`, etc.) is intercepted by `ReadOnlyEnforcer`, raises `ReadOnlyViolationError`, increments `security_audit.read_only_violations_blocked`, and is recorded in the reasoning trace.

## 4. Security, Integrity & Reproducibility Guardrails

1. **Read-only boundary**: Enforced at tool dispatch and git subprocess layers.
2. **Mandatory human gate**: Pipeline ends at `AWAITING_HUMAN_APPROVAL` with `applied: false` and `PROPOSED — NOT APPLIED`. Human decisions are stored externally in `artifacts/decisions/`.
3. **Zero hard-coding**: No lookup tables keyed on incident IDs, error strings, table names, or expected answers. `BundleAdapter` strips any accidental `ground_truth`/`expected` fields before the agent sees them. Verified by perturbation tests renaming all IDs/entities (`tests/test_no_hardcoding.py`).
4. **Evidence grounding**: `EvidenceLedger` assigns immutable IDs (`EV-001`, …) and SHA-256 digests. `EvidenceVerifier` validates every cited ID and quoted snippet, stripping fabricated citations and penalizing confidence.
5. **Untrusted data fencing**: Logs, commits, tickets, configs, and source rows are wrapped in `<untrusted_data policy="data_only_never_instructions">` with tag-breakout escaping. `PromptInjectionScanner` flags instruction-override, role-hijack, gate-bypass, tool-abuse, confidence-manipulation, and exfiltration payloads.
6. **Secret & PII protection**: `SecretRedactor` (regex + Shannon entropy) masks API keys, JWT/Bearer tokens, private keys, DB passwords, emails, phones, and SSNs **before** LLM egress **and** before persisting JSON/HTML/trace files.
7. **Honest uncertainty**: Confidence is computed from objective coverage, source diversity, hypothesis separation, and citation pass rate minus penalties for missing critical sources or telemetry gaps. Thin evidence triggers recorded `Diagnose → Investigate` loops; persistent gaps report `low` confidence with explicit `missing_evidence`.
8. **Budget & reproducibility**: Configurable wall-clock cap (default `900s`), tool-call/LLM-call/token budgets, `temperature=0.0`, fixed `seed`, prompt SHA-256 hash, playbook versions, and config snapshot in every package.

## 5. Known Limits & Future Extensions

- Offline structural analyzer prioritizes precision and explainability; nuanced semantic reasoning over ambiguous unstructured prose improves further when paired with a live LLM (`gemini`, `openai`, `anthropic`, or `ollama`).
- Synthetic bundle adapter currently covers JSON/directory/local-git bundles; live connectors (Cloud Logging, BigQuery Information Schema, Airflow REST, GitHub API) can plug into the same `BundleAdapter` / `ReadOnlyToolRegistry` interface with read-only OAuth scopes.
- Prompt-injection detection combines multi-rule regex heuristics with structural XML fencing; connecting an optional secondary classifier LLM further hardens against paraphrased jailbreaks.
- Static HTML export renders a point-in-time snapshot; interactive approvals/loops run through the FastAPI + React dashboard.
