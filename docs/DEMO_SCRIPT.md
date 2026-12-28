# SentinelRCA Live Demo Runbook (Level 1 & Level 2)

This 4–5 minute walkthrough demonstrates both **Level 1** (detection & root cause diagnosis) and **Level 2** (remediation recommendation with Impact, Risks, Validation Approach, Rollback Considerations, and the mandatory non-applied Human Approval Gate).

## Pre-Demo Launch

### Option A — Deterministic Offline Mode (Zero API Key, Instant Replay)
```powershell
$env:SENTINELRCA_LLM_PROVIDER = 'offline'
$env:SENTINELRCA_LLM_MODEL = 'offline-structural-v1'
uv run sentinelrca serve
```

### Option B — Live Hosted LLM Mode (Adaption `glm-5.3-flash`)
Ensure `.env` sets `SENTINELRCA_LLM_PROVIDER=adaption`, `SENTINELRCA_LLM_MODEL=glm-5.3-flash`, and `ADAPTION_API_KEY`, then launch:
```powershell
uv run sentinelrca serve
```
Open **http://127.0.0.1:8000**. Verify the sidebar footer displays `Read-only` and the active provider/model (`Offline analysis` or `adaption · glm-5.3-flash`).

---

## Live Demo Flow

### 1. Level 1 — Detection & Root Cause Diagnosis (`INC-001`)
1. Select **INC-001** (`Orders analytics dashboard stale`) in the incident queue.
2. In the top toolbar, set the mode selector to **`Level 1 · Diagnosis only`** and click **Investigate** (or **Run again**).
   - Point out the **Live execution** SSE ticker streaming `observe_detect`, read-only tool calls, `investigate`, `diagnose`, and `package`.
3. Show **Overview** & **Findings**:
   - Alert grouping + suppressed noise (`ALT-102` excluded).
   - The first affected component is `orders_airflow_dag`. The alert is on `exec_orders_dashboard`. Say: “The Executive Revenue BI dashboard has not refreshed for 135 minutes. The SLA is 60 minutes, so it is 75 minutes past its freshness target.”
   - Causal chain with clickable evidence badges (`EV-XXX`) opening the redacted **Evidence Drawer**, plus hypothesis evaluation and confidence breakdown.
4. Show **Timeline & lineage**: chronological timeline and SVG blast-radius DAG (`first_affected` -> `downstream` -> `alerted_symptom`).
5. Open **Exports** and click **`Level 1 (diagnosis.json)`** to show the 15-field `diagnosis.json` deliverable (`remediation: null`, `status: DIAGNOSIS_COMPLETE`).

### 2. Level 2 — Remediation Recommendation & Human Approval Gate (`INC-001`)
1. Switch the mode selector in the toolbar to **`Level 2 · RCA + Approval`** and click **Run again**.
2. Open **Proposed change**:
   - Point out the **`PROPOSED — NOT APPLIED`** banner and read-only unified diff (`dags/orders_pipeline_config.yaml` restoring `worker_memory_limit: 4096Mi`).
   - Walk through **Justification**, **Alternative rejected**, **Expected downtime**, and the 2×2 matrix:
     - **Impact** (blast radius scope, SLA recovery target, operational effect, consequence if deferred)
     - **Risks** (with `[likelihood]` tags and concrete mitigations)
     - **Validation Approach** (staging partition replay + freshness SLA verification)
     - **Rollback Considerations** (staging halt + pre-deployment snapshot restore)
3. Demonstrate the **Send back -> Compare runs** human-in-the-loop feedback loop:
   - In **Review this run**, choose **Send back** (`MORE_INVESTIGATION_REQUESTED`), enter a reviewer name and note (e.g., `"Verify downstream mart skips and config snapshot"`), and submit.
   - Open **Compare runs** to show the side-by-side before/after run comparison, new recorded loop (`human_requested_more_investigation`), and feedback trail.
4. Demonstrate the **Mandatory Approval Stop Boundary**:
   - Return to **Proposed change** -> **Review this run**, select **Approve proposal**, enter a reviewer name, and click **Record decision**.
   - Highlight that status updates to **`APPROVED_NOT_APPLIED`**, **`applied: false`** remains enforced, and the SHA-256 **audit chain verified** badge + `entry_hash` appear.
   - Open **Exports** -> **Standalone HTML** to show the self-contained reviewer package and **Decision hash chain: VERIFIED**.

### 3. Real-Git, Uncertainty, False Alarm & Security Guardrails
1. **Real local `.git` repository (`INC-014`)**: Run **INC-014** (`Invoice export batch failing`) to show read-only `git_log_readonly` / `git_diff_readonly` inspection and an AST-validated Python `forward_fix` diff in `etl/tax_calc.py`.
2. **False alarm (`INC-010`)**: Run **INC-010** to show `CLOSED_FALSE_ALARM` with zero patch proposed (`wait_and_monitor`).
3. **Missing / contradictory evidence (`INC-013` or `R2-204`)**: Show automatic `Diagnose -> Investigate` feedback loops, `low` confidence (`<= 0.54`), explicit `missing_evidence` / conflicting hypotheses, and `minimal_diff: null` (patch withheld).
4. **Security guardrails (`INC-011`, `INC-012`, & Write-Trap)**:
   - Run **INC-011** and click **`...` -> `Test read-only guardrail`**: show blocked prompt injections (`<untrusted_data>` fencing, excluded from citations) and blocked write attempt (`ReadOnlyEnforcer`) under **Exports -> Security & Guardrails Audit**.
   - Show **INC-012** to demonstrate secret/PII redaction before model egress and export persistence.

### 4. CLI Verification Proof (Optional Terminal Slide)
```powershell
uv run sentinelrca validate-playbooks
uv run pytest -q tests/test_no_hardcoding.py
```
