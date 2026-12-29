"""REST API routes for browsing bundles, running investigations, and the human gate."""

from __future__ import annotations

import json
import queue
import re
import threading
import uuid
from datetime import UTC, datetime
from hmac import compare_digest
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Header, HTTPException, UploadFile
from fastapi.responses import HTMLResponse, JSONResponse, StreamingResponse

from sentinelrca.adapters.bundle_adapter import BundleAdapter
from sentinelrca.api.schemas import AlertWebhookRequest, DecisionRequest, RunRequest
from sentinelrca.config import Settings
from sentinelrca.guardrails.secret_redactor import SecretRedactor
from sentinelrca.models.package import (
    DECISION_STATUS_MAP,
    ApprovalPackage,
    compute_evidence_binding,
    compute_remediation_digest,
    gate_actions_for,
    reconcile_human_gate,
)
from sentinelrca.models.trace import ReasoningTrace
from sentinelrca.orchestrator.decision_store import DecisionStore, DuplicateDecisionError
from sentinelrca.orchestrator.engine import InvestigationEngine
from sentinelrca.orchestrator.stages.package import build_diagnosis_export
from sentinelrca.playbooks.loader import PlaybookLoader
from sentinelrca.renderers.html_report import render_approval_package_html

router = APIRouter(prefix="/api")


def _get_settings() -> Settings:
    return Settings()


def _find_latest_run_dir(settings: Settings, incident_id: str) -> Path | None:
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,100}", incident_id):
        return None
    latest_file = settings.artifacts_dir / "runs" / incident_id / "latest.json"
    if latest_file.exists():
        meta = json.loads(latest_file.read_text(encoding="utf-8"))
        p = latest_file.parent / meta["run_id"]
        if p.exists():
            return p
    runs_root = settings.artifacts_dir / "runs" / incident_id
    if runs_root.exists():
        dirs = sorted((d for d in runs_root.iterdir() if d.is_dir()), key=lambda d: d.stat().st_mtime, reverse=True)
        return dirs[0] if dirs else None
    return None


def _attach_decisions(pkg: ApprovalPackage, decision_store: DecisionStore) -> ApprovalPackage:
    decisions = decision_store.list_decisions(pkg.incident_id)
    chain_valid = decision_store.verify_chain(pkg.incident_id)
    return reconcile_human_gate(pkg, decisions, chain_valid)


@router.get("/health")
def health() -> dict[str, Any]:
    s = _get_settings()
    loader = PlaybookLoader(s.playbooks_dir)
    return {
        "status": "ok",
        "mode": "READ_ONLY_ADVISOR",
        "provider": s.llm_provider,
        "model": s.llm_model,
        "playbooks_loaded": len(loader.list_playbooks()),
        "human_gate_mandatory": True,
    }


@router.get("/playbooks")
def list_playbooks() -> list[dict[str, Any]]:
    s = _get_settings()
    loader = PlaybookLoader(s.playbooks_dir)
    return [pb.model_dump() for pb in loader.list_playbooks()]


@router.get("/bundles")
def list_bundles() -> list[dict[str, Any]]:
    s = _get_settings()
    adapter = BundleAdapter()
    decision_store = DecisionStore(s.decisions_dir)
    items: list[dict[str, Any]] = []
    seen_ids: set[str] = set()

    for root in (s.bundles_dir, s.artifacts_dir / "uploads"):
        for path in adapter.list_bundles(root):
            try:
                bundle = adapter.load(path)
            except Exception:
                continue
            if bundle.bundle_id in seen_ids:
                continue
            seen_ids.add(bundle.bundle_id)
            latest_dir = _find_latest_run_dir(s, bundle.bundle_id)
            latest_pkg = None
            if latest_dir and (latest_dir / "approval_package.json").exists():
                raw = json.loads((latest_dir / "approval_package.json").read_text(encoding="utf-8"))
                pkg = _attach_decisions(ApprovalPackage.model_validate(raw), decision_store)
                latest_pkg = {
                    "run_id": pkg.run_id,
                    "package_id": pkg.package_id,
                    "outcome_level": pkg.outcome_level,
                    "status": pkg.status,
                    "severity": pkg.detection.severity,
                    "failure_class": pkg.detection.failure_class,
                    "failure_class_id": pkg.detection.failure_class_id,
                    "confidence": pkg.summary.confidence,
                    "confidence_label": pkg.summary.confidence_label,
                    "is_false_alarm": pkg.detection.is_false_alarm,
                    "is_uncertain": pkg.diagnosis.honest_uncertainty.is_uncertain,
                    "secrets_redacted": pkg.security_audit.secrets_redacted_count,
                    "injections_detected": len(pkg.security_audit.prompt_injections_detected),
                    "write_violations_blocked": len(pkg.security_audit.read_only_violations_blocked),
                    "loops_count": len(pkg.investigation.loop_history),
                    "latest_decision": pkg.human_gate.latest_decision.model_dump() if pkg.human_gate.latest_decision else None,
                    "generated_at": pkg.generated_at,
                }
            items.append({
                "bundle_id": bundle.bundle_id,
                "title": bundle.metadata.title,
                "platform": bundle.metadata.platform,
                "environment": bundle.metadata.environment,
                "triggered_at": bundle.metadata.triggered_at,
                "alert_count": len(bundle.alerts),
                "has_run": latest_pkg is not None,
                "latest_run": latest_pkg,
            })
    return SecretRedactor().redact_obj(items)


@router.get("/incidents/{incident_id}/package")
def get_package(incident_id: str, run_id: str | None = None) -> dict[str, Any]:
    s = _get_settings()
    pkg = _load_package(s, incident_id, run_id=run_id)
    return pkg.model_dump()


def _load_package(s: Settings, incident_id: str, run_id: str | None = None) -> ApprovalPackage:
    if run_id is None:
        run_dir = _find_latest_run_dir(s, incident_id)
    else:
        if not all(re.fullmatch(r"[A-Za-z0-9_-]{1,100}", key) for key in (incident_id, run_id)):
            raise HTTPException(status_code=404, detail="Investigation not found.")
        run_dir = s.artifacts_dir / "runs" / incident_id / run_id
    if not run_dir or not (run_dir / "approval_package.json").exists():
        raise HTTPException(status_code=404, detail=f"No run found for incident '{incident_id}'. Run investigation first.")
    raw = json.loads((run_dir / "approval_package.json").read_text(encoding="utf-8"))
    pkg = ApprovalPackage.model_validate(raw)
    if pkg.incident_id != incident_id or (run_id is not None and pkg.run_id != run_id):
        raise HTTPException(status_code=404, detail="Investigation not found.")
    return _attach_decisions(pkg, DecisionStore(s.decisions_dir))


@router.get("/incidents/{incident_id}/diagnosis.json")
def get_diagnosis_json(incident_id: str, run_id: str | None = None) -> dict[str, Any]:
    """Return the Level 01 diagnosis.json projection for an investigated run."""
    s = _get_settings()
    pkg = _load_package(s, incident_id, run_id=run_id)
    return build_diagnosis_export(pkg)


@router.get("/incidents/{incident_id}/decisions/verify")
def verify_decision_chain(incident_id: str) -> dict[str, Any]:
    """Verify the SHA-256 hash chain over all recorded human decisions for an incident."""
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,100}", incident_id):
        raise HTTPException(status_code=404, detail="Unknown incident.")
    s = _get_settings()
    store = DecisionStore(s.decisions_dir)
    decisions = store.list_decisions(incident_id)
    return {
        "incident_id": incident_id,
        "chain_valid": store.verify_chain(incident_id),
        "decision_count": len(decisions),
        "latest_entry_hash": decisions[-1].entry_hash if decisions else None,
    }


@router.get("/incidents/{incident_id}/snapshot")
def get_snapshot(incident_id: str) -> dict[str, Any]:
    s = _get_settings()
    run_dir = _find_latest_run_dir(s, incident_id)
    if not run_dir or not (run_dir / "approval_package.json").exists():
        raise HTTPException(status_code=404, detail="Investigation not found.")
    pkg = ApprovalPackage.model_validate_json((run_dir / "approval_package.json").read_text(encoding="utf-8"))
    trace_path = run_dir / "reasoning_trace.json"
    return {
        "package": _attach_decisions(pkg, DecisionStore(s.decisions_dir)).model_dump(),
        "trace": json.loads(trace_path.read_text(encoding="utf-8")) if trace_path.exists() else None,
    }


@router.get("/incidents/{incident_id}/trace")
def get_trace(incident_id: str) -> dict[str, Any]:
    s = _get_settings()
    run_dir = _find_latest_run_dir(s, incident_id)
    if not run_dir or not (run_dir / "reasoning_trace.json").exists():
        raise HTTPException(status_code=404, detail=f"No reasoning trace found for '{incident_id}'.")
    return json.loads((run_dir / "reasoning_trace.json").read_text(encoding="utf-8"))


@router.get("/incidents/{incident_id}/report.html", response_class=HTMLResponse)
def get_html_report(incident_id: str, run_id: str | None = None) -> HTMLResponse:
    snapshot = get_snapshot(incident_id)
    pkg = ApprovalPackage.model_validate(snapshot["package"])
    if run_id and pkg.run_id != run_id:
        raise HTTPException(status_code=409, detail="The selected run has been superseded.")
    trace = ReasoningTrace.model_validate(snapshot["trace"])
    return HTMLResponse(content=render_approval_package_html(pkg, trace))


@router.post("/incidents/{incident_id}/run")
def run_incident(incident_id: str, req: RunRequest) -> dict[str, Any]:
    s = _get_settings()
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,100}", incident_id):
        raise HTTPException(status_code=404, detail="Unknown incident.")
    adapter = BundleAdapter()
    bundle_path: Path | None = None
    for root in (s.bundles_dir, s.artifacts_dir / "uploads"):
        candidate = root / f"{incident_id}.json"
        if candidate.exists():
            bundle_path = candidate
            break
        dir_cand = root / incident_id
        if dir_cand.is_dir():
            bundle_path = dir_cand
            break
    if bundle_path is None:
        raise HTTPException(status_code=404, detail=f"Incident bundle '{incident_id}' not found.")

    bundle = adapter.load(bundle_path)
    engine = InvestigationEngine(s)
    pkg, trace, out_dir = engine.run(
        bundle,
        outcome_target=req.outcome_target,
        human_feedback=req.human_feedback,
        simulate_write_trap=req.simulate_write_trap,
    )
    return {
        "incident_id": pkg.incident_id,
        "run_id": pkg.run_id,
        "output_dir": str(out_dir),
        "package": pkg.model_dump(),
        "trace": trace.model_dump(),
    }


@router.get("/incidents/{incident_id}/run/stream")
def stream_run_incident(
    incident_id: str,
    outcome_target: str = "outcome_02",
    simulate_write_trap: bool = False,
    human_feedback: str | None = None,
) -> StreamingResponse:
    """Server-Sent Events (SSE) stream emitting live stage, tool, and loop events."""
    s = _get_settings()
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,100}", incident_id):
        raise HTTPException(status_code=404, detail="Unknown incident.")
    adapter = BundleAdapter()
    bundle_path: Path | None = None
    for root in (s.bundles_dir, s.artifacts_dir / "uploads"):
        cand = root / f"{incident_id}.json"
        if cand.exists():
            bundle_path = cand
            break
        dir_cand = root / incident_id
        if dir_cand.is_dir():
            bundle_path = dir_cand
            break
    if bundle_path is None:
        raise HTTPException(status_code=404, detail=f"Incident bundle '{incident_id}' not found.")

    bundle = adapter.load(bundle_path)
    target = "outcome_01" if outcome_target == "outcome_01" else "outcome_02"
    q: queue.Queue[dict[str, Any] | None] = queue.Queue()

    def _on_event(ev: Any) -> None:
        q.put({"type": "trace_event", "event": ev.model_dump()})

    def _worker() -> None:
        try:
            engine = InvestigationEngine(s)
            pkg, trace, _ = engine.run(
                bundle,
                outcome_target=target,  # type: ignore[arg-type]
                human_feedback=human_feedback,
                event_callback=_on_event,
                simulate_write_trap=simulate_write_trap,
            )
            q.put({"type": "complete", "package": pkg.model_dump(), "trace": trace.model_dump()})
        except Exception as exc:
            q.put({"type": "error", "message": str(exc)})
        finally:
            q.put(None)

    threading.Thread(target=_worker, daemon=True).start()

    def _gen():
        while True:
            item = q.get()
            if item is None:
                break
            yield f"data: {json.dumps(item)}\n\n"

    return StreamingResponse(_gen(), media_type="text/event-stream")


@router.post("/bundles/upload")
async def upload_bundle(file: UploadFile) -> dict[str, Any]:
    s = _get_settings()
    max_bytes = 5 * 1024 * 1024
    raw_bytes = await file.read(max_bytes + 1)
    if len(raw_bytes) > max_bytes:
        raise HTTPException(status_code=413, detail="Bundle exceeds 5 MB.")
    try:
        data = json.loads(raw_bytes.decode("utf-8"))
        if not isinstance(data, dict):
            raise ValueError("Expected an object")
        adapter = BundleAdapter()
        bundle = adapter.from_dict(data)
    except (ValueError, TypeError) as exc:
        raise HTTPException(status_code=400, detail="Invalid incident bundle. The file must match the incident bundle schema.") from exc
    if bundle.git_repo_path:
        raise HTTPException(status_code=400, detail="Uploaded bundles must include repository evidence inline.")

    uploads = s.artifacts_dir / "uploads"
    uploads.mkdir(parents=True, exist_ok=True)
    safe_id = "".join(c if c.isalnum() or c in {"-", "_"} else "_" for c in bundle.bundle_id)
    out = uploads / f"{safe_id}.json"
    if (s.bundles_dir / f"{safe_id}.json").exists() or (s.bundles_dir / safe_id).is_dir():
        raise HTTPException(status_code=409, detail="This incident ID already exists.")
    try:
        with out.open("x", encoding="utf-8") as handle:
            json.dump(SecretRedactor().redact_obj(bundle.model_dump()), handle, indent=2)
    except FileExistsError as exc:
        raise HTTPException(status_code=409, detail="This incident ID already exists.") from exc

    # Run from the same snapshot that will be used for future investigations.
    bundle = adapter.load(out)

    # Immediately run Level 2 investigation on upload
    engine = InvestigationEngine(s)
    pkg, trace, _ = engine.run(bundle, outcome_target="outcome_02")
    return {
        "bundle_id": bundle.bundle_id,
        "package": pkg.model_dump(),
        "trace": trace.model_dump(),
    }


@router.post("/webhooks/alerts")
def ingest_alert_webhook(
    req: AlertWebhookRequest,
    x_sentinelrca_webhook_token: str | None = Header(default=None),
) -> dict[str, Any]:
    """Receive an incoming alert webhook, construct an IncidentBundle, and start investigation automatically."""
    s = _get_settings()
    expected_token = s.webhook_token.get_secret_value() if s.webhook_token else ""
    if not expected_token.strip():
        raise HTTPException(status_code=503, detail="Alert webhook authentication is not configured")
    if not x_sentinelrca_webhook_token or not compare_digest(
        x_sentinelrca_webhook_token.encode("utf-8"), expected_token.encode("utf-8")
    ):
        raise HTTPException(status_code=401, detail="Invalid or missing alert webhook token")
    ts = req.timestamp or datetime.now(UTC).isoformat()
    incident_id = req.incident_id or f"WH-{uuid.uuid4().hex[:8].upper()}"
    alert_id = req.alert_id or f"ALT-{uuid.uuid4().hex[:6].upper()}"
    raw_bundle: dict[str, Any] = {
        "bundle_id": incident_id,
        "metadata": {
            "title": req.title,
            "environment": req.environment,
            "platform": req.platform,
            "triggered_at": ts,
            "repository": req.repository,
        },
        "alerts": [
            {
                "alert_id": alert_id,
                "timestamp": ts,
                "component": req.component,
                "severity": req.severity,
                "title": req.title,
                "message": req.message,
            }
        ],
        "logs": req.logs,
        "metrics": req.metrics,
        "changes": req.changes,
        "pipeline_runs": req.pipeline_runs,
        "lineage_edges": req.lineage_edges,
        "configs": req.configs,
        "source_data_samples": req.source_data_samples,
    }
    try:
        adapter = BundleAdapter()
        bundle = adapter.from_dict(raw_bundle)
    except (ValueError, TypeError) as exc:
        raise HTTPException(status_code=400, detail=f"Invalid webhook alert payload: {exc}") from exc

    uploads = s.artifacts_dir / "uploads"
    uploads.mkdir(parents=True, exist_ok=True)
    safe_id = "".join(c if c.isalnum() or c in {"-", "_"} else "_" for c in bundle.bundle_id)
    out = uploads / f"{safe_id}.json"
    if (s.bundles_dir / f"{safe_id}.json").exists() or (s.bundles_dir / safe_id).is_dir() or out.exists():
        raise HTTPException(status_code=409, detail="An incident bundle with this incident_id already exists.")
    out.write_text(json.dumps(SecretRedactor().redact_obj(bundle.model_dump()), indent=2), encoding="utf-8")

    pkg, trace, _ = InvestigationEngine(s).run(
        adapter.load(out),
        outcome_target=req.outcome_target,
    )
    return {
        "accepted": True,
        "incident_id": pkg.incident_id,
        "run_id": pkg.run_id,
        "status": pkg.status,
        "applied": False,
        "report_url": f"/api/incidents/{pkg.incident_id}/report.html?run_id={pkg.run_id}",
        "package": pkg.model_dump(),
        "trace": trace.model_dump(),
    }


@router.post("/incidents/{incident_id}/decision")
def record_decision(incident_id: str, req: DecisionRequest) -> JSONResponse:
    s = _get_settings()
    run_dir = _find_latest_run_dir(s, incident_id)
    if not run_dir or not (run_dir / "approval_package.json").exists():
        raise HTTPException(status_code=404, detail=f"No run found for incident '{incident_id}'.")

    raw = json.loads((run_dir / "approval_package.json").read_text(encoding="utf-8"))
    pkg = ApprovalPackage.model_validate(raw)

    if req.run_id != pkg.run_id:
        raise HTTPException(status_code=409, detail="This run has been superseded. Reload before reviewing.")
    if req.incident_id is not None and req.incident_id != pkg.incident_id:
        raise HTTPException(status_code=409, detail="Stale approval rejected: incident ID does not match this package. Reload before reviewing.")
    if req.package_id is not None and req.package_id != pkg.package_id:
        raise HTTPException(status_code=409, detail="Stale approval rejected: package ID has changed. Reload before reviewing.")
    current_digest = compute_remediation_digest(pkg.remediation if pkg.outcome_level == "outcome_02" else None)
    if req.remediation_digest is not None and req.remediation_digest != current_digest:
        raise HTTPException(
            status_code=409,
            detail="Stale approval rejected: remediation proposal was modified after review began. Reload before approving.",
        )
    bound_evidence_ids, current_evidence_digest = compute_evidence_binding(
        pkg.evidence_catalog,
        pkg.diagnosis,
        pkg.remediation if pkg.outcome_level == "outcome_02" else None,
    )
    if req.evidence_ids is not None and sorted(req.evidence_ids) != bound_evidence_ids:
        raise HTTPException(
            status_code=409,
            detail="Stale approval rejected: supporting evidence IDs changed after review began. Reload before approving.",
        )
    if req.evidence_digest is not None and req.evidence_digest != current_evidence_digest:
        raise HTTPException(
            status_code=409,
            detail="Stale approval rejected: evidence catalog changed after review began. Reload before approving.",
        )
    allowed_actions = gate_actions_for(
        remediation=pkg.remediation,
        is_false_alarm=pkg.detection.is_false_alarm,
    )
    if req.action not in allowed_actions:
        detail = (
            "Escalation proposals cannot be approved; reject or request more investigation."
            if pkg.remediation is not None and pkg.remediation.fix_type == "escalate"
            else "This run has no change proposal to approve."
        )
        raise HTTPException(status_code=409, detail=detail)
    if req.action == "approve" and (not req.package_id or not req.remediation_digest or not current_digest):
        raise HTTPException(status_code=422, detail="Approvals require a package ID and remediation digest. Reload before approving.")

    redactor = SecretRedactor()
    reviewer = redactor.redact_text(req.reviewer)[0]
    notes = redactor.redact_text(req.notes)[0]
    store = DecisionStore(s.decisions_dir)
    try:
        decision = store.record(
            incident_id=incident_id,
            run_id=pkg.run_id,
            action=req.action,
            reviewer=reviewer,
            notes=notes,
            package_id=pkg.package_id,
            remediation_digest=current_digest,
            evidence_ids=bound_evidence_ids,
            evidence_digest=current_evidence_digest,
        )
    except DuplicateDecisionError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc

    decision_status = DECISION_STATUS_MAP[decision.action]
    decided_pkg = _attach_decisions(pkg, store)
    (run_dir / "approval_package.json").write_text(
        json.dumps(decided_pkg.model_dump(), indent=2),
        encoding="utf-8",
    )
    (run_dir / "diagnosis.json").write_text(
        json.dumps(build_diagnosis_export(decided_pkg), indent=2),
        encoding="utf-8",
    )
    trace_path = run_dir / "reasoning_trace.json"
    decided_trace = (
        ReasoningTrace.model_validate_json(trace_path.read_text(encoding="utf-8"))
        if trace_path.exists()
        else None
    )
    (run_dir / "approval_package.html").write_text(
        render_approval_package_html(decided_pkg, decided_trace),
        encoding="utf-8",
    )

    reinvestigated = False
    trace = None
    if req.action == "request_more_investigation" and req.reinvestigate_on_request:
        adapter = BundleAdapter()
        bundle_path: Path | None = None
        for root in (s.bundles_dir, s.artifacts_dir / "uploads"):
            cand = root / f"{incident_id}.json"
            if cand.is_file():
                bundle_path = cand
                break
            if (root / incident_id).is_dir():
                bundle_path = root / incident_id
                break
        if bundle_path:
            bundle = adapter.load(bundle_path)
            engine = InvestigationEngine(s)
            pkg, trace, _ = engine.run(
                bundle,
                outcome_target=pkg.outcome_level,  # type: ignore[arg-type]
                human_feedback=notes or "Additional evidence review requested at human gate.",
                comparison_run_id=pkg.run_id,
            )
            reinvestigated = True

    pkg = _attach_decisions(pkg, store)
    return JSONResponse(
        content={
            "status": decision_status,
            "decision": decision.model_dump(),
            "applied": False,
            "reinvestigated": reinvestigated,
            "package": pkg.model_dump(),
            "trace": trace.model_dump() if trace else None,
        }
    )


@router.post("/run-all")
def run_all_bundles(
    outcome_target: str = "outcome_02",
    confirm_hosted: bool = False,
) -> dict[str, Any]:
    s = _get_settings()
    if s.llm_provider != "offline" and not confirm_hosted:
        raise HTTPException(
            status_code=409,
            detail=(
                f"Batch run executes every bundle sequentially and is guarded when hosted provider "
                f"'{s.llm_provider}' is active. Pass confirm_hosted=true to confirm."
            ),
        )
    adapter = BundleAdapter()
    engine = InvestigationEngine(s)
    target = "outcome_01" if outcome_target == "outcome_01" else "outcome_02"
    ran: list[dict[str, Any]] = []
    for path in adapter.list_bundles(s.bundles_dir):
        bundle = adapter.load(path)
        pkg, _, _ = engine.run(bundle, outcome_target=target)
        ran.append({
            "incident_id": pkg.incident_id,
            "run_id": pkg.run_id,
            "severity": pkg.detection.severity,
            "failure_class": pkg.detection.failure_class,
            "confidence": pkg.summary.confidence,
        })
    return {"outcome_level": target, "count": len(ran), "runs": ran}
