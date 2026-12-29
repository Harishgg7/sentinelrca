"""External append-only decision store for the mandatory human approval gate."""

from __future__ import annotations

import hashlib
import json
import threading
import uuid
from datetime import UTC, datetime
from pathlib import Path

from sentinelrca.models.package import HumanAction, HumanDecision

_decision_lock = threading.Lock()
_GENESIS_HASH = "0" * 64


class DuplicateDecisionError(ValueError):
    """The latest decision for this run already records this submission."""


def _compute_entry_hash(decision: HumanDecision, prev_hash: str) -> str:
    payload = {
        "decision_id": decision.decision_id,
        "incident_id": decision.incident_id,
        "run_id": decision.run_id,
        "action": decision.action,
        "reviewer": decision.reviewer,
        "notes": decision.notes,
        "decided_at": decision.decided_at,
        "applied": decision.applied,
        "disclaimer": decision.disclaimer,
        "prev_hash": prev_hash,
    }
    # Preserve the hash format for records written before approval bindings.
    if decision.package_id is not None:
        payload["package_id"] = decision.package_id
    if decision.remediation_digest is not None:
        payload["remediation_digest"] = decision.remediation_digest
    if decision.evidence_ids:
        payload["evidence_ids"] = sorted(decision.evidence_ids)
    if decision.evidence_digest is not None:
        payload["evidence_digest"] = decision.evidence_digest
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


class DecisionStore:
    """Stores human approve / reject / request_more_investigation decisions outside the agent."""

    def __init__(self, decisions_dir: Path) -> None:
        self.decisions_dir = Path(decisions_dir)
        self.decisions_dir.mkdir(parents=True, exist_ok=True)

    def _path_for(self, incident_id: str) -> Path:
        safe = "".join(c if c.isalnum() or c in {"-", "_"} else "_" for c in incident_id)
        return self.decisions_dir / f"{safe}.json"

    def record(
        self,
        *,
        incident_id: str,
        run_id: str,
        action: HumanAction,
        reviewer: str,
        notes: str = "",
        package_id: str | None = None,
        remediation_digest: str | None = None,
        evidence_ids: list[str] | None = None,
        evidence_digest: str | None = None,
    ) -> HumanDecision:
        if action == "approve" and (not package_id or not remediation_digest):
            raise ValueError("Approvals require a package ID and remediation digest.")
        bound_ids = sorted({eid for eid in (evidence_ids or []) if eid})
        reviewer = reviewer.strip() or "on-call-engineer"
        notes = notes.strip()
        with _decision_lock:
            history = self.list_decisions(incident_id)
            latest = next((item for item in reversed(history) if item.run_id == run_id), None)
            if latest is not None and (
                latest.action,
                latest.reviewer,
                latest.notes,
                latest.package_id,
                latest.remediation_digest,
                latest.evidence_ids,
                latest.evidence_digest,
            ) == (action, reviewer, notes, package_id, remediation_digest, bound_ids, evidence_digest):
                raise DuplicateDecisionError("This review decision has already been recorded.")
            prev_hash = (history[-1].entry_hash or _GENESIS_HASH) if history else _GENESIS_HASH
            decision = HumanDecision(
                decision_id=f"DEC-{uuid.uuid4().hex[:8].upper()}",
                incident_id=incident_id,
                run_id=run_id,
                action=action,
                reviewer=reviewer,
                notes=notes,
                decided_at=datetime.now(UTC).isoformat(),
                applied=False,
                prev_hash=prev_hash,
                package_id=package_id,
                remediation_digest=remediation_digest,
                evidence_ids=bound_ids,
                evidence_digest=evidence_digest,
            )
            decision.entry_hash = _compute_entry_hash(decision, prev_hash)
            history.append(decision)
            target = self._path_for(incident_id)
            pending = target.with_name(f"{target.stem}.{uuid.uuid4().hex[:6]}.tmp")
            pending.write_text(json.dumps([d.model_dump() for d in history], indent=2), encoding="utf-8")
            pending.replace(target)
        return decision

    def verify_chain(self, incident_id: str) -> bool:
        """Verify SHA-256 hash chain integrity for all recorded decisions on an incident."""
        history = self.list_decisions(incident_id)
        expected_prev = _GENESIS_HASH
        for decision in history:
            if decision.prev_hash != expected_prev:
                return False
            if decision.entry_hash != _compute_entry_hash(decision, expected_prev):
                return False
            expected_prev = decision.entry_hash
        return True

    def list_decisions(self, incident_id: str) -> list[HumanDecision]:
        path = self._path_for(incident_id)
        if not path.exists():
            return []
        raw = json.loads(path.read_text(encoding="utf-8"))
        return [HumanDecision.model_validate(item) for item in raw]

    def latest(self, incident_id: str) -> HumanDecision | None:
        items = self.list_decisions(incident_id)
        return items[-1] if items else None
