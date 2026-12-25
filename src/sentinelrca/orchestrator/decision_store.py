"""External append-only decision store for the mandatory human approval gate."""

from __future__ import annotations

import json
import threading
import uuid
from datetime import UTC, datetime
from pathlib import Path

from sentinelrca.models.package import HumanAction, HumanDecision

_decision_lock = threading.Lock()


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
    ) -> HumanDecision:
        decision = HumanDecision(
            decision_id=f"DEC-{uuid.uuid4().hex[:8].upper()}",
            incident_id=incident_id,
            run_id=run_id,
            action=action,
            reviewer=reviewer.strip() or "on-call-engineer",
            notes=notes.strip(),
            decided_at=datetime.now(UTC).isoformat(),
            applied=False,
        )
        with _decision_lock:
            history = self.list_decisions(incident_id)
            history.append(decision)
            target = self._path_for(incident_id)
            pending = target.with_name(f"{target.stem}.{uuid.uuid4().hex[:6]}.tmp")
            pending.write_text(json.dumps([d.model_dump() for d in history], indent=2), encoding="utf-8")
            pending.replace(target)
        return decision

    def list_decisions(self, incident_id: str) -> list[HumanDecision]:
        path = self._path_for(incident_id)
        if not path.exists():
            return []
        raw = json.loads(path.read_text(encoding="utf-8"))
        return [HumanDecision.model_validate(item) for item in raw]

    def latest(self, incident_id: str) -> HumanDecision | None:
        items = self.list_decisions(incident_id)
        return items[-1] if items else None
