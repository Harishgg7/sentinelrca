"""Flexible JSON/directory bundle adapter mapping arbitrary incident bundles into IncidentBundle."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from sentinelrca.models.incident import IncidentBundle


class BundleAdapter:
    """Loads canonical JSON incident bundles or directory-structured bundles."""

    def load(self, source: str | Path) -> IncidentBundle:
        path = Path(source)
        if not path.exists():
            raise FileNotFoundError(f"Incident bundle not found: {path}")

        if path.is_file():
            raw = json.loads(path.read_text(encoding="utf-8"))
            return self.from_dict(raw)

        # Directory bundle: look for incident.json / bundle.json + optional logs.ndjson / repo/
        for candidate in ("incident.json", "bundle.json"):
            if (path / candidate).exists():
                raw = json.loads((path / candidate).read_text(encoding="utf-8"))
                if not raw.get("git_repo_path") and (path / "repo" / ".git").exists():
                    raw["git_repo_path"] = str((path / "repo").resolve())
                if not raw.get("logs") and (path / "logs.ndjson").exists():
                    logs = []
                    for line in (path / "logs.ndjson").read_text(encoding="utf-8").splitlines():
                        line = line.strip()
                        if line:
                            logs.append(json.loads(line))
                    raw["logs"] = logs
                return self.from_dict(raw)

        raise ValueError(f"Directory {path} does not contain incident.json or bundle.json")

    def from_dict(self, raw: dict[str, Any]) -> IncidentBundle:
        # Strip any accidental ground_truth/expected keys before passing to the agent
        # so the agent can NEVER cheat even if an evaluation harness attaches labels.
        sanitized = {
            k: v
            for k, v in raw.items()
            if k not in {"ground_truth", "expected", "expected_answer", "_eval", "answer_key"}
        }
        return IncidentBundle.model_validate(sanitized)

    def list_bundles(self, bundles_dir: Path) -> list[Path]:
        if not bundles_dir.exists():
            return []
        files = sorted(bundles_dir.glob("*.json"))
        dirs = sorted(
            p for p in bundles_dir.iterdir()
            if p.is_dir() and ((p / "incident.json").exists() or (p / "bundle.json").exists())
        )
        return files + dirs


def load_incident_bundle(source: str | Path) -> IncidentBundle:
    return BundleAdapter().load(source)
