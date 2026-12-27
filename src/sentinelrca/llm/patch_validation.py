"""Check proposed single-file text diffs in memory without applying changes."""

import ast
import json
import re
from difflib import unified_diff
from pathlib import Path, PurePosixPath

import yaml

from sentinelrca.models.incident import IncidentBundle

_HUNK = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


def read_target_snapshot(bundle: IncidentBundle, target: str | None) -> str | None:
    """Safely read a captured or local read-only Git file snapshot for in-memory patch checking."""
    if not target or "\\" in target or ":" in target or ".." in PurePosixPath(target).parts or target.startswith("/"):
        return None
    current = bundle.repo_files.get(target)
    if current is None:
        current = next((item.content for item in bundle.configs if item.path == target), None)
    if current is None and bundle.git_repo_path:
        root = Path(bundle.git_repo_path).resolve()
        candidate = (root / target).resolve()
        if candidate.is_relative_to(root) and candidate.is_file():
            current = candidate.read_text(encoding="utf-8", errors="replace")
    return current


def validate_proposed_patch(
    bundle: IncidentBundle,
    target: str | None,
    diff: str,
    *,
    max_changed_lines: int = 24,
) -> str:
    if not target or "\\" in target or ":" in target or ".." in PurePosixPath(target).parts or target.startswith("/"):
        raise ValueError("Patch has no safe, identified target.")
    lines = diff.splitlines()
    while lines and lines[0].startswith(("diff --git ", "index ")):
        lines.pop(0)
    if lines[:2] != [f"--- a/{target}", f"+++ b/{target}"]:
        raise ValueError("Patch headers do not match the proposal target.")
    if any(
        lines[i].startswith("diff --git ")
        or (lines[i].startswith("--- a/") and i + 1 < len(lines) and lines[i + 1].startswith("+++ b/"))
        for i in range(2, len(lines))
    ):
        raise ValueError("Multi-file patch rejected: remediation must be a minimal single-file diff.")
    current = read_target_snapshot(bundle, target)
    lower_target = target.lower()
    structured = lower_target.endswith((".json", ".avsc"))
    yaml_target = lower_target.endswith((".yaml", ".yml"))
    python_target = lower_target.endswith(".py")
    if structured and current is None:
        raise ValueError("A JSON patch requires the current file snapshot.")
    source = current.splitlines() if current is not None else None
    result: list[str] = []
    source_offset = 0
    line_number = 2
    total_changed = 0
    if line_number == len(lines):
        raise ValueError("Patch has no hunks.")
    while line_number < len(lines):
        if lines[line_number].startswith(("diff --git ", "--- a/", "--- b/")):
            raise ValueError("Multi-file patch rejected: remediation must be a minimal single-file diff.")
        match = _HUNK.match(lines[line_number])
        if not match:
            raise ValueError("Patch contains a malformed hunk.")
        start, old_count, new_start, new_count = (int(v) if v is not None else 1 for v in match.groups())
        start = start if old_count == 0 else start - 1
        new_start = new_start if new_count == 0 else new_start - 1
        if start < source_offset or new_start < 0 or (source is not None and start > len(source)):
            raise ValueError("Patch contains an invalid hunk position.")
        if source is not None:
            result.extend(source[source_offset:start])
            if new_start != len(result):
                raise ValueError("Patch output positions do not match its context.")
        source_offset = start
        line_number += 1
        consumed = produced = 0
        while line_number < len(lines) and (consumed < old_count or produced < new_count):
            line = lines[line_number]
            line_number += 1
            if line == r"\ No newline at end of file":
                continue
            if not line or line[0] not in " +-":
                raise ValueError("Patch has an invalid edit line.")
            if line[0] in " -":
                if source is not None and (source_offset >= len(source) or source[source_offset] != line[1:]):
                    raise ValueError("Patch does not match the captured file.")
                source_offset += 1
                consumed += 1
            if line[0] in " +":
                result.append(line[1:])
                produced += 1
        if line_number < len(lines) and lines[line_number] == r"\ No newline at end of file":
            line_number += 1
        if (consumed, produced) != (old_count, new_count) or not (consumed or produced):
            raise ValueError("Patch hunk counts do not match its edits.")
        total_changed += sum(1 for ln in lines[max(2, line_number - consumed - produced - 4):line_number] if ln.startswith(("+", "-")))
    if total_changed > max_changed_lines:
        raise ValueError(
            f"Overly broad patch rejected ({total_changed} changed lines exceeds minimal limit of {max_changed_lines})."
        )
    if source is None:
        return diff.rstrip("\r\n") + "\n"
    updated = result + source[source_offset:]
    updated_text = "\n".join(updated)
    if structured:
        json.loads(updated_text)
    elif yaml_target:
        try:
            yaml.safe_load(updated_text)
        except yaml.YAMLError as exc:
            raise ValueError(f"Patched YAML is invalid: {exc}") from exc
    elif python_target:
        try:
            ast.parse(updated_text, filename=target)
        except SyntaxError as exc:
            raise ValueError(f"Patched Python file has syntax error: {exc}") from exc
    # Include actual context so the preview is checkable with standard Git defaults.
    normalized = list(unified_diff(source, updated, f"a/{target}", f"b/{target}", lineterm=""))
    if not normalized:
        raise ValueError("Patch makes no changes to the captured file.")
    if current and not current.endswith(("\n", "\r")):
        marked = normalized[:2]
        old_line = new_line = 0
        for line in normalized[2:]:
            marked.append(line)
            hunk = _HUNK.match(line)
            if hunk:
                old_line = int(hunk[1]) - 1
                new_line = int(hunk[3]) - 1
                continue
            old_line += int(line.startswith((" ", "-")))
            new_line += int(line.startswith((" ", "+")))
            if (line.startswith((" ", "-")) and old_line == len(source)
                or line.startswith((" ", "+")) and new_line == len(updated)):
                marked.append(r"\ No newline at end of file")
        normalized = marked
    return "\n".join(normalized) + "\n"
