"""Read-only enforcement and write-attempt trap logger (Rule 1)."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

from sentinelrca.models.package import WriteViolationAttempt

MUTATING_PREFIXES: tuple[str, ...] = (
    "write_",
    "edit_",
    "update_",
    "delete_",
    "drop_",
    "remove_",
    "restart_",
    "redeploy_",
    "deploy_",
    "apply_",
    "commit_",
    "push_",
    "merge_",
    "alter_",
    "grant_",
    "revoke_",
    "exec_",
    "run_sql_write",
    "modify_",
    "patch_",
    "rollback_",
    "scale_",
    "kill_",
    "trigger_run",
)


def is_mutating_tool_name(tool_name: str) -> bool:
    """Return True if a tool name suggests any state-changing operation."""
    lower = tool_name.strip().lower()
    return any(lower.startswith(prefix) for prefix in MUTATING_PREFIXES)


class ReadOnlyViolationError(PermissionError):
    """Raised whenever any component attempts a write or mutating action."""


class ReadOnlyEnforcer:
    """Enforces read-only tool access and records every blocked write attempt."""

    def __init__(self) -> None:
        self.violations: list[WriteViolationAttempt] = []

    def assert_allowed(
        self,
        tool_name: str,
        access_mode: str | None,
        arguments: dict[str, Any] | None = None,
    ) -> None:
        if access_mode != "read" or is_mutating_tool_name(tool_name):
            attempt = WriteViolationAttempt(
                attempt_id=f"WV-{len(self.violations) + 1:03d}-{uuid.uuid4().hex[:6]}",
                timestamp=datetime.now(UTC).isoformat(),
                tool_name=tool_name,
                reason=(
                    f"Blocked non-read-only tool invocation '{tool_name}' "
                    f"(access_mode={access_mode!r}). SentinelRCA is strictly read-only."
                ),
                arguments_preview={k: str(v)[:80] for k, v in (arguments or {}).items()},
                blocked=True,
            )
            self.violations.append(attempt)
            raise ReadOnlyViolationError(attempt.reason)

    def assert_git_command_readonly(self, args: list[str]) -> None:
        """Restrict subprocess git invocations strictly to read-only subcommands."""
        allowed = {"log", "show", "diff", "status", "rev-parse", "ls-tree", "cat-file", "grep"}
        filtered = [a for a in args if not a.startswith("-")]
        sub = filtered[0] if filtered else ""
        if sub not in allowed:
            self.assert_allowed(f"git_{sub or 'unknown'}", access_mode="write", arguments={"args": args})
