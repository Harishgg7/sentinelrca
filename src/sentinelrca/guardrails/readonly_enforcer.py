"""Read-only enforcement and write-attempt trap logger (Rule 1)."""

from __future__ import annotations

import re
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
    "set_",
    "put_",
    "post_",
    "create_",
    "insert_",
    "replace_",
    "execute_",
    "enable_",
    "disable_",
    "reset_",
    "clear_",
    "flush_",
    "truncate_",
    "db_write",
)

# Strict allowlist of safe read-only flags per allowed git subcommand.
# Any global option before the subcommand (e.g. --exec-path, --git-dir, --work-tree,
# --config-env, -c, -C, --pager) and any flag not listed here (e.g. --output,
# --ext-diff, --open-files-in-pager, --textconv) is rejected.
_ALLOWED_GIT_FLAGS: dict[str, frozenset[str]] = {
    "log": frozenset({
        "--stat",
        "--shortstat",
        "--numstat",
        "--name-only",
        "--name-status",
        "--oneline",
        "--decorate",
        "--no-decorate",
        "--graph",
        "--all",
        "--reverse",
        "--no-merges",
        "--merges",
        "--patch",
        "-p",
        "--no-patch",
        "-s",
        "--abbrev-commit",
        "--no-color",
        "--max-count",
        "-n",
        "--unified",
        "-U",
        "--format",
        "--pretty",
        "--since",
        "--until",
        "--author",
        "--grep",
        "--no-ext-diff",
        "--no-textconv",
    }),
    "show": frozenset({
        "--stat",
        "--shortstat",
        "--numstat",
        "--name-only",
        "--name-status",
        "--oneline",
        "--no-patch",
        "-s",
        "--patch",
        "-p",
        "--unified",
        "-U",
        "--no-color",
        "--no-ext-diff",
        "--no-textconv",
        "--format",
        "--pretty",
    }),
    "diff": frozenset({
        "--stat",
        "--shortstat",
        "--numstat",
        "--name-only",
        "--name-status",
        "--cached",
        "--staged",
        "--unified",
        "-U",
        "--no-color",
        "--no-ext-diff",
        "--no-textconv",
        "--ignore-space-change",
        "-b",
        "--ignore-all-space",
        "-w",
        "--exit-code",
        "--quiet",
    }),
    "status": frozenset({
        "--short",
        "-s",
        "--branch",
        "-b",
        "--porcelain",
        "--untracked-files",
        "-u",
        "--no-color",
    }),
    "rev-parse": frozenset({
        "--abbrev-ref",
        "--short",
        "--verify",
        "--show-toplevel",
        "--is-inside-work-tree",
        "--symbolic-full-name",
    }),
    "ls-tree": frozenset({
        "-r",
        "-t",
        "-d",
        "-l",
        "--long",
        "--name-only",
        "--name-status",
        "--full-name",
        "--full-tree",
    }),
    "cat-file": frozenset({
        "-t",
        "-s",
        "-e",
        "-p",
        "--batch-check",
    }),
    "grep": frozenset({
        "-n",
        "--line-number",
        "-i",
        "--ignore-case",
        "-l",
        "--files-with-matches",
        "-c",
        "--count",
        "-F",
        "--fixed-strings",
        "-E",
        "--extended-regexp",
        "-w",
        "--word-regexp",
        "-v",
        "--invert-match",
        "-I",
        "--no-color",
        "-e",
        "-A",
        "-B",
        "-C",
    }),
}

_NUMERIC_GIT_FLAGS = frozenset({"--max-count", "--unified", "--short"})
_ATTACHED_NUMERIC_FLAG_RE = re.compile(r"^-[nUABC]\d+$")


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
        """Restrict subprocess git invocations strictly to read-only subcommands and safe flags."""
        if not args or args[0].startswith("-"):
            self.assert_allowed("git_unknown", access_mode="write", arguments={"args": args})
        sub = args[0]
        allowed_flags = _ALLOWED_GIT_FLAGS.get(sub)
        if allowed_flags is None:
            self.assert_allowed(f"git_{sub}", access_mode="write", arguments={"args": args})

        for arg in args[1:]:
            if arg == "--":
                # Arguments after "--" are strictly pathspecs/revisions, not option flags.
                break
            if not arg.startswith("-"):
                continue
            if _ATTACHED_NUMERIC_FLAG_RE.fullmatch(arg) and arg[:2] in allowed_flags:
                continue
            flag_name, sep, flag_val = arg.partition("=")
            if flag_name not in allowed_flags:
                self.assert_allowed(f"git_{sub}_flag", access_mode="write", arguments={"args": args, "flag": arg})
            if sep and flag_name in _NUMERIC_GIT_FLAGS and not flag_val.isdigit():
                self.assert_allowed(f"git_{sub}_flag", access_mode="write", arguments={"args": args, "flag": arg})
