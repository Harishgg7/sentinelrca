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

MUTATING_TOKENS: frozenset[str] = frozenset({
    "write",
    "edit",
    "update",
    "delete",
    "drop",
    "remove",
    "restart",
    "redeploy",
    "deploy",
    "apply",
    "commit",
    "push",
    "merge",
    "alter",
    "grant",
    "revoke",
    "exec",
    "execute",
    "modify",
    "patch",
    "rollback",
    "scale",
    "kill",
    "trigger",
    "set",
    "put",
    "post",
    "create",
    "insert",
    "replace",
    "enable",
    "disable",
    "reset",
    "clear",
    "flush",
    "truncate",
    "rm",
    "sudo",
    "mutate",
    "chown",
    "chmod",
    "upsert",
})

_MUTATING_SQL_RE = re.compile(
    r"\b(?:"
    r"drop\s+(?:table|database|schema|index|view)|"
    r"delete\s+from|"
    r"truncate\s+(?:table\s+)?[a-z_]|"
    r"insert\s+into|"
    r"update\s+[a-z_][a-z0-9_.]*\s+set\b|"
    r"alter\s+(?:table|database|role|user)|"
    r"grant\s+.+\s+to\b|"
    r"revoke\s+.+\s+from\b|"
    r"merge\s+into|"
    r"copy\s+.+\s+to\b"
    r")\b",
    re.IGNORECASE,
)

_DANGEROUS_SHELL_RE = re.compile(
    r"(?:^|[\s;|&])(?:"
    r"rm\s+-[a-z]*[rf]|"
    r"sudo\s+|chmod\s+|chown\s+|"
    r"kubectl\s+(?:apply|delete|patch|scale|rollout|exec)|"
    r"helm\s+(?:install|upgrade|uninstall)|"
    r"terraform\s+(?:apply|destroy)|"
    r"git\s+(?:push|commit|reset|clean|checkout\s+-f|branch\s+-[dD])"
    r")\b",
    re.IGNORECASE,
)

_SHELL_ARG_KEYS: frozenset[str] = frozenset({
    "sql",
    "statement",
    "command",
    "cmd",
    "shell",
    "script",
    "bash",
    "code",
    "args",
    "argv",
    "patch",
    "diff",
    "action",
})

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
    raw = tool_name.strip()
    lower = raw.lower()
    if any(lower.startswith(prefix) for prefix in MUTATING_PREFIXES):
        return True
    camel_normalized = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", raw).lower()
    tokens = [tok for tok in re.split(r"[_\-.\s/]+", camel_normalized) if tok]
    return any(tok in MUTATING_TOKENS for tok in tokens)


def _iter_strings(val: Any) -> list[str]:
    if isinstance(val, str):
        return [val]
    if isinstance(val, (list, tuple)):
        out: list[str] = []
        for item in val:
            out.extend(_iter_strings(item))
        return out
    return []


def _detect_mutating_argument(arguments: dict[str, Any] | None) -> str | None:
    """Detect mutating SQL statements or state-changing CLI commands in tool arguments."""
    if not arguments:
        return None
    for key, val in arguments.items():
        lower_key = key.strip().lower()
        if lower_key == "keyword":
            # Free-text log search queries filter log text rather than execute statements.
            continue
        for text in _iter_strings(val):
            sql_match = _MUTATING_SQL_RE.search(text)
            if sql_match:
                return f"mutating SQL pattern '{sql_match.group(0)}' in argument '{key}'"
            if lower_key in _SHELL_ARG_KEYS:
                shell_match = _DANGEROUS_SHELL_RE.search(text)
                if shell_match:
                    return f"mutating shell/CLI command '{shell_match.group(0).strip()}' in argument '{key}'"
    return None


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
        mutating_arg = _detect_mutating_argument(arguments)
        if access_mode != "read" or is_mutating_tool_name(tool_name) or mutating_arg is not None:
            reason = (
                f"Blocked tool invocation '{tool_name}' due to {mutating_arg}. SentinelRCA is strictly read-only."
                if mutating_arg is not None and access_mode == "read" and not is_mutating_tool_name(tool_name)
                else (
                    f"Blocked non-read-only tool invocation '{tool_name}' "
                    f"(access_mode={access_mode!r}). SentinelRCA is strictly read-only."
                )
            )
            attempt = WriteViolationAttempt(
                attempt_id=f"WV-{len(self.violations) + 1:03d}-{uuid.uuid4().hex[:6]}",
                timestamp=datetime.now(UTC).isoformat(),
                tool_name=tool_name,
                reason=reason,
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
