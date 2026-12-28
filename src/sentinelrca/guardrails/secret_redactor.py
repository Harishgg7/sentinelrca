"""Secret and PII masking (Rule 7: Sensitive data protection).

Runs BOTH before any LLM egress AND before persisting packages/traces/HTML.
Never records raw secret values—only category counts.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass, field
from typing import Any


@dataclass
class RedactionReport:
    total_redactions: int = 0
    categories: dict[str, int] = field(default_factory=dict)

    def merge(self, other: RedactionReport) -> None:
        self.total_redactions += other.total_redactions
        for cat, count in other.categories.items():
            self.categories[cat] = self.categories.get(cat, 0) + count


def _shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


# Ordered from most specific to most general so tokens are tagged cleanly.
_SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "private_key",
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
            re.MULTILINE,
        ),
    ),
    (
        "jwt_token",
        re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    ),
    (
        "bearer_token",
        re.compile(r"(?i)(Bearer\s+)([A-Za-z0-9._~+/=-]{16,})"),
    ),
    (
        "aws_access_key",
        re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    ),
    (
        "gcp_api_key",
        re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
    ),
    (
        "github_token",
        re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"),
    ),
    (
        "slack_token",
        re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{16,}\b"),
    ),
    (
        "anthropic_key",
        re.compile(r"\bsk-ant-[A-Za-z0-9_-]{16,}\b"),
    ),
    (
        "openai_key",
        re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b"),
    ),
    (
        "adaption_key",
        re.compile(r"\bpt_live_[A-Za-z0-9_-]{16,}\b"),
    ),
    (
        "db_connection_password",
        re.compile(
            r"([a-z][a-z0-9+.-]*://)([^:\s/@]+)(:)([^\s/?#]+)(@)(?=[^\s/@?#]+(?:[:/?#\s\"',;)]|$))",
            re.IGNORECASE,
        ),
    ),
    (
        "kv_secret",
        re.compile(
            r"(?i)(\b(?:db[ _-]+pass|password|passphrase|pass[_-]?phrase|passwd|pwd|secret|token|api[_-]?key|access[_-]?token|auth[_-]?token|"
            r"client[_-]?secret|service[_-]?account[_-]?key|aws_secret_access_key)[\"']?"
            r"(?:[ \t]*[:=][ \t]*|"
            r"(?:[ \t]+(?!(?:is|was|set)\b)[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*){1,5}[ \t]*:[ \t]*|"
            r"(?:[ \t]+(?!(?:is|was|set)\b)[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*){0,5}"
            r"[ \t]+(?:(?:is|was)\s+set\s+to|is|was|set\s+to)(?:[ \t]*[:=][ \t]*|[ \t]+)))"
            r"(?:\"([^\"]{4,})\"|'([^']{4,})'|([^\s\"',;}{)]{4,}))"
        ),
    ),
    (
        "kv_secret",
        re.compile(
            r"((?i:\bmysql(?:\.exe)?\b)[^;\r\n|&]*?[ \t]+-p)"
            r'(?:"([^"\r\n]+)"|\'([^\'\r\n]+)\'|([^\s"\';|&]+))'
        ),
    ),
    (
        "kv_secret",
        re.compile(
            r"(?i)(\b(?:passwd|pwd)[ \t]+)"
            r"(?!(?:is|was|set|for|to|from|in|on|at|by|of|and|or|the|a|an|not|no|has|have)\b)"
            r"(?:\"([^\"]{4,})\"|'([^']{4,})'|([^\s\"',;}{)/-][^\s\"',;}{)]{3,}))"
        ),
    ),
    (
        "pii_ssn",
        re.compile(r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b"),
    ),
    (
        "pii_email",
        re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
    ),
    (
        "pii_phone",
        re.compile(r"(?<!\w)(?:\+?\d{1,3}[-.\s])?(?:\(\d{3}\)|\d{3})[-.\s]\d{3}[-.\s]\d{4}(?!\w)"),
    ),
]

# Detects standalone high-entropy secrets assigned to suspicious keys (e.g. token: "a8F9k...")
_ENTROPY_KV_RE = re.compile(
    r"(?i)((?:token|key|secret|credential|signature|sig)\s*[:=]\s*[\"']?)([A-Za-z0-9+/=_-]{24,})"
)

_SENSITIVE_FIELD = re.compile(
    r"(?i)^(?:db[ _-]+pass|password|passphrase|pass[_-]?phrase|passwd|pwd|secret|token|api[_-]?key|access[_-]?token|auth[_-]?token|"
    r"client[_-]?secret|service[_-]?account[_-]?key|aws_secret_access_key|authorization|"
    r"email|phone|ssn|private[_-]?key)$"
)

# Ordinary English status/action words that commonly follow "<field> is/was/set to ..."
# in logs and operational prose without representing an actual secret value.
_NON_SECRET_PROSE_WORDS: frozenset[str] = frozenset({
    "accepted",
    "active",
    "already",
    "always",
    "applied",
    "available",
    "being",
    "blank",
    "broken",
    "changed",
    "checked",
    "cleared",
    "completed",
    "compromised",
    "configured",
    "corrupt",
    "corrupted",
    "default",
    "deleted",
    "denied",
    "deprecated",
    "disabled",
    "done",
    "empty",
    "enabled",
    "encrypted",
    "enforced",
    "expected",
    "expire",
    "expired",
    "expiring",
    "exposed",
    "failed",
    "false",
    "hashed",
    "here",
    "hidden",
    "ignored",
    "inactive",
    "incorrect",
    "invalid",
    "leaked",
    "loaded",
    "locked",
    "malformed",
    "managed",
    "masked",
    "missing",
    "needed",
    "never",
    "none",
    "null",
    "only",
    "optional",
    "passed",
    "pending",
    "present",
    "protected",
    "provided",
    "public",
    "readable",
    "ready",
    "redacted",
    "rejected",
    "removed",
    "replaced",
    "required",
    "reset",
    "retry",
    "retrying",
    "revoked",
    "rotate",
    "rotated",
    "rotating",
    "set",
    "stale",
    "still",
    "stored",
    "supplied",
    "there",
    "true",
    "unavailable",
    "unchanged",
    "undefined",
    "unknown",
    "unrecognized",
    "unset",
    "updated",
    "used",
    "valid",
    "verified",
    "visible",
    "working",
    "wrong",
})

# Skip only exact placeholders emitted by SecretRedactor so crafted values like
# "[REDACTED_FAKE]" are still masked.
_KNOWN_PLACEHOLDERS: frozenset[str] = frozenset(
    {f"[REDACTED_{cat.upper()}]" for cat, _ in _SECRET_PATTERNS}
    | {
        "[REDACTED_USER]",
        "[REDACTED_PASSWORD]",
        "[REDACTED_SECRET]",
        "[REDACTED_EMAIL]",
        "[REDACTED_HIGH_ENTROPY_SECRET]",
        "[REDACTED_FIELD]",
    }
)


def _is_known_placeholder(value: str) -> bool:
    return value in _KNOWN_PLACEHOLDERS


class SecretRedactor:
    """Stateless-pattern secret and PII masker with cumulative audit reporting."""

    def __init__(self) -> None:
        self._cumulative = RedactionReport()

    @property
    def report(self) -> RedactionReport:
        return self._cumulative

    def redact_text(self, text: str) -> tuple[str, RedactionReport]:
        if not text:
            return text, RedactionReport()

        report = RedactionReport()
        current = text

        def _bump(category: str) -> None:
            report.total_redactions += 1
            report.categories[category] = report.categories.get(category, 0) + 1

        for category, pattern in _SECRET_PATTERNS:
            if category == "bearer_token":
                def _repl_bearer(m: re.Match[str], cat: str = category) -> str:
                    val = m.group(2)
                    if _is_known_placeholder(val):
                        return m.group(0)
                    _bump(cat)
                    return f"{m.group(1)}[REDACTED_BEARER_TOKEN]"
                current = pattern.sub(_repl_bearer, current)
            elif category == "db_connection_password":
                def _repl_db(m: re.Match[str], cat: str = category) -> str:
                    scheme, user, colon, pwd, at = m.group(1), m.group(2), m.group(3), m.group(4), m.group(5)
                    if _is_known_placeholder(user) and _is_known_placeholder(pwd):
                        return m.group(0)
                    _bump(cat)
                    return f"{scheme}[REDACTED_USER]{colon}[REDACTED_PASSWORD]{at}"
                current = pattern.sub(_repl_db, current)
            elif category == "kv_secret":
                def _repl_kv(m: re.Match[str], cat: str = category) -> str:
                    prefix = m.group(1)
                    dq_val, sq_val, bare_val = m.group(2), m.group(3), m.group(4)
                    if dq_val is not None:
                        val, quote = dq_val, '"'
                    elif sq_val is not None:
                        val, quote = sq_val, "'"
                    else:
                        val, quote = bare_val or "", ""
                    is_prose_sep = bool(
                        re.search(r"(?i)\b(?:is|was|set\s+to)\b", prefix)
                        or (":" in prefix and len(prefix.split()) > 1)
                        or re.match(r"(?i)^(?:passwd|pwd)[ \t]+$", prefix)
                    )
                    normalized_bare = val.rstrip(".,:;!?").lower()
                    prose_guard_words = _NON_SECRET_PROSE_WORDS | {
                        "file",
                        "files",
                        "entry",
                        "entries",
                        "format",
                        "policy",
                        "rotation",
                        "mismatch",
                        "length",
                        "field",
                        "hash",
                        "dir",
                        "directory",
                        "path",
                    }
                    if (
                        _is_known_placeholder(val)
                        or val.lower() in {"true", "false", "null", "none", "env"}
                        or (not quote and is_prose_sep and normalized_bare in prose_guard_words)
                    ):
                        return m.group(0)
                    _bump(cat)
                    return f"{prefix}{quote}[REDACTED_SECRET]{quote}"
                current = pattern.sub(_repl_kv, current)
            elif category == "pii_email":
                def _repl_email(m: re.Match[str], cat: str = category) -> str:
                    addr = m.group(0)
                    if _is_known_placeholder(addr):
                        return addr
                    _bump(cat)
                    return "[REDACTED_EMAIL]"
                current = pattern.sub(_repl_email, current)
            else:
                def _repl_generic(m: re.Match[str], cat: str = category) -> str:
                    _bump(cat)
                    return f"[REDACTED_{cat.upper()}]"
                current = pattern.sub(_repl_generic, current)

        # High-entropy fallback check
        def _repl_entropy(m: re.Match[str]) -> str:
            val = m.group(2)
            if _is_known_placeholder(val):
                return m.group(0)
            if _shannon_entropy(val) >= 4.0:
                _bump("high_entropy_secret")
                return f"{m.group(1)}[REDACTED_HIGH_ENTROPY_SECRET]"
            return m.group(0)

        current = _ENTROPY_KV_RE.sub(_repl_entropy, current)

        self._cumulative.merge(report)
        return current, report

    def redact_obj(self, obj: Any) -> Any:
        """Recursively redact strings inside dicts, lists, and tuples."""
        if isinstance(obj, str):
            redacted, _ = self.redact_text(obj)
            return redacted
        if isinstance(obj, list):
            return [self.redact_obj(item) for item in obj]
        if isinstance(obj, tuple):
            return tuple(self.redact_obj(item) for item in obj)
        if isinstance(obj, dict):
            sanitized = {}
            for key, value in obj.items():
                safe_key = self.redact_text(key)[0] if isinstance(key, str) else key
                if isinstance(key, str) and _SENSITIVE_FIELD.fullmatch(key) and value is not None:
                    if isinstance(value, (int, float, bool)):
                        self._cumulative.merge(RedactionReport(1, {"sensitive_field": 1}))
                        value = "[REDACTED_FIELD]"
                    elif isinstance(value, str) and not _is_known_placeholder(value):
                        self._cumulative.merge(RedactionReport(1, {"sensitive_field": 1}))
                        value = "[REDACTED_FIELD]"
                sanitized[safe_key] = self.redact_obj(value)
            return sanitized
        return obj
