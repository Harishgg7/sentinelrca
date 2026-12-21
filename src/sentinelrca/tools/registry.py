"""ReadOnlyToolRegistry enforcing read-only access, budgets, and trace logging."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from sentinelrca.guardrails.readonly_enforcer import ReadOnlyEnforcer, ReadOnlyViolationError
from sentinelrca.tools.evidence_ledger import EvidenceLedger


@dataclass
class ToolSpec:
    name: str
    description: str
    access_mode: str  # Strictly "read" for registered investigation tools
    handler: Callable[..., dict[str, Any]]


class ReadOnlyToolRegistry:
    """Central dispatcher for all agent tools with hard read-only guardrails."""

    def __init__(
        self,
        *,
        enforcer: ReadOnlyEnforcer,
        ledger: EvidenceLedger,
        max_tool_calls: int = 40,
        on_event: Callable[[str, str, dict[str, Any]], None] | None = None,
    ) -> None:
        self.enforcer = enforcer
        self.ledger = ledger
        self.max_tool_calls = max_tool_calls
        self.on_event = on_event
        self._tools: dict[str, ToolSpec] = {}
        self.calls_made: int = 0
        self.blocked_calls: int = 0

    def register(
        self,
        name: str,
        description: str,
        handler: Callable[..., dict[str, Any]],
        access_mode: str = "read",
    ) -> None:
        if access_mode != "read":
            raise ValueError(f"Refusing to register non-read-only tool '{name}'.")
        self._tools[name] = ToolSpec(
            name=name,
            description=description,
            access_mode=access_mode,
            handler=handler,
        )

    def list_tools(self) -> list[dict[str, str]]:
        return [
            {"name": spec.name, "description": spec.description, "access_mode": spec.access_mode}
            for spec in self._tools.values()
        ]

    def call(self, tool_name: str, **kwargs: Any) -> dict[str, Any]:
        spec = self._tools.get(tool_name)
        access_mode = spec.access_mode if spec else "unknown"

        try:
            self.enforcer.assert_allowed(tool_name, access_mode, arguments=kwargs)
        except ReadOnlyViolationError as exc:
            self.blocked_calls += 1
            if self.on_event:
                self.on_event(
                    "tool_blocked",
                    f"BLOCKED mutating/disallowed tool '{tool_name}'",
                    {"tool_name": tool_name, "reason": str(exc)},
                )
            return {"status": "blocked", "error": str(exc), "evidence_ids": []}

        if spec is None:
            return {"status": "not_found", "error": f"Unknown tool '{tool_name}'", "evidence_ids": []}

        if self.calls_made >= self.max_tool_calls:
            if self.on_event:
                self.on_event(
                    "budget_warning",
                    f"Tool-call budget ({self.max_tool_calls}) reached; skipped '{tool_name}'",
                    {"tool_name": tool_name},
                )
            return {"status": "budget_exceeded", "error": "Max tool calls reached", "evidence_ids": []}

        self.calls_made += 1
        result = spec.handler(ledger=self.ledger, enforcer=self.enforcer, **kwargs)
        if self.on_event:
            self.on_event(
                "tool_call",
                f"Called read-only tool '{tool_name}' → {len(result.get('evidence_ids', []))} evidence item(s)",
                {
                    "tool_name": tool_name,
                    "arguments": {k: str(v)[:100] for k, v in kwargs.items()},
                    "evidence_ids": result.get("evidence_ids", []),
                    "result_count": result.get("count", 0),
                },
            )
        return result
