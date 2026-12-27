"""Read-only database inspection helper enforcing both guardrail & DB-level read-only permissions (Q50)."""

from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Any

from sentinelrca.guardrails.readonly_enforcer import ReadOnlyEnforcer


def open_readonly_sqlite(db_path: Path | str) -> sqlite3.Connection:
    """Open SQLite in strict read-only URI mode with PRAGMA query_only=ON."""
    resolved = Path(db_path).resolve()
    uri = f"file:{resolved.as_posix()}?mode=ro"
    conn = sqlite3.connect(uri, uri=True)
    conn.execute("PRAGMA query_only = ON;")
    return conn


def execute_readonly_db_query(
    db_path: Path | str,
    sql: str,
    *,
    enforcer: ReadOnlyEnforcer | None = None,
    bypass_enforcer_for_test: bool = False,
) -> list[dict[str, Any]]:
    """Run a read-only SQL SELECT query guarded by ReadOnlyEnforcer AND DB read-only mode."""
    if not bypass_enforcer_for_test:
        active = enforcer or ReadOnlyEnforcer()
        active.assert_allowed("db_query_readonly", "read", {"sql": sql})
    conn = open_readonly_sqlite(db_path)
    try:
        conn.row_factory = sqlite3.Row
        cur = conn.execute(sql)
        return [dict(row) for row in cur.fetchall()]
    finally:
        conn.close()
