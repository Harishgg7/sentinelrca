"""Minimal ETL pipeline that aggregates orders_raw -> orders_daily_summary and fires SentinelRCA webhook on failure."""

from __future__ import annotations

import json
import os
import subprocess
import urllib.request


def run_psql(sql: str) -> subprocess.CompletedProcess[str]:
    dsn = os.environ.get("DEMO_WRITER_DSN", "postgresql://postgres@localhost:5432/sentinel_demo")
    return subprocess.run(
        ["psql", dsn, "-v", "ON_ERROR_STOP=1", "-c", sql],
        capture_output=True,
        text=True,
        check=False,
    )


def send_webhook(error_message: str, severity: str = "critical") -> None:
    webhook_url = os.environ.get("SENTINELRCA_WEBHOOK_URL", "http://127.0.0.1:8000/api/webhooks/alerts")
    webhook_token = os.environ.get("SENTINELRCA_WEBHOOK_TOKEN")
    if not webhook_token or not webhook_token.strip():
        raise SystemExit("Set SENTINELRCA_WEBHOOK_TOKEN before sending demo alerts.")
    payload = {
        "title": "Orders daily ETL pipeline failed against PostgreSQL warehouse",
        "component": "orders_daily_etl",
        "severity": severity,
        "message": f"PostgreSQL ETL step failed: {error_message}",
        "environment": "demo-docker",
        "platform": "postgres-etl",
        "logs": [
            {
                "log_id": "LOG-DB-1",
                "timestamp": "2026-12-27T12:00:00Z",
                "component": "orders_daily_etl",
                "level": "ERROR",
                "message": error_message,
            }
        ],
    }
    req = urllib.request.Request(
        webhook_url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", "X-SentinelRCA-Webhook-Token": webhook_token},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=30) as resp:
        body = json.loads(resp.read().decode("utf-8"))
        print(f"SentinelRCA webhook started investigation: incident_id={body['incident_id']} status={body['status']} applied={body['applied']}")


def main() -> int:
    sql = """
    INSERT INTO orders_daily_summary (summary_date, order_count, net_revenue, updated_at)
    SELECT CURRENT_DATE, COUNT(*), SUM(gross_amount * (1 - discount_rate)), NOW()
    FROM orders_raw
    ON CONFLICT (summary_date) DO UPDATE
      SET order_count = EXCLUDED.order_count,
          net_revenue = EXCLUDED.net_revenue,
          updated_at = NOW();
    """
    proc = run_psql(sql)
    if proc.returncode == 0:
        print("orders_daily_etl succeeded.")
        return 0
    err = proc.stderr.strip() or proc.stdout.strip() or "PostgreSQL ETL execution failed"
    print(f"orders_daily_etl failed: {err}")
    send_webhook(err)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
