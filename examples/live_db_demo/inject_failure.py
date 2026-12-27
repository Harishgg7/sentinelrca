"""Strictly separate fault injector for the live PostgreSQL demo (Q11, Q27).

SentinelRCA never imports or invokes this script.
"""

from __future__ import annotations

import argparse
import os
import subprocess


def run_psql(sql: str) -> None:
    dsn = os.environ.get("DEMO_ADMIN_DSN", "postgresql://postgres:postgres@localhost:5432/sentinel_demo")
    proc = subprocess.run(["psql", dsn, "-v", "ON_ERROR_STOP=1", "-c", sql], capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.strip() or proc.stdout.strip())


def main() -> None:
    parser = argparse.ArgumentParser(description="Inject or revert a safe demo failure against demo Postgres.")
    parser.add_argument("--mode", choices=["rename-column", "restore-clean"], required=True)
    args = parser.parse_args()

    if args.mode == "rename-column":
        run_psql("ALTER TABLE orders_raw RENAME COLUMN discount_rate TO promo_pct;")
        print("Injected schema fault: renamed discount_rate -> promo_pct on orders_raw.")
    else:
        run_psql("ALTER TABLE orders_raw RENAME COLUMN promo_pct TO discount_rate;")
        print("Restored orders_raw schema cleanly.")


if __name__ == "__main__":
    main()
