# Live PostgreSQL + Pipeline + Separate Failure Injector Demo (Q11, Q27, Q50)

This self-contained demo runs a real PostgreSQL instance with a strictly read-only role (`sentinelrca_readonly`), an ETL pipeline (`pipeline.py`), a strictly separate failure injector (`inject_failure.py`), and automatic incident triggering via SentinelRCA's alert webhook (`POST /api/webhooks/alerts`).

## Steps
1. Start the demo PostgreSQL container and initialize tables + `sentinelrca_readonly` role:
   ```bash
   docker compose -f examples/live_db_demo/docker-compose.yml up -d
   ```
2. Verify SentinelRCA's read-only role cannot mutate data (enforced directly inside PostgreSQL):
   ```bash
   psql "postgresql://sentinelrca_readonly:sentinel_ro_demo@localhost:5432/sentinel_demo" -c "DELETE FROM orders_raw;"
   # -> ERROR: cannot execute DELETE in a read-only transaction
   ```
3. Start SentinelRCA (`uv run sentinelrca serve`) in one terminal, then inject a real fault and run the pipeline in another:
   ```bash
   python examples/live_db_demo/inject_failure.py --mode rename-column
   python examples/live_db_demo/pipeline.py
   ```
   `pipeline.py` fails on `column "discount_rate" does not exist` and automatically calls `POST http://127.0.0.1:8000/api/webhooks/alerts`, opening an unapplied Level 2 investigation in the SentinelRCA dashboard.
4. Clean up after the demo:
   ```bash
   python examples/live_db_demo/inject_failure.py --mode restore-clean
   docker compose -f examples/live_db_demo/docker-compose.yml down
   ```
