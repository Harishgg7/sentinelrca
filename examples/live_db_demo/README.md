# Live PostgreSQL + Pipeline + Separate Failure Injector Demo (Q11, Q27, Q50)

This demo shows a real PostgreSQL failure reaching SentinelRCA through the authenticated alert webhook. The ETL pipeline connects to PostgreSQL with its writer credentials and forwards the error as evidence. SentinelRCA investigates that payload without opening a PostgreSQL connection. The example `sentinelrca_readonly` role is exercised separately with `psql`.

## Steps
1. Start the demo PostgreSQL container and initialize tables + `sentinelrca_readonly` role:
   ```bash
   docker compose -f examples/live_db_demo/docker-compose.yml up -d
   ```
2. Verify the example PostgreSQL role cannot mutate data:
   ```bash
   psql "postgresql://sentinelrca_readonly:sentinel_ro_demo@localhost:5432/sentinel_demo" -c "DELETE FROM orders_raw;"
   # -> ERROR: cannot execute DELETE in a read-only transaction
   ```
3. Set `SENTINELRCA_WEBHOOK_TOKEN` to the same locally held secret in both the server and pipeline environments. The server also accepts the setting from its local `.env`. The pipeline sends the token in the `X-SentinelRCA-Webhook-Token` header. In the pipeline terminal, set `PGPASSWORD` to the demo container's `POSTGRES_PASSWORD` from `docker-compose.yml`. Start SentinelRCA (`uv run sentinelrca serve`), then inject a fault and run the pipeline in the other terminal:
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
