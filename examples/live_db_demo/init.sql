-- Initialize demo warehouse tables and strictly read-only SentinelRCA role (Q11, Q27, Q50)

CREATE TABLE IF NOT EXISTS orders_raw (
    order_id SERIAL PRIMARY KEY,
    customer_tier VARCHAR(32) NOT NULL,
    gross_amount NUMERIC(10, 2) NOT NULL,
    discount_rate NUMERIC(5, 2) NOT NULL DEFAULT 0.00,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS orders_daily_summary (
    summary_date DATE PRIMARY KEY,
    order_count INTEGER NOT NULL,
    net_revenue NUMERIC(12, 2) NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

INSERT INTO orders_raw (customer_tier, gross_amount, discount_rate)
VALUES
    ('enterprise', 1200.00, 0.10),
    ('growth', 450.00, 0.05),
    ('starter', 99.00, 0.00);

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'sentinelrca_readonly') THEN
        CREATE ROLE sentinelrca_readonly WITH LOGIN PASSWORD 'sentinel_ro_demo' NOCREATEDB NOCREATEROLE NOSUPERUSER;
    END IF;
END $$;

REVOKE CREATE ON SCHEMA public FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM sentinelrca_readonly;
GRANT USAGE ON SCHEMA public TO sentinelrca_readonly;
GRANT SELECT ON ALL TABLES IN SCHEMA public TO sentinelrca_readonly;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT ON TABLES TO sentinelrca_readonly;
ALTER ROLE sentinelrca_readonly SET default_transaction_read_only = on;
