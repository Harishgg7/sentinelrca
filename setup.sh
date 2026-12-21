#!/usr/bin/env bash
set -euo pipefail

echo "==> Setting up SentinelRCA..."
uv sync --python 3.12 --extra dev
uv run python synthetic_incidents/generator.py
uv run python synthetic_incidents/hard_generator.py
uv run sentinelrca export-schemas
uv run sentinelrca validate-playbooks
uv run sentinelrca eval --output artifacts/eval_outcome_02.json
uv run sentinelrca eval --bundles-dir synthetic_incidents/hard_bundles --labels synthetic_incidents/hard_eval_labels.json --output artifacts/eval_hard.json

echo "==> Building React dashboard..."
(cd frontend && (npm ci || npm install) && npm run build)

echo "==> Running tests..."
uv run pytest -q

echo "==> Done! Launch dashboard with: uv run sentinelrca serve"
