#!/usr/bin/env bash
set -euo pipefail

echo "==> 1. Installing Python dependencies..."
uv sync --locked --python 3.12 --extra dev

echo "==> 2. Generating standard and hard incident bundles..."
uv run python synthetic_incidents/generator.py
uv run python synthetic_incidents/hard_generator.py

echo "==> 3. Building React dashboard..."
(cd frontend && (npm ci || npm install) && npm run build)

echo "==> 4. Running full verification & evaluation suite..."
uv run sentinelrca verify --no-generate --output artifacts/verification_report.json

echo "==> Done! Launch dashboard with: uv run sentinelrca serve"
