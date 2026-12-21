# One-command setup for SentinelRCA (Windows PowerShell)
$ErrorActionPreference = "Stop"

Write-Host "==> Setting up SentinelRCA..." -ForegroundColor Cyan
uv sync --python 3.12 --extra dev
uv run python synthetic_incidents/generator.py
uv run python synthetic_incidents/hard_generator.py
uv run sentinelrca export-schemas
uv run sentinelrca validate-playbooks
uv run sentinelrca eval --output artifacts/eval_outcome_02.json
uv run sentinelrca eval --bundles-dir synthetic_incidents/hard_bundles --labels synthetic_incidents/hard_eval_labels.json --output artifacts/eval_hard.json

Write-Host "==> Building React dashboard..." -ForegroundColor Cyan
Push-Location frontend
if (Test-Path package-lock.json) { npm ci } else { npm install }
npm run build
Pop-Location

Write-Host "==> Running tests..." -ForegroundColor Cyan
uv run pytest -q

Write-Host "==> Done! Launch dashboard with: uv run sentinelrca serve" -ForegroundColor Green
