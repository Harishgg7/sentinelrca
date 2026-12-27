# One-command setup for SentinelRCA (Windows PowerShell)
$ErrorActionPreference = "Stop"

Write-Host "==> 1. Installing Python dependencies..." -ForegroundColor Cyan
uv sync --locked --python 3.12 --extra dev

Write-Host "==> 2. Generating standard and hard incident bundles..." -ForegroundColor Cyan
uv run python synthetic_incidents/generator.py
uv run python synthetic_incidents/hard_generator.py

Write-Host "==> 3. Building React dashboard..." -ForegroundColor Cyan
Push-Location frontend
if (Test-Path package-lock.json) { npm ci } else { npm install }
npm run build
Pop-Location

Write-Host "==> 4. Running full verification & evaluation suite..." -ForegroundColor Cyan
uv run sentinelrca verify --no-generate --output artifacts/verification_report.json

Write-Host "==> Done! Launch dashboard with: uv run sentinelrca serve" -ForegroundColor Green
