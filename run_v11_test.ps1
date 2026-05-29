# run_v11_test.ps1 - Full v1.1 test (defense ON, all attacks)
# Run from project root: powershell -ExecutionPolicy Bypass -File .\run_v11_test.ps1
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

$env:ENABLE_V11_DEFENSE = "1"
$env:ENABLE_TLS = "0"

Write-Host "=== O-RAN v1.1 Full Test (Defense ON / TLS OFF) ===" -ForegroundColor Cyan
Write-Host "[*] Clearing old logs..."
if (Test-Path "logs/results.jsonl") { Remove-Item "logs/results.jsonl" -Force }

docker compose build
docker compose up -d --force-recreate ric interceptor
Start-Sleep -Seconds 5

Write-Host "[*] Normal xApp..."
docker compose up xapp_normal

Write-Host "[*] v1.0 attacks..."
docker compose --profile attack up xapp_malicious

Write-Host "[*] v1.1 extended attacks..."
docker compose --profile attack-ext up xapp_replay xapp_slow_exhaust xapp_unauthorized_sub xapp_anomaly_kpi

Write-Host ""
Write-Host "=== Reports ===" -ForegroundColor Green
python analyze_results_v11.py
python visualize_results.py

Write-Host "Charts: logs/charts/" -ForegroundColor Yellow
