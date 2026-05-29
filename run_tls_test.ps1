# run_tls_test.ps1 - TLS compare test (plain TCP vs mTLS)
# Run from project root: powershell -ExecutionPolicy Bypass -File .\run_tls_test.ps1
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

if (-not (Test-Path "certs/ca.crt")) {
    Write-Host "[*] Generating mTLS certificates..." -ForegroundColor Yellow
    python scripts/generate_certs.py
    if (-not (Test-Path "certs/ca.crt")) {
        Write-Host "[ERROR] Certificate generation failed." -ForegroundColor Red
        exit 1
    }
}

$env:ENABLE_V11_DEFENSE = "1"

Write-Host "=== [A] Plain TCP (ENABLE_TLS=0) ===" -ForegroundColor Cyan
$env:ENABLE_TLS = "0"
docker compose build interceptor ric xapp_normal
docker compose up -d --force-recreate ric interceptor
Start-Sleep -Seconds 5
docker compose run --rm xapp_normal
Write-Host "[OK] Plain TCP done. Check logs: transport=plain TCP" -ForegroundColor Green

Write-Host ""
Write-Host "=== [B] mTLS (ENABLE_TLS=1) ===" -ForegroundColor Cyan
$env:ENABLE_TLS = "1"
docker compose build
docker compose up -d --force-recreate ric interceptor
Start-Sleep -Seconds 5
docker compose run --rm xapp_normal
Write-Host "[OK] mTLS done. Check logs: transport=TLS+mTLS" -ForegroundColor Green

Write-Host ""
Write-Host "Compare: plain TCP has no encryption; mTLS requires valid client cert." -ForegroundColor Yellow
