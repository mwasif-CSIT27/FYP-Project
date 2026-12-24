# ============================================================
#  DEFENSE GUARD — LIVE SYSTEM LAUNCHER
#  Starts the COMPLETE 6-layer system in LIVE environment:
#    Layer 1: Live Suricata sensor (real network capture)
#    Layer 2: Ingestion (live eve.json tailer + alert cache)
#    Layer 3: ML inference engine
#    Layer 4: 6-rule conflict-free fusion
#    Layer 5: Async XAI (TreeSHAP)
#    Layer 6: SIEM dashboard (http://127.0.0.1:8000)
#
#  This is NOT demo mode: Suricata runs on a live network
#  interface, no replay/simulation flags are used.
#
#  Usage:
#    .\start_live.ps1                 # select an interface interactively
#    .\start_live.ps1 -Interface "Ethernet"
#    .\start_live.ps1 -Check          # preflight check only, then exit
#    .\start_live.ps1 -Port 9000
# ============================================================
param(
    [string]$Interface = "",
    [int]$Port = 8000,
    [switch]$Check
)

$ErrorActionPreference = "Stop"
$RepoRoot = Resolve-Path (Join-Path $PSScriptRoot "..")
$VenvPython = Join-Path $RepoRoot ".venv\Scripts\python.exe"
$AppScript = Join-Path $PSScriptRoot "app.py"

Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "  DEFENSE GUARD - LIVE ENVIRONMENT LAUNCHER" -ForegroundColor Yellow
Write-Host "  (All 6 layers + Live Suricata sensor, no simulation)" -ForegroundColor Yellow
Write-Host "============================================================" -ForegroundColor Cyan

# --- 1. Virtual environment -----------------------------------
if (-not (Test-Path $VenvPython)) {
    Write-Host ""
    Write-Host "Python venv not found. Creating and installing dependencies..." -ForegroundColor Yellow
    Push-Location $RepoRoot
    try {
        & python -m venv .venv
        & $VenvPython -m pip install --upgrade pip
        & $VenvPython -m pip install -r (Join-Path $RepoRoot "nidps_pipeline\requirements.txt")
    }
    finally {
        Pop-Location
    }
}

# --- 2. Load .env (KEY=VALUE lines) into the process environment,
#        without overriding variables already set in the shell.
$EnvFile = Join-Path $RepoRoot ".env"
if (Test-Path $EnvFile) {
    Get-Content $EnvFile | ForEach-Object {
        $line = $_.Trim()
        if ($line -eq "" -or $line.StartsWith("#")) { return }
        if ($line -match "^([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$") {
            $name, $value = $Matches[1], $Matches[2]
            if ($null -eq (Get-Item "Env:$name" -ErrorAction SilentlyContinue)) {
                Set-Item "Env:$name" $value
            }
        }
    }
    Write-Host "Loaded configuration from .env" -ForegroundColor DarkGray
}

# --- 3. Preflight check of all 6 layers ------------------------
Write-Host ""
Write-Host "Running preflight check of all 6 layers..." -ForegroundColor Cyan
$checkArgs = @($AppScript, "--check", "--port", $Port.ToString())
& $VenvPython @checkArgs
$checkCode = $LASTEXITCODE
if ($checkCode -ne 0) {
    Write-Host ""
    Write-Host "PRE-FLIGHT CHECK FAILED. Fix the issues above and re-run." -ForegroundColor Red
    exit $checkCode
}

if ($Check) {
    Write-Host "Preflight OK. (Run without -Check to start the live system.)" -ForegroundColor Green
    exit 0
}

# --- 4. Start the complete live system -------------------------
Write-Host ""
Write-Host "Starting LIVE system: live Suricata capture -> all 6 layers..." -ForegroundColor Green
Write-Host "Dashboard: http://127.0.0.1:$Port  (Ctrl+C stops everything cleanly)" -ForegroundColor Green
Write-Host ""

$liveArgs = @($AppScript, "--port", $Port.ToString())
if ($Interface) {
    $liveArgs += @("--interface", $Interface)
}
& $VenvPython @liveArgs
exit $LASTEXITCODE
