# ARTEX Local Launcher (PostgreSQL 16 portable + ARTEX Embedded Server + RE Tools)
param(
    [string]$Addr = "127.0.0.1:8787",
    [string]$Proxy = "127.0.0.1:8788",
    [switch]$StopOnly
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
$PgBin = $env:ARTEX_PG_BIN
if (-not $PgBin) { $PgBin = Split-Path -Parent (Get-Command pg_ctl.exe -CommandType Application -ErrorAction Stop).Source }
$PgData = Join-Path $Root "data\pgdata"
$PgLog = Join-Path $Root "data\postgres.log"


if ($StopOnly) {
    Get-Process -Name "artex" -ErrorAction SilentlyContinue | Stop-Process -Force
    if (Test-Path (Join-Path $PgBin "pg_ctl.exe")) {
        & (Join-Path $PgBin "pg_ctl.exe") -D $PgData stop -m fast 2>$null
    }
    Write-Host "[artex] Stopped ARTEX and local PostgreSQL."
    exit 0
}

# Ensure PostgreSQL is running on 127.0.0.1:5433
$pgStatus = & (Join-Path $PgBin "pg_isready.exe") -h 127.0.0.1 -p 5433 -U artex 2>&1
if ($LASTEXITCODE -ne 0) {
    Write-Host "[artex] Starting local PostgreSQL 16 on 127.0.0.1:5433..."
    & (Join-Path $PgBin "pg_ctl.exe") -D $PgData -l $PgLog start
    Start-Sleep -Seconds 2
} else {
    Write-Host "[artex] PostgreSQL is already accepting connections on 127.0.0.1:5433."
}

$Bin = Join-Path $Root "artex.exe"
if (-not (Test-Path $Bin)) {
    throw "Missing $Bin — build with: go build -tags embedui -o artex.exe ./cmd/artex"
}

Write-Host "[artex] Starting ARTEX on http://$Addr ..."
Set-Location $Root
& $Bin -addr $Addr -proxy $Proxy
