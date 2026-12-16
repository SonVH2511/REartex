# Build the unified Windows x64 REartex.exe (desktop WebView2 UI + embedded REartex server).
# Services, configuration, and database files are left untouched.
[CmdletBinding()]
param(
    [switch]$Check,
    [switch]$BuildUI
)

$ErrorActionPreference = 'Stop'
if ($env:OS -ne 'Windows_NT') {
    throw 'Use Windows PowerShell or PowerShell on Windows to build REartex.exe.'
}

$root = $PSScriptRoot
$appBinary = Join-Path $root 'REartex.exe'
$embeddedDist = Join-Path $root 'server\webui\dist\index.html'
$versionFile = Join-Path $root 'VERSION'
$goCommand = Get-Command go.exe -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1

function Show-DesktopReadiness {
    $ready = $false
    try {
        $health = Invoke-WebRequest -Uri 'http://127.0.0.1:8787/api/health' -UseBasicParsing -TimeoutSec 3 -MaximumRedirection 0
        $ready = $health.StatusCode -eq 200
    } catch {
        # A stopped service is normal on a build machine.
    }
    Write-Host "Unified REartex.exe present: $(Test-Path -LiteralPath $appBinary -PathType Leaf)"
    Write-Host "Embedded frontend assets present: $(Test-Path -LiteralPath $embeddedDist -PathType Leaf)"
    Write-Host "Backend already responding on port 8787: $ready"
    if (-not (Test-Path -LiteralPath $embeddedDist -PathType Leaf)) {
        Write-Warning 'server\webui\dist is missing. Run .\build-desktop.ps1 -BuildUI or export web\out into server\webui\dist before building REartex.exe.'
    }
    if (-not $ready -and -not (Test-Path -LiteralPath (Join-Path $root 'data\pgdata\PG_VERSION') -PathType Leaf)) {
        Write-Host 'No local database cluster found. REartex.exe expects an existing PostgreSQL service on port 5433 or an initialized data\pgdata folder.'
    }
    Write-Host 'The desktop window requires Microsoft Edge WebView2 Runtime.'
}

if ($Check) {
    Write-Host "Windows Go on PATH: $($null -ne $goCommand)"
    Show-DesktopReadiness
    return
}
if (-not $goCommand) {
    throw 'Windows go.exe is missing from PATH. Install Go 1.26.11 or newer on Windows and reopen PowerShell. A WSL installation is separate.'
}
if (Get-Process -Name REartex -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq $appBinary }) {
    throw 'Exit REartex (tray menu -> Exit REartex / Exit desktop) before rebuilding REartex.exe.'
}

if ($BuildUI) {
    Write-Host '[0/3] Exporting static web UI into server\webui\dist...'
    Push-Location -LiteralPath (Join-Path $root 'web')
    try {
        $env:NEXT_EXPORT = '1'
        & npx next build
        if ($LASTEXITCODE -ne 0) { throw 'Frontend static export failed.' }
    } finally {
        Pop-Location
    }
    $distDir = Join-Path $root 'server\webui\dist'
    if (Test-Path -LiteralPath $distDir) {
        Remove-Item -LiteralPath $distDir -Recurse -Force
    }
    Copy-Item -LiteralPath (Join-Path $root 'web\out') -Destination $distDir -Recurse -Force
}

if (-not (Test-Path -LiteralPath $embeddedDist -PathType Leaf)) {
    throw 'server\webui\dist\index.html is missing. Re-run with -BuildUI to export and embed the frontend.'
}

$version = '1.3.0'
if (Test-Path -LiteralPath $versionFile -PathType Leaf) {
    $rawVer = (Get-Content -LiteralPath $versionFile -Raw).Trim()
    if ($rawVer) { $version = $rawVer }
}

$go = $goCommand.Source
Push-Location -LiteralPath (Join-Path $root 'desktop')
try {
    $target = & $go env GOOS GOARCH
    if ($LASTEXITCODE -ne 0 -or ($target -join '/') -ne 'windows/amd64') {
        throw 'Use the Windows x64 Go toolchain. Check go env GOOS GOARCH.'
    }
    Write-Host '[1/2] Generating the Windows icon, version information and manifest...'
    & $go run github.com/tc-hib/go-winres@v0.3.3 make --arch amd64
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath '.\rsrc_windows_amd64.syso')) {
        throw 'Resource generation failed. Check the Go module download and desktop/winres/winres.json.'
    }
} finally {
    Pop-Location
}

Push-Location -LiteralPath $root
try {
    Write-Host "[2/2] Building unified single-binary REartex.exe (v$version, -tags embedui)..."
    $env:CGO_ENABLED = '0'
    & $go build -tags embedui -trimpath -ldflags "-H=windowsgui -s -w -X main.version=$version" -o $appBinary ./desktop
    if ($LASTEXITCODE -ne 0) { throw 'Unified REartex.exe compilation failed. See the Go diagnostics above.' }
} finally {
    Pop-Location
}

Write-Host "Built $appBinary"
Show-DesktopReadiness
