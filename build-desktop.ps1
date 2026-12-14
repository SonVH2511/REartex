# Build the Windows x64 WebView2 client. Services and data are left alone.
[CmdletBinding()]
param([switch]$Check)

$ErrorActionPreference = 'Stop'
if ($env:OS -ne 'Windows_NT') {
    throw 'Use Windows PowerShell or PowerShell on Windows for this launcher.'
}

$root = $PSScriptRoot
$launcher = Join-Path $root 'REartex.exe'
$service = Join-Path $root 'artex.exe'
$goCommand = Get-Command go.exe -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1

function Show-DesktopReadiness {
    $ready = $false
    try {
        $health = Invoke-WebRequest -Uri 'http://127.0.0.1:8787/api/health' -UseBasicParsing -TimeoutSec 3 -MaximumRedirection 0
        $ready = $health.StatusCode -eq 200
    } catch {
        # A stopped service is normal on a build machine.
    }
    Write-Host "Windows client present: $(Test-Path -LiteralPath $launcher -PathType Leaf)"
    Write-Host "Local backend file present: $(Test-Path -LiteralPath $service -PathType Leaf)"
    Write-Host "Backend already responding on port 8787: $ready"
    if (-not $ready) {
        if (-not (Test-Path -LiteralPath $service -PathType Leaf)) {
            Write-Warning 'The launcher needs a running local service or artex.exe next to REartex.exe. See README > Windows desktop.'
        }
        if (-not (Test-Path -LiteralPath (Join-Path $root 'data\pgdata\PG_VERSION') -PathType Leaf)) {
            Write-Host 'No local database cluster found. The launcher expects an existing PostgreSQL service on port 5433 or an initialized data\pgdata folder.'
        }
    }
    Write-Host 'The window requires Microsoft Edge WebView2 Runtime.'
}

if ($Check) {
    Write-Host "Windows Go on PATH: $($null -ne $goCommand)"
    Show-DesktopReadiness
    return
}
if (-not $goCommand) {
    throw 'Windows go.exe is missing from PATH. Install Go 1.27.4 or newer on Windows and reopen PowerShell. A WSL installation is separate.'
}
if (Get-Process -Name REartex -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq $launcher }) {
    throw 'Use the tray menu > Exit REartex before rebuilding the open launcher.'
}

$go = $goCommand.Source
Push-Location -LiteralPath (Join-Path $root 'desktop')
try {
    $target = & $go env GOOS GOARCH
    if ($LASTEXITCODE -ne 0 -or ($target -join '/') -ne 'windows/amd64') {
        throw 'Use the Windows x64 Go toolchain required by desktop/go.mod. Check go env GOOS GOARCH.'
    }
    Write-Host '[1/2] Generating the Windows icon, version information and manifest...'
    & $go run github.com/tc-hib/go-winres@v0.3.3 make --arch amd64
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath '.\rsrc_windows_amd64.syso')) {
        throw 'Resource generation failed. Check the Go module download and desktop/winres/winres.json.'
    }
    Write-Host '[2/2] Building the WebView2 desktop client...'
    & $go build -trimpath -buildvcs=false -ldflags '-H=windowsgui -s -w' -o $launcher .
    if ($LASTEXITCODE -ne 0) { throw 'Desktop compilation failed. See the Go diagnostics above.' }
} finally {
    Pop-Location
}
Write-Host "Built $launcher"
Show-DesktopReadiness
