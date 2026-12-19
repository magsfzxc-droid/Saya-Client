# Installs a built portable bundle into %LOCALAPPDATA%\Saya\app.
# Usage: pwsh -File scripts/install.ps1 [-Source <dir>]
param(
    [string]$Source = (Join-Path (Split-Path -Parent $PSScriptRoot) "dist\Saya")
)
$ErrorActionPreference = "Stop"
if (-not (Test-Path (Join-Path $Source "saya.exe"))) {
    throw "Source bundle not found: $Source. Run scripts/build-release.ps1 first."
}
$dest = Join-Path $env:LOCALAPPDATA "Saya\app"
New-Item -ItemType Directory -Force -Path $dest | Out-Null
Copy-Item -Recurse -Force (Join-Path $Source "*") $dest
Write-Host "Saya Client installed to $dest"
Write-Host "Run: $dest\saya-tui.exe  (or $dest\saya-tui.exe --remote with scripts\start-sayad.ps1)"
Write-Host "Uninstall: remove $dest and %LOCALAPPDATA%\Saya"
