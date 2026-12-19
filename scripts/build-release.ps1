# Builds release binaries (saya.exe, saya-tui.exe) and packs a portable zip.
# Usage: pwsh -File scripts/build-release.ps1
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$dist = Join-Path $root "dist"
cargo build --release -p saya-cli -p saya-tui --manifest-path (Join-Path $root "Cargo.toml")
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
New-Item -ItemType Directory -Force -Path $dist | Out-Null
$stage = Join-Path $dist "Saya"
Remove-Item -Recurse -Force $stage -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force -Path $stage | Out-Null
Copy-Item (Join-Path $root "target\release\saya.exe") $stage
Copy-Item (Join-Path $root "target\release\saya-tui.exe") $stage
$sayad = Join-Path $root "target\release\sayad.exe"
if (Test-Path $sayad) { Copy-Item $sayad $stage }
Copy-Item (Join-Path $root "README.md"), (Join-Path $root "LICENSE") $stage
$wintun = Join-Path $root "assets\wintun\amd64\wintun.dll"
if (Test-Path $wintun) {
    New-Item -ItemType Directory -Force -Path (Join-Path $stage "assets\wintun\amd64") | Out-Null
    Copy-Item $wintun (Join-Path $stage "assets\wintun\amd64\wintun.dll")
}
$zip = Join-Path $dist "Saya-Client-windows-x64.zip"
Remove-Item -Force $zip -ErrorAction SilentlyContinue
Compress-Archive -Path $stage -DestinationPath $zip
Write-Host "Packed: $zip"
