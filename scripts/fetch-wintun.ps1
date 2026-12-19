# Fetches the official signed Wintun DLL into assets/wintun/.
#
# Usage: pwsh -File scripts/fetch-wintun.ps1 [-Dest <dir>]
#
# The archive SHA-256 is pinned; a mismatch aborts the script.

param(
    [string]$Dest = (Join-Path (Split-Path -Parent $PSScriptRoot) "assets/wintun")
)

$ErrorActionPreference = "Stop"

$version  = "0.14.1"
$url      = "https://www.wintun.net/builds/wintun-$version.zip"
$expected = "07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51"

$tmpZip = Join-Path $env:TEMP "wintun-$version.zip"
$tmpDir = Join-Path $env:TEMP "wintun-$version"

Write-Host "Downloading $url"
Invoke-WebRequest -Uri $url -OutFile $tmpZip

$hash = (Get-FileHash -Algorithm SHA256 -Path $tmpZip).Hash.ToLowerInvariant()
if ($hash -ne $expected) {
    throw "SHA-256 mismatch for wintun-$version.zip: got $hash, expected $expected"
}
Write-Host "SHA-256 verified"

if (Test-Path $tmpDir) { Remove-Item -Recurse -Force $tmpDir }
Expand-Archive -Path $tmpZip -DestinationPath $tmpDir -Force

$amd64Dir = Join-Path $Dest "amd64"
New-Item -ItemType Directory -Force -Path $amd64Dir | Out-Null

Copy-Item (Join-Path $tmpDir "wintun/bin/amd64/wintun.dll") (Join-Path $amd64Dir "wintun.dll") -Force
Copy-Item (Join-Path $tmpDir "wintun/LICENSE.txt") (Join-Path $Dest "LICENSE-WINTUN.txt") -Force

Write-Host "Wintun $version installed to $Dest"
