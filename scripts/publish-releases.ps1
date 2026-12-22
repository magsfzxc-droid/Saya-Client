# Copies built release artifacts into releases/ for convenient download
# and regenerates SHA256SUMS.txt.
# Usage: powershell -NoProfile -ExecutionPolicy Bypass -File scripts\publish-releases.ps1
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$releases = Join-Path $root "releases"
New-Item -ItemType Directory -Force -Path $releases | Out-Null

$sources = @(
    @{ From = "dist\Saya-Client-windows-x64.zip"; To = "Saya-Client-windows-x64.zip" },
    @{ From = "dist\android\saya-client-android-debug.apk"; To = "saya-client-android-debug.apk" }
)

$published = @()
foreach ($item in $sources) {
    $from = Join-Path $root $item.From
    if (-not (Test-Path $from)) {
        Write-Warning "Artifact not found, skipped: $from"
        continue
    }
    $to = Join-Path $releases $item.To
    Copy-Item $from $to -Force
    $hash = (Get-FileHash $to -Algorithm SHA256).Hash.ToLowerInvariant()
    $size = (Get-Item $to).Length
    $published += "$hash  $($item.To)"
    Write-Host "Published: $to ($size bytes, sha256 $hash)"
}

if ($published.Count -gt 0) {
    Set-Content -Path (Join-Path $releases "SHA256SUMS.txt") -Value $published -Encoding Ascii
    Write-Host "Checksums: $(Join-Path $releases 'SHA256SUMS.txt')"
}
