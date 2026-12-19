# Starts the privileged sayad daemon with a single UAC prompt.
# Usage: pwsh -File scripts/start-sayad.ps1 [-Path <sayad.exe>]
param(
    [string]$Path = (Join-Path (Split-Path -Parent $PSScriptRoot) "target\release\sayad.exe")
)
if (-not (Test-Path $Path)) {
    $alt = Join-Path (Split-Path -Parent $PSScriptRoot) "target\debug\sayad.exe"
    if (Test-Path $alt) { $Path = $alt } else { throw "sayad.exe not found; run cargo build -p sayad" }
}
Start-Process -FilePath $Path -Verb RunAs
Write-Host "sayad запускается с повышенными правами (один запрос UAC)."
Write-Host "TUI подключается к нему: saya-tui --remote (или SAYA_REMOTE=1); CLI: saya connect --remote ..."
