# Builds a debug-signed Android APK for Saya Client (M8).
# Requirements:
#   - JDK 17+ (JAVA_HOME)
#   - Android SDK with platform 35 and build-tools 35.0.0 (ANDROID_HOME)
#   - Android NDK r27c (ANDROID_NDK_HOME or NDK_HOME), e.g. 27.2.12479018
#   - Rust targets: rustup target add aarch64-linux-android x86_64-linux-android
#   - Gradle 8.9 (GRADLE_HOME or gradle.bat in PATH)
# Usage: powershell -NoProfile -ExecutionPolicy Bypass -File scripts/build-android.ps1 [-Abis "arm64-v8a,x86_64"]
param(
    [string]$Abis = "arm64-v8a,x86_64"
)
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$android = Join-Path $root "android"
$jniLibs = Join-Path $android "app\src\main\jniLibs"
$ptRoot = if ($env:SAYA_LYREBIRD_DIR) { $env:SAYA_LYREBIRD_DIR } else { Join-Path $root "third_party\lyrebird\android" }

if (-not $env:ANDROID_HOME) { throw "ANDROID_HOME is not set" }
$ndkHome = if ($env:ANDROID_NDK_HOME) { $env:ANDROID_NDK_HOME } elseif ($env:NDK_HOME) { $env:NDK_HOME } else { $null }
if (-not $ndkHome) { throw "ANDROID_NDK_HOME (or NDK_HOME) is not set" }
if (-not $env:JAVA_HOME) { throw "JAVA_HOME is not set" }

$ndkBin = Join-Path $ndkHome "toolchains\llvm\prebuilt\windows-x86_64\bin"
if (-not (Test-Path $ndkBin)) {
    throw "NDK LLVM bin directory not found: $ndkBin (expected NDK r27c for Windows)"
}
$env:PATH = "$ndkBin;$env:PATH"

$triples = @()
if ($Abis -match "arm64-v8a") { $triples += "arm64-v8a" }
if ($Abis -match "x86_64") { $triples += "x86_64" }
if ($triples.Count -eq 0) { throw "No supported ABIs in '$Abis'" }

Push-Location $root
try {
    foreach ($abi in $triples) {
        switch ($abi) {
            "arm64-v8a" {
                $target = "aarch64-linux-android"
                $clang = Join-Path $ndkBin "aarch64-linux-android27-clang.cmd"
                $env:CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER = $clang
                $env:CC_aarch64_linux_android = $clang
                $env:AR_aarch64_linux_android = Join-Path $ndkBin "llvm-ar.exe"
            }
            "x86_64" {
                $target = "x86_64-linux-android"
                $clang = Join-Path $ndkBin "x86_64-linux-android27-clang.cmd"
                $env:CARGO_TARGET_X86_64_LINUX_ANDROID_LINKER = $clang
                $env:CC_x86_64_linux_android = $clang
                $env:AR_x86_64_linux_android = Join-Path $ndkBin "llvm-ar.exe"
            }
        }
        Write-Host "Rust: building $abi ($target) with NDK $ndkHome"
        & cargo build --release --target $target -p saya-mobile
        if ($LASTEXITCODE -ne 0) { throw "cargo build for $target failed ($LASTEXITCODE)" }
        $from = Join-Path $root "target\$target\release\libsaya_mobile.so"
        $toDir = Join-Path $jniLibs $abi
        New-Item -ItemType Directory -Force -Path $toDir | Out-Null
        Copy-Item $from (Join-Path $toDir "libsaya_mobile.so") -Force
        # Pluggable-transport binary (obfs4/snowflake/webtunnel) launched by Arti.
        $ptFrom = Join-Path $ptRoot "$abi\liblyrebird.so"
        if (-not (Test-Path $ptFrom)) {
            throw "PT binary not found: $ptFrom (set SAYA_LYREBIRD_DIR or populate third_party\lyrebird\android)"
        }
        Copy-Item $ptFrom (Join-Path $toDir "liblyrebird.so") -Force
    }
} finally {
    Pop-Location
}

$gradleExe = $null
$gradleCmd = Get-Command gradle.bat -ErrorAction SilentlyContinue
if ($gradleCmd) {
    $gradleExe = $gradleCmd.Source
} elseif ($env:GRADLE_HOME) {
    $gradleExe = Join-Path $env:GRADLE_HOME "bin\gradle.bat"
} else {
    throw "gradle.bat not found in PATH or GRADLE_HOME"
}
Push-Location $android
try {
    # Clean packaging avoids zipflinger's incremental-APK padding bloat after
    # native libraries change (24+ MB APK instead of the normal ~19 MB).
    & $gradleExe --no-daemon --console=plain :app:clean :app:assembleDebug
    if ($LASTEXITCODE -ne 0) { throw "gradle assembleDebug failed ($LASTEXITCODE)" }
} finally {
    Pop-Location
}

$outDir = Join-Path $root "dist\android"
New-Item -ItemType Directory -Force -Path $outDir | Out-Null
$apk = Join-Path $android "app\build\outputs\apk\debug\app-debug.apk"
if (-not (Test-Path $apk)) { throw "APK not found at $apk" }
$target = Join-Path $outDir "saya-client-android-debug.apk"
Copy-Item $apk $target -Force
Write-Host "APK: $target ($((Get-Item $target).Length) bytes)"
