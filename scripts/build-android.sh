#!/usr/bin/env bash
# Builds the Android APK for Saya Client (M8) on Linux/macOS.
# Requirements: JDK 17+, Android SDK (platform 35, build-tools 35.0.0),
# Android NDK r27c (ANDROID_NDK_HOME), cargo-ndk, Rust Android targets.
# Usage: scripts/build-android.sh [arm64-v8a,x86_64]
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ABIS="${1:-arm64-v8a,x86_64}"
ANDROID="$ROOT/android"
JNI="$ANDROID/app/src/main/jniLibs"

: "${ANDROID_HOME:?ANDROID_HOME is required}"
: "${ANDROID_NDK_HOME:=${ANDROID_NDK_HOME:-${NDK_HOME:-}}}"
if [ -z "$ANDROID_NDK_HOME" ]; then echo "ANDROID_NDK_HOME is required" >&2; exit 1; fi
export ANDROID_NDK_HOME

args=()
PT_ROOT="${SAYA_LYREBIRD_DIR:-$ROOT/third_party/lyrebird/android}"
IFS=',' read -ra parts <<< "$ABIS"
for abi in "${parts[@]}"; do
  if [ -n "$abi" ]; then
    args+=(-t "$abi")
    mkdir -p "$JNI/$abi"
    cp "$PT_ROOT/$abi/liblyrebird.so" "$JNI/$abi/liblyrebird.so"
  fi
done
mkdir -p "$JNI"
cd "$ROOT"
cargo ndk "${args[@]}" -o "$JNI" build --release -p saya-mobile

cd "$ANDROID"
GRADLE_BIN="${GRADLE_BIN:-gradle}"
"$GRADLE_BIN" --no-daemon :app:assembleDebug
mkdir -p "$ROOT/dist/android"
find "$ANDROID/app/build/outputs/apk" -name '*.apk' -not -path '*androidTest*' | while read -r apk; do
  cp -f "$apk" "$ROOT/dist/android/saya-client-android-debug.apk"
  echo "APK: $ROOT/dist/android/saya-client-android-debug.apk"
done
