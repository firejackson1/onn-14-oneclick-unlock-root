#!/usr/bin/env bash
# Compile assets/native/ghostlock-coffey into assets/bin/arm64-v8a/ghostlock using Android NDK (r27d+ / API 35).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ASSETS_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
SRC_DIR="$ASSETS_DIR/native/ghostlock-coffey"
OUT_DIR="$ASSETS_DIR/bin/arm64-v8a"
OUT_BIN="$OUT_DIR/ghostlock"

NDK_ROOT="${NDK:-${ANDROID_NDK_HOME:-${ANDROID_NDK_ROOT:-}}}"
if [ -z "$NDK_ROOT" ] && [ -n "${ANDROID_SDK_ROOT:-}" ] && [ -d "$ANDROID_SDK_ROOT/ndk" ]; then
    NDK_ROOT="$(find "$ANDROID_SDK_ROOT/ndk" -mindepth 1 -maxdepth 1 -type d | sort -V | tail -n 1)"
fi
if [ -z "$NDK_ROOT" ] && [ -d "$HOME/Android/Sdk/ndk" ]; then
    NDK_ROOT="$(find "$HOME/Android/Sdk/ndk" -mindepth 1 -maxdepth 1 -type d | sort -V | tail -n 1)"
fi

if [ -z "$NDK_ROOT" ]; then
    echo "Error: Set ANDROID_NDK_HOME=/path/to/android-ndk-r27d (or NDK=...) first." >&2
    exit 1
fi

mkdir -p "$OUT_DIR"
make -C "$SRC_DIR" ANDROID_NDK_HOME="$NDK_ROOT" clean all
cp -f "$SRC_DIR/ghostlock" "$OUT_BIN"
chmod 755 "$OUT_BIN"

sha256sum "$OUT_BIN"
