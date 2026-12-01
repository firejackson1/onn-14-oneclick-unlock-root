#!/usr/bin/env bash
# Compile assets/native/unlock_once_sna.c using Android NDK r28c (or $NDK / $ANDROID_SDK_ROOT).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ASSETS_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"

NDK_ROOT="${NDK:-${ANDROID_NDK_HOME:-}}"
if [ -z "$NDK_ROOT" ] && [ -n "${ANDROID_SDK_ROOT:-}" ] && [ -d "$ANDROID_SDK_ROOT/ndk" ]; then
    NDK_ROOT="$(find "$ANDROID_SDK_ROOT/ndk" -mindepth 1 -maxdepth 1 -type d | sort -V | tail -n 1)"
fi
if [ -z "$NDK_ROOT" ] && [ -d "$HOME/Android/Sdk/ndk" ]; then
    NDK_ROOT="$(find "$HOME/Android/Sdk/ndk" -mindepth 1 -maxdepth 1 -type d | sort -V | tail -n 1)"
fi

if [ -z "$NDK_ROOT" ]; then
    echo "Error: Set NDK=/path/to/android-ndk-r28c first." >&2
    exit 1
fi

CLANG="$NDK_ROOT/toolchains/llvm/prebuilt/linux-x86_64/bin/armv7a-linux-androideabi28-clang"
"$CLANG" -std=c11 -D_GNU_SOURCE -O2 -Wall -Wextra -Werror -fPIE -pie \
    "$ASSETS_DIR/native/unlock_once_sna.c" \
    -o "$ASSETS_DIR/bin/armeabi-v7a/unlock_once_sna"

sha256sum "$ASSETS_DIR/bin/armeabi-v7a/unlock_once_sna"
