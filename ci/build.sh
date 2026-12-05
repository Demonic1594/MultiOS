#!/usr/bin/env bash
# Build the M0 probe and the M1 runtime (mos-run) for Android (arm64, x86_64)
# with the NDK, plus host builds.
#
# mos-run must be position-independent: some guest programs (e.g. Android's
# static linkerconfig) are fixed-address executables that need the low
# addresses a non-PIE launcher would occupy.
set -euo pipefail
cd "$(dirname "$0")/.."
NDK="${ANDROID_NDK_LATEST_HOME:-${ANDROID_NDK_HOME:?set ANDROID_NDK_HOME}}"
BIN="$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin"
API=29
CFLAGS="-O2 -Wall -Wextra -Werror"
mkdir -p build
for arch in aarch64 x86_64; do
  short=$([ "$arch" = aarch64 ] && echo arm64 || echo x86_64)
  "$BIN/$arch-linux-android$API-clang" $CFLAGS -o "build/probe-android-$short" probe/probe.c
  "$BIN/$arch-linux-android$API-clang" $CFLAGS -fPIE -pie -o "build/mos-run-android-$short" runtime/*.c
done
cc $CFLAGS -o build/probe-host probe/probe.c
cc $CFLAGS -fPIE -pie -o build/mos-run-host runtime/*.c
file build/*
