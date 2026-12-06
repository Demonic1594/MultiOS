#!/usr/bin/env bash
# Build the M0 probe, the runtime (mos-run) and the M2 test program
# (mos-bindertest, a guest program) for Android (arm64, x86_64) with the NDK,
# plus host builds, and mos32 (a static 32-bit program: armv7 and i686) that
# tells whether a device runs 32-bit code.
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
  "$BIN/$arch-linux-android$API-clang" $CFLAGS -o "build/mos-bindertest-android-$short" tests/bindertest.c -lbinder_ndk
done
"$BIN/armv7a-linux-androideabi$API-clang" $CFLAGS -static -s -o build/mos32-android-arm tests/mos32.c
"$BIN/i686-linux-android$API-clang" $CFLAGS -static -s -o build/mos32-android-x86 tests/mos32.c
cc $CFLAGS -o build/probe-host probe/probe.c
cc $CFLAGS -fPIE -pie -o build/mos-run-host runtime/*.c
file build/*
