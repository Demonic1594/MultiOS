#!/usr/bin/env bash
# Build the M0 probe, the runtime (mos-run), the M2 test program
# (mos-bindertest, a guest program) and the image unpacker (mos-unpack) for
# Android (arm64, x86_64) with the NDK, plus host builds.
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
  "$BIN/$arch-linux-android$API-clang" $CFLAGS -o "build/mos-unpack-android-$short" tools/unpack.c -lz
done
cc $CFLAGS -o build/probe-host probe/probe.c
cc $CFLAGS -fPIE -pie -o build/mos-run-host runtime/*.c
[ -e /usr/include/zlib.h ] || sudo apt-get install -y -q zlib1g-dev  # the host's mos-unpack
cc $CFLAGS -o build/mos-unpack-host tools/unpack.c -lz
file build/*
