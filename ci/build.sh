#!/usr/bin/env bash
# Build the probe for Android (arm64, x86_64) with the NDK, plus a host build.
set -euo pipefail
cd "$(dirname "$0")/.."
NDK="${ANDROID_NDK_LATEST_HOME:-${ANDROID_NDK_HOME:?set ANDROID_NDK_HOME}}"
BIN="$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin"
API=29
mkdir -p build
"$BIN/aarch64-linux-android$API-clang" -O2 -Wall -Wextra -Werror -o build/probe-android-arm64 probe/probe.c
"$BIN/x86_64-linux-android$API-clang" -O2 -Wall -Wextra -Werror -o build/probe-android-x86_64 probe/probe.c
cc -O2 -Wall -Wextra -Werror -o build/probe-host probe/probe.c
file build/*
