#!/usr/bin/env bash
# Build mos-render (render/mos_render.cpp): gfxstream's host renderer, at
# pinned AOSP commits, built standalone with its own CMake (docs/M3.md), and
# mos-render with it. render/gfxstream-strings.patch, on both: a VM's own GPU
# strings (docs/M5.md, step 2).
#
#   render/build.sh [WORK_DIR]                    a Linux development machine
#   render/build.sh android-arm64|android-x86_64  Android, with the NDK
#
# Linux (WORK_DIR default build/gfxstream): build/mos-render and
# build/libgfxstream_backend.so next to it (it finds the library through its
# rpath, $ORIGIN). The library is built once per set of pinned commits and
# version of the patch (WORK_DIR/lib keeps it, with the headers in the sources: all mos-render
# needs; WORK_DIR/out is only the build). Needs git, cmake, ninja, g++
# (gfxstream's code doesn't build with this clang), python3, zlib and the
# EGL/GLES headers (Debian/Ubuntu: libegl-dev libgles-dev zlib1g-dev); at run
# time an EGL with GLES, e.g. Mesa's (libegl-mesa0 libgl1-mesa-dri: llvmpipe
# when there is no GPU).
#
# Android (sources in build/gfxstream-android, patched by
# render/gfxstream-android.patch: gfxstream's CMake has no Android host): one
# program, build/mos-render-android-ABI, with the backend linked in. It needs
# only the NDK's libraries and, at run time, the system's EGL and GLES (the
# phone's GPU). Needs git, cmake, ninja, patch, python3 and the NDK
# ($ANDROID_NDK_LATEST_HOME or $ANDROID_NDK_HOME). A few minutes from scratch.
set -euo pipefail
cd "$(dirname "$0")/.."
GFXSTREAM=d047a57228332d995d36600792fa9ccc26cf8ae6
AEMU=3c1ced8a369417db591eb7cd083af5bb2c317975
PROTOCOLS=0bebf63629eabe6837775243b1a157946b5fa22e
FLATBUFFERS=2023cbb0ba66b35be44da6d3ea3278d04cf52b25
LIBDRM=aa85ef05e1c3f8a79ef269761119bdc22e52e167
AOSP=https://android.googlesource.com/platform
STAMP="$GFXSTREAM $AEMU $PROTOCOLS $FLATBUFFERS $LIBDRM"

case ${1:-} in
  android-arm64) target=android abi=arm64-v8a short=arm64; shift ;;
  android-x86_64) target=android abi=x86_64 short=x86_64; shift ;;
  *) target=linux ;;
esac
if [ $target = android ]; then W=build/gfxstream-android; else W=${1:-build/gfxstream}; fi
mkdir -p "$W"
W=$(cd "$W" && pwd)

# gfxstream's AOSP layout: hardware/google/{gfxstream,aemu}, external/*.
fetch() {  # DIR URL COMMIT
  local d="$W/$1"
  if [ "$(git -C "$d" rev-parse -q --verify HEAD 2>/dev/null || true)" = "$3" ]; then return; fi
  rm -rf "$d"
  git init -q "$d"
  git -C "$d" remote add origin "$2"
  git -C "$d" fetch -q --depth 1 origin "$3"
  git -C "$d" checkout -q FETCH_HEAD
}
sources() {  # EGL_HEADERS: the directory with EGL/ and KHR/
  fetch hardware/google/gfxstream "$AOSP/hardware/google/gfxstream" $GFXSTREAM
  fetch hardware/google/aemu "$AOSP/hardware/google/aemu" $AEMU
  fetch external/gfxstream-protocols "$AOSP/external/gfxstream-protocols" $PROTOCOLS
  fetch external/flatbuffers "$AOSP/external/flatbuffers" $FLATBUFFERS
  fetch external/libdrm "$AOSP/external/libdrm" $LIBDRM
  # ANGLE only provides the EGL headers here: the system's (Khronos) ones.
  mkdir -p "$W/external/angle/include"
  [ -d "$W/external/angle/include/EGL" ] || cp -r "$1/EGL" "$1/KHR" "$W/external/angle/include/"
}

# The patches (PATCH...), once per set of sources and version of them: the
# sources as fetched, then each patch in turn.
patched() {
  local want="$STAMP $(cat "$@" | sha256sum | cut -d' ' -f1)" p
  if [ "$(cat "$W/patched" 2>/dev/null)" = "$want" ]; then return; fi
  git -C "$W/hardware/google/gfxstream" checkout -q -- .
  git -C "$W/hardware/google/aemu" checkout -q -- .
  for p in "$@"; do patch -s -p1 -d "$W/hardware/google" <"$PWD/$p"; done
  echo "$want" >"$W/patched"
}

if [ $target = android ]; then
  NDK="${ANDROID_NDK_LATEST_HOME:-${ANDROID_NDK_HOME:?set ANDROID_NDK_HOME}}"
  sources "$NDK/toolchains/llvm/prebuilt/linux-x86_64/sysroot/usr/include"
  patched render/gfxstream-android.patch render/gfxstream-strings.patch
  cmake -S "$W/hardware/google/gfxstream" -B "$W/out-$short" -G Ninja -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_TOOLCHAIN_FILE="$NDK/build/cmake/android.toolchain.cmake" -DANDROID_ABI=$abi \
    -DANDROID_PLATFORM=android-29 -DDEPENDENCY_RESOLUTION=AOSP -DBUILD_STANDALONE=ON \
    -DMOS_RENDER_SOURCE="$PWD/render/mos_render.cpp" -DMOS_RENDER_INCLUDE="$PWD/runtime" >"$W/cmake-$short.log"
  ninja -C "$W/out-$short" -j"$(nproc)" mos-render
  mkdir -p build
  "$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin/llvm-strip" --strip-unneeded \
    -o "build/mos-render-android-$short" "$W/out-$short/mos-render"
  ls -la "build/mos-render-android-$short"
  exit
fi

LSTAMP="$STAMP $(sha256sum <render/gfxstream-strings.patch | cut -d' ' -f1)"
if [ ! -f "$W/lib/libgfxstream_backend.so" ] || [ "$(cat "$W/lib/stamp" 2>/dev/null)" != "$LSTAMP" ]; then
  sources /usr/include
  patched render/gfxstream-strings.patch
  # g++ 13 warns where gfxstream's -Werror was set for clang.
  for f in host/CMakeLists.txt host/vulkan/CMakeLists.txt; do
    f=$W/hardware/google/gfxstream/$f
    if grep -q '^\s*-Werror$' "$f"; then sed -i 's/^\(\s*\)-Werror$/\1-Wno-error/' "$f"; fi
  done

  export CC=gcc CXX=g++
  cmake -S "$W/hardware/google/gfxstream" -B "$W/out" -G Ninja -DCMAKE_BUILD_TYPE=Release \
    -DDEPENDENCY_RESOLUTION=AOSP -DBUILD_STANDALONE=ON >"$W/cmake.log"
  ninja -C "$W/out" -j"$(nproc)" gfxstream_backend

  mkdir -p "$W/lib"
  strip --strip-unneeded -o "$W/lib/libgfxstream_backend.so" "$W/out/libgfxstream_backend.so"
  echo "$LSTAMP" >"$W/lib/stamp"
fi

G=$W/hardware/google
inc=()
for d in gfxstream/include gfxstream/host/include gfxstream/host gfxstream/host/gl \
  gfxstream/host/gl/gl-host-common/include gfxstream/host/gl/glestranslator/include \
  gfxstream/host/gl/glestranslator/GLcommon/include gfxstream/host/gl/OpenGLESDispatch \
  gfxstream/host/gl/glsnapshot gfxstream/host/apigen-codec-common gfxstream/host/backend/include \
  gfxstream/host/features/include gfxstream/host/tracing/include gfxstream/host/vulkan \
  gfxstream/host/vulkan/cereal gfxstream/host/vulkan/cereal/common gfxstream/host/magma \
  gfxstream/common/utils/include gfxstream/common/vulkan/include gfxstream/common/etc/include \
  gfxstream/utils/include gfxstream/vulkan gfxstream/vulkan/cereal gfxstream/third-party/glm/include \
  gfxstream/third-party/renderdoc/include gfxstream/third-party/fuchsia/magma/include gfxstream \
  aemu/base/include aemu/host-common/include aemu/include aemu/snapshot/include aemu; do
  inc+=(-isystem "$G/$d")
done
mkdir -p build
cp "$W/lib/libgfxstream_backend.so" build/
g++ -std=gnu++17 -O2 -Wall -Wextra -Werror -DGFXSTREAM_ENABLE_HOST_GLES=1 -DVK_GFXSTREAM_STRUCTURE_TYPE_EXT \
  -I runtime "${inc[@]}" -o build/mos-render render/mos_render.cpp \
  -Lbuild -lgfxstream_backend -Wl,-rpath,'$ORIGIN' -lz -lpthread
ls -la build/mos-render build/libgfxstream_backend.so
