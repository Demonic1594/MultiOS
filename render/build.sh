#!/usr/bin/env bash
# Build mos-render (render/mos_render.cpp) for a Linux development machine:
# gfxstream's host renderer, at pinned AOSP commits, built standalone with
# its own CMake (docs/M3.md), then mos-render linked against it.
#
#   render/build.sh [WORK_DIR]        (default: build/gfxstream)
#
# Output: build/mos-render and build/libgfxstream_backend.so next to it (it
# finds the library through its rpath, $ORIGIN). The library is built once
# per set of pinned commits (WORK_DIR/lib keeps it, with the headers in the
# sources: all mos-render needs; WORK_DIR/out is only the build). Needs git, cmake, ninja,
# g++ (gfxstream's code doesn't build with this clang), python3, zlib and the
# EGL/GLES headers (Debian/Ubuntu: libegl-dev libgles-dev zlib1g-dev); at run
# time an EGL with GLES, e.g. Mesa's (libegl-mesa0 libgl1-mesa-dri: llvmpipe
# when there is no GPU).
set -euo pipefail
cd "$(dirname "$0")/.."
GFXSTREAM=d047a57228332d995d36600792fa9ccc26cf8ae6
AEMU=3c1ced8a369417db591eb7cd083af5bb2c317975
PROTOCOLS=0bebf63629eabe6837775243b1a157946b5fa22e
FLATBUFFERS=2023cbb0ba66b35be44da6d3ea3278d04cf52b25
LIBDRM=aa85ef05e1c3f8a79ef269761119bdc22e52e167
W=${1:-build/gfxstream}
mkdir -p "$W"
W=$(cd "$W" && pwd)
AOSP=https://android.googlesource.com/platform

STAMP="$GFXSTREAM $AEMU $PROTOCOLS $FLATBUFFERS $LIBDRM"
if [ ! -f "$W/lib/libgfxstream_backend.so" ] || [ "$(cat "$W/lib/stamp" 2>/dev/null)" != "$STAMP" ]; then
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
  fetch hardware/google/gfxstream "$AOSP/hardware/google/gfxstream" $GFXSTREAM
  fetch hardware/google/aemu "$AOSP/hardware/google/aemu" $AEMU
  fetch external/gfxstream-protocols "$AOSP/external/gfxstream-protocols" $PROTOCOLS
  fetch external/flatbuffers "$AOSP/external/flatbuffers" $FLATBUFFERS
  fetch external/libdrm "$AOSP/external/libdrm" $LIBDRM
  # ANGLE only provides the EGL headers here: the system's (Khronos) ones.
  mkdir -p "$W/external/angle/include"
  [ -d "$W/external/angle/include/EGL" ] || cp -r /usr/include/EGL /usr/include/KHR "$W/external/angle/include/"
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
  echo "$STAMP" >"$W/lib/stamp"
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
