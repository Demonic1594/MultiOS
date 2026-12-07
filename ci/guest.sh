#!/usr/bin/env bash
# Build a minimal guest tree from Google's Android 12 (API 31) emulator system
# image (checksums from the SDK repository manifest): the programs the M1, M2
# and M2b tests run (M2b: init, what it runs before servicemanager,
# hwservicemanager and lshal for HIDL, and qemu-props and the emulator's EGL
# for the goldfish pipe; M3: SurfaceFlinger, the boot animation and the
# emulator's composer and gralloc, with the HAL libraries they load), their
# libraries, the guest's dynamic linker and its selinuxfs view; M4: the
# image's own kernel identity (version, configuration) for the VM.
# Output: build/guest-<arch>.tar.gz (symlinks preserved).
#
#   ci/guest.sh x86_64|arm64 [WORKDIR]
set -euo pipefail
cd "$(dirname "$0")/.."
arch=${1:?x86_64 or arm64}
work=${2:-${RUNNER_TEMP:-/tmp}/mos-guest-$arch}
case "$arch" in
  x86_64) zip=x86_64-31_r05.zip sha1=58bff3cb182c79bbfe3980fe77b87b51b9f7ad71 ;;
  arm64) zip=arm64-v8a-31_r03.zip sha1=1052df2d0afc8fe57138db19d5ebd82d10c607da ;;
  *) echo "unknown arch $arch" >&2; exit 2 ;;
esac
mkdir -p "$work" build
if [ ! -f "$work/$zip" ]; then
  curl -fsSL --retry 3 -o "$work/$zip.part" "https://dl.google.com/android/repository/sys-img/android/$zip"
  echo "$sha1  $work/$zip.part" | sha1sum -c -
  mv "$work/$zip.part" "$work/$zip"
fi
img_dir=$(unzip -Z1 "$work/$zip" | grep '/system.img$')
kernel=$(unzip -Z1 "$work/$zip" | grep '/kernel-ranchu$')
unzip -o -q "$work/$zip" "$img_dir" "$kernel" -d "$work"
python3 -I tools/mkguest.py "$work/$img_dir" "$work/full" --kernel "$work/$kernel" \
  --only /system/bin/toybox /system/bin/sh /system/bin/getprop \
         /apex/com.android.runtime/bin/linkerconfig \
         /system/bin/servicemanager /system/bin/service /system/lib64/libbinder_ndk.so \
         /system/bin/init /system/bin/ueventd /system/bin/apexd /system/bin/toolbox \
         /system/bin/bootstrap/linkerconfig /system/bin/boringssl_self_test64 \
         /vendor/bin/boringssl_self_test64 /apex/com.android.conscrypt/bin/boringssl_self_test64 \
         /system/bin/bpfloader \
         /system/bin/hwservicemanager /system/bin/lshal \
         /vendor/bin/qemu-props /system/lib64/libEGL.so /system/lib64/libGLESv1_CM.so \
         /system/lib64/libGLESv2.so /vendor/lib64/egl/libEGL_emulation.so \
         /vendor/lib64/egl/libGLESv1_CM_emulation.so /vendor/lib64/egl/libGLESv2_emulation.so \
         /system/bin/surfaceflinger /system/bin/bootanimation /system/framework/framework-res.apk \
         /vendor/bin/hw/android.hardware.graphics.composer@2.3-service \
         /vendor/bin/hw/android.hardware.graphics.allocator@3.0-service \
         /vendor/lib64/hw/hwcomposer.ranchu.so \
         /vendor/lib64/hw/android.hardware.graphics.mapper@3.0-impl-ranchu.so \
  --out "$work/mini"
rm -f "$work/$img_dir" "$work/$kernel"
tar -C "$work/mini" -czf "build/guest-$arch.tar.gz" .
ls -la "build/guest-$arch.tar.gz"
