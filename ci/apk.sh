#!/usr/bin/env bash
# Build the test app (build/multios-test-ARCH.apk) without Gradle: aapt2 link
# (manifest + assets), javac, d8, zip in classes.dex and the native programs,
# zipalign, apksigner. Inputs: build/mos-run-android-ARCH,
# build/mos-bindertest-android-ARCH, build/mos-render-android-ARCH,
# build/mos-unpack-android-ARCH, build/guest-ARCH.tar.gz and
# build/overlay-ARCH.tar.gz (ci/build.sh, render/build.sh, ci/guest.sh),
# tests/m1.sh, tests/m2.sh, tests/m2b.sh, tests/m5.sh, app/.
#
#   ci/apk.sh arm64|x86_64
#
# Pinned SDK build-tools and platform are downloaded once (SHA-1 checked) into
# $MOS_SDK_DIR (default build/android-sdk). Needs a JDK (javac, keytool).
# The APK is signed with $MOS_SIGNING_KEY (default build/signing/multios-test.p12),
# created here if missing. CI keeps the phone build's key in its cache
# (.github/workflows/ci.yml), so each new build installs over the previous one
# and keeps the app's data, the downloaded Android image included. The key is
# never committed: the repository is public. GitHub drops a cache unused for 7
# days; the next build then has a new key and needs one uninstall.
set -euo pipefail
cd "$(dirname "$0")/.."
arch=${1:?usage: ci/apk.sh arm64|x86_64}
case $arch in
  arm64) abi=arm64-v8a ;;
  x86_64) abi=x86_64 ;;
  *) echo "unknown arch $arch" >&2; exit 2 ;;
esac

# The newest stable SDK: the app gets the strictest app SELinux domain
# (untrusted_app), the one a new app is published with.
TARGET_SDK=37
MIN_SDK=29
SDK=${MOS_SDK_DIR:-build/android-sdk}
fetch() {  # ZIP SHA1 DIR: unpack the zip's single top-level dir as $SDK/DIR
  [ -d "$SDK/$3" ] && return
  mkdir -p "$SDK"
  curl -fsSL --retry 3 -o "$SDK/$1" "https://dl.google.com/android/repository/$1"
  echo "$2  $SDK/$1" | sha1sum -c --quiet -
  rm -rf "$SDK/unpack" && mkdir "$SDK/unpack"
  unzip -q "$SDK/$1" -d "$SDK/unpack"
  mv "$SDK/unpack/"* "$SDK/$3"
  rm -rf "$SDK/unpack" "$SDK/$1"
}
fetch build-tools_r37_linux.zip 70954e99f4c3d9d46ee70fa32624672fe7cd6ebe build-tools-37.0.0
fetch platform-37.0_r02.zip ed8ebf7f8822a4de5686d427f237d2fa30ff7410 android-37.0
BT=$SDK/build-tools-37.0.0
JAR=$SDK/android-37.0/android.jar

out=build/app-$arch
apk=build/multios-test-$arch.apk
rm -rf "$out"
mkdir -p "$out/assets" "$out/classes" "$out/dex" "$out/lib/$abi"
cp "build/guest-$arch.tar.gz" "$out/assets/guest.tar.gz"
cp tests/m1.sh tests/m2.sh tests/m2b.sh tests/m5.sh "$out/assets/"
cp "build/mos-bindertest-android-$arch" "$out/assets/mos-bindertest"
cp "build/mos-run-android-$arch" "$out/lib/$abi/libmosrun.so"
cp "build/mos-render-android-$arch" "$out/lib/$abi/libmosrender.so"
cp "build/mos-unpack-android-$arch" "$out/lib/$abi/libmosunpack.so"
# The full VM (FullVm.java): Google's zip for this ABI (as ci/guest.sh fetches
# it: name and SHA-1) and the configuration mkguest wrote for its tree.
cp "build/overlay-$arch.tar.gz" "$out/assets/overlay.tar.gz"
image=$(sed -n "s/^  $arch) zip=\([^ ]*\) sha1=\([0-9a-f]*\) ;;\$/\1 \2/p" ci/guest.sh)
[ -n "$image" ] || { echo "no image for $arch in ci/guest.sh" >&2; exit 1; }
echo "$image" > "$out/assets/image.txt"

# CI checkouts are shallow, so prefer the run number there.
version_code=${GITHUB_RUN_NUMBER:-$(git rev-list --count HEAD 2>/dev/null || echo 1)}
version_name=$(git rev-parse --short HEAD 2>/dev/null || echo dev)
"$BT/aapt2" link -o "$out/unsigned.apk" -I "$JAR" \
  --manifest app/AndroidManifest.xml -A "$out/assets" \
  --min-sdk-version $MIN_SDK --target-sdk-version $TARGET_SDK \
  --version-code "$version_code" --version-name "$version_name" --debug-mode
javac -nowarn --release 11 -cp "$JAR" -d "$out/classes" $(find app/src -name '*.java')
"$BT/d8" --release --min-api $MIN_SDK --lib "$JAR" --output "$out/dex" \
  $(find "$out/classes" -name '*.class')
(cd "$out/dex" && zip -q ../unsigned.apk classes.dex)
(cd "$out" && zip -q unsigned.apk "lib/$abi/libmosrun.so" "lib/$abi/libmosrender.so" "lib/$abi/libmosunpack.so")
"$BT/zipalign" -f 4 "$out/unsigned.apk" "$out/aligned.apk"

ks=${MOS_SIGNING_KEY:-build/signing/multios-test.p12}
if [ ! -f "$ks" ]; then
  echo "no signing key at $ks: making a new one (this build won't install over older ones)"
  mkdir -p "$(dirname "$ks")"
  keytool -genkeypair -keystore "$ks" -storetype PKCS12 -storepass android -keypass android \
    -alias multios-test -keyalg RSA -keysize 2048 -validity 18250 \
    -dname "CN=MultiOS test" 2>/dev/null
fi
"$BT/apksigner" sign --ks "$ks" --ks-pass pass:android --ks-key-alias multios-test \
  --out "$apk" "$out/aligned.apk"
"$BT/apksigner" verify --print-certs "$apk" | grep "SHA-256"
"$BT/aapt2" dump badging "$apk" | grep -E "^(package|minSdkVersion|targetSdkVersion|application-debuggable|native-code)"
ls -la "$apk"
