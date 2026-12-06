#!/usr/bin/env bash
# Build the test app (build/multios-test-ARCH.apk) without Gradle: aapt2 link
# (manifest + assets), javac, d8, zip in classes.dex and the native lib,
# zipalign, apksigner. Inputs: build/mos-run-android-ARCH,
# build/mos-bindertest-android-ARCH, build/mos32-android-{arm,x86} and
# build/guest-ARCH.tar.gz (ci/build.sh,
# ci/guest.sh), tests/m1.sh, tests/m2.sh, tests/m2b.sh, app/.
#
#   ci/apk.sh arm64|x86_64
#
# Pinned SDK build-tools and platform are downloaded once (SHA-1 checked) into
# $MOS_SDK_DIR (default build/android-sdk). Needs a JDK (javac, keytool).
# The APK is signed with build/m1-test.keystore, created on first use: a
# throwaway test key, so installing a build from another machine over this one
# needs an uninstall first.
set -euo pipefail
cd "$(dirname "$0")/.."
arch=${1:?usage: ci/apk.sh arm64|x86_64}
case $arch in
  arm64) abi=arm64-v8a arch32=arm ;;
  x86_64) abi=x86_64 arch32=x86 ;;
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
cp tests/m1.sh tests/m2.sh tests/m2b.sh "$out/assets/"
cp "build/mos-bindertest-android-$arch" "$out/assets/mos-bindertest"
cp "build/mos-run-android-$arch" "$out/lib/$abi/libmosrun.so"
# The 32-bit check, among the 64-bit ABI's libraries: Android unpacks it into
# the native library dir, where an app may run it (it checks no ELF class).
cp "build/mos32-android-$arch32" "$out/lib/$abi/libmos32.so"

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
(cd "$out" && zip -q unsigned.apk "lib/$abi/libmosrun.so" "lib/$abi/libmos32.so")
"$BT/zipalign" -f 4 "$out/unsigned.apk" "$out/aligned.apk"

ks=build/m1-test.keystore
if [ ! -f "$ks" ]; then
  keytool -genkeypair -keystore "$ks" -storepass android -keypass android \
    -alias m1test -keyalg RSA -keysize 2048 -validity 10000 \
    -dname "CN=MultiOS M1 test" 2>/dev/null
fi
"$BT/apksigner" sign --ks "$ks" --ks-pass pass:android --ks-key-alias m1test \
  --out "$apk" "$out/aligned.apk"
"$BT/apksigner" verify "$apk"
"$BT/aapt2" dump badging "$apk" | grep -E "^(package|minSdkVersion|targetSdkVersion|application-debuggable|native-code)"
ls -la "$apk"
