#!/usr/bin/env bash
# Runs inside reactivecircus/android-emulator-runner once the emulator is up.
# M0 probe, then the M1 loader test and the M2 binder test with a guest tree
# built from the same Android 12 image the emulator runs: first from
# `adb shell` (SELinux domain shell), then from inside the test app (domain
# untrusted_app).
set -euo pipefail
adb shell getprop ro.build.version.sdk
adb push build/probe-android-x86_64 /data/local/tmp/probe
adb shell chmod 755 /data/local/tmp/probe
adb shell 'cd /data/local/tmp && ./probe' | tee build/emulator-output.txt
grep -q 'RESULT: PASS' build/emulator-output.txt

adb shell 'rm -rf /data/local/tmp/m1 && mkdir -p /data/local/tmp/m1/guest'
adb push build/mos-run-android-x86_64 /data/local/tmp/m1/mos-run
adb push build/guest-x86_64.tar.gz tests/m1.sh tests/m2.sh build/mos-bindertest-android-x86_64 /data/local/tmp/m1/
adb shell 'cd /data/local/tmp/m1 && chmod 755 mos-run && tar -xzf guest-x86_64.tar.gz -C guest'
adb shell 'cd /data/local/tmp/m1 && sh m1.sh ./mos-run ./guest' | tee build/emulator-m1-output.txt
grep -q 'RESULT: PASS' build/emulator-m1-output.txt
adb shell 'cd /data/local/tmp/m1 && sh m2.sh ./mos-run ./guest ./mos-bindertest-android-x86_64' | tee build/emulator-m2-output.txt
grep -q 'RESULT: PASS' build/emulator-m2-output.txt

# M1 and M2 again, from inside an ordinary app targeting SDK 37: SELinux
# domain untrusted_app (may map its files executable, may not execve them) and
# the app seccomp filter, the way MultiOS itself will run.
pkg=io.github.demonic1594.multios.m1test
adb install -r build/multios-test-x86_64.apk
adb shell am start -W -n "$pkg/.Main"
status=
for _ in $(seq 1 150); do
  status=$(adb shell run-as "$pkg" cat files/test-done 2>/dev/null | tr -d '\r') || true
  [ -n "$status" ] && break
  sleep 2
done
adb shell run-as "$pkg" cat files/test-out.txt 2>/dev/null | tr -d '\r' | tee build/emulator-app-output.txt || true
if [ "$status" != 0 ] || [ "$(grep -c 'RESULT: PASS' build/emulator-app-output.txt)" != 2 ]; then
  echo "app test failed (exit status '${status:-none}'); logcat:"
  adb logcat -d -s MultiOS:V AndroidRuntime:E | tail -80
  adb logcat -d | grep 'avc:.*untrusted_app' | tail -40 || true
  exit 1
fi
if ! grep -q 'SELinux context u:r:untrusted_app:' build/emulator-app-output.txt; then
  echo "app test passed, but not in the untrusted_app domain"
  exit 1
fi
