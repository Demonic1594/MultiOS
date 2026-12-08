#!/usr/bin/env bash
# Runs inside reactivecircus/android-emulator-runner once the emulator is up.
# M0 probe, then the M1 loader, M2 binder and M2b init tests with a guest tree
# built from the same Android 12 image the emulator runs: first from
# `adb shell` (SELinux domain shell), then from inside the test app (domain
# untrusted_app), which runs M2b again with the VM's renderer (mos-render, on
# the emulator's own GLES, as it runs on a phone's GPU) and shows the VM's
# display in its window: a screenshot of it, while the guest's boot animation
# plays, goes to build/emulator-app-window.png, and the last frame the window
# drew to build/emulator-app-display.png. A tap and a swipe on the window
# then go to the guest's touchscreen (docs/M4.md): the guest must read them.
set -euo pipefail
adb shell getprop ro.build.version.sdk
adb push build/probe-android-x86_64 /data/local/tmp/probe
adb shell chmod 755 /data/local/tmp/probe
adb shell 'cd /data/local/tmp && ./probe' | tee build/emulator-output.txt
grep -q 'RESULT: PASS' build/emulator-output.txt

# In /data/local/tests, not /data/local/tmp: the guest's init creates unix
# sockets, and the shell domain may create socket files only there
# (shell_test_data_file in Android's SELinux policy).
d=/data/local/tests/m1
adb shell "rm -rf $d && mkdir -p $d/guest"
adb push build/mos-run-android-x86_64 $d/mos-run
adb push build/guest-x86_64.tar.gz tests/m1.sh tests/m2.sh tests/m2b.sh tests/m5.sh build/mos-bindertest-android-x86_64 $d/
adb shell "cd $d && chmod 755 mos-run && tar -xzf guest-x86_64.tar.gz -C guest"
adb shell "cd $d && sh m1.sh ./mos-run ./guest" | tee build/emulator-m1-output.txt
grep -q 'RESULT: PASS' build/emulator-m1-output.txt
adb shell "cd $d && sh m2.sh ./mos-run ./guest ./mos-bindertest-android-x86_64" | tee build/emulator-m2-output.txt
grep -q 'RESULT: PASS' build/emulator-m2-output.txt
adb shell "cd $d && sh m2b.sh ./mos-run ./guest ./mos-bindertest-android-x86_64" | tee build/emulator-m2b-output.txt
grep -q 'RESULT: PASS' build/emulator-m2b-output.txt
adb shell "cd $d && sh m5.sh ./mos-run ./guest ./mos-bindertest-android-x86_64" | tee build/emulator-m5-output.txt
grep -q 'RESULT: PASS' build/emulator-m5-output.txt

# M1, M2, M2b and M5 again, from inside an ordinary app targeting SDK 37: SELinux
# domain untrusted_app (may map its files executable, may not execve them) and
# the app seccomp filter, the way MultiOS itself will run.
pkg=io.github.demonic1594.multios.m1test
adb install -r build/multios-test-x86_64.apk
adb shell am start -W -n "$pkg/.Main"
status= shot=
for _ in $(seq 1 300); do
  status=$(adb shell run-as "$pkg" cat files/test-done 2>/dev/null | tr -d '\r') || true
  [ -n "$status" ] && break
  if [ -z "$shot" ] && adb shell run-as "$pkg" cat files/work/guest/.mos/render.log 2>/dev/null |
      grep -q 'display: the app took frame 10 '; then
    sleep 3
    adb exec-out screencap -p >build/emulator-app-window.png && shot=1
    # The display view fills the screen's upper half, under the buttons.
    size=$(adb shell wm size | tr -d '\r' | sed -n 's/.*: *\([0-9]*\)x\([0-9]*\)$/\1 \2/p' | tail -1)
    w=${size% *} h=${size#* }
    adb shell input tap $((w / 2)) $((h * 2 / 5)) || true
    adb shell input swipe $((w * 2 / 5)) $((h / 3)) $((w * 3 / 5)) $((h / 2)) 300 || true
  fi
  sleep 2
done
adb exec-out run-as "$pkg" cat files/display.png >build/emulator-app-display.png 2>/dev/null || true
adb shell run-as "$pkg" cat files/test-out.txt 2>/dev/null | tr -d '\r' | tee build/emulator-app-output.txt || true
touch_ok=1
grep -qE 'touches from the app.s window the guest read meanwhile: [1-9]' build/emulator-app-output.txt || touch_ok=0
if [ "$status" != 0 ] || [ "$(grep -c 'RESULT: PASS' build/emulator-app-output.txt)" != 5 ] || [ "$touch_ok" != 1 ]; then
  [ "$touch_ok" = 1 ] || echo "the guest read no touch from the app's window"
  echo "app test failed (exit status '${status:-none}'); logcat:"
  adb logcat -d -s MultiOS:V AndroidRuntime:E | tail -80
  echo "the renderer's log:"
  adb shell run-as "$pkg" cat files/work/guest/.mos/render.log 2>&1 | tail -60 || true
  echo "logcat, the renderer and crashes:"
  adb logcat -d | grep -iE 'mos-render|libmosrender|gfxstream|DEBUG|crash_dump|F libc|seccomp|EGL' | tail -80 || true
  adb logcat -d | grep 'avc:.*untrusted_app' | tail -40 || true
  exit 1
fi
if ! grep -q 'SELinux context u:r:untrusted_app:' build/emulator-app-output.txt; then
  echo "app test passed, but not in the untrusted_app domain"
  exit 1
fi
