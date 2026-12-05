#!/usr/bin/env bash
# Runs inside reactivecircus/android-emulator-runner once the emulator is up.
# M0 probe, then the M1 loader test with a guest tree built from the same
# Android 12 image the emulator runs. (From `adb shell`, i.e. the shell
# SELinux domain; the phone kit covers an app's domain.)
set -euo pipefail
adb shell getprop ro.build.version.sdk
adb push build/probe-android-x86_64 /data/local/tmp/probe
adb shell chmod 755 /data/local/tmp/probe
adb shell 'cd /data/local/tmp && ./probe' | tee build/emulator-output.txt
grep -q 'RESULT: PASS' build/emulator-output.txt

adb shell 'rm -rf /data/local/tmp/m1 && mkdir -p /data/local/tmp/m1/guest'
adb push build/mos-run-android-x86_64 /data/local/tmp/m1/mos-run
adb push build/guest-x86_64.tar.gz tests/m1.sh /data/local/tmp/m1/
adb shell 'cd /data/local/tmp/m1 && chmod 755 mos-run && tar -xzf guest-x86_64.tar.gz -C guest'
adb shell 'cd /data/local/tmp/m1 && sh m1.sh ./mos-run ./guest' | tee build/emulator-m1-output.txt
grep -q 'RESULT: PASS' build/emulator-m1-output.txt
