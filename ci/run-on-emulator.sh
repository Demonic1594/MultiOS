#!/usr/bin/env bash
# Runs inside reactivecircus/android-emulator-runner once the emulator is up.
set -euo pipefail
adb shell getprop ro.build.version.sdk
adb push build/probe-android-x86_64 /data/local/tmp/probe
adb shell chmod 755 /data/local/tmp/probe
adb shell 'cd /data/local/tmp && ./probe' | tee build/emulator-output.txt
grep -q 'RESULT: PASS' build/emulator-output.txt
