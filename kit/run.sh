#!/bin/sh
# MultiOS M1 phone kit: runs real Android 12 programs from a guest tree with
# our userland loader. In Termux:
#
#   termux-setup-storage
#   cd ~ && rm -rf m1 && unzip -o /storage/emulated/0/Download/m1-kit-android-arm64.zip -d m1
#   sh m1/run.sh
#
# The output is also saved to Download/m1-out.txt for sharing.
cd "$(dirname "$0")" || exit 1
chmod 755 mos-run
rm -rf guest && mkdir guest && tar -xzf guest-arm64.tar.gz -C guest || exit 1
out=/storage/emulated/0/Download/m1-out.txt
if [ -d /storage/emulated/0/Download ] && touch "$out" 2>/dev/null; then
  sh m1.sh ./mos-run ./guest 2>&1 | tee "$out"
  echo "(saved to $out)"
else
  sh m1.sh ./mos-run ./guest
fi
