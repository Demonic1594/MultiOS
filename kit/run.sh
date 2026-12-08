#!/bin/sh
# MultiOS phone kit: the milestone tests (M1: real Android 12 programs from a
# guest tree through our userland loader; M2: binder between guest processes;
# M2b: the guest's own init boots and starts servicemanager, without and then
# with the VM's renderer, gfxstream on the phone's GPU; M5: two VMs on one
# shared tree).
# In Termux:
#
#   termux-setup-storage
#   cd ~ && rm -rf mos && unzip -o /storage/emulated/0/Download/multios-kit-android-arm64.zip -d mos
#   sh mos/run.sh
#
# The output is also saved to Download/multios-out.txt for sharing.
cd "$(dirname "$0")" || exit 1
chmod 755 mos-run mos-render
rm -rf guest && mkdir guest && tar -xzf guest-arm64.tar.gz -C guest || exit 1
tests() {
  sh m1.sh ./mos-run ./guest
  m1=$?
  echo
  sh m2.sh ./mos-run ./guest ./mos-bindertest
  m2=$?
  echo
  sh m2b.sh ./mos-run ./guest ./mos-bindertest
  m2b=$?
  echo
  MOS_RENDER=$PWD/mos-render sh m2b.sh ./mos-run ./guest ./mos-bindertest
  m2br=$?
  echo
  sh m5.sh ./mos-run ./guest ./mos-bindertest
  m5=$?
  echo
  echo "M1 exit status $m1, M2 exit status $m2, M2b exit status $m2b, with the renderer $m2br, M5 exit status $m5"
}
out=/storage/emulated/0/Download/multios-out.txt
if [ -d /storage/emulated/0/Download ] && touch "$out" 2>/dev/null; then
  tests 2>&1 | tee "$out"
  echo "(saved to $out)"
else
  tests
fi
