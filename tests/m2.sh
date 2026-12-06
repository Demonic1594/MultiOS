#!/bin/sh
# MultiOS milestone 2a check: binder between guest processes, and the guest's
# credentials binder reports (a guest starts as root). The guest's own
# servicemanager runs as the context manager of the emulated /dev/binder, and
# mos-bindertest (tests/bindertest.c) registers a service in one guest process
# and calls it from another through the guest's libbinder.
#
#   sh tests/m2.sh MOS_RUN GUEST_ROOT MOS_BINDERTEST
#
# MOS_BINDERTEST is copied into the guest as /data/local/tmp/mos-bindertest.
# Works in bash, Termux and Android's mksh (adb shell). Prints RESULT: PASS
# or RESULT: FAIL and exits non-zero on failure.
set -u
if [ $# -ne 3 ]; then
  echo "usage: $0 MOS_RUN GUEST_ROOT MOS_BINDERTEST" >&2
  exit 2
fi
RUN=$1
G=$(cd "$2" && pwd -P) || exit 2
BT=$3
fails=0

pass() { echo "  [PASS] $1"; }
fail() {
  echo "  [FAIL] $1"
  printf '%s\n' "$2" | head -30 | sed 's/^/         | /'
  fails=$((fails + 1))
}
guest() { "$RUN" -r "$G" "$@" 2>&1; }
check() {
  name=$1 out=$2
  shift 2
  if printf '%s\n' "$out" | grep -q "$@"; then pass "$name"; else fail "$name" "$out"; fi
}
same() {
  if [ "$2" = "$3" ]; then pass "$1"; else fail "$1" "got: $2
want: $3"; fi
}
# The part of OUTPUT between the lines "== $2" and the next "== ".
section() { printf '%s\n' "$1" | sed -n "/^== $2\$/,/^== /p" | sed '1d;/^== /d'; }

echo "== Host =="
echo "  $(uname -m), kernel $(uname -r)"
if command -v getprop >/dev/null 2>&1; then
  echo "  Android SDK $(getprop ro.build.version.sdk), model $(getprop ro.product.model)"
fi
echo "  SELinux context $(cat /proc/self/attr/current 2>/dev/null | tr -d '\0' || echo '(none)')"
echo "  guest root $G"

echo "== Setup =="
mkdir -p "$G/data/local/tmp"
cp "$BT" "$G/data/local/tmp/mos-bindertest" && chmod 755 "$G/data/local/tmp/mos-bindertest"
if [ ! -s "$G/linkerconfig/ld.config.txt" ]; then  # as tests/m1.sh does
  rm -rf "$G/linkerconfig" && mkdir -p "$G/linkerconfig"
  guest /apex/com.android.runtime/bin/linkerconfig --target /linkerconfig >/dev/null
fi
check "guest linker config present" "$(ls "$G/linkerconfig")" -x ld.config.txt

echo "== The guest's SELinux view =="
same "SELinux present and permissive (toybox getenforce)" "$(guest /system/bin/getenforce)" "Permissive"
same "a process's context is the guest's, not the host's" \
  "$(guest /system/bin/toybox cat /proc/self/attr/current | tr -d '\0')" "u:r:kernel:s0"

echo "== The guest's credentials =="
# The guest's own uids and gids, whatever the host uid is (in the test app,
# an app uid).
same "toybox id: root, in the guest's context" "$(guest /system/bin/id)" \
  "uid=0(root) gid=0(root) groups=0(root) context=u:r:kernel:s0"
creds=$(guest /data/local/tmp/mos-bindertest creds; echo "== exit $?")
printf '%s\n' "$creds" | grep -E '^  \[(PASS|FAIL)\]'
fails=$((fails + $(printf '%s\n' "$creds" | grep -c '^  \[FAIL\]')))
if [ "$(printf '%s\n' "$creds" | grep -c '^  \[PASS\]')" -lt 6 ] || ! printf '%s\n' "$creds" | grep -qx '== exit 0'; then
  fail "credential checks ran and exited 0" "$creds"
fi

echo "== Binder between guest processes =="
# One guest shell, so all of it shares one VM (one broker).
run=$(guest /system/bin/sh -c '
  servicemanager & sm=$!
  i=0
  until service check manager 2>/dev/null | grep -q found; do
    i=$((i + 1)); [ $i -ge 100 ] && break; sleep 0.1
  done
  echo "== list before"; service list
  /data/local/tmp/mos-bindertest serve mos.test & srv=$!
  echo "== client"
  /data/local/tmp/mos-bindertest client mos.test
  echo "== client exit $?"
  wait $srv; echo "== server exit $?"
  echo "== list after"; service list
  kill $sm; wait $sm 2>/dev/null
  echo "== done"
')
check "guest servicemanager is the context manager (service list)" \
  "$(section "$run" "list before")" -F 'manager: [android.os.IServiceManager]'
client=$(section "$run" client)
printf '%s\n' "$client" | grep -E '^  \[(PASS|FAIL|INFO)\]'
nfail=$(printf '%s\n' "$client" | grep -c '^  \[FAIL\]')
npass=$(printf '%s\n' "$client" | grep -c '^  \[PASS\]')
fails=$((fails + nfail))
if [ "$npass" -lt 13 ] || ! printf '%s\n' "$run" | grep -qx '== client exit 0'; then
  fail "client ran all its checks and exited 0 ($npass passed)" "$run"
fi
check "the server exited when told to, with status 0" "$run" -x '== server exit 0'
check "service list afterwards: only servicemanager" "$(section "$run" "list after")" -x 'Found 1 services:'

echo
if [ "$fails" -eq 0 ]; then
  echo "RESULT: PASS - binder calls between guest processes"
else
  echo "RESULT: FAIL - $fails check(s) failed"
fi
[ "$fails" -eq 0 ]
