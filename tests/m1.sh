#!/bin/sh
# MultiOS milestone 1 check: real guest Android 12 programs run from the guest
# tree through our userland loader (no execve), and see the guest tree as "/".
#
#   sh tests/m1.sh MOS_RUN GUEST_ROOT
#
# Works in bash, Termux and Android's mksh (adb shell). Prints RESULT: PASS
# or RESULT: FAIL and exits non-zero on failure.
set -u
if [ $# -ne 2 ]; then
  echo "usage: $0 MOS_RUN GUEST_ROOT" >&2
  exit 2
fi
RUN=$1
G=$(cd "$2" && pwd -P) || exit 2
fails=0

pass() { echo "  [PASS] $1"; }
fail() {
  echo "  [FAIL] $1"
  printf '%s\n' "$2" | head -20 | sed 's/^/         | /'
  fails=$((fails + 1))
}
guest() { "$RUN" -r "$G" "$@" 2>&1; }
# check NAME OUTPUT GREP-ARGS...: pass if grep finds the pattern in OUTPUT.
check() {
  name=$1 out=$2
  shift 2
  if printf '%s\n' "$out" | grep -q "$@"; then pass "$name"; else fail "$name" "$out"; fi
}
# same NAME OUTPUT WANT: pass if OUTPUT is exactly WANT.
same() {
  if [ "$2" = "$3" ]; then pass "$1"; else fail "$1" "got: $2
want: $3"; fi
}

echo "== Host =="
echo "  $(uname -m), kernel $(uname -r), page size $(getconf PAGESIZE 2>/dev/null || echo '?')"
if command -v getprop >/dev/null 2>&1; then
  echo "  Android SDK $(getprop ro.build.version.sdk), model $(getprop ro.product.model)"
fi
echo "  SELinux context $(cat /proc/self/attr/current 2>/dev/null | tr -d '\0' || echo '(none)')"
echo "  guest root $G"

echo "== Setup =="
touch "$G/system/multios_guest_marker"
rm -rf "$G/linkerconfig" && mkdir -p "$G/linkerconfig"
# The guest's own linkerconfig (a C++ program) writes the dynamic linker's
# namespace config, as init does at boot. Its per-APEX step needs guest system
# properties (M2) and aborts; the main ld.config.txt is written before that.
guest /apex/com.android.runtime/bin/linkerconfig --target /linkerconfig >/dev/null
if [ -s "$G/linkerconfig/ld.config.txt" ]; then
  pass "guest linkerconfig wrote /linkerconfig/ld.config.txt"
else
  fail "guest linkerconfig wrote /linkerconfig/ld.config.txt" "$(ls -la "$G/linkerconfig")"
fi

echo "== Guest programs =="
out=$(guest /system/bin/toybox ls /system)
check "toybox ls /system lists the guest's /system (marker file present)" "$out" -x multios_guest_marker
check "  ...and its build.prop" "$out" -x build.prop
check "guest reads /system/build.prop: Android 12" \
  "$(guest /system/bin/toybox cat /system/build.prop)" -x 'ro.build.version.release=12'
same "guest / is the guest root" \
  "$(guest /system/bin/toybox ls -1 / | sort)" "$(ls -1 "$G" | sort)"
check "guest libc is mapped from the guest tree" \
  "$(guest /system/bin/toybox cat /proc/self/maps)" -F "$G/apex/com.android.runtime/lib64/bionic/libc.so"
check "guest linker is mapped from the guest tree" \
  "$(guest /system/bin/toybox cat /proc/self/maps)" -F "$G/apex/com.android.runtime/bin/linker64"
same "/proc/self/exe reads as the guest program" \
  "$(guest /system/bin/toybox readlink /proc/self/exe)" "/system/bin/toybox"
same "realpath (via /proc/self/fd) gives guest paths" \
  "$(guest /system/bin/toybox realpath /system/lib64/libc.so)" "/apex/com.android.runtime/lib64/bionic/libc.so"
same "getcwd gives guest paths" \
  "$("$RUN" -r "$G" -C /system/lib64 /system/bin/toybox pwd 2>&1)" "/system/lib64"
same "argv[0] multi-call dispatch (toybox as 'ls')" \
  "$("$RUN" -r "$G" -0 ls /system/bin/toybox -d /system/bin 2>&1)" "/system/bin"
same "guest shell (mksh) runs" "$(guest /system/bin/sh -c 'echo $((6 * 7))')" "42"
guest /system/bin/toybox false >/dev/null
same "exit status comes back" "$?" "1"
# The guest's properties are its own: none until its init has built them
# in the guest's /dev (tests/m2b.sh), never the host's. Remove any a boot
# left, as the next boot would.
rm -rf "$G/dev/__properties__"
same "guest sees no host system properties" "$(guest /system/bin/getprop ro.build.version.sdk)" ""
check "/proc is the host kernel's, with our filter on top" \
  "$(guest /system/bin/toybox grep '^Seccomp:' /proc/self/status)" -E '^Seccomp:[[:space:]]+2$'

echo "== Guest processes (fork + in-process exec) =="
same "guest shell runs guest programs: ls /system | grep" \
  "$(guest /system/bin/sh -c 'ls /system | grep -x build.prop')" "build.prop"
same "exec replaces the image; /proc/self/exe follows" \
  "$(guest /system/bin/sh -c 'exec readlink /proc/self/exe')" "/system/bin/toybox"
same "vfork users work (xargs)" "$(guest /system/bin/sh -c 'seq 1 3 | xargs echo')" "1 2 3"
same "exit status through exec" "$(guest /system/bin/sh -c '/system/bin/sh -c "exit 7"; echo $?')" "7"
same "exec errors come back: missing file" \
  "$(guest /system/bin/sh -c '/system/bin/no_such_program 2>/dev/null; echo $?')" "127"
same "exec errors come back: not executable" \
  "$(guest /system/bin/sh -c '/system/build.prop 2>/dev/null; echo $?')" "126"
mkdir -p "$G/data/local/tmp"
printf '#!/system/bin/sh\necho "script $0 $*"\n' > "$G/data/local/tmp/m1-script"
chmod 755 "$G/data/local/tmp/m1-script"
same "#! scripts run" \
  "$(guest /system/bin/sh -c '/data/local/tmp/m1-script a b')" "script /data/local/tmp/m1-script a b"
same "nested shells" "$(guest /system/bin/sh -c 'sh -c "sh -c \"echo deep\""')" "deep"

echo
if [ "$fails" -eq 0 ]; then
  echo "RESULT: PASS - guest programs run from the guest tree"
else
  echo "RESULT: FAIL - $fails check(s) failed"
fi
[ "$fails" -eq 0 ]
