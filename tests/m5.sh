#!/bin/sh
# MultiOS milestone 5 check: several VMs on one shared tree (docs/M5.md).
# Two VM roots take the read-only partitions (/system, /apex, ...) from the
# guest tree GUEST_ROOT (mos-run -s) and keep the rest, their data, to
# themselves. A VM reads the shared files; what would change them fails as
# on a device's read-only mounts (EROFS, and EXDEV for a hard link out of
# them), whichever way the path gets there (a relative path from /, the
# VM's own /bin link, a symlink a guest made); the VMs' own writes stay in
# their own roots. Abstract unix socket names are each VM's own: a name one
# VM holds binds in the other (mos-bindertest abstract, tests/bindertest.c).
#
#   sh tests/m5.sh MOS_RUN GUEST_ROOT MOS_BINDERTEST
#
# MOS_BINDERTEST is copied into each VM as /data/local/tmp/mos-bindertest.
# The VM roots are made next to GUEST_ROOT (GUEST_ROOT-m5a, GUEST_ROOT-m5b).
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
PARTS="system system_ext product vendor vendor_dlkm odm odm_dlkm apex"

pass() { echo "  [PASS] $1"; }
fail() {
  echo "  [FAIL] $1"
  printf '%s\n' "$2" | head -30 | sed 's/^/         | /'
  fails=$((fails + 1))
}
same() {
  if [ "$2" = "$3" ]; then pass "$1"; else fail "$1" "got: $2
want: $3"; fi
}
# The part of OUTPUT between the lines "== $2" and the next "== ".
section() { printf '%s\n' "$1" | sed -n "/^== $2\$/,/^== /p" | sed '1d;/^== /d'; }

# A VM root: the tree's own top level but its partitions, which are links to
# the shared tree (the app makes them so, docs/M5.md), and /bin, as the
# image has it. Made afresh; an old one only if it carries our mark.
mkvm() {
  v=$1
  if [ -e "$v" ]; then
    [ -f "$v/.mos-m5-vm" ] || { echo "$v is in the way (not made by this test)" >&2; exit 2; }
    chmod -R u+w "$v" 2>/dev/null
    rm -rf "$v"
  fi
  mkdir -p "$v" || exit 2
  for e in "$G"/* "$G"/.mos; do
    [ -e "$e" ] || [ -L "$e" ] || continue
    n=${e##*/}
    case " $PARTS data bin " in *" $n "*) continue ;; esac
    cp -RP "$e" "$v/" || exit 2
  done
  # The VM's /bin is the link below. (On the emulator the tree has had a
  # bin of its own by now, which wasn't a link into /system: what it is.)
  if [ -e "$G/bin" ] || [ -L "$G/bin" ]; then echo "  (the tree's own bin, not copied: $(ls -ld "$G/bin" 2>&1))"; fi
  mkdir -p "$v/data/local/tmp"
  cp "$BT" "$v/data/local/tmp/mos-bindertest" && chmod 755 "$v/data/local/tmp/mos-bindertest"
  for p in $PARTS; do [ -e "$G/$p" ] && ln -s "$G/$p" "$v/$p"; done
  ln -s system/bin "$v/bin"
  : > "$v/.mos-m5-vm"
}
VA=$G-m5a VB=$G-m5b
in_vm() { v=$1; shift; "$RUN" -s "$G" -r "$v" "$@" 2>&1; }

echo "== Setup =="
mkvm "$VA"
mkvm "$VB"
before=$(ls -la "$G/system" "$G/system/bin" "$G/apex" | cksum)
echo "  shared tree $G, VM roots $VA and $VB"

echo "== Reading the shared tree =="
run=$(in_vm "$VA" /system/bin/sh -c '
  echo "== bin"; ls /system/bin/toybox; ls /bin/toybox
  echo "== relative"; cd / && ls system/bin/toybox
  echo "== exe"; readlink /proc/self/exe
  echo "== cwd"; cd /system/bin && pwd
  echo "== types"; ls -ld /system | cut -c1; ls -ld /bin | cut -c1
  echo "== end"
')
same "a VM sees the shared /system (and its /bin link into it)" "$(section "$run" bin)" "/system/bin/toybox
/bin/toybox"
same "a relative path from / leads there too" "$(section "$run" relative)" "system/bin/toybox"
same "/proc/self/exe is the guest path" "$(section "$run" exe)" "/system/bin/toybox"
same "getcwd in the shared tree is the guest path" "$(section "$run" cwd)" "/system/bin"
same "/system is a directory, /bin a link" "$(section "$run" types)" "d
l"

echo "== Changing it =="
# Each line: what, then the error the toybox command reports.
run=$(in_vm "$VA" /system/bin/sh -c '
  ln -s /system /data/local/tmp/sys
  echo "== create"; touch /system/m5-x 2>&1
  echo "== write"; echo x 2>&1 > /system/build.prop || echo "refused"
  echo "== mkdir"; mkdir /apex/m5-x 2>&1
  echo "== rename"; mv /system/build.prop /system/m5-x 2>&1
  echo "== chmod"; chmod 777 /system/bin/toybox 2>&1
  echo "== via bin"; touch /bin/m5-x 2>&1
  echo "== relative"; cd / && touch system/m5-x 2>&1
  echo "== via a link"; touch /data/local/tmp/sys/m5-x 2>&1
  echo "== link out"; ln /system/bin/toybox /data/local/tmp/tb 2>&1
  echo "== access"; test -w /system/build.prop && echo writable || echo "not writable"
  echo "== read it"; cp /system/build.prop /data/local/tmp/bp && echo copied
  echo "== end"
')
for w in create mkdir rename chmod "via bin" relative "via a link"; do
  case $(section "$run" "$w") in
    *"Read-only file system"*) pass "$w: Read-only file system" ;;
    *) fail "$w: Read-only file system" "$(section "$run" "$w")" ;;
  esac
done
case $(section "$run" write) in
  *"Read-only file system"*) pass "write: Read-only file system" ;;
  *) fail "write: Read-only file system" "$(section "$run" write)" ;;
esac
case $(section "$run" "link out") in
  *"Cross-device link"*) pass "a hard link out of it: Cross-device link" ;;
  *) fail "a hard link out of it: Cross-device link" "$(section "$run" "link out")" ;;
esac
same "access(W_OK) says no" "$(section "$run" access)" "not writable"
same "a VM can copy from it" "$(section "$run" "read it")" "copied"
same "the shared tree is as it was" "$(ls -la "$G/system" "$G/system/bin" "$G/apex" | cksum)" "$before"

echo "== Each VM's own files =="
in_vm "$VA" /system/bin/sh -c 'echo a > /data/local/tmp/mine' >/dev/null
in_vm "$VB" /system/bin/sh -c 'echo b > /data/local/tmp/mine' >/dev/null
same "VM A's write is in its root" "$(cat "$VA/data/local/tmp/mine" 2>&1)" "a"
same "VM B's write is in its root" "$(cat "$VB/data/local/tmp/mine" 2>&1)" "b"
same "and not in the shared tree" "$(ls "$G/data/local/tmp/mine" 2>/dev/null)" ""

echo "== Abstract socket names =="
# VM A holds the name while VM B binds it too and checks its own.
name=mos.m5.$$
in_vm "$VA" /data/local/tmp/mos-bindertest abstract-hold "$name" 8 >"$VA/hold.out" &
hold=$!
i=0
until grep -q "^bound" "$VA/hold.out" 2>/dev/null || [ $i -ge 100 ]; do sleep 0.1; i=$((i + 1)); done
same "VM A holds @$name" "$(cat "$VA/hold.out")" "bound @$name"
abs=$(in_vm "$VB" /data/local/tmp/mos-bindertest abstract "$name"; echo "== exit $?")
printf '%s\n' "$abs" | grep -E '^  \[(PASS|FAIL)\]'
fails=$((fails + $(printf '%s\n' "$abs" | grep -c '^  \[FAIL\]')))
if [ "$(printf '%s\n' "$abs" | grep -c '^  \[PASS\]')" -lt 10 ] || ! printf '%s\n' "$abs" | grep -qx '== exit 0'; then
  fail "VM B's checks ran and exited 0" "$abs"
fi
wait $hold

echo
if [ "$fails" -eq 0 ]; then
  echo "RESULT: PASS - two VMs on one shared tree"
else
  echo "RESULT: FAIL - $fails check(s) failed"
fi
[ "$fails" -eq 0 ]
