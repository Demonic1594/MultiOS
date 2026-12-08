#!/bin/bash
# Backtraces of a guest process's threads, with the guest's symbols (a
# development machine, as root): gdb on the host process, given each ELF file
# the guest mapped at the address it mapped it (the runtime's loader maps
# them; gdb can't find them itself, since the host's executable is mos-run).
#
#   tools/guest-bt.sh PID [FRAMES]
#
# PID is the host's (the guest's are the same). Attaching interrupts the
# threads' system calls: a thread that waits in one returns EINTR when gdb
# detaches, so a hang may end once looked at (docs/M5.md, "A boot that waited
# 30 s").
set -eu
pid=$1 frames=${2:-25}
cmds=$(mktemp)
trap 'rm -f "$cmds"' EXIT
printf 'set pagination off\nhandle SIGSYS nostop noprint pass\n' >"$cmds"
awk '$6 ~ /^\// && $3 == "00000000" { split($1, a, "-"); if (!seen[$6]++) print a[1], $6 }' "/proc/$pid/maps" |
  while read -r base path; do
    case $path in *mos-run*|*.art|*.oat|*.vdex|*.apk|*.jar|*.ttf|*.dat) continue ;; esac
    if file -L "$path" 2>/dev/null | grep -q ELF; then echo "add-symbol-file -o 0x$base $path" >>"$cmds"; fi
  done
echo "thread apply all bt $frames" >>"$cmds"
timeout 120 gdb -q -batch -nx -p "$pid" -x "$cmds" 2>&1 | grep -E '^Thread|^#'
