#!/bin/sh
# MultiOS milestone 2b check: the guest's own init boots in the runtime. Run
# as the VM's init (mos-run -b), Android 12's init (second stage) builds the
# property area, serves properties and starts its core services,
# servicemanager and hwservicemanager among them; processes that join the VM
# (mos-run -a, like `adb shell`) see its properties, its servicemanager and
# HIDL services, and the VM's goldfish pipe, the emulator HALs' channel to
# the host (docs/M3.md): init's qemu-props gets the VM's boot properties
# through it, and the guest's EGL reaches the host's renderer service; and
# the goldfish address space device, as the gralloc uses it; init as the
# VM's pid 1, and the cgroups it then sets up for its services; the VM's
# touchscreen (docs/M4.md), as the guest's getevent sees it, and a tap sent
# to it with mos-run -I; the VM's bpf maps (pinned, shared between its
# processes) and programs; and (information only) what netd needs from the
# kernel, as a guest process gets it.
# Before that, the kernel behaviour init and zygote rely on,
# as the runtime emulates it for the guest: capabilities, file owners, the
# signal mask, unix socket names and peer credentials, mounts, kernel
# tunables, file labels, the main thread's stack, the fds a process sees,
# seccomp filters of its own (mos-bindertest kernel).
#
#   [MOS_RENDER=mos-render] sh tests/m2b.sh MOS_RUN GUEST_ROOT MOS_BINDERTEST
#
# With MOS_RENDER (a host program: render/mos_render.cpp) the VM boots with
# its renderer (mos-run -g), and the guest's EGL must come up on it and draw
# (a pbuffer cleared and read back); then SurfaceFlinger must start on it, the
# boot animation too, and their frames reach the renderer's display. With
# MOS_DISPLAY_HOLD=SECONDS as well, an app shows that display (.mos/display,
# as the test app does): it must take frames, and the VM stays up that many
# seconds more, so a person sees the boot animation in the app's window;
# touches on that window reach the guest's touchscreen meanwhile, and the
# test counts the frames the guest read.
# The guest tree needs init and its files (ci/guest.sh). MOS_BINDERTEST is
# copied into the guest as /data/local/tmp/mos-bindertest. Works in bash,
# Termux and Android's mksh (adb shell). Prints RESULT: PASS or RESULT: FAIL
# and exits non-zero on failure.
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
guest() { "$RUN" -r "$G" "$@" 2>&1; }  # a VM of its own
vm() { "$RUN" -a -r "$G" "$@" 2>&1; }  # a process in the booted VM
# ...in the background, its output in a file; $! is then mos-run's own pid,
# so killing it stops the guest process (mos-run kills its children). Not
# "vm ... &": that backgrounds a subshell, and Android's mksh puts off a
# SIGTERM to a subshell until its child exits, so kill and wait would hang.
vm_bg() {
  vm_out=$1
  shift
  "$RUN" -a -r "$G" "$@" >"$vm_out" 2>&1 &
}
check() {  # (not "out": that is mos-run's output file, named at the end)
  name=$1 got=$2
  shift 2
  if printf '%s\n' "$got" | grep -q "$@"; then pass "$name"; else fail "$name" "$got"; fi
}
same() {
  if [ "$2" = "$3" ]; then pass "$1"; else fail "$1" "got: $2
want: $3"; fi
}
# Processes of a VM running in this tree (they all carry mos-run's arguments).
vm_procs() {
  for f in /proc/[0-9]*/cmdline; do
    { tr '\0' ' ' <"$f"; } 2>/dev/null | grep -qF -- "-r $G " && echo "${f#/proc/}"  # may have exited
  done | sed 's|/cmdline||'
}
now_ms() {  # from /proc/uptime ("12345.67 ..."); apps may not read it
  if [ -r /proc/uptime ] && read -r up _ 2>/dev/null </proc/uptime; then
    echo $((${up%.*} * 1000 + $(echo "${up#*.}" | sed 's/^0*//;s/^$/0/') * 10))
    return
  fi
  t=$(date +%s%N 2>/dev/null)
  case $t in *[!0-9]* | '') t=$(date +%s)000000000 ;; esac  # no %N: whole seconds
  t=${t%??????}             # milliseconds since 1970
  t=${t#"${t%?????????}"}   # the last 9 digits: mksh's arithmetic is 32-bit
  echo "$t" | sed 's/^0*//;s/^$/0/'
}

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
IMEI=490154203237518  # 3GPP TS 23.003's example: the VM's modem answers with it
printf 'imei=%s\n' "$IMEI" >"$G/.mos/modem"
if [ ! -s "$G/linkerconfig/ld.config.txt" ]; then  # as tests/m1.sh does
  rm -rf "$G/linkerconfig" && mkdir -p "$G/linkerconfig"
  guest /apex/com.android.runtime/bin/linkerconfig --target /linkerconfig >/dev/null
fi
check "guest linker config present" "$(ls "$G/linkerconfig")" -x ld.config.txt
check "guest init present" "$(ls "$G/system/bin")" -x init
check "the VM's kernel command line" "$(cat "$G/.mos/proc/cmdline" 2>&1)" androidboot.hardware=

echo "== What init needs from the kernel =="
kernel=$(guest /data/local/tmp/mos-bindertest kernel /data/local/tmp; echo "== exit $?")
printf '%s\n' "$kernel" | grep -E '^  \[(PASS|FAIL)\]'
fails=$((fails + $(printf '%s\n' "$kernel" | grep -c '^  \[FAIL\]')))
if [ "$(printf '%s\n' "$kernel" | grep -c '^  \[PASS\]')" -lt 14 ] || ! printf '%s\n' "$kernel" | grep -qx '== exit 0'; then
  fail "kernel checks ran and exited 0" "$kernel"
fi

echo "== The guest's init =="
if [ -n "$(vm_procs)" ]; then
  fail "no VM running in this tree before the boot" "$(vm_procs)"
fi
out="$G/data/local/tmp/m2b-boot.out"
t0=$(now_ms)
if [ -n "${MOS_RENDER:-}" ]; then
  rm -f "$G/.mos/render.log"  # the renderer writes a new one
  "$RUN" -b -g "$MOS_RENDER" -r "$G" /system/bin/init second_stage >"$out" 2>&1 &
else
  "$RUN" -b -r "$G" /system/bin/init second_stage >"$out" 2>&1 &
fi
boot=$!
i=0 state=
while [ $i -lt 240 ]; do  # 60 s
  state=$(vm /system/bin/getprop init.svc.servicemanager)
  [ "$state" = running ] && break
  kill -0 $boot 2>/dev/null || break
  sleep 0.25
  i=$((i + 1))
done
t1=$(now_ms)
same "init started servicemanager (init.svc.servicemanager)" "$state" "running"
echo "  [INFO] boot to servicemanager running: $((t1 - t0)) ms"
log=$(cat "$G/.mos/kmsg" 2>&1)
check "init's second stage ran (its log, the VM's /dev/kmsg)" "$log" "init: init second stage started"
check "init created its property service socket" "$log" "Created socket '/dev/socket/property_service'"
same "properties init loaded from the guest's build.prop (ro.build.version.sdk)" \
  "$(vm /system/bin/getprop ro.build.version.sdk)" "31"
same "the boot configuration is the VM's (ro.boot.hardware)" \
  "$(vm /system/bin/getprop ro.boot.hardware)" "$(sed -n 's/.*androidboot.hardware=\([^ ]*\).*/\1/p' "$G/.mos/proc/cmdline")"
same "ueventd's stand-in reported coldboot done (ro.cold_boot_done)" \
  "$(vm /system/bin/getprop ro.cold_boot_done)" "true"
same "setprop through init's property service, getprop" \
  "$(vm /system/bin/sh -c 'setprop debug.mos.m2b ok && getprop debug.mos.m2b')" "ok"
same "the property area is root's, as bionic requires (property_info)" \
  "$(vm /system/bin/toybox stat -c '%u:%g %a' /dev/__properties__/property_info)" "0:0 444"
same "init's socket, with the owner and mode it set" \
  "$(vm /system/bin/toybox stat -c '%u:%g %a' /dev/socket/property_service)" "0:0 666"
list=$(vm /system/bin/service list)
check "servicemanager, started by init, answers a process that joined the VM" "$list" \
  -F 'manager: [android.os.IServiceManager]'
check "a process that joins the VM is root in the guest" "$(vm /system/bin/id)" "^uid=0(root)"
i=0 state=
while [ $i -lt 80 ]; do  # 20 s
  state=$(vm /system/bin/getprop init.svc.hwservicemanager)
  [ "$state" = running ] && break
  sleep 0.25
  i=$((i + 1))
done
same "init started hwservicemanager (init.svc.hwservicemanager)" "$state" "running"
check "HIDL calls through hwservicemanager (lshal; scatter-gather buffers)" \
  "$(vm /system/bin/lshal --neat -i 2>&1)" -F 'android.hidl.manager@1.2::IServiceManager/default'
# init is the VM's pid 1 (docs/M4.md): libprocessgroup sets the cgroups up
# only in pid 1, and every service then has a cgroup, which init kills and
# removes when the service exits.
echo "  [INFO] a pid namespace of the VM's own (mos-run -N): $("$RUN" -N 2>&1)"
check "init is the VM's pid 1, as a process that joins sees it (kill -0 1, /proc/1/comm)" \
  "$(vm /system/bin/sh -c 'kill -0 1 && echo "pid 1 alive:"; cat /proc/1/comm' 2>&1 | tr '\n' ' ')" \
  -F "pid 1 alive: init "
same "init set the cgroups up, which it does as pid 1 only (/dev/cgroup_info/cgroup.rc)" \
  "$(vm /system/bin/toybox stat -c '%a' /dev/cgroup_info/cgroup.rc 2>&1)" "644"
check "init's services each have a cgroup (cgroup v2: /sys/fs/cgroup/uid_N/pid_N)" \
  "$(vm /system/bin/sh -c 'echo /sys/fs/cgroup/uid_*/pid_*' 2>&1)" "/sys/fs/cgroup/uid_0/pid_[0-9]"
smpid=$(vm /system/bin/getprop init.svc_debug_pid.servicemanager)
same "a running service's cgroup lists it, as libprocessgroup reads its members (servicemanager)" \
  "$(vm /system/bin/cat "/sys/fs/cgroup/uid_1000/pid_$smpid/cgroup.procs" 2>&1)" "$smpid"
# ActivityManager takes a process for dead unless /proc/<pid>/status shows its
# uid (and then no app gets system_server's settings provider).
same "/proc/<pid>/status shows a service's guest ids, as ActivityManager checks them (servicemanager: system)" \
  "$(vm /system/bin/toybox grep -E '^(Uid|Gid):' "/proc/$smpid/status" 2>&1 | tr '\t\n' '  ')" \
  "Uid: 1000 1000 1000 1000 Gid: 1000 1000 1000 1000 "
same "and init's shows it as pid 1 with no parent (/proc/1/status)" \
  "$(vm /system/bin/toybox grep -E '^(Pid|PPid):' /proc/1/status 2>&1 | tr '\t\n' '  ')" "Pid: 1 PPid: 0 "
# The VM's kernel is the image's own (mkguest --kernel), which the framework
# checks against its compatibility matrix, not the host's.
krel=$(head -1 "$G/.mos/proc/uname" 2>/dev/null)
same "the VM's kernel is the image's own: uname, /proc/version, kernel.osrelease ($krel)" \
  "$(vm /system/bin/sh -c 'uname -r; cut -d" " -f3 /proc/version; cat /proc/sys/kernel/osrelease' 2>&1 | tr '\n' ' ')" \
  "$krel $krel $krel "
check "and its configuration (/proc/config.gz)" \
  "$(vm /system/bin/sh -c 'zcat /proc/config.gz | grep -E "^CONFIG_(ANDROID_BINDER_IPC|IKCONFIG_PROC)=" | sort' 2>&1 | tr '\n' ' ')" \
  -F "CONFIG_ANDROID_BINDER_IPC=y CONFIG_IKCONFIG_PROC=y "
# Bind mounts within the tree go in the VM's mount table (init's /data/data on
# /data/user/0 is where apps open their data); umount takes them out again.
same "a bind mount shows its source at the target until umount (as init's /data/data on /data/user/0)" \
  "$(vm /system/bin/sh -c 't=/data/local/tmp; rm -rf $t/bs $t/bd; mkdir $t/bs $t/bd && echo hi >$t/bs/f &&
      mount -o bind $t/bs $t/bd && cat $t/bd/f && umount $t/bd && ls $t/bd | wc -l; rm -rf $t/bs $t/bd' 2>&1 |
     tr -s ' \n' '  ')" \
  "hi 0 "
# A process's own mount namespace (zygote's: unshare, / a slave): its tmpfs
# and binds are its own and its children's. webview_zygote stops without it.
nsout=$(vm /data/local/tmp/mos-bindertest ns 2>&1)
check "a mount namespace of its own, as zygote isolates an app's data (tmpfs, then its own mounts)" \
  "$nsout" -F "[PASS] a mount namespace of its own"
# init binds /linkerconfig/bootstrap on /linkerconfig in early-init: the VM's
# programs link with the config that init's linkerconfig made from the tree.
same "init's /linkerconfig/bootstrap on /linkerconfig: the VM links with the config init made" \
  "$(vm /system/bin/md5sum /linkerconfig/ld.config.txt | cut -d' ' -f1)" \
  "$(md5sum <"$G/linkerconfig/bootstrap/ld.config.txt" 2>&1 | cut -d' ' -f1)"
# For flattened APEXes init writes /apex/apex-info-list.xml from the APEX
# directories in /system/apex, which the tree doesn't have (staging flattens
# them into /apex); the runtime keeps the staged list, so linkerconfig counts
# the system's APEXes and they export their public libraries (i18n's here;
# in the full tree ART's too, which libnativeloader needs for zygote).
same "init kept the staged APEX list (/apex/apex-info-list.xml: one entry per APEX)" \
  "$(vm /system/bin/grep -c '<apex-info ' /apex/apex-info-list.xml)" "$(ls -d "$G"/apex/*/ | wc -l | tr -d ' ')"
check "...so the system's APEXes export their public libraries (namespace.com_android_i18n.visible)" \
  "$(cat "$G/linkerconfig/bootstrap/ld.config.txt" 2>&1)" -F "namespace.com_android_i18n.visible = true"
# The VM's network interfaces and FUSE connections, as sysfs lists them
# (docs/M4.md): an app may not list the host's, and netd (its traffic
# controller) and vold (aborting FUSE connections) stop if they can't.
same "the VM's /sys/class/net lists its loopback only, as netd reads it (lo: ifindex 1)" \
  "$(vm /system/bin/sh -c 'ls /sys/class/net; cat /sys/class/net/lo/ifindex' 2>&1 | tr '\n' ' ')" "lo 1 "
same "...and its /sys/fs/fuse/connections lists (none), as vold reads it" \
  "$(vm /system/bin/sh -c 'ls -a /sys/fs/fuse/connections && echo listed' 2>&1 | tr '\n' ' ')" ". .. listed "
log=$(cat "$G/.mos/kmsg" 2>&1)
gone=$(printf '%s\n' "$log" | sed -n "s/.*Service 'apexd-bootstrap' (pid \([0-9]*\)) exited.*/\1/p" | head -1)
if [ -n "$gone" ] && [ ! -e "$G/sys/fs/cgroup/uid_0/pid_$gone" ] &&
   printf '%s\n' "$log" | grep -q "Successfully killed process cgroup uid 0 pid $gone " &&
   ! printf '%s\n' "$log" | grep -q "Failed to kill process cgroup"; then
  pass "a service that exited: init killed its cgroup at once and removed it (apexd-bootstrap, pid $gone)"
else
  fail "a service that exited: init killed its cgroup at once and removed it (apexd-bootstrap, pid $gone)" \
    "$(printf '%s\n' "$log" | grep -E "process cgroup|apexd-bootstrap" | head -10; ls "$G/sys/fs/cgroup/uid_0" 2>&1)"
fi

echo "== The VM's goldfish pipe (M3: the emulator's host half) =="
bp() { sed -n "s/^$1=//p" "$G/.mos/boot-properties"; }
i=0 v=
while [ $i -lt 80 ]; do  # 20 s
  v=$(vm /system/bin/getprop qemu.sf.lcd_density)
  [ -n "$v" ] && break
  sleep 0.25
  i=$((i + 1))
done
same "init's qemu-props set the VM's boot properties, from the pipe (qemud boot-properties)" \
  "$v $(vm /system/bin/getprop qemu.hw.mainkeys)" "$(bp qemu.sf.lcd_density) $(bp qemu.hw.mainkeys)"
i=0
while [ $i -lt 20 ] && ! grep -q "QemuMiscPipe: heartbeat" "$G/.mos/pipe.log" 2>/dev/null; do sleep 0.25; i=$((i + 1)); done
check "...and sent the host its heartbeat (QemuMiscPipe)" "$(cat "$G/.mos/pipe.log" 2>&1)" -F "QemuMiscPipe: heartbeat"
# The VM's modem (docs/M5.md, step 2b): the server names its port among the
# boot properties, for the RIL, and the port (the runtime's: a connection to
# the server) answers AT commands with the VM's IMEI (.mos/modem); no SIM.
same "...and named the VM's modem port, which the RIL opens (vendor.qemu.vport.modem)" \
  "$(vm /system/bin/getprop vendor.qemu.vport.modem)" /dev/vport0p1
same "the modem answers AT commands: the VM's IMEI (AT+CGSN), and no SIM (AT+CPIN?)" \
  "$(vm /system/bin/sh -c 'exec 3<>/dev/vport0p1 && printf "AT+CGSN\r" >&3 && printf "AT+CPIN?\r" >&3 &&
    timeout 2 cat <&3' | tr -d '\r' | tr '\n' ' ')" "$IMEI OK +CME ERROR: 10 "
egl=$(vm /data/local/tmp/mos-bindertest egl)
if [ -n "${MOS_RENDER:-}" ]; then
  rlog="mos-bindertest egl: $egl
the renderer's log (.mos/render.log), its end:
$(grep -v '^I[0-9]' "$G/.mos/render.log" 2>&1 | tail -15)
mos-run about it: $(grep -i 'renderer' "$G/data/local/tmp/m2b-boot.out" 2>/dev/null)"
  check "the guest's own EGL (the emulator's) comes up on the VM's renderer (gfxstream)" \
    "$rlog" -E 'eglInitialize 1 .*EGL 1\.4, [1-9][0-9]* configs'
  check "the guest draws on it: a GLES 2 pbuffer, cleared and read back" "$rlog" -F "(as cleared)"
  echo "  [INFO] $(grep -m1 'renderer ready' "$G/.mos/render.log" 2>/dev/null | sed 's/^.*mos-render: //')"
  echo "  [INFO] the guest's GL: $(printf '%s\n' "$egl" | sed -n 's/^GL_RENDERER \(.*\); cleared.*/\1/p')"
else
  check "the guest's own EGL (the emulator's) reaches the host's renderer service (opengles)" \
    "$(cat "$G/.mos/pipe.log" 2>&1; echo "mos-bindertest egl: $egl")" \
    -E 'mos-bindertest\[[0-9]+\] opengles: client flags 0, first call 10003 \(rcGetGLString\)'
fi
asdev=$(vm /data/local/tmp/mos-bindertest asdev; echo "== exit $?")
printf '%s\n' "$asdev" | grep -E '^  \[(PASS|FAIL)\]'
fails=$((fails + $(printf '%s\n' "$asdev" | grep -c '^  \[FAIL\]')))
if [ "$(printf '%s\n' "$asdev" | grep -c '^  \[PASS\]')" -lt 4 ] || ! printf '%s\n' "$asdev" | grep -qx '== exit 0'; then
  fail "the goldfish address space device (mos-bindertest asdev)" "$asdev"
fi
if [ -n "${MOS_RENDER:-}" ]; then
  # A buffer the CPU drew goes to the renderer by its address (docs/M5.md).
  dma=$(vm /data/local/tmp/mos-bindertest dma; echo "== exit $?")
  printf '%s\n' "$dma" | grep -E '^  \[(PASS|FAIL)\]'
  fails=$((fails + $(printf '%s\n' "$dma" | grep -c '^  \[FAIL\]')))
  if ! printf '%s\n' "$dma" | grep -q '^  \[PASS\]' || ! printf '%s\n' "$dma" | grep -qx '== exit 0'; then
    fail "a buffer the CPU drew, to the renderer (mos-bindertest dma)" "$dma
the renderer's log (.mos/render.log), its end:
$(grep -v '^I[0-9]' "$G/.mos/render.log" 2>&1 | tail -10)"
  fi
fi

echo "== The VM's input devices (M4) =="
# A touchscreen over the display, from the VM's input server (a socket in the
# VM's /dev/input; the runtime answers the evdev ioctls on it): the guest's
# own getevent lists it, then reads a tap a client sends (mos-run -I).
dev=$(vm /system/bin/getevent -p)
check "the VM's touchscreen is in its /dev/input, as the guest's getevent sees it" "$dev" \
  -F 'name:     "virtio_input_multi_touch_1"'
check "...a multi-touch screen over the display (720x1280, INPUT_PROP_DIRECT)" \
  "$(printf '%s\n' "$dev" | grep -E '0035  :|0036  :|INPUT_PROP' | tr -s ' ' | tr '\n' ' ')" \
  -E '0035 : value 0, min 0, max 719,.*0036 : value 0, min 0, max 1279,.*INPUT_PROP_DIRECT'
ge="$G/data/local/tmp/m2b-getevent.out"
opened=$(grep -c "a guest opened" "$G/.mos/input.log" 2>/dev/null)
vm_bg "$ge" /system/bin/getevent -l -c 12
gp=$!
i=0
while [ $i -lt 40 ] && [ "$(grep -c "a guest opened" "$G/.mos/input.log" 2>/dev/null)" -le "$opened" ]; do
  sleep 0.25
  i=$((i + 1))
done
tap=$("$RUN" -I "$G" "d 0 360 640" "w 30" "m 0 370 650" "w 30" "u 0" 2>&1; echo "== exit $?")
i=0
while [ $i -lt 40 ] && kill -0 $gp 2>/dev/null; do sleep 0.25; i=$((i + 1)); done
kill $gp 2>/dev/null
wait $gp 2>/dev/null
got=$(cat "$ge" 2>&1; echo "mos-run -I: $tap")
check "a tap reaches the guest (mos-run -I, getevent): down at 360,640" "$got" -E 'ABS_MT_POSITION_X +00000168'
check "...the touch goes down and up (BTN_TOUCH)" "$(printf '%s\n' "$got" | grep BTN_TOUCH | tr -s ' ' | tr '\n' ' ')" \
  -E 'BTN_TOUCH DOWN .*BTN_TOUCH UP'

echo "== The VM's bpf maps (M4 step 2b) =="
# bpf(2), which apps may not call, emulated: maps every process of the VM
# shares, pinned in its /sys/fs/bpf, as bpfloader makes netd's maps and netd
# and system_server read and write them; programs kept, never run.
bpf=$(vm /data/local/tmp/mos-bindertest bpf; echo "== exit $?")
printf '%s\n' "$bpf" | grep -E '^  \[(PASS|FAIL)\]'
fails=$((fails + $(printf '%s\n' "$bpf" | grep -c '^  \[FAIL\]')))
if [ "$(printf '%s\n' "$bpf" | grep -c '^  \[PASS\]')" -lt 8 ] || ! printf '%s\n' "$bpf" | grep -qx '== exit 0'; then
  fail "the VM's bpf maps (mos-bindertest bpf)" "$bpf"
fi

if [ -z "${MOS_RENDER:-}" ]; then
  echo "== What netd needs from the kernel (M4 step 2), as a guest process gets it =="
  # Android 12's netd exits without bpf maps, its netlink sockets and NFLOG;
  # the framework waits for it. What a guest process gets here, from the host
  # kernel (and, on a phone, the app's SELinux domain), shapes what the
  # runtime emulates (docs/M4.md). Information only, no PASS or FAIL, but
  # for what netd crashes without.
  net=$(vm /data/local/tmp/mos-bindertest net)
  printf '%s\n' "$net" | grep '^  \[INFO\]'
  check "netd's socket destroy listener opens, binds and connects (a stand-in where the host refuses sock_diag)" \
    "$net" -F "socket destroy listener (NETLINK_INET_DIAG, TrafficController): socket ok, bind to groups 0xf ok, connect to the kernel ok"
  check "netd's NFLOG listener opens and sends its first configuration (the runtime takes it where the host refuses netfilter)" \
    "$net" -F "NFLogListener, as netd makes it (NETLINK_NETFILTER): socket ok, SO_TIMESTAMP ok, PF_UNBIND sent ok"
fi

if [ -n "${MOS_RENDER:-}" ]; then
  echo "== The VM's display (M3) =="
  # Init starts SurfaceFlinger and the emulator's composer and gralloc, and
  # SurfaceFlinger the boot animation; a software renderer takes a while.
  i=0 sf= ba=
  while [ $i -lt 480 ]; do  # 120 s
    sf=$(vm /system/bin/getprop init.svc.surfaceflinger)
    ba=$(vm /system/bin/getprop init.svc.bootanim)
    [ "$sf $ba" = "running running" ] && grep -q "first frame" "$G/.mos/render.log" 2>/dev/null && break
    sleep 0.25
    i=$((i + 1))
  done
  t2=$(now_ms)
  same "init started SurfaceFlinger, on the VM's renderer (init.svc.surfaceflinger)" "$sf" "running"
  same "...and SurfaceFlinger the boot animation (init.svc.bootanim)" "$ba" "running"
  check "the frames they compose reach the renderer's display (the composer posts them)" \
    "$(grep 'mos-render: ' "$G/.mos/render.log" 2>&1 | tail -8)" -F "first frame: display 0"
  echo "  [INFO] boot to the first frame: $((t2 - t0)) ms"
  if [ -n "${MOS_DISPLAY_HOLD:-}" ]; then
    i=0
    while [ $i -lt 120 ] && ! grep -q "display: the app took frame 1 " "$G/.mos/render.log" 2>/dev/null; do
      sleep 0.25
      i=$((i + 1))
    done
    check "an app's window shows them (.mos/display: the app took a frame)" \
      "$(grep 'mos-render: display' "$G/.mos/render.log" 2>&1)" -F "display: the app took frame 1 "
    echo "  [INFO] showing the boot animation for ${MOS_DISPLAY_HOLD} s (touches on it reach the guest)"
    touches="$G/data/local/tmp/m2b-touches.out"
    vm_bg "$touches" /system/bin/getevent -l
    tp=$!
    sleep "$MOS_DISPLAY_HOLD"
    kill $tp 2>/dev/null
    wait $tp 2>/dev/null
    echo "  [INFO] $(grep 'display: the app took frame' "$G/.mos/render.log" | tail -1 | sed 's/^.*display: //') (logged at 1, 10, 100, 200...)"
    echo "  [INFO] touches from the app's window the guest read meanwhile: $(grep -c 'BTN_TOUCH *DOWN' "$touches") (frames: $(grep -c SYN_REPORT "$touches"))"
  fi
fi

echo "== Power off =="
kill $boot 2>/dev/null
wait $boot 2>/dev/null
i=0
while [ $i -lt 50 ] && [ -n "$(vm_procs)" ]; do sleep 0.1; i=$((i + 1)); done
left=$(vm_procs)
same "stopping mos-run stops every process of the VM" "$left" ""
check "nothing to join afterwards" "$(vm /system/bin/true)" "no VM is running"
if [ -n "$left" ]; then kill -9 $left 2>/dev/null; fi

echo
if [ "$fails" -eq 0 ]; then
  echo "RESULT: PASS - the guest's init boots and starts servicemanager"
else
  echo "  (mos-run's output: $out; init's log: $G/.mos/kmsg)"
  echo "RESULT: FAIL - $fails check(s) failed"
fi
[ "$fails" -eq 0 ]
