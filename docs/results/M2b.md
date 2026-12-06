# M2b results: the guest's own init

The test (`tests/m2b.sh`, with `mos-bindertest kernel` from
`tests/bindertest.c`): first the kernel behaviour init relies on, as the
runtime emulates it (11 checks). Then Android 12's own `init`
(`second_stage`) boots as the VM's first process (`mos-run -b`), and
processes that join the VM (`mos-run -a`) check what it did. Last, the VM
is powered off. Guest: the minimal tree `ci/guest.sh` builds from Google's
Android 12 emulator images (x86_64 `x86_64-31_r05`, arm64
`arm64-v8a-31_r03`), now with init, its rc files and what it runs before
`servicemanager`.

## Development machine (x86_64 Linux, kernel 6.18): all 27 checks PASS

As root, and as uid 10105 (an app's uid range: every file belongs to that
uid, as in an app), with `mos-run` built against glibc and against bionic
(NDK, static). Three runs in a row as uid 10105: all PASS. Boot to
`servicemanager` running took 260–270 ms (about 1 s as root, the first
time). M1 (23 checks) and M2 (26 checks) still pass in the same setups,
also on a tree init has booted.

```
== Setup ==
  [PASS] guest linker config present
  [PASS] guest init present
  [PASS] the VM's kernel command line
== What init needs from the kernel ==
  [PASS] root starts with every capability: eff 0x1ffffffffff prm 0x1ffffffffff inh 0, bounding set: cap 40 1, cap 41 -1/Invalid argument
  [PASS] a service's capabilities, as init sets them (keep-caps, capset, bounding set, ambient): securebits 0, setresgid 0 setresuid 0: eff 0 prm 0x1ffffffffff; capset 0, bounding drop 0, capset 0, drop without SETPCAP -1/Operation not permitted, ambient raise 0
  [PASS] after exec, a non-root service has its ambient capabilities: uid 1000, eff 0x400 prm 0x400 inh 0x400
  [PASS] root becoming a user loses its capabilities: setuid 0: eff 0 prm 0
  [PASS] root's files are root's, and chown changes the owner the guest sees: created: 0:0; chown 1000:1001 0: stat 1000:1001, fstat 1000:1001
  [PASS] a user's files are its own, and it may not give them away: open 1, owner 1000:1000; chown to 2000 -1/Operation not permitted; chgrp to 1004 (a group of ours) 0: 1000:1004
  [PASS] sigprocmask blocks signals (but never SIGSYS): SIGUSR1 blocked 1, pending 1; SIGSYS blocked 0
  [PASS] unix sockets: the guest's path, the peer's guest uid and context: bind 0, getsockname "/data/local/tmp/mos-sock"; peer: SO_PEERCRED 0 uid 1000 gid 1000, SO_PEERSEC 0 "u:r:kernel:s0"
  [PASS] mounts and mount namespaces succeed (one tree): mount 0, unshare(CLONE_NEWNS) 0, mount on a missing dir -1/No such file or directory
  [PASS] kernel tunables are the VM's (write, read back): kptr_restrict: open 1/1, reads back "2"
  [PASS] files have SELinux labels: getxattr 26 "u:object_r:system_file:s0", setxattr 0
== The guest's init ==
  [PASS] init started servicemanager (init.svc.servicemanager)
  [INFO] boot to servicemanager running: 270 ms
  [PASS] init's second stage ran (its log, the VM's /dev/kmsg)
  [PASS] init created its property service socket
  [PASS] properties init loaded from the guest's build.prop (ro.build.version.sdk)
  [PASS] the boot configuration is the VM's (ro.boot.hardware)
  [PASS] ueventd's stand-in reported coldboot done (ro.cold_boot_done)
  [PASS] setprop through init's property service, getprop
  [PASS] the property area is root's, as bionic requires (property_info)
  [PASS] init's socket, with the owner and mode it set
  [PASS] servicemanager, started by init, answers a process that joined the VM
  [PASS] a process that joins the VM is root in the guest
== Power off ==
  [PASS] stopping mos-run stops every process of the VM
  [PASS] nothing to join afterwards

RESULT: PASS - the guest's init boots and starts servicemanager
```

Init's log (the VM's `/dev/kmsg`, `.mos/kmsg`) for that run shows the
services it started before servicemanager. Each exited with status 0, or
kept running:

```
init: init second stage started!
init: Created socket '/dev/socket/property_service', mode 666, user 0, group 0
init: starting service 'exec 1 (/system/bin/bootstrap/linkerconfig --target /linkerconfig/bootstrap)'...
init: starting service 'apexd-bootstrap'...
init: starting service 'ueventd'...
init: starting service 'boringssl_self_test64'...
init: starting service 'boringssl_self_test64_vendor'...
init: starting service 'servicemanager'...
```

Errors in the log that don't stop the boot, and why:

- `Unable to write -1000 to /proc/1/oom_score_adj`, and libprocessgroup's
  `Failed to make and chown /uid_0/pid_N`: init isn't pid 1, and `/proc`
  is the host's (docs/M2b.md, gaps).
- `sysclktz 0` (`settimeofday`), `write /sys/block/zram0/...`: an app
  can't do these, and the VM doesn't need them.
- `symlink ... File exists` for `/dev/stdin`, `/dev/binder` and others:
  the runtime already provides them.
- Missing files (`/vendor/default.prop`, `/odm/etc/init`, the VNDK lists
  linkerconfig reads): not in the minimal tree, or not in this image.

## A full guest tree (development machine, experiment)

With the whole Android 12 x86_64 system image as the guest tree (uid
10105), init also started `logd` (its sockets with the owner and mode its
rc file sets), `lmkd`, `hwservicemanager` and `qemu-props`. Then `vold`
aborted, and init waited for `vdc checkpoint markBootAttempt`. That is
phase 2 (docs/M2b.md, "Next").

## CI

Pending: the first run with M2b (x86_64 and ARM64 Linux, the Android 12
emulator from `adb shell` and inside the test app).
