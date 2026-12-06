# M2b results: the guest's own init

The test (`tests/m2b.sh`, with `mos-bindertest kernel` from
`tests/bindertest.c`): first the kernel behaviour init and zygote rely on,
as the runtime emulates it (14 checks since phase 2, 11 before). Then
Android 12's own `init` (`second_stage`) boots as the VM's first process
(`mos-run -b`), and processes that join the VM (`mos-run -a`) check what it
did, HIDL included since phase 2. Last, the VM is powered off. Guest: the
minimal tree `ci/guest.sh` builds from Google's Android 12 emulator images
(x86_64 `x86_64-31_r05`, arm64 `arm64-v8a-31_r03`), with init, its rc
files, what it runs before `servicemanager`, and `hwservicemanager` and
`lshal`.

## Phase 2

### A full guest tree: the boot reaches system_server (development machine)

The whole Android 12 x86_64 system image as the guest tree, as uid 10105
(an app's uid range), `mos-run -b ... /system/bin/init second_stage`:

- `system_server` started 1.75 s after the boot ("Entered the Android
  system server!"), and its bootstrap services ran up to
  `StartDisplayManager` within another 0.2 s: Watchdog, FileIntegrity,
  Installer, PowerStats, Activity Manager, DataLoaderManager, Incremental,
  Power Manager, Thermal Manager, Hint Manager, RecoverySystem, Lights,
  Sidekick.
- 64 services running, 46 binder services registered. Among them logd,
  vold (`ro.crypto.state` = `unsupported`), lmkd ("Using in-kernel low
  memory killer interface"), keystore2, netd, installd, statsd,
  hwservicemanager and the HIDL HALs, mediaextractor, media.swcodec,
  zygote and system_server.
- Then `DisplayManagerService` waits for SurfaceFlinger, which aborts with
  "no suitable EGLConfig found" (no GPU in the VM yet). The emulator's
  hwcomposer, camera and sensors HALs fail on `/dev/goldfish_pipe`.
  system_server's watchdog kills it after 60 s. That is M3.

In order, what stopped the boot before (docs/M2b.md, "What it took"):
vold on the image's fstab; HIDL calls failing without scatter-gather;
apexd and bpfloader (init reboots when they fail); lmkd without memory
pressure events; zygote's "Unable to create protected region in stack";
zygote refusing the runtime's fd ("Unsupported st_mode for FD 1790: DIR");
system_server waiting for `apexservice`; the media daemons' own seccomp
filters ("Binder driver could not be opened"); fast message queues
without ashmem ("mReadPtr is null"); the atrace HAL without tracefs.

### The test: all 32 checks PASS (development machine)

As uid 10105, M1 (23) and M2 (26) pass too. Boot to servicemanager: 260 ms.
The new checks:

```
  [PASS] the main thread's stack, as ART finds and guards it: pthread_getattr_np 0: 0x7f7459f1a000 + 8192 KiB, here 0x7f745a7192e7; protect the lowest page 0/ok
  [PASS] /proc/self/fd lists the guest's fds only: 6 fds listed
  [PASS] a seccomp filter of the guest's own: it decides for the guest, not for the runtime: install 0/0; getppid trapped 1 (nr 110, data 0) -> 110; memfd_create -1/Permission denied; /proc/self/stat (the runtime's memfd) read
  [PASS] init started hwservicemanager (init.svc.hwservicemanager)
  [PASS] HIDL calls through hwservicemanager (lshal; scatter-gather buffers)
```

### On the phone (SCG32, Android SDK 37, arm64): all 32 checks PASS

The test app from CI (commit 8b4b725, `multios-app-android-arm64`),
targetSdk 37, in `untrusted_app`. Boot to servicemanager: 329 ms. M1 (23)
and M2 (26, ping round trip 94.3 µs) pass in the same run. The new checks:

```
  [PASS] the main thread's stack, as ART finds and guards it: pthread_getattr_np 0: 0x7579fc4000 + 8192 KiB, here 0x757a7c37ef; protect the lowest page 0/ok
  [PASS] /proc/self/fd lists the guest's fds only: 6 fds listed
  [PASS] a seccomp filter of the guest's own: it decides for the guest, not for the runtime: install 0/0; getppid trapped 1 (nr 173, data 0) -> 2; memfd_create -1/Permission denied; /proc/self/stat (the runtime's memfd) read
  [PASS] init started hwservicemanager (init.svc.hwservicemanager)
  [PASS] HIDL calls through hwservicemanager (lshal; scatter-gather buffers)
```

**32-bit: the phone runs no 32-bit programs.** Android lists no 32-bit
ABIs, and the kernel refused the static armv7 program (`libmos32.so`):
exec failed, and the exec fallback then ran the file as a shell script
("syntax error: unexpected '84'"). So the guest is 64-bit only, by
decision (docs/DESIGN.md), and this one-off check is no longer in the app
or the kit.

```
== 32-bit ==
  Android's 32-bit ABIs: none
  .../lib/arm64/libmos32.so[1]: syntax error: unexpected '84' (exit status 1)
```

Again with the 64-bit-only app (commit 47401e0): all 32 pass, boot to
servicemanager 328 ms; M1 (23) and M2 (26, ping round trip 107.6 µs) pass
too. The app no longer has the 32-bit section.

### CI (commits 8b4b725, 47401e0): all PASS

All jobs pass: x86_64 and ARM64 Linux, the Android 12 emulator from
`adb shell` and inside the test app (32 checks each).

## Phase 1

### On the phone (SCG32, Android SDK 37, arm64): all 27 checks PASS

The test app from CI (commit 1f5e832, `multios-app-android-arm64`),
targetSdk 37, in `untrusted_app`, the domain MultiOS itself will run in.
The guest's own init booted inside an ordinary app on an unrooted phone
and started servicemanager. M1 (23) and M2 (26, ping round trip 90.0 µs)
pass in the same run. As on the emulator, this build's boot timer couldn't
read `/proc/uptime` and printed 0 ms; the fix (commit 33ec59c) came after.

```
== Host ==
  aarch64, kernel 6.6.127-android15-8-p33f4ffe-abogkiSCG32KDU1DZIF-4k
  Android SDK 37, model SCG32
  SELinux context u:r:untrusted_app:s0:c155,c258,c512,c768
  guest root /data/data/io.github.demonic1594.multios.m1test/files/work/guest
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

(The `/proc/uptime` errors and the "0 ms" line are left out above.)

### Development machine (x86_64 Linux, kernel 6.18): all 27 checks PASS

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

### A full guest tree (development machine, experiment)

With the whole Android 12 x86_64 system image as the guest tree (uid
10105), init also started `logd` (its sockets with the owner and mode its
rc file sets), `lmkd`, `hwservicemanager` and `qemu-props`. Then `vold`
aborted, and init waited for `vdc checkpoint markBootAttempt` (phase 2
took it from there, above).

### CI (commit 1f5e832): all 27 checks PASS everywhere

| Where | Result | Boot to servicemanager running |
|---|---|---|
| x86_64 Linux (`ubuntu-24.04`) | all PASS | 250 / 260 ms (push / PR run) |
| ARM64 Linux (`ubuntu-24.04-arm`), real arm64 Android 12 binaries | all PASS | 260 / 260 ms |
| Android 12 emulator (API 31 x86_64), `adb shell` (`u:r:shell:s0`) | all PASS | 270 / 270 ms |
| The same emulator, inside the test app (`u:r:untrusted_app`) | all PASS | not measured (below) |

M1 (23) and M2 (26) pass in the same runs. M2's ping round trips: 54.6 /
77.1 µs (ARM64), 67.0 / 79.9 µs (x86_64), 120.4–166.4 µs (emulator).

- From `adb shell`, the tests now run in `/data/local/tests`. Android's
  policy lets the shell domain create socket files there
  (`shell_test_data_file`), but not in `/data/local/tmp`, and init
  creates its sockets during the boot.
- Inside the app, the boot passed, but the test's timer read `/proc/uptime`,
  which an app may not read ("Permission denied"), so it printed 0 ms. The
  test now falls back to `date +%s%N` (Android's toybox supports `%N`):
  274 ms inside the app on the emulator in CI for commit 33ec59c.

Inside the test app on the emulator, the domain MultiOS itself will run in:

```
== Host ==
  x86_64, kernel 5.10.136-android12-9-00005-gf9a66cbe7091-ab9177899
  Android SDK 31, model Android SDK built for x86_64
  SELinux context u:r:untrusted_app:s0:c105,c256,c512,c768
  guest root /data/data/io.github.demonic1594.multios.m1test/files/work/guest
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

(The `/proc/uptime` errors and the "0 ms" line are left out above.)
