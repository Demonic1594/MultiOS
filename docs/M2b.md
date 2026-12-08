# M2b: the guest's own init

**Phase 1: done.** Android 12's real `init` (second stage) runs as the VM's
first process inside the runtime, from the guest tree, unmodified. It
builds the property area, serves properties through its property service,
parses the guest's rc files and starts its core services. `servicemanager`
is one of them. Other processes can join the running VM, as `adb shell`
joins a device: they see its properties and reach its servicemanager.
Stopping `mos-run` stops every process of the VM.

**Phase 2: done.** On the whole Android 12 system image, the boot gets
through logd, vold, lmkd, keystore2, netd, the HIDL HALs, zygote and into
`system_server`, which starts its bootstrap services (Activity Manager,
Power Manager and others) up to `DisplayManagerService`. There it waits for
SurfaceFlinger, which needs a GPU: that is M3. See "Phase 2" below.

Results: [results/M2b.md](results/M2b.md). Test:
[`tests/m2b.sh`](../tests/m2b.sh), with the kernel checks in
[`tests/bindertest.c`](../tests/bindertest.c) (`mos-bindertest kernel`).

## What runs

```
mos-run -b -r GUEST /system/bin/init second_stage &   # boot the VM
mos-run -a -r GUEST /system/bin/getprop ro.build.version.sdk   # join it: 31
mos-run -a -r GUEST /system/bin/service list           # manager: [android.os.IServiceManager]
kill %1                                                # power off
```

- **`-b` (boot)** resets the VM's volatile state (its `/dev`, kernel log,
  tunables and credential table, as a reboot would), starts the binder
  broker listening for processes that join, and runs the program as the
  VM's first process.
- **`-a` (attach)** runs a program inside the running VM. It connects to
  that VM's broker (so binder reaches the VM's servicemanager) and starts
  as root, as `adb shell` on a userdebug build does.
- Without either, `mos-run` starts a VM of its own, as in M1 and M2a.

`tests/m2b.sh` boots the guest tree's own init, waits until
`init.svc.servicemanager` reads `running`, and checks what init did. This
takes about 260 ms on the development machine (the minimal tree; see the
results).

On a full guest tree (the whole Android 12 system image), the boot goes on
to `system_server` (phase 2, below).

## Prior art, and what we took from it

What these projects claim is self-reported, from their READMEs and design
docs. I did not run them.

| Project | How it runs Android's init | Scenario, dependencies | Fit for us |
|---|---|---|---|
| [Wayondroid](https://github.com/yoro1836/wayondroid) (its runtime, tawcroot) | The guest's real `init`, under seccomp + SIGSYS (no ptrace). A file-owner table shared by the guest's processes, with root as the default owner. Emulated capabilities and securebits. A generated kernel command line. A keeper process that reaps orphans and stops the guest. A workaround for socket paths longer than `sun_path`. Shims for lmkd and vold | Waydroid's LineageOS 20 (Android 13) in an unrooted app, alpha, GPL-3.0 | The closest match, again. Our choices for owners, capabilities, the command line and the keeper follow the same lines. We differ in the guest (stock Android 12), in how socket paths are named (below), and we have no vold shim yet |
| [hahnlee/aim](https://github.com/hahnlee/aim) | Its own small init replaces Android's. ueventd does nothing. Peer credentials come from a registry of guest processes, looked up by pid | Android userspace on macOS (Rust) | Its own init avoids most of the kernel emulation below, but rc files, the property service and service supervision would all have to be rewritten and kept in step with Android. Its by-pid peer credentials match ours |
| [proot](https://github.com/proot-me/PRoot) `fake_id0` | Not init: virtual root credentials and file owners for ordinary programs, over ptrace | Linux distributions without root. GPL-2.0-or-later | The model for M2a's credentials. It doesn't emulate capabilities, which Android's init gives every service |
| Redroid, Waydroid, Anbox | The real init in a Linux container: real pid 1, mounts, cgroups and device nodes from the host kernel | Root on the host, or a privileged container | Not available inside an app; they show what init expects from a real kernel |

Trade-offs we took:

- **The real init, not our own.** Android's init reads the guest's own rc
  files, so services start with the users, groups, capabilities, sockets
  and order the guest image defines, and later Android versions keep
  working. The cost is emulating what init asks of the kernel: about 30
  syscalls, listed below. A replacement init (aim's approach) needs no
  kernel emulation but has to reimplement rc parsing, triggers, the
  property service and restarts.
- **Emulate the kernel, don't patch init.** Every fix sits in the runtime,
  so it also covers services that make the same calls. For example, logd
  checks its socket's name, and every service that drops capabilities
  calls `capset`.
- **Stand-ins only where the real program needs hardware.** ueventd makes
  device nodes from kernel uevents and apexd mounts APEX images. Neither
  applies here: the runtime provides `/dev`, and the guest tree's APEXes
  are already unpacked. Both are small shell scripts that report what init
  waits for (below).

## Design

### Booting a VM and joining it

```
mos-run -b (keeper, subreaper)          the VM's state, in GUEST/.mos/
└─ init (guest)                          ├─ kmsg            the kernel log
   ├─ servicemanager, ueventd, ...       ├─ proc/cmdline    boot configuration
   └─ mos-binderd (broker) ◄─ binder ──┐ ├─ sysctl/         kernel tunables
mos-run -a getprop ... (joins) ─────────┘ ├─ vmstate         owners, credentials
                                         └─ binder          the broker's socket
```

- **The keeper.** `mos-run` forks the VM's first process and stays behind
  as a subreaper, so orphaned guest processes are reparented to it, not
  to the host's init. When the first process exits, or `mos-run` gets
  SIGTERM, SIGINT, SIGHUP or SIGQUIT, it kills every remaining process of
  the VM and exits with the first process's status. The first process
  also has `PR_SET_PDEATHSIG` SIGKILL, so it dies if the keeper does.
  This replaces "the kernel stops when pid 1 dies".
- **Joining.** The broker listens on `.mos/binder`. A process started
  with `-a` connects there instead of starting a broker of its own. From
  then on, binder works as for any guest process. Its properties come from
  the VM's `/dev/__properties__`, which init built.
- **Boot resets volatile state.** `-b` empties the tree's `dev/` and the
  tunable overlay, truncates the kernel log and clears the credential
  table, as rebooting a device would.

### The VM's `/dev` and kernel files

- **`/dev` is the guest's own**, in the tree's `dev/`. Init creates
  `/dev/__properties__` and `/dev/socket` there. The guest must never read
  the host's properties or reach the host's sockets. Device nodes that
  behave the same inside a VM pass through to the host: `null`, `zero`,
  `full`, `random`, `urandom`, `tty`, `ptmx`, `pts`, `fd`, `stdin`,
  `stdout`, `stderr` and `ashmem`. The binder devices are emulated (M2a).
- **Kernel files whose contents belong to the VM** live in `.mos/`:
  - `/dev/kmsg` is `.mos/kmsg`, a file that writers append to. Init and its
    services log there, so the test reads init's log from it.
  - `/proc/cmdline`, `/proc/bootconfig` and the device tree are `.mos/proc/*`.
    The host's would give away the real device, and init derives
    `ro.boot.*` from them. `tools/mkguest.py` writes the command line with
    `androidboot.hardware=` set to the hardware the vendor partition's
    `init.<hardware>.rc` is for, so init loads that rc file.
- **Kernel tunables.** Init writes several (`kernel.kptr_restrict`,
  `vm.mmap_rnd_bits`, ...), reads some back, and stops booting if that
  fails. An app may read most of `/proc/sys` but write none of it. Each
  writable tunable gets a per-VM copy in `.mos/sysctl/` (named like
  `kernel.kptr_restrict`), made from the host's value on first open, so
  reads and writes in the VM see the same file. The host's tunables stay
  untouched.

### File owners

Every file really belongs to the app's uid, but bionic only trusts a
property area owned by root, and init checks the owners and modes it sets
on sockets and directories. So the guest sees owners of its own
(`runtime/owner.c`):

- A table in `.mos/vmstate`, shared by every process of the VM through
  shared memory, maps a file (device and inode) to the guest uid and gid
  that own it.
- Files not in the table belong to root (0:0), the owner of almost every
  file on a real device.
- A file that a process creates with a non-root fsuid is recorded as
  owned by that fsuid and fsgid. `chown`, `fchown`, `lchown` and
  `fchownat` change the recorded owner under the kernel's rules:
  `CAP_CHOWN` may set any owner; otherwise only the file's owner may
  change its group, and only to a group of its own. The entry goes when
  the file's last link does.
- `stat`, `fstat`, `lstat`, `newfstatat` and `statx` report the recorded
  owner.

Modes need no table: the app owns every file, so `chmod` reaches the
kernel and `stat` reports the mode as set.

### Capabilities

Init gives each service the capabilities its rc file lists. To do that it
uses `PR_SET_KEEPCAPS`, `setresuid`, `capset`, `PR_CAPBSET_DROP` and
`PR_CAP_AMBIENT`, and a service that fails any of these steps is killed.
`runtime/cred.c` now keeps the five capability sets (effective, permitted,
inheritable, bounding, ambient) and the securebits per process, under the
kernel's rules (`kernel/capability.c`, `security/commoncap.c`):

- Root starts with every capability (up to `CAP_LAST_CAP`, 40).
- `capget` and `capset` accept versions 1 to 3. `capset` may not add
  permitted capabilities, nor effective ones that aren't permitted. It may
  add inheritable ones only from the permitted set (any, with
  `CAP_SETPCAP`), and never beyond the bounding set.
- Changing uids drops capabilities as the kernel does: leaving uid 0
  clears permitted and effective, unless keep-caps is set.
- `prctl`: `PR_CAPBSET_READ` and `_DROP`, `PR_GET`/`SET_KEEPCAPS`,
  `PR_GET`/`SET_SECUREBITS` and `PR_CAP_AMBIENT`.
- Exec applies the kernel's transition. For root, the new permitted set
  is the inheritable set plus the bounding set (and the ambient set), and
  effective follows it when the euid is 0. For anyone else, permitted and
  effective become the ambient set. Exec also clears keep-caps.
- Privilege checks use capabilities now: `CAP_SETUID` and `CAP_SETGID` for
  `set*id`, `CAP_CHOWN` for owners, `CAP_SYS_RESOURCE` for limits,
  `CAP_SYS_NICE` for priorities.

### Unix sockets

Init creates each service's sockets in `/dev/socket` and passes them on. It
and the services check them in ways that see through a path map:

- **Names.** A bound socket's name must read back as the guest path.
  libcutils' `android_get_control_socket` compares `getsockname` with
  `/dev/socket/<name>`, and logd refuses its sockets otherwise. A guest
  path is therefore bound as `/proc/self/fd/<root fd>/<guest path>`, where
  the root fd is an `O_PATH` descriptor to the guest root. It has the same
  number in every process of the VM and is private, like the binder fds:
  the guest can't close it. This form also keeps names short.
  `getsockname`, `getpeername`, `accept` and `accept4` turn it back into
  the guest path.
- **Peer credentials.** The property service and logd check
  `SO_PEERCRED`. The kernel reports the peer's host uid, so the runtime
  replaces it with the peer's guest uid and gid. It finds them in a table of
  the VM's processes, keyed by pid and checked against the process's start
  time. `SO_PEERSEC` reads as `u:r:kernel:s0`, like every guest context.

### Signals: the signal mask bug

Init blocks `SIGCHLD` and waits for it on a signalfd. Under the runtime it
hung forever with a zombie child: its signal mask was empty. The runtime
traps `rt_sigprocmask` (the guest may not block `SIGSYS`). It re-issued the
call from inside the SIGSYS handler, but the kernel restores the
interrupted thread's mask from the handler's `ucontext` when the handler
returns. So every `sigprocmask` in the guest had been undone since M1. The
handler now edits `uc_sigmask` itself. `SIGSYS`, `SIGKILL` and `SIGSTOP`
can't be blocked.

### Mounts, namespaces, limits, labels

What init asks for here either can't be done inside an app or makes no
sense for a VM that shares one tree. Refusing it would stop the boot. The
runtime answers as a kernel that said yes would, without changing anything:

- `mount` and `umount2` succeed if the target exists. `unshare`, `setns`
  and `clone` with namespace flags succeed in the VM's single namespace.
- `setrlimit` and `prlimit64` succeed with `CAP_SYS_RESOURCE`. A limit
  that would cut off the runtime's own fds can't be set. `setpriority`
  and `ioprio_set` succeed with `CAP_SYS_NICE`.
- `security.selinux` labels read as one constant file label, and setting
  one succeeds. Init needs `getfilecon` to work in order to compute a
  service's context. The guest's SELinux is permissive and allows
  everything (M2a), so labels decide nothing.

### Stand-ins

`tools/mkguest.py` replaces three programs in the guest tree with shell scripts:

- **`ueventd`** sets `ro.cold_boot_done`, which init waits for, then
  sleeps. Init restarts it if it exits.
- **`apexd`** activates nothing, because the APEXes are already in `/apex`.
  This is what apexd itself does on a device whose APEXes aren't
  updatable (`ro.apex.updatable=false`, which the VM sets: phase 2). For
  `apexd-bootstrap` and its other one-shot modes it exits 0. Init reboots
  the device if `apexd-bootstrap` fails. As the main service it sets
  `apexd.status` to `activated`, and to `ready` when init runs it with
  `--snapshotde`, in that order.
- **`bpfloader`** (phase 2) sets `bpf.progs_loaded`. An app may not load
  eBPF programs, and init reboots the device if bpfloader fails.

`ci/guest.sh` adds init, its rc files and the programs it runs before
`servicemanager` to the minimal guest tree the tests use.

## Phase 2: on to system_server

### What runs

On the full guest tree (all of Android 12's system, vendor, product and
system_ext partitions, built by `tools/mkguest.py` without `--only`), as an
ordinary uid:

```
mos-run -b -r FULL /system/bin/init second_stage &
mos-run -a -r FULL /system/bin/logcat -d -s SystemServer   # Entered the Android system server!
mos-run -a -r FULL /system/bin/service list                # 46 services
```

`system_server` starts about 1.7 s after the boot on the development
machine. 64 services are running at that point, among them `logd`, `vold`
(with the VM's fstab, `ro.crypto.state` is `unsupported`), `lmkd`,
`keystore2`, `netd`, `installd`, `statsd`, `hwservicemanager` and the
HIDL HALs (keymaster, gatekeeper, health, power, audio and others),
`mediaextractor`, `media.swcodec`, `zygote` and `system_server`.

It stops at `DisplayManagerService`, which asks SurfaceFlinger for the
display's color spaces. SurfaceFlinger aborts ("no suitable EGLConfig
found"), as do the emulator's hwcomposer, camera and sensors HALs: they
reach the emulator's host through `/dev/goldfish_pipe`, which a VM in an
app doesn't have. After 60 s system_server's watchdog kills it. This is
where M3 starts: the VM's own graphics stack and HALs in place of the
emulator's.

### Prior art, and what we took from it

| Problem | Others | What we did |
|---|---|---|
| HIDL (scatter-gather buffers) | The kernel's binder driver (`drivers/android/binder.c`): `BINDER_TYPE_PTR` buffers are copied after the data and offsets, and the parent's pointer is fixed up. Wayondroid's broker: no HIDL | Ported the kernel's rules (`binder_validate_ptr`, `binder_validate_fixup`, the parent fix-up, fd arrays) to our broker and the guest side |
| lmkd | Redroid, Waydroid and Anbox run on a real kernel with PSI or memcg, so lmkd works as on a phone. Wayondroid: an lmkd shim | lmkd's own fallback, the in-kernel low memory killer interface (below) |
| vold | Wayondroid: a vold shim | The real vold, with the VM's fstab |
| APEX | Devices with flattened APEXes set `ro.apex.updatable=false`; the framework then reads `/apex` instead of asking apexd | The same: mkguest flattens the APEXes and sets the property |
| ashmem | Android's libcutils uses memfd when `sys.use_memfd` is true (off by default in 12) | Turned on: the VM has no `/dev/ashmem` |
| A process's own seccomp filter | gVisor runs an application's filters in its own kernel (the Sentry), so they never apply to gVisor's calls. A runtime in the same process can't do that | A prefix on the guest's filter that exempts the runtime's own calls (below) |

### What it took

- **Binder scatter-gather** (`runtime/binderd.c`, `runtime/binder.c`):
  `BC_TRANSACTION_SG` and `BC_REPLY_SG` with `BINDER_TYPE_PTR` and
  `BINDER_TYPE_FDA` objects, which every HIDL call uses. The sender copies
  each buffer into the staging memfd. The broker checks each object as the
  kernel does, copies the buffers into the receiver's area after the data
  and offsets, and fixes up the parent's pointer. File descriptors in an
  fd array travel with the transaction's others. `lshal` lists the HIDL
  services through `hwservicemanager`.
- **The VM's configuration** (`vm_config` in `tools/mkguest.py`): the VM
  fstab (no logical partitions or first-stage mounts, `/data` unencrypted:
  vold no longer aborts); `ro.apex.updatable=false`; `sys.use_memfd=true`,
  also in init.rc's post-fs-data, which turns it off (without it, fast
  message queues fail with "mReadPtr is null" and the sensors and audio
  HALs abort); the low memory killer's parameter files; an empty tracefs
  (the atrace HAL aborts without one).
- **lmkd**: it needs memory pressure events (PSI or memcg), which apps
  can't have, and exits; init reboots the device since lmkd is critical.
  When `/sys/module/lowmemorykiller/parameters/minfree` is writable, lmkd
  takes the path for kernels with the old in-kernel low memory killer
  instead: it records the framework's targets and kills nothing itself.
  The VM provides those files. Android's own limits on cached processes
  still apply, but nothing in the VM reacts to memory pressure yet.
- **ART's main-thread stack** (`runtime/loader.c`, `runtime/intercept.c`).
  bionic finds the main thread's stack from `/proc/self/stat`'s
  `startstack`, `/proc/self/maps` and `RLIMIT_STACK`, and ART protects its
  lowest page. Zygote aborted ("Unable to create protected region in
  stack"), because the kernel's `startstack` is the host's stack, not the
  8 MiB stack our loader gives the guest. The runtime now reports the
  guest's stack in `/proc/self/stat` and an `RLIMIT_STACK` no larger.
- **The runtime's fds** are left out of `/proc/<pid>/fd` listings
  (`getdents64`). Before it forks, zygote checks every fd it finds there
  and refused our root directory fd.
- **Guest seccomp filters.** The media daemons (minijail), and zygote for
  every app, install filters of their own, and the kernel applies them to
  the runtime's calls too. The binder broker's sockets were refused, so
  "Binder driver could not be opened". Each guest filter now gets a
  six-instruction prefix that allows calls from the runtime's stub, as our
  own filter does. The guest's filter still decides for the guest's own
  calls, since the kernel takes the strictest answer of all filters. Its
  traps go to the guest's SIGSYS handler, as they would without us. The
  app's own filter's traps still return `ENOSYS`.

`tests/m2b.sh` covers the stack, the fd listing, a guest seccomp filter and
HIDL (`hwservicemanager` and `lshal` are in the minimal tree now). The
full-tree boot is a manual experiment for now: the tree is about 3 GB.

## Not done yet (known gaps)

- **cgroups and pid 1.** libprocessgroup sets up cgroups only from pid 1,
  and init isn't pid 1, so there are none (`createProcessGroup ...
  Permission denied`). Init stops and restarts services by killing their
  cgroup. Without one, a restart never kills the old process: when
  SurfaceFlinger crashes, init's `onrestart restart zygote` leaves zygote
  "stopping". `/proc/1` is the host's, too. Needs pid 1 for init (getpid,
  the cached tid, the pid-taking calls) and a VM view of the cgroup files.
- **Memory pressure.** lmkd kills nothing (see lmkd above). Many VMs on
  one phone will need a VM-level memory budget.
- **ashmem ioctls.** With memfd in place of ashmem, code that makes ashmem
  ioctls itself, not through libcutils, fails (why Android 12 keeps memfd
  off). A read-only region refuses writable mappings, private ones too, as
  ashmem's does (M4: WebView's Chromium checks it so).
- **Guest seccomp filters** can't refuse a call that the runtime traps and
  carries out itself (an `open`, say): our trap comes first. Their kills
  and traps on other calls work as on a kernel, a trap's data included
  (Chromium's sandbox numbers its traps there). One exception: a trapped
  `F_ADD_SEALS` with `F_SEAL_FUTURE_WRITE`, the VM's ashmem made read-only,
  is carried out (M4, WebView).
- **`/proc/<pid>/cmdline`, `/proc/mounts`** are the host's (they show the
  launcher's path and the host's mounts). `/proc/<pid>/status` shows host
  uids and gids.
- **netd** runs without eBPF (no traffic accounting or firewall).
- **SELinux.** There is one label for every file and one context for
  every process, so services can't tell callers apart by context.
- **Sockets.** `recvmsg` and `recvfrom` don't map addresses back, and
  neither do `SCM_CREDENTIALS`. A path too long for the short form falls
  back to a form whose `getsockname` gives the host path. Abstract sockets
  are shared between VMs on the same phone.
- **Owners.** The guest's root gets no DAC override: the app owns every
  file, so modes alone decide access. A user's file with mode 600 is
  still readable by other guest uids. Path-based `setxattr` isn't emulated.
- **Leaks.** The guest can see `/.mos`, and the kernel log grows without
  bound.
- **Peer credentials** can be stale for a process whose parent changed
  ids after it started.
- **Shutdown.** If the keeper itself is killed with SIGKILL, only the first
  process is killed with it (`PR_SET_PDEATHSIG`). Its children are
  orphaned to the host.

## Next

- **M3, graphics:** SurfaceFlinger with a GPU (gralloc, hwcomposer and EGL
  for the VM, in place of the emulator's goldfish ones), so
  `DisplayManagerService` gets its display and the boot goes on.
- pid 1 and the VM's cgroups (above), so init can stop and restart
  services.
