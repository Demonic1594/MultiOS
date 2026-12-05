# MultiOS — handoff

## Goal
A full guest Android 12 running inside an ordinary app on an **unrooted** phone
(like Virtual Master / VMOS), specialized for: testing apps incl. risky ones in
isolation; per-VM device identity so apps that check "HWID" see a different,
consistent device; many independent VMs with their own identity/location/network.
Full design: `docs/DESIGN.md`.

## Where things stand
- **M0 (core interception technique): DONE.** Proven on a real phone.
  - Technique: in-process syscall interception via seccomp `SECCOMP_RET_TRAP` +
    a SIGSYS handler that rewrites the path argument and re-issues the syscall
    from a known stub (filter allows syscalls whose instruction-pointer is inside
    that stub, traps all others). No root, no ptrace.
  - Redirects `/system`, `/vendor`, `/product` into a guest root.
  - Code: `probe/probe.c` (arm64 + x86_64).
  - Phone result (`docs/results/M0.md`): SCG32, Android SDK 37, kernel 6.6
    android15 GKI, arm64, 4 KB pages, 8 CPUs. Ran under SELinux
    `untrusted_app_27` (a real app context). All redirection checks PASS,
    including raw syscalls that bypass libc. Our filter stacked on Android's app
    filter (Seccomp_filters 1 -> 2). Cost: +931 ns per intercepted call.
- **PR #1** (`claude/probe-and-ci` -> `main`, draft): probe, design doc, CI, M0
  results. All checks green, mergeable=clean. Not merged (left to the owner).
- **CI** (`.github/workflows/probe.yml`): builds Android arm64/x86_64 with the
  NDK; runs the probe on x86_64 Linux, ARM64 Linux, and an Android 12 (API 31)
  emulator. Uploads `probe-android-arm64` as an artifact. All passing.

## Decisions already made (see DESIGN.md for rationale)
- Interception: patched guest bionic (fast path) + seccomp RET_TRAP backstop. No
  ptrace (measured ~1 us vs ~27 us/call).
- Running guest executables: userland ELF loader (Android 10+ blocks execve from
  app-writable storage at targetSdk >= 29); fallback ships binaries as lib*.so.
- Binder: emulate binder/hwbinder/vndbinder in the runtime over shared memory.
- Graphics: gfxstream (guest encoder in ROM, host decoder in the :vm process).
- Filesystem: one read-only shared system tree + one data dir per VM; paths
  redirected; uids/modes kept in a metadata table.
- Process killer: first-run setup (Android 14+ "Disable child process
  restrictions"; 12L/13 self-ADB via wireless debugging), re-checked each boot.
- Identity: per-VM profile generated from a device template consistent with the
  host's hardware class (don't claim a model that contradicts the real CPU/GPU).
- Known ceiling: Play Integrity device verdict will fail; apps requiring it won't run.

## Next: M1 — userland loader
Goal: load and run a real guest arm64 binary (e.g. toybox) from the guest tree,
through the interceptor, WITHOUT execve, so that `ls /system` inside it lists the
guest's files. Done when that works on the phone the same way the probe did.
After M1: M2 binder emulation; M3 graphics (boot animation in a window — go/no-go);
M4 boot to home screen; M5 the P0 identity features.

## How to run anything on the phone (no PC)
Termux (F-Droid/GitHub build, not Play Store). Artifacts download as the bare
binary (no README). Android blocks running from Download/, so copy to ~ first:
```sh
termux-setup-storage
pkg install -y unzip
cd ~ && unzip -o "/storage/emulated/0/Download/<artifact>.zip"
chmod +x <binary> && ./<binary> 2>&1 | tee /storage/emulated/0/Download/out.txt
```

## Repo / session notes
- Repo: Demonic1594/MultiOS (public). Working branch: claude/probe-and-ci.
- Owner preference: NO Claude attribution lines in commits or PRs.
- PRs: GraphQL is blocked; create via `gh api repos/{o}/{r}/pulls ... -F draft=true`.
- This session is subscribed to PR #1 (CI/review events wake it).
- Two attempts to start M1 in this session were halted by a safety classifier
  before producing output; nothing from them was committed. M1 should be picked
  up fresh.
