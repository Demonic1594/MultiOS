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
- **M1 (userland loader): DONE in CI and on the phone** (SCG32, all 23
  checks, from Termux, so `untrusted_app_27`), and inside an app targeting
  SDK 37 (`untrusted_app`) on the CI emulator; `docs/results/M1.md`. `mos-run -r ROOT
  /system/bin/toybox ls /system` runs the real Android 12 toybox from a guest
  tree: our ELF loader maps the program + the guest's own linker64 (no execve),
  the guest linker loads guest libs through the interceptor. Chroot-like path
  view; /proc/self/exe, readlink, getcwd translated; guest can't touch SIGSYS;
  guest never sees host system properties. Guest fork + in-process exec
  (handler unmaps the old image, loads the new one; vfork -> clone(SIGCHLD)), so guest
  shells, pipelines, xargs, #! scripts work. Notes + gaps: `docs/M1.md`.
  - Code: `runtime/` (C; post-jump parts freestanding), `tools/mkguest.py`
    (guest tree from Google's Android 12 emulator images), `tests/m1.sh`.
- **PR #1** (`claude/probe-and-ci` -> `main`, draft): probe, design doc, CI, M0
  results. Not merged (left to the owner).
- **PR #2** (`ccr-b1985c4b-nhun1l` -> `claude/probe-and-ci`, draft, stacked
  on #1): M1.
- **CI** (`.github/workflows/ci.yml`, was probe.yml): NDK builds; M0 + M1 on
  x86_64 Linux, ARM64 Linux (real arm64 Android binaries) and the Android 12
  emulator (from `adb shell` and from the test app); artifacts
  `probe-android-arm64`, `m1-kit-android-arm64`, `m1-app-android-arm64`.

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

## Next
1. Phone run of the M1 test app (`m1-app-android-arm64`, README), which
   runs the test in the strict `untrusted_app` domain: an app targeting SDK
   37 may map its files executable but not `execve` them. The app is in
   `app/`, built by `ci/apk.sh` (no Gradle); the CI emulator job runs it
   too. Notes: `docs/M1.md` "Running inside an app".
2. M2: guest init + property area (bionic wants root-owned property files ->
   needs the uid view/metadata table) + binder emulation. Guest fork and
   in-process exec already work (runtime/exec.c), which init needs.
Then M3 graphics (boot animation in a window — go/no-go); M4 boot to home
screen; M5 the P0 identity features.

## Local development
- NDK r27c: `ANDROID_NDK_HOME=... ci/build.sh`.
- Guest tree: `ci/guest.sh x86_64 WORKDIR` (downloads ~630 MB, checks SHA-1),
  then `sh tests/m1.sh build/mos-run-host GUEST_DIR`.
- Test app: `ci/apk.sh x86_64|arm64` after the above (needs a JDK; downloads
  pinned SDK build-tools and platform 37, ~130 MB, into build/android-sdk).
- A launcher built against bionic for Linux testing must be PIE or linked
  away from 0x200000 (`-static -Wl,--image-base=0x40000000`); NDK
  `-static-pie` binaries crash on Linux.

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
- Repo: Demonic1594/MultiOS (public). Branches: claude/probe-and-ci (M0, PR #1),
  ccr-b1985c4b-nhun1l (M1, PR #2).
- Owner preference: NO Claude attribution lines in commits or PRs.
- PRs: GraphQL is blocked; create via `gh api repos/{o}/{r}/pulls ... -F draft=true`.
- Commits use the owner's noreply identity (Demonic1594).
