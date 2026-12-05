# MultiOS

A virtual Android phone that runs inside an app on an **unrooted** phone: a full
guest Android 12 with its own per-VM device identity, location and network,
for testing apps (including risky ones) in isolation.

Design: [docs/DESIGN.md](docs/DESIGN.md). Status: **M0 done** ([phone results](docs/results/M0.md)); **M1 next**
(running a real guest program from the guest system's files).

## M0: run the probe on your phone (no PC needed)

The probe checks that the guest runtime's core technique (intercepting and
redirecting file accesses without root) works on your phone, and prints device
facts the design depends on.

### Easiest: download the prebuilt build

1. Install **Termux** from F-Droid or its GitHub releases (the Play Store build is outdated).
2. On GitHub, open **Actions → probe → latest run → Artifacts** and download
   `probe-android-arm64` (unzip it to get `probe`).
3. In Termux:

```sh
termux-setup-storage                     # allow Termux to read Download/
cp ~/storage/downloads/probe ~ && cd ~
chmod +x probe && ./probe
```

### Or compile it in Termux

```sh
pkg install clang
cp ~/storage/downloads/probe.c ~ && cd ~
clang -O2 -o probe probe.c && ./probe
```

Every line under "Redirection" should say `PASS`. Please share the full output.

## CI

[`.github/workflows/probe.yml`](.github/workflows/probe.yml) runs on every push and pull request:

| Job | What it proves |
|---|---|
| `linux-x86_64` | Builds all targets with the Android NDK; runs the probe on x86_64 Linux |
| `linux-arm64` | Runs the probe on a real ARM64 CPU (GitHub's arm64 runner, Linux) |
| `android-emulator` | Runs the probe inside a real Android 12 (API 31, x86_64) emulator |

Limits: the emulator job runs the probe from `adb shell`, not from inside an
app, so it does not yet exercise the seccomp filter and SELinux rules apps run
under (a test APK will). Nothing in CI replaces a real phone for GPU,
vendor-kernel and performance checks.
