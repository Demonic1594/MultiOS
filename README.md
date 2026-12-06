# MultiOS

A virtual Android phone that runs inside an app on an **unrooted** phone: a full
guest Android 12 with its own per-VM device identity, location and network,
for testing apps (including risky ones) in isolation.

Design: [docs/DESIGN.md](docs/DESIGN.md). Status: **M0 done** ([phone results](docs/results/M0.md));
**M1 done** ([notes](docs/M1.md), [results](docs/results/M1.md)): real Android 12 programs
run from a guest tree through our own loader, in CI and on the phone, including
inside an ordinary app targeting SDK 37. Next: M2 (guest init, properties, binder).

## M1: run real Android 12 programs on your phone (no PC needed)

1. In Termux (F-Droid/GitHub build): `termux-setup-storage`.
2. On GitHub, open **Actions → ci → latest run on the M1 branch → Artifacts** and
   download `m1-kit-android-arm64` into Download/.
3. In Termux:

```sh
cd ~ && rm -rf m1 && unzip -o /storage/emulated/0/Download/m1-kit-android-arm64.zip -d m1
sh m1/run.sh
```

Every check should say `PASS`; the output is also saved to `Download/m1-out.txt`.
Please share it.

### The same test as an app

This runs the test the way MultiOS itself will run, inside an ordinary app
targeting a current SDK (Termux targets an old one).

1. From the same Artifacts list, download `m1-app-android-arm64` and unzip
   it (Files app, or `unzip` in Termux) to get `multios-m1-test-arm64.apk`.
2. Tap the APK to install it, allowing installs from that app if asked.
   Play Protect may warn about an unknown app ("Install anyway"). Every CI
   build is signed with a new test key, so uninstall the previous one before
   installing a newer one.
3. Open **MultiOS M1 test**. It runs by itself. Every check should say
   `PASS`, and the SELinux context near the top should be
   `u:r:untrusted_app:...`. Use **Share**, or send `Download/m1-app-out.txt`.

## M0: run the probe on your phone (no PC needed)

The probe checks that the guest runtime's core technique (intercepting and
redirecting file accesses without root) works on your phone, and prints device
facts the design depends on.

### Easiest: download the prebuilt build

1. Install **Termux** from F-Droid or its GitHub releases (the Play Store build is outdated).
2. On GitHub, open **Actions → ci → latest run → Artifacts** and download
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

[`.github/workflows/ci.yml`](.github/workflows/ci.yml) runs on every push and pull request:

| Job | What it proves |
|---|---|
| `linux-x86_64` | Builds all targets with the Android NDK; M0 probe and M1 loader test (Android 12 x86_64 guest) on x86_64 Linux |
| `linux-arm64` | M0 probe and M1 loader test on a real ARM64 CPU, running real arm64 Android 12 binaries (GitHub's arm64 runner, Linux) |
| `android-emulator` | M0 probe and M1 loader test inside a real Android 12 (API 31, x86_64) emulator, from `adb shell` and then from inside the M1 test app (SELinux `untrusted_app`) |
| `phone-kit` | Packs `m1-kit-android-arm64` (`mos-run`, an arm64 guest tree and the test, for Termux) and builds `m1-app-android-arm64` (the test app) |

Guest trees come from Google's Android 12 emulator system images, built by
[`tools/mkguest.py`](tools/mkguest.py) (`ci/guest.sh`).

The test app (`app/`) is built by [`ci/apk.sh`](ci/apk.sh) with the SDK's
aapt2, d8 and apksigner, without Gradle.

Limits: nothing in CI replaces a real phone for GPU, vendor-kernel and
performance checks.
