# MultiOS

A virtual Android phone that runs inside an app on an **unrooted** phone: a full
guest Android 12 with its own per-VM device identity, location and network,
for testing apps (including risky ones) in isolation.

Design: [docs/DESIGN.md](docs/DESIGN.md). Status: **M0 done** ([phone results](docs/results/M0.md));
**M1 done** ([notes](docs/M1.md), [results](docs/results/M1.md)): real Android 12 programs
run from a guest tree through our own loader, in CI and on the phone, including
inside an ordinary app targeting SDK 37. **M2a done** ([notes](docs/M2.md),
[results](docs/results/M2.md)): binder between guest processes, through an
emulated `/dev/binder` with the guest's own `servicemanager`, in CI and on the
phone inside an ordinary app targeting SDK 37. **M2b phase 1 done**
([notes](docs/M2b.md), [results](docs/results/M2b.md)): Android 12's own
`init` boots as the VM's first process, serves properties and starts
`servicemanager`; other processes join the running VM like `adb shell`. In CI
and on the phone inside an ordinary app targeting SDK 37. **M2b phase 2**:
on the whole Android 12 image, the boot gets through zygote into
`system_server`, which then waits for SurfaceFlinger (graphics).
**M3 graphics, step 2 done** on the development machine ([plan and
notes](docs/M3.md), [results](docs/results/M3.md)): the VM's renderer
(`mos-render`, gfxstream's host renderer) answers the guest's GL through the
goldfish pipe, and on the full image SurfaceFlinger starts and the boot
animation is rendered. Step 1 (the pipe) is done in CI and on the phone.
Step 3 done: the renderer, built with the NDK, runs in the test app on the
phone's GPU (Adreno 830) and the guest's GLES draws through it. **Step 4
done, and with it M3**: on the phone the test app's guest boots to
SurfaceFlinger and the boot animation, which the app shows in its own window
([screenshot](docs/results/m3-app-window-phone.jpg)).
**M4 (the home screen), step 1 done** ([plan](docs/M4.md),
[results](docs/results/M4.md)): the VM has a touchscreen; the guest's
`getevent` reads taps, the full image's framework adds it as its
touchscreen, and on the phone the guest read the touches made on the boot
animation in the test app's window. Step 2, netd (which `system_server`
waits for): the network control plane emulated so Google's netd runs
unchanged. The VM has bpf maps (Google's bpfloader loads netd's on them),
init is the VM's pid 1 and sets up the VM's cgroups, and netd registers.
With the framework's next needs answered (alarm timers, thread priorities,
`/proc/<pid>/status`, the image's own kernel identity), the full image boots
to `sys.boot_completed` on the development machine and the framework draws
its first window. Step 3: user 0 unlocks (binder's security context for
keystore2), apps start and find their data (the VM's bind mounts), and the
full image reaches the Launcher3 home screen on the development machine.
Step 4 (built; first phone run next): the test app's "Full VM" button
downloads Google's Android 12 image (635 MB, once), unpacks it on the phone
(`mos-unpack`) with mkguest's VM configuration on top, and boots it in the
app's window. A tree staged that way boots to the home screen on the
development machine.

## Run the tests on your phone (no PC needed)

The kit runs the M1 test (real Android 12 programs from a guest tree), the
M2 test (binder calls between guest processes) and the M2b test (the guest's
own init boots, and since M3 the VM's goldfish pipe and address space
device) from Termux.

1. In Termux (F-Droid/GitHub build): `termux-setup-storage`.
2. On GitHub, open **Actions → ci → latest run on the `ccr-b1985c4b-nhun1l` branch → Artifacts** and
   download `multios-kit-android-arm64` into Download/.
3. In Termux:

```sh
cd ~ && rm -rf mos && unzip -o /storage/emulated/0/Download/multios-kit-android-arm64.zip -d mos
sh mos/run.sh
```

Every check should say `PASS`, and the last line should read
`M1 exit status 0, M2 exit status 0, M2b exit status 0`. The output is also saved to
`Download/multios-out.txt`. Please share it.

### The same tests as an app

This runs the tests the way MultiOS itself will run, inside an ordinary app
targeting a current SDK (Termux targets an old one).

1. From the same Artifacts list, download `multios-app-android-arm64` and
   unzip it (Files app, or `unzip` in Termux) to get `multios-test-arm64.apk`.
2. Tap the APK to install it, allowing installs from that app if asked.
   Play Protect may warn about an unknown app ("Install anyway"). A new
   build installs over the previous one and keeps its data, the downloaded
   Android image included: CI signs them all with one key it keeps in its
   cache. If Android says "App not installed", the key changed (a build from
   before that key, or none for 7 days, so GitHub dropped it): uninstall once
   (also the older "MultiOS M1 test") and install again.
3. Open **MultiOS tests**. It runs by itself (M1, M2, then M2b). Every check
   should say `PASS`, and the SELinux context near the top should be
   `u:r:untrusted_app:...`. Use **Share**, or send `Download/multios-app-out.txt`.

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
| `linux-x86_64` | Builds all targets with the Android NDK; M0 probe, M1 loader test (Android 12 x86_64 guest), M2 binder test and M2b init test on x86_64 Linux |
| `linux-arm64` | M0 probe and the M1, M2 and M2b tests on a real ARM64 CPU, running real arm64 Android 12 binaries (GitHub's arm64 runner, Linux) |
| `android-emulator` | M0 probe and the M1, M2 and M2b tests inside a real Android 12 (API 31, x86_64) emulator, from `adb shell` and then from inside the test app (SELinux `untrusted_app`) |
| `phone-kit` | Packs `multios-kit-android-arm64` (`mos-run`, an arm64 guest tree and the tests, for Termux) and builds `multios-app-android-arm64` (the test app) |

Guest trees come from Google's Android 12 emulator system images, built by
[`tools/mkguest.py`](tools/mkguest.py) (`ci/guest.sh`).

The test app (`app/`) is built by [`ci/apk.sh`](ci/apk.sh) with the SDK's
aapt2, d8 and apksigner, without Gradle.

Limits: nothing in CI replaces a real phone for GPU, vendor-kernel and
performance checks.
