# MultiOS design (draft 1)

A full guest Android 12 (arm64) that runs inside an ordinary app on an
**unrooted** phone, like Virtual Master / VMOS, specialized for:

1. Testing apps, including risky ones, isolated from the phone's own data.
2. Apps that check the device's identity ("HWID"): each VM must look like a
   different, consistent device.
3. Many independent VMs, each with its own identity, location and network.

## Feature priorities

| Priority | Features |
|---|---|
| P0 (needed to be useful) | Boot guest to home screen; per-VM device identity (model, brand, product, device, manufacturer, serial, Android ID, IMEI/MEID with randomizer, GPU string); multiple VMs; create/rename/reset/reset-as-new-device; Google on/off |
| P1 | Location (real or fixed lat/long); network view (SSID, BSSID, MAC, IPv4/IPv6, gateway, DNS); SOCKS5 proxy; backup/restore; repair |
| P2 | Floating window, miniball, boot in background; display (resolution, refresh, cutout, nav bar); shared clipboard/folder/notifications; network ADB |
| P3 | Camera bridge; SIM/telephony simulation (incoming SMS/calls, signal, network type); fingerprint |
| Free | Lock screen PIN/pattern/password (stock Android in the guest) |

## Architecture

```
Host app (Kotlin): VM list, per-VM settings, floating window, miniball
└─ ":vm" process (foreground service, one per running VM)
   ├─ renderer: gfxstream host side → SurfaceView
   ├─ bridges: input, sensors, battery, GPS, audio, clipboard, notifications
   └─ guest runtime (Rust or C++)
      └─ guest Android 12 arm64: init, servicemanager, surfaceflinger, zygote, system_server, apps
```

### Guest runtime decisions

| Problem | Decision | Rationale |
|---|---|---|
| Syscall interception | Patched guest bionic (fast path) + seccomp `RET_TRAP` backstop keyed on instruction pointer. No ptrace | Measured ~0.75–1 µs vs ~27 µs per intercepted call for ptrace (x86 test machine); catches raw `svc` calls; `Seccomp: 2` is normal for every Android app; no `TracerPid` |
| Guest ABI | 64-bit only (arm64-v8a; x86_64 for CI): the guest image, the runtime and the apps it runs | The target phone runs no 32-bit code (its kernel refused a 32-bit program, [M2b results](results/M2b.md)), and recent Arm cores have dropped AArch32. 32-bit apps would need a translator (slow, or proprietary); Play has required 64-bit code since 2019 |
| Running guest executables | Userland ELF loader (no `execve`); fallback: ship executables as `lib*.so` in the APK | Android 10+ blocks `execve` from app-writable storage for targetSdk ≥ 29 |
| Binder | Emulate binder, hwbinder, vndbinder: a broker process per VM (`mos-binderd`, the kernel driver's rules) + the runtime's handler, over sockets and shared memory ([M2](M2.md)) | Apps can't run a second service manager on the phone's binder |
| Init | The guest's own Android init, unmodified; the runtime emulates what it asks of the kernel (capabilities, owners, socket names and peer credentials, mounts, tunables); stand-ins for ueventd, apexd and bpfloader; the VM's own fstab and a few properties ([M2b](M2b.md)) | Services start as the guest image's rc files define them; a replacement init would have to track Android's |
| Graphics | gfxstream (guest encoder in ROM, host decoder in `:vm`) | Independent of the phone's GPU driver version; Google already runs this path on phones (Linux Terminal) |
| Filesystem | One read-only shared system tree + one data dir per VM, paths redirected; owners kept in a table shared by the VM's processes, root by default ([M2b](M2b.md)); modes are the real ones | No `mount` without root; all files really belong to the host app's uid |
| Hardware | Thin guest HAL stubs talking to the host over one shared-memory channel | One mechanism for GPS, sensors, battery, audio, RIL, Wi-Fi, camera |
| Process killer | First-run setup: Android 14+ "Disable child process restrictions"; 12L/13 self-ADB via Wireless debugging; re-checked on every VM boot | A booted guest exceeds the 32 phantom-process limit |

### Identity model (P0)

Each VM has a profile (JSON) generated from a **device template** that is
consistent with the host's hardware class: if the phone is a Snapdragon, the
templates are Snapdragon devices, so the kernel, `/proc/cpuinfo` and GPU the
guest really sees don't contradict the claimed model.

- Build fields → guest `build.prop` generated at boot from the profile.
- Android ID → guest settings DB (per app signing key, like real Android 8+).
- IMEI/MEID → guest RIL; randomizer uses real TACs for the template's model and
  a valid Luhn check digit.
- GPU string → gfxstream renderer reports the template's GPU name.
- "Reset as new device" → wipe the VM's data dir + regenerate profile.

### Detection surfaces the runtime must virtualize

`/proc/self/maps`, `/proc/self/exe`, `/proc/self/mountinfo`, `/proc` process
list (hide host `:vm` process), `/proc/*/attr/current` (SELinux contexts),
`getuid` (guest uids), network interfaces/netlink, `uname`/cpuinfo (must stay
consistent with the template).

Known ceiling: Play Integrity's device verdict will fail. Apps that require
it won't run.

## Milestones (riskiest first)

| # | Goal | Done when |
|---|---|---|
| M0 | Interception works on the target phone | Done: PASS on SCG32, Android SDK 37 ([results](results/M0.md)) |
| M1 | Userland loader | Done: guest programs, fork and in-process `execve`, in CI and on SCG32 inside an app targeting SDK 37 (`untrusted_app`) ([notes](M1.md), [results](results/M1.md)) |
| M2 | Binder emulation (+ init, guest property area) | M2a done: guest `servicemanager` + two processes exchange binder calls, fds, nested calls and death notifications, in CI and on SCG32 inside an app targeting SDK 37 ([notes](M2.md), [results](results/M2.md)). M2b phase 1 done: the guest's own init boots, serves properties and starts `servicemanager`; processes join the running VM, in CI and on SCG32 inside an app targeting SDK 37 ([notes](M2b.md), [results](results/M2b.md)). Phase 2 done: the full Android 12 image boots through zygote into `system_server`, which waits for SurfaceFlinger (M3); the 32 checks pass in CI and on SCG32 inside the app |
| M3 | Graphics | guest `surfaceflinger` + gfxstream: boot animation visible in an app window (go/no-go). Plan: the image's own emulator HALs, with the runtime emulating `/dev/goldfish_pipe` and the VM providing the emulator's host half ([plan](M3.md)). Step 1 done: the pipe and its simple services ([results](results/M3.md)). Step 2 done on the development machine: gfxstream's host renderer behind the pipe, the address space device; SurfaceFlinger starts and the boot animation renders. Step 3 done: the renderer with the NDK, on the phone's GPU (Adreno 830), in the test app on SCG32. Step 4 done: the boot animation in the test app's window on SCG32 (frames read back into shared memory, drawn by a `SurfaceView`). **M3 done** ([results](results/M3.md)) |
| M4 | Boot | `system_server` + launcher: home screen ([plan](M4.md)). Step 1 done: the VM's touchscreen (an evdev device emulated under the syscall layer, served by the VM), touches from the app's window, on the phone ([results](results/M4.md)). Step 2: netd's kernel interfaces emulated (bpf maps, netlink stand-ins). Steps 3 and 4: the full image boots to the Launcher3 home screen, staged on the phone from Google's zip by the test app. **M4 done**: the home screen in the app's window on SCG32, with touch ([results](results/M4.md)) |
| M5 | P0 features | identity profiles, multiple VMs, reset-as-new-device |

## Open questions

- Guest ROM source: AOSP 12 vs LineageOS 19 (both Apache-licensed bases). Tests use Google's AOSP Android 12 emulator images (arm64 + x86_64) for now.
- Runtime language: Rust (memory safety in the layer apps attack) vs C++ (closer to AOSP code). Settled for the core: the SIGSYS handler and loader stay freestanding C (they run with the guest's libc owning the thread pointer). The binder broker is C as well (M2a); the open question is only the layers above (bridges).
- Distribution outside Google Play is assumed.
