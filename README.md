# Sesame — temporary root with GhostLock and InfinityCore Timer

> 中文: [README_ZH.md](README_ZH.md)

Temporary root for Android kernels 5.10–6.12 that have not yet patched GhostLock (CVE-2026-43499) or
InfinityCore Timer (CVE-2026-98260). The app has been called Sesame since the r12 release, when the
available routes grew.

## Why Sesame

- **A reliable built-in profile generator.** It works from your kernel image instead of a
  hand-maintained list.
- **A success rate tuned from measurement.** Each route is measured on real devices, one fresh boot
  per run (see [Routes and success rates](#routes-and-success-rates)).
- **Several exploits.** GhostLock (CVE-2026-43499) and InfinityCore Timer (CVE-2026-98260), with
  three new GhostLock routes that cover more kernels.
- **Workarounds for some Samsung and OPPO security mechanisms** (see
  [Vendor security workaround](#vendor-security-workaround)).

## Routes and success rates

One fresh boot per run; a correct profile runs at the full rate its route is capable of.

### GhostLock (CVE-2026-43499)

| Route | Carrier | Page model | Source | Phone | Kernel | Completed | Chain time |
|---|---|---|---|---|---|---|---|
| `select_stack` | 64-bit native | page-free | from upstream, made page-free | OnePlus 13T (`CPH2723`, non-compact) | 6.6.66 | **10/10** | 14.7 s |
| `tcp_zerocopy` | 64-bit native | page-based | from upstream | POCO X6 Pro 5G (`duchamp`) | 6.1.138 | **8/10** | 23.3 s |
| `multicast_waiter` | 64-bit native | page-free | from upstream, made page-free | Redmi K50 Ultra (`diting`, ksun `-Os` kernel) | 5.10.236 (custom) | **8/10** | 25.8 s |
| `sigreturn` | 64-bit native | page-free | added by this fork | Redmi K50 Ultra (`diting`, CPU held) | 5.10.236 | **7/10** | 5.6 s |
| `select_stack` | 32-bit compat | page-free | added by this fork | POCO X6 Pro 5G (`duchamp`) | 6.1.138 | **10/10** | 15.0 s |
| `multicast_waiter` | 32-bit compat | page-free | added by this fork | POCO X6 Pro 5G (`duchamp`) | 6.1.138 | **9/10** | 13.5 s |

*Numbers from `1c1e5377`; each run starts from a fresh boot; chain time is the median of the ten
runs.*

### InfinityCore Timer (CVE-2026-98260)

For newer kernels where the GhostLock route is patched (for example Redmi K50 Ultra `5.10.246` and
Redmi K90 Pro Max `6.12.69`).

| Phone | Kernel | Trigger | Completed | Chain time |
|---|---|---|---|---|
| Redmi K50 Ultra (`diting`) | 5.10.236 | `core_state` | 10/10 | 1 s |
| POCO X6 Pro 5G (`duchamp`) | 6.1.138 | `killable` | 10/10 | 12.5 s |
| OnePlus 13T | 6.6.66 | `killable` | 10/10 | 2 s |

*Numbers from `9ebf2c57`; each run starts from a fresh boot; chain time is the median of the ten
runs.*

## Kernel coverage

The generator can build a profile for these kernel families: **5.10 · 5.15 · 6.1 · 6.6 · 6.12**

- Whether a particular phone or kernel is supported is decided by the generator.
- Tested against 70+ kernels; every one produces an accurate profile, identical to the result on
  the real device or in the emulator (see [`docs/DESIGN.md`](docs/DESIGN.md)).
- 5.4 kernels have only the experimental built-in profiles for Xiaomi 11 and Xiaomi 11 Pro; the
  generator does not support them yet.

## Devices with built-in profiles

**78 built-in profiles** covering **40 device models**. The full list is in
[`docs/kernel_profiles/BUNDLED_PROFILES.md`](docs/kernel_profiles/BUNDLED_PROFILES.md).

## Vendor security workaround

Tested and bypassed on the following kernels:

- **OPPO / OnePlus SecureGuard** (`oplus_secure_guard`; `oplus_secure_guard_new` on 6.6,
  `oplus_security_guard` on 5.10): 5.10.246, 6.1.134, 6.6.66, 6.6.89.
  - MediaTek MKP (`mkp`): 6.1.134, 6.1.138.
- **Samsung KDP** (Kernel Data Protection, `CONFIG_KDP`): 6.12.23 (Galaxy A16, SM-A165M).

vivo/iQOO's `vr.ko` support is still experimental; feedback is welcome.

## Prerequisites

> [!WARNING]  
> **You use this app entirely at your own risk.**

- Android 12 or newer.
- The kernel and its security patch level are not yet patched for CVE-2026-43499 or
  CVE-2026-98260.
- A KernelSU-family root manager is installed first: KernelSU, KernelSU-Next, BakaSU (formerly
  ReSukiSU), KowSU, or SukiSU Ultra. Each manager gained temporary-root support in a different
  version; use the newest one you can. **Samsung phones must use
  [this manager](https://github.com/diabl0w/KernelSU).**

## Quick start

1. Install the APK and open the app.
2. The home screen checks your kernel.
3. If it reads **Supported / Profile ready**, keep the app in the foreground and tap **Run**.
4. Wait for `KernelSU ready`. `su` works until the next reboot. If the app shows **Reboot
   recommended**, reboot the phone: the run changed SELinux policy capabilities that the post-root
   repair could not restore, and the network may not work until the reboot.

## Generating a profile

> [!WARNING]
> Some fields in a profile are measured on the phone itself. Do not generate a profile for any
> kernel other than the one the phone is running.

**Tip:** if you have a direct link to your full OTA package, choose **Parse OTA link** in step 4
instead of downloading and extracting images — the app fetches only the needed partitions. To
find a working link for your brand and exact build, follow
[Finding a working full-OTA URL](docs/finding-ota-url.md). For **Parse local image**, you can also
pick an OTA `.zip` or `payload.bin` directly without unpacking `payload.bin` out of the zip.

1. Note the exact OS build.
2. For a Qualcomm phone, get `boot.img`, `xbl_config.img` and `uefi.img` from the same OS build;
   for a MediaTek phone, get `boot.img`, `vendor_boot.img` and `dtbo.img`. Extract them from the
   full OTA's `payload.bin`, or from the fastboot package, and copy them to the phone's storage.
3. Open the app and tap **Generate profile** on the home screen:

   <img src="docs/images/profile-generation/en/01-home.png" width="520" alt="The generate-profile entry on the home screen">

4. Choose **Parse local image**, then choose `boot.img` (or `payload.bin`) under **Parse source**:

   | Generate profile | Parse source |
   |---|---|
   | <img src="docs/images/profile-generation/en/02-source.png" width="360" alt="Source selection"> | <img src="docs/images/profile-generation/en/03-image-type.png" width="360" alt="Parse-source selection"> |

5. Attach the platform image the app asks for (skipping is not recommended — the physical address
   may be wrong):
   - Qualcomm: `xbl_config.img`; if the physical load is still missing, `uefi.img`.
   - MediaTek: `vendor_boot.img`; if the offset is still missing, `dtbo.img`.

   <img src="docs/images/profile-generation/en/04-physical.png" width="420" alt="The xbl_config prompt on a Qualcomm phone">

6. If the app asks for a page-free plan, choose from the row descriptions. Each row states where
   the lock and the value come from; the possibly dangerous Samsung serial-port area is labelled
   separately:

   <img src="docs/images/profile-generation/en/06-plan.png" width="420" alt="Page-free anchor space selection">

7. If **Slab stride** appears, pick a value marked **Confirmed** or **Consistent**, then tap **Use**:

   <img src="docs/images/profile-generation/en/07-stride.png" width="420" alt="Slab stride selection">

8. **Export** the profile, then select it. A generated profile that is not exported is lost when
   you leave the screen.

9. Generation does not ask for a route; the generated profile carries every feasible route. Back on
   the home screen, choose the syscall, carrier (64-bit native / 32-bit compat) and lock source under
   **Route**; a row with a single option does not expand:

   <img src="docs/images/profile-generation/en/05-route.png" width="420" alt="The route sheet on the home screen">

## Running through ADB

> [!WARNING]
> Keep the phone awake and unlocked during both steps (for example enable
> “Stay awake while charging”, or run `adb shell svc power stayon usb`), then
> restore the setting afterwards.

The APK also ships a command-line front end for profile generation and direct
GhostLock execution. It does not need the app UI: use the arm64 APK and unzip
it on an executable filesystem such as `/data/local/tmp`, not `/sdcard`.
Replace `Sesame-arm64-v8a.apk` below with the downloaded APK filename, keeping
the quotes if it contains parentheses (for example
`Sesame-v1.2(1163)-arm64-v8a-debug.apk`).

### 1. Prepare the unzipped APK

1. Enable USB debugging and check the connection:

   ```sh
   adb devices
   ```

2. Push the APK and unzip it on the phone:

   ```sh
   adb push "Sesame-arm64-v8a.apk" /data/local/tmp/sesame.apk
   adb shell 'rm -rf /data/local/tmp/sesame && mkdir -p /data/local/tmp/sesame && cd /data/local/tmp/sesame && unzip -q /data/local/tmp/sesame.apk'
   ```

   Keep `lib/arm64-v8a/` and `assets/cli/` together. `assets/cli/_common.sh`
   locates the native binaries next to the scripts and marks them executable.

3. The two scripts are `assets/cli/generate_profile.sh` and
   `assets/cli/execute.sh`; both accept `--help`.

### 2. Generate a profile

1. Push the kernel images from the exact running build to the phone:

   ```sh
   adb push boot.img xbl_config.img uefi.img /sdcard/Download/
   ```

   On MediaTek devices, push `vendor_boot.img` and `dtbo.img` instead of
   `xbl_config.img` and `uefi.img`. Package extraction may name the sidecars
   `xbl_config.elf` / `uefi.elf`; rename them or enter their actual paths at
   the prompt.

2. Open an interactive shell and run the generator:

   ```sh
   adb shell
   cd /data/local/tmp/sesame
   sh assets/cli/generate_profile.sh /sdcard/Download/boot.img \
     --out /data/local/tmp/sesame/profile.conf --lang en
   ```

   `--out` skips the output-path prompt; omit it to be asked. `--lang` selects
   the prompt language (`en` or `zh-CN`; default `auto`). The input may be
   `boot.img`, `payload.bin`, `ota.zip` or an OTA URL.

3. On success the exit code is 0 and the profile is at the `--out` path (or
   the path entered at the prompt). If you want a copy on the host:

   ```sh
   adb pull /data/local/tmp/sesame/profile.conf .
   ```

   The profile is measured for the running kernel; do not use it on another
   kernel or build (the extractor warns when the image release differs from
   the running kernel).

### 3. Run with the generated profile

`execute.sh` validates the profile, cuts the selected pipeline into a run
document and starts the backend it names. Both pipelines work from the CLI:
GhostLock and the timer route (timer-only profiles included). For a handoff run
it resolves the installed root manager (a KernelSU-family manager with a
late-load `ksud`, or Magisk), prompts when more than one is feasible, and
stages the chosen payload for this shell. `--shell` (or `--endgame shell`)
skips the manager handoff and drops to an interactive uid-0 shell after the
SELinux repair; SELinux stays permissive until reboot, so run it from an
interactive `adb shell`.

1. If the profile was generated on another machine, push it to the phone
   (when generated on this device it is already at this path):

   ```sh
   adb push profile.conf /data/local/tmp/sesame/profile.conf
   ```

2. Install a supported root manager app if none is installed: a KernelSU-family
   manager whose `libksud.so` supports `late-load --kmi ... --allow-shell` and
   carries the `_kernelsu.ko` for the device's KMI, or Magisk. The script reads
   the installed packages itself; there is no separate ksud path prompt.

3. Open an interactive shell and run it:

   ```sh
   adb shell
   cd /data/local/tmp/sesame
   sh assets/cli/execute.sh /data/local/tmp/sesame/profile.conf
   ```

   Pass `--shell` after `execute.sh` for the root-shell endgame. Route, carrier
   and lock-source choices are prompted when the profile offers more than one;
   `--route`, `--carrier`, `--lock-source` and `--mode` pass the same answers as
   flags.

4. On success a handoff run prints `handoff: ok` and exits with code 0; `su`
   works until the next reboot. A timer run prints `timer verdict=0` (the timer
   stays parked until reboot; code 2 means a parked failure, 4 a layout loss, 5
   a timing miss). Logs are written to `/data/local/tmp/sesame/work/execute.log`
   and kernel debug output under `/data/local/tmp/sesame/work/debug/`.

Delete `/data/local/tmp/sesame` when you no longer need the CLI bundle.

## If a run fails

- **Reboot and retry.** A fresh boot is the strongest single lever; one attempt per boot.
- **If the app says Reboot recommended, reboot.** The run changed the SELinux policy capabilities
  and the post-root repair did not restore them; the network may be blocked until the reboot.
- **Check the plan, route and 64/32-bit choice**; each option can produce a different success rate.
- **Export the log** and attach it to the issue, together with the profile-generation log and the
  attack-run log.

## How we improve GhostLock's success rate

An exploit has many steps, and a mistake in any one of them lowers the success rate of the whole
chain. This branch optimizes the following steps:

1. **The main routes no longer depend on a sprayed page.** The old route leaked a page, freed it,
   reclaimed it with controlled contents, and hoped the allocator returned the same page; a page
   reclaimed elsewhere could take the phone down. The lock used for the write now sits in a fixed,
   all-zero region of the kernel. (`tcp_zerocopy` is the exception: its lock is a crafted object
   and stays page-based by construction.)
2. **Profiles are generated from measurable facts.** The app fills a profile from facts where it
   has them and falls back to heuristics only where it has none. A profile that was a few bytes off
   used to fail in the middle of the chain; that class of failure is gone.
3. **Older 5.10 kernels get a route that fits.** Two extra routes cover kernels the default route
   cannot reach: one for older 5.10 layouts, and a 32-bit helper for 5.10.43 / 5.10.81 / 5.10.101,
   whose stack layouts are outside the 64-bit route's reach. The same helper is now also offered
   where both layouts fit (for example a second `select_stack` choice on 6.1.138); the shipped
   profile follows the measured route order.
4. **A failed attempt cleans up after itself.** Kernel state left behind by one attempt used to
   spoil the next. The app disarms after every attempt and retries the early stages, so one miss
   does not end the run.
5. **A stage that cannot finish stops.** A walk that would never end used to leave the app waiting
   indefinitely. A stage that cannot complete now stops and reports where it stopped.
6. **The log says what happened.** The app logs with as little delay as it can and can export the
   log.

## Acknowledgements

This repository is a fork of [YuKongA/ghostlock-app](https://github.com/YuKongA/ghostlock-app),
with the optional DirtyFrag route adapted from
[diabl0w/DFRoot](https://github.com/diabl0w/DFRoot) and InfinityCore Timer
(CVE-2026-98260) from [YuKongA/CVE-2026-98260](https://github.com/YuKongA/CVE-2026-98260),
Apache License 2.0. Upstream in turn credits:

- [NebuSec/CyberMeowfia](https://github.com/NebuSec/CyberMeowfia)
- [JoinChang/ghostlock-oneplus](https://github.com/JoinChang/ghostlock-oneplus)
- [x-spy/CVE-2026-43499-popsicle](https://github.com/x-spy/CVE-2026-43499-popsicle)
- [lsposed/lspromise](https://github.com/lsposed/lspromise)
- [combeng6th/DirtyInit](https://github.com/combeng6th/DirtyInit)

The app also uses [miuix](https://github.com/compose-miuix-ui/miuix),
[Shizuku](https://github.com/RikkaApps/Shizuku),
[Typesafe Config](https://github.com/lightbend/config) and Apache Commons Compress. The diting 5.10
offsets were initially based on the OPPO Reno10 Pro+ (CPH2521).

## License

Apache License 2.0 — see [LICENSE](LICENSE). Root is temporary and probabilistic. The built-in
profiles are based on real-device or emulator verification; the actual run result is what counts.
You use this software entirely at your own risk.
