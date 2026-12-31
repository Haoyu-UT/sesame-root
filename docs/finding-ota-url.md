# Finding a working full-OTA URL (by brand)

Find a direct link to your exact firmware build and paste it into **Generate profile → Parse OTA link** (the app reads only the partitions it needs via HTTP Range, never the whole zip).

- English: this page · 中文: [按品牌查找完整 OTA 包链接](finding-ota-url_ZH.md)

## 1. What the app accepts as a URL

The URL must meet **all** of these:

- **Direct download of a full package**: opening it in a browser immediately downloads a file (302 redirects to the file are fine), with no login, cookies or POST. Acceptable contents: an A/B zip containing `payload.bin`, a direct `payload.bin` (vivo `REPLACE_ZSTD` supported), or a non-A/B BLOCK zip with a full `boot.img`. The extension need not be `.zip` (Samsung recovery `.bin` files are ZIPs).
- **Full OTA, not incremental**: typically 4–8 GB. Incremental packages (containing `boot.img.p` patches or delta `payload.bin`) are refused or lack complete partitions.
- **HTTP Range supported**: official CDNs (`bigota.d.miui.com`, `hihonorcdn.com`, OPPO OSS, vivo CDN, Samsung `fota-secure-dn`) all support it. File-sharing pages (Google Drive, MediaFire, MEGA, Baidu, Quark, 123pan), GitHub `.../blob/...` pages and `redir.do` API endpoints do not work.
- **Not expired**: links carrying `Expires=...&Signature=...` (OPPO/OnePlus) or `px-...` (Samsung FOTA) usually expire within hours. Paste them promptly; on HTTP 403/404 get a fresh link instead of retrying the old one.

**Never paste**: OPPO/Realme `.ofp` packages, Huawei/legacy Honor `UPDATE.APP` (`dload`), Samsung FUS/Odin firmware (`cloud-neofussvr...`, `.enc4`, or zips containing `AP_*.tar.md5`), or vivo `.../pk/redir.do` intermediate URLs. Xiaomi `.tgz` fastboot URLs also cannot be pasted, but can be used by extracting files locally (see [Xiaomi fastboot `.tgz`](#using-a-xiaomi-fastboot-rom-tgz-locally)).

### After you paste the URL

When an optional partition is missing from the package, the app prompts you to attach a local file (the picker accepts any extension, including `.elf`):

- **Qualcomm**: may ask for `xbl_config.img`, then `uefi.img`. You can also pick **Skip (use default physical addresses)**.
- **MediaTek**: asks for `vendor_boot.img` (DRAM base and cmdline), then `dtbo.img` if `vendor_boot` has no usable `/memory` node. When the Skip button says *timer-only profile* or *no profile can be generated*, skipping will not produce a working GhostLock profile.
- **Samsung Exynos**: needs `vendor_boot.img` to derive the Exynos DRAM base; read the Skip button label before skipping.

Keep these files on your phone storage beforehand so you can attach them directly when prompted.

## 2. Write down your exact build and kernel first

Profiles are bound to `uname -r`; the same or a nearby version number in another region (`CNXM` / `MIXM` / `EUXM`) can carry a different kernel. Record:

1. **Exact kernel string** (USB debugging on, no root):
   ```sh
   adb shell uname -r
   ```
   (Or read **Kernel version** under Settings → About phone.)
2. **Exact model and OS version** (Settings → About phone):
   - Xiaomi / Redmi / POCO: OS / MIUI version (e.g. `OS3.0.3.0.VLFCNXM`) and region suffix (`CNXM` China, `MIXM` Global, `EUXM` EEA, `INXM` India).
   - OPPO / Realme / OnePlus: model (e.g. `CPH2695`) and output of `adb shell getprop ro.build.version.ota`.
   - vivo / iQOO: version under **Settings → System update** (e.g. `PD2353_A_16.2.21.3.W10`).
   - HONOR: model (e.g. `PGT-AN10`) and MagicOS version (e.g. `10.0.0.175`).
   - Samsung: dial **`*#1234#`** to read the **AP / CP / CSC** build strings.

---

## 3. Xiaomi / Redmi / POCO (MIUI, HyperOS)

Official recovery OTA zips (`bigota.d.miui.com`) contain `payload.bin`, never expire and support Range.

### Where to find the URL

On these sites pick the **Recovery ROM (OTA)** `.zip` matching your exact version and region — not **Fastboot**:

1. **Xiaomi Firmware Updater** — <https://xmfirmwareupdater.com/>: choose region from the ROM suffix (`CNXM`→CN, `MIXM`→Global, `EUXM`→EEA, `INXM`→India). Copy the `bigota.d.miui.com` or `cdnorg.d.miui.com` link (if an intermediate page opens first, copy the final address from the browser's download list).
2. **MiFirm** — <https://mifirm.net/>: search model or codename and copy the Recovery ROM `.zip` link.
3. **miuirom.org** — <https://miuirom.org/>: also indexes official `bigota` links.

Links look like `https://bigota.d.miui.com/<version>/...-<version>-...zip`; check version and region suffix before pasting.

### Using a Xiaomi fastboot ROM (`.tgz`) locally

Fastboot `.tgz` links are often easier to find, and `images/` inside holds plain `.img` / `.elf` files — no `payload.bin` unpacking. The trade-off: they are 8–14 GB and must be downloaded and opened locally rather than pasted as a URL.

> Treat the archive as read-only files: **never run `flash_all.bat` / `flash_all.sh` or Mi Flash**. Extracting files does not require an unlocked bootloader.

1. Pick **Fastboot** for the same version and region on the sites above:
   ```text
   https://bigota.d.miui.com/OS3.0.3.0.VLFCNXM/diting_images_OS3.0.3.0.VLFCNXM_20260612.0000.00_15.0_cn_e1371470c2.tgz
   ```
   (Global builds use `<codename>_global_images_..._global_<hash>.tgz`.)
2. Inside `<codename>_images_.../images/`, take only these (**not** `init_boot.img`; `xbl.elf` is **not** `xbl_config`):

   | SoC | Always take | Also take if present |
   |---|---|---|
   | Qualcomm | `boot.img` | `xbl_config.img` or `xbl_config.elf`; plus `uefi.img` or `uefi.elf` (e.g. `diting` ships `uefi.elf`; some models have none) |
   | MediaTek | `boot.img` | `vendor_boot.img`, `dtbo.img` |

   Extract just those members on a computer (`tar` is built into Windows 10/11, macOS and Linux):
   ```sh
   tar -tzf firmware.tgz | grep -E '/images/(boot|vendor_boot|dtbo|xbl_config|uefi)\.(img|elf)$'
   tar -xzf firmware.tgz -C /output/dir <full paths printed above>
   ```
3. Copy those few files to your phone, choose **Generate profile → Parse local image** and open `boot.img`. Attach the others when prompted (for anything the package lacks, follow the Skip guidance in section 1).

---

## 4. OPPO / Realme (and OnePlus) — ColorOS, realme UI, OxygenOS

Full packages are A/B zips with `payload.bin`. Download links are mostly signed Aliyun OSS URLs that **expire within hours**.

1. **OPLUS OTA Finder (Android app)** — <https://github.com/mhmdeve/oplus_ota_finder> (APK in Releases; Realme/OPPO/OnePlus): enter model (`CPH2695`, …), OTA version prefix (first two segments of `ro.build.version.ota`, e.g. `CPH2695_11`) and ROM region code (`cn`/`sg`/`in`/`eu`). Pick a multi-GB full package matching your target version, tap **Copy link**, and paste immediately.
2. **OnePlus Community rollout posts** (OnePlus only) — <https://community.oneplus.com/>: official posts list full-package links. Prefer `.zip` URLs; `...downloadCheck...` links also work (the app follows 302s), but direct links are steadier.
3. If a `...downloadCheck...` link fails in the app, resolve the final URL on a computer first:
   ```sh
   curl -s -L -o /dev/null -w '%{url_effective}\n' '<link>'
   ```

---

## 5. vivo / iQOO (OriginOS / Funtouch OS)

Query vivo's OTA server with your phone's exact parameters using a community tracker; the resolved final CDN URLs support Range and do not expire quickly.

1. Read the exact parameters (no root):
   ```sh
   adb shell getprop ro.vivo.product.model                 # project model, e.g. PD2353 / PD2136F_EX
   adb shell getprop ro.product.model                      # retail model, e.g. V2353A
   adb shell getprop ro.vivo.product.version.incremental   # software version, e.g. 16.2.21.3.W10
   adb shell getprop ro.vivo.hardware.version              # hardware version
   adb shell getprop ro.product.country.region             # e.g. CN-ZH / IN
   ```
2. Query with one of these, **selecting Full package, never Incremental**:
   - **Android app (EN + 中文 UI)**: VIVO OTA Tracker Plus — <https://github.com/long36708/VIVO-OTA-Tracker-Android-Plus> (APK in Releases; 395+ model database, manual input / paste-params when a model is unlisted or returns 210).
   - **Windows PC GUI (China models only)**: `VivoOtaTracker.exe` from <https://github.com/long36708/VIVO-OTA-Tracker>; enable **Full Package (IS_FULL)**.
   - **Global / India `PD…F_EX` models**: follow [FIRMWARE_RETRIEVAL_GUIDE.md](https://github.com/DeveshTone/vivo-y75-temp-root-ksu/blob/main/docs/FIRMWARE_RETRIEVAL_GUIDE.md) against `sysupgrade-api.vivoglobal.com`.
3. Paste only the **final CDN URL**, e.g.:
   ```text
   https://sysupdxdl.vivo.com.cn/upgrade/oem/files/<name>
   https://in-sysup-ltdl.vivoglobal.com/upgrade/upload/UpdateFiles/<timestamp><hash>.zip
   ```
   **Never paste `.../pk/redir.do?name=...`** (encrypted-POST only; fails in the app). China URLs ending in `/files/<name>` without `.zip` are fine.

---

## 6. HONOR (MagicOS / Magic UI)

Official full packages sit on a public, unsigned CDN with standard `payload.bin` and do not expire.

1. Open [HonorOtaFinder](https://lovelisy.github.io/HonorOtaFinder/) (source/data: <https://github.com/lovelisy/HonorOtaFinder>), search by model or MagicOS version, or use its **one-click finder (一键找包)** with your `uname -r`.
2. Check that the result's **kernel** field contains your full `uname -r` string (CDN internal model codes like `HEY4-...` can differ from the retail model; match by kernel), then copy its direct link:
   ```text
   https://update-mobile.hihonorcdn.com/TDS/data/bl/files/v983710/f1/full/update_full_base.zip
   ```
   (`update_base.zip` or `http://update.hihonorcdn.com/...` equivalents work too.)
3. **Do not use `UPDATE.APP`** from `dload` folders.

---

## 7. Samsung (Galaxy — One UI)

Samsung is the hardest brand for URL parsing; check the package type first:

- **FUS / Odin factory firmware**: links cannot be pasted (extract locally below). **FOTA recovery links** (`http(s)://fota-secure-dn.ospserver.net/firmware/.../*.bin?...px-...`) are ZIPs, but their signatures **expire quickly**, and **on newer A/B models (e.g. A55 on One UI 7 beta, S25 and later) `payload.bin` is encrypted by Samsung and unreadable by the app**. FOTA URLs only work directly on older models with unencrypted `payload.bin`, or non-A/B packages containing a full `boot.img`.

### Finding a FOTA URL (usable models only)

- **XDA update threads**: search `<exact model> update.zip` or `OTA links` (e.g. the [Galaxy S24 thread](https://xdaforums.com/t/stable-now-rolling-out-everywhere-one-ui-7-beta-galaxy-s24-ultra-beta-thread-update-zip-files-news-and-discussion.4683065/)). Match model, CSC, **AP** build (`*#1234#`) and **full** package size (several GB); paste immediately.
- **Capture your own phone**: see the [DroidWin guide](https://droidwin.com/how-to-capture-one-ui-7-ota-download-link-url/). Run a local-VPN capture app (**Reqable** or **HTTP Canary**), then open **Settings → Software update** and start the download. Copy the full `fota-secure-dn.ospserver.net/.../*.bin?...` request URL (cancel the download if you don't want to install it). This captures the *offered update*; to profile your **current** kernel, verify its `uname -r` matches.

### Encrypted package or factory firmware only: local extraction

1. Download official firmware matching **exact model and CSC** with [Bifrost](https://github.com/zacharee/Bifrost) or Frija, and confirm its kernel matches your phone's `adb shell uname -r`.
2. From `AP_*.tar.md5` inside the firmware zip, extract and decompress `boot.img.lz4` (not `init_boot.img.lz4`); also extract `vendor_boot.img.lz4` / `dtbo.img.lz4` if present (needed especially on MediaTek/Exynos). On Qualcomm, if the app later asks for `xbl_config`, look inside `BL_*.tar.md5` too. Decompress `.lz4` with 7-Zip or `lz4 -d boot.img.lz4 boot.img`.
3. In the app choose **Generate profile → Parse local image**, open `boot.img`, and attach the remaining files when prompted.

---

## 8. What the app actually shows

On a failed generation, read the detail text in the **Extraction result** dialog (or the `parse failed: ...` line at the end of the log on the failed screen):

| Message you can see in the app | What to do |
|---|---|
| **Parse failed** dialog with `unrecognized format (magic:` or `failed to read payload metadata` in the detail | URL points to a web page, share page, `.ofp`, `.tgz` or `redir.do` endpoint, not an OTA zip / `payload.bin`. Use a direct link verified to download a file immediately per section 1. |
| Detail contains `HTTP 403` / `HTTP 404` or `could not determine remote size` | Signed link expired, or the server refuses range reads / requires login. Query again for a fresh link; if a browser can't download it either, switch source. |
| Detail contains `incremental BLOCK OTA package` | You grabbed a BLOCK incremental (contains `boot.img.p`). Switch to a **Full OTA** link (several GB). |
| **Physical layout incomplete** dialog, or a prompt to attach `xbl_config` / `uefi` / `vendor_boot` / `dtbo` | Not a URL-format error — that optional partition is just missing from the package. Attach a local image, or follow the Skip button's label. |
| Reached **Profile generated**, with the warning *"Warning: this profile targets kernel …, but this device runs …"* below it | Wrong OS version or region: package kernel ≠ device `uname -r`. **Do not save or run it**; pick a full package matching `adb shell uname -r` and regenerate. |
| Dialog **This kernel already fixed the vulnerability**, **Kernel incompatible with the current exploit chain** or **Cannot recover kernel symbol table** | The package read fine — the kernel itself is patched or unsupported by the exploit chain, so changing links will not help. If you picked the wrong OS version by mistake, switch back to your device's version; if it is your current kernel, it is outside the supported set and retrying URLs is pointless. |

---

*Third-party sites and tools listed here are maintained by their own authors, not by Sesame. Download APKs only from their official GitHub Releases pages; finding official OTA URLs never requires your Google or Samsung account password.*
