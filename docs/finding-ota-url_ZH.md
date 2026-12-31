# 按品牌查找可用的完整 OTA 包链接

找到本机固件的**完整包直链**，粘贴到 App 的 **生成配置 → 解析完整包链接**（App 只按 HTTP Range 分段读取所需分区，不下载整包）。

- 中文：本页 · English: [Finding a working full-OTA URL](finding-ota-url.md)

## 1. 什么样的链接 App 能解析

链接须**同时满足**：

- **直下完整包**：浏览器打开立即下载文件（302 跳转到文件也可以），无需登录、Cookie 或 POST。文件可以是含 `payload.bin` 的 A/B zip、`payload.bin` 直链（支持 vivo `REPLACE_ZSTD`），或含完整 `boot.img` 的非 A/B BLOCK zip。后缀不限 `.zip`（三星恢复包 `.bin` 本质是 ZIP）。
- **全量包**：通常 4–8 GB。增量包（含 `boot.img.p` 补丁或差分 `payload.bin`）会被拒绝或缺少完整分区。
- **支持 HTTP Range**：官方 CDN（`bigota.d.miui.com`、`hihonorcdn.com`、OPPO OSS、vivo CDN、三星 `fota-secure-dn`）均支持。百度网盘/夸克/123云盘/Google Drive 等网盘分享页、GitHub `.../blob/...` 网页、`redir.do` 接口不可用。
- **未过期**：带 `Expires=...&Signature=...`（OPPO/一加）或 `px-...`（三星 FOTA）的签名链接通常几小时内失效。复制后尽快粘贴；报 403/404 时重新获取新链接，不要重试旧链接。

**不能粘贴的链接**：OPPO/真我 `.ofp`、华为/老荣耀 `dload` 里的 `UPDATE.APP`、三星 FUS/Odin 固件（`cloud-neofussvr...`、`.enc4` 或内含 `AP_*.tar.md5` 的 zip）、vivo `.../pk/redir.do` 中间跳转链接。小米 `.tgz` 线刷包链接也不能粘贴，但可在本地提取文件使用（见[小米线刷包本地提取法](#小米线刷包tgz本地提取法)）。

### 粘贴链接之后

包内缺可选分区时，App 会提示附加本地文件（文件选择器不限后缀，`.elf` 可直接选）：

- **高通**：可能依次提示 `xbl_config.img`、`uefi.img`。也可选 **跳过（使用默认物理地址）**。
- **联发科**：提示 `vendor_boot.img`（提供 DRAM 基地址和 cmdline），其内无可用 `/memory` 节点时再提示 `dtbo.img`。当跳过按钮注明「仅生成定时器配置」或「无法生成配置」时，跳过就得不到完整的 GhostLock 配置。
- **三星 Exynos**：需要 `vendor_boot.img` 推导 DRAM 基地址，跳过前看清按钮提示。

手头已有这些文件时，先存到手机存储，提示时直接附加。

## 2. 先记下手机的精确版本和内核号

配置与 `uname -r` 严格绑定；相同或相近的版本号在不同地区（`CNXM` / `MIXM` / `EUXM`）内核可能不同。先记录：

1. **精确内核字符串**（开启 USB 调试，无需 root）：
   ```sh
   adb shell uname -r
   ```
   （也可在 设置 → 关于手机 里查看「内核版本」。）
2. **精确机型与系统版本**（设置 → 关于手机）：
   - 小米/红米/POCO：OS / MIUI 版本（如 `OS3.0.3.0.VLFCNXM`）及末尾地区码（`CNXM` 国行、`MIXM` 全球、`EUXM` 欧洲、`INXM` 印度）。
   - OPPO/真我/一加：型号（如 `CPH2695`）及 `adb shell getprop ro.build.version.ota` 的输出。
   - vivo/iQOO：设置 → 系统升级 的版本号（如 `PD2353_A_16.2.21.3.W10`）。
   - 荣耀：型号（如 `PGT-AN10`）和 MagicOS 版本（如 `10.0.0.175`）。
   - 三星：拨号 `*#1234#` 查看 **AP / CP / CSC** 版本号。

---

## 3. 小米 / 红米 / POCO（MIUI、HyperOS）

官方卡刷 zip（`bigota.d.miui.com`）含 `payload.bin`、签名不过期、支持 Range，最省事。

### 在哪里找链接

在以下站点选版本号与手机**完全一致、地区一致**的 **Recovery ROM（卡刷包）** `.zip`（不要选 Fastboot）：

1. **Xiaomi Firmware Updater** — <https://xmfirmwareupdater.com/>：地区按 ROM 后缀选（`CNXM`→CN，`MIXM`→Global，`EUXM`→EEA，`INXM`→India）。复制 `bigota.d.miui.com` 或 `cdnorg.d.miui.com` 直链（若先打开中转页，从浏览器下载记录里复制最终地址）。
2. **MiFirm** — <https://mifirm.net/>：搜机型或代号，复制 Recovery ROM 的 `.zip` 链接。
3. **miuirom.org** — <https://miuirom.org/>：同样收录官方 `bigota` 链接。

链接形如 `https://bigota.d.miui.com/<版本>/...-<版本>-...zip`，粘贴前核对版本与地区后缀。

### 小米线刷包（.tgz）本地提取法

线刷 `.tgz` 链接往往更好找，且包内 `images/` 里直接就是 `.img` / `.elf` 文件，无需解 `payload.bin`。代价是包体 8–14 GB，需下载后在本地提取文件，不能粘贴链接。

> 只把线刷包当压缩文件取内容：**不要运行 `flash_all.bat` / `flash_all.sh` 或 Mi Flash**。提取文件无需解锁 Bootloader。

1. 在上述站点选同版本、同地区的 **Fastboot（线刷包）**，链接形如：
   ```text
   https://bigota.d.miui.com/OS3.0.3.0.VLFCNXM/diting_images_OS3.0.3.0.VLFCNXM_20260612.0000.00_15.0_cn_e1371470c2.tgz
   ```
   （全球版文件名为 `<代号>_global_images_..._global_<哈希>.tgz`。）
2. 在包内 `<代号>_images_.../images/` 目录里只取以下文件（**不要 `init_boot.img`**；`xbl.elf` 不是 `xbl_config`）：

   | 平台 | 必取 | 有则一起取 |
   |---|---|---|
   | 高通 | `boot.img` | `xbl_config.img` 或 `xbl_config.elf`；以及 `uefi.img` 或 `uefi.elf`（如 `diting` 带 `uefi.elf`，部分机型无单独 UEFI 文件） |
   | 联发科 | `boot.img` | `vendor_boot.img`、`dtbo.img` |

   电脑上只解这几个文件（Windows 10/11、macOS、Linux 自带 `tar`）：
   ```sh
   tar -tzf firmware.tgz | grep -E '/images/(boot|vendor_boot|dtbo|xbl_config|uefi)\.(img|elf)$'
   tar -xzf firmware.tgz -C /输出目录 <上一步列出的完整路径...>
   ```
3. 把取出的几个文件传到手机，在 App 选 **生成配置 → 解析本地镜像** 打开 `boot.img`，提示缺分区时附加对应文件（未提供的文件按第 1 节「跳过」说明处理）。

---

## 4. OPPO / 真我（以及一加）—— ColorOS、realme UI、OxygenOS

全量包为含 `payload.bin` 的 A/B zip；下载链接多为阿里云 OSS 签名链接，**几小时即过期**。

1. **OPLUS OTA Finder（安卓 App）** — <https://github.com/mhmdeve/oplus_ota_finder>（Releases 下 APK，支持真我/OPPO/一加）：填型号（`CPH2695` 等）、版本前缀（`ro.build.version.ota` 前两段，如 `CPH2695_11`）和 ROM 对应地区码（`cn`/`sg`/`in`/`eu`）。在结果里选目标版本且体积为数 GB 的全量条目，点 **Copy link** 后立即粘贴。
2. **一加社区更新公告**（仅一加）— <https://community.oneplus.com/>：官方更新帖附全量包链接，核对版本后复制 `.zip` 或 `downloadCheck` 链接（App 可跟随 302，直链更稳）。
3. 若 `...downloadCheck...` 链接解析失败，在电脑解析出最终 `.zip` 地址再粘贴：
   ```sh
   curl -s -L -o /dev/null -w '%{url_effective}\n' '<链接>'
   ```

---

## 5. vivo / iQOO（OriginOS、Funtouch OS）

用社区工具携带本机参数向 vivo 官方 OTA 服务器查询，解析出的最终 CDN 直链支持 Range 且不易过期。

1. 先读出精确参数（无需 root）：
   ```sh
   adb shell getprop ro.vivo.product.model                 # 项目型号，如 PD2353 / PD2136F_EX
   adb shell getprop ro.product.model                      # 零售型号，如 V2353A
   adb shell getprop ro.vivo.product.version.incremental   # 软件版本，如 16.2.21.3.W10
   adb shell getprop ro.vivo.hardware.version              # 硬件版本
   adb shell getprop ro.product.country.region             # 如 CN-ZH / IN
   ```
2. 用以下工具查询，并**选「全量包」，不要选「增量包」**：
   - **手机端（中英文界面）**：VIVO OTA Tracker Plus — <https://github.com/long36708/VIVO-OTA-Tracker-Android-Plus>（Releases 下 APK；内置 395+ 机型库，未收录或返回 210 时可手动填参数 / paste-params）。
   - **Windows 电脑端（仅国行）**：<https://github.com/long36708/VIVO-OTA-Tracker> 的 `VivoOtaTracker.exe`，勾选 **Full Package（IS_FULL）**。
   - **海外/印度 `PD…F_EX` 机型**：按公开教程 [FIRMWARE_RETRIEVAL_GUIDE.md](https://github.com/DeveshTone/vivo-y75-temp-root-ksu/blob/main/docs/FIRMWARE_RETRIEVAL_GUIDE.md) 向 `sysupgrade-api.vivoglobal.com` 查询解析。
3. 只粘贴**最终 CDN 直链**，例如：
   ```text
   https://sysupdxdl.vivo.com.cn/upgrade/oem/files/<名称>
   https://in-sysup-ltdl.vivoglobal.com/upgrade/upload/UpdateFiles/<时间戳><哈希>.zip
   ```
   **不要粘贴 `.../pk/redir.do?name=...`**（只接受加密 POST，App 必失败）。国行路径结尾不带 `.zip` 但浏览器能直下文件是正常的。

---

## 6. 荣耀 HONOR（MagicOS / Magic UI）

官方全量包在公开 CDN，无签名、不过期，含标准 `payload.bin`。

1. 打开 [HonorOtaFinder](https://lovelisy.github.io/HonorOtaFinder/)（源码与数据：<https://github.com/lovelisy/HonorOtaFinder>），按机型或 MagicOS 版本搜索，或用「一键找包」填入 `uname -r` 精确匹配。
2. 核对结果的 **kernel** 字段包含你本机完整的 `uname -r` 字符串（CDN 内部型号如 `HEY4-...` 可能与零售型号不同，以内核号为准），复制直链：
   ```text
   https://update-mobile.hihonorcdn.com/TDS/data/bl/files/v983710/f1/full/update_full_base.zip
   ```
   （`update_base.zip` 或 `http://update.hihonorcdn.com/...` 同类全量地址也可以。）
3. **不要用 `dload` 目录里的 `UPDATE.APP`**。

---

## 7. 三星 Samsung（Galaxy —— One UI）

三星最难直接粘贴链接，先分清包类型：

- **FUS / Odin 固件**：链接不能粘贴（格式不对，按下方本地提取）。FOTA 恢复包链接（`http(s)://fota-secure-dn.ospserver.net/firmware/.../*.bin?...px-...`）虽是 ZIP，但**签名很快过期**，且**较新 A/B 机型（如 One UI 7 Beta 的 A55、S25 及之后）内层 `payload.bin` 被三星加密，App 读不了**。只有旧机型未加密 `payload.bin`、或非 A/B 包含完整 `boot.img` 时，FOTA 链接才可直接用。

### 找 FOTA 链接（仅限上述可用机型）

- **XDA 机型更新帖**：搜「精确型号 + `update.zip` / `OTA links`」（如 [S24 更新包汇总帖](https://xdaforums.com/t/stable-now-rolling-out-everywhere-one-ui-7-beta-galaxy-s24-ultra-beta-thread-update-zip-files-news-and-discussion.4683065/)）。核对型号、CSC、`AP` 版本（`*#1234#`）及**全量包**（数 GB），复制后立刻粘贴。
- **抓自己手机的包**：参考 [DroidWin 教程](https://droidwin.com/how-to-capture-one-ui-7-ota-download-link-url/)。用 **Reqable** 或 **HTTP Canary** 开本地 VPN 抓包，进 **设置 → 软件更新** 让系统开始下载，复制发往 `fota-secure-dn.ospserver.net/.../*.bin?...` 的完整请求 URL（不想升级就取消下载）。注意这抓到的是**待更新包**；给当前运行的内核做配置，须确认其 `uname -r` 与手机一致。

### 加密包或只有线刷固件时：本地提取

1. 用 [Bifrost](https://github.com/zacharee/Bifrost) 或 Frija 下载**型号与 CSC 完全一致**的官方固件，并确认其内核与 `adb shell uname -r` 一致。
2. 从固件 zip 里的 `AP_*.tar.md5` 提取并解压 `boot.img.lz4`（不要 `init_boot.img.lz4`）；有 `vendor_boot.img.lz4` / `dtbo.img.lz4` 一并解压（联发科/Exynos 尤其需要）。若高通机型之后提示 `xbl_config`，再到 `BL_*.tar.md5` 里提取。`.lz4` 用 7-Zip 或 `lz4 -d boot.img.lz4 boot.img` 解压。
3. 在 App 选 **生成配置 → 解析本地镜像** 打开 `boot.img`，按提示附加其余文件。

---

## 8. 常见界面提示对照

生成失败时先看「解析结果」弹窗正文（或失败页日志末尾 `parse failed: ...` 一行的详情），再按表处理：

| 界面上能直接看到的提示 | 说明与处理 |
|---|---|
| 弹窗「解析失败」，详情含 `unrecognized format (magic:` 或 `failed to read payload metadata` | 链接指向网页、网盘页、`.ofp`、`.tgz`、`redir.do` 接口等，不是 OTA zip / `payload.bin`。换成第 1 节验证过、浏览器能直接下载的直链。 |
| 详情含 `HTTP 403` / `HTTP 404` 或 `could not determine remote size` | 签名链接已过期，或服务器拒绝分段读取 / 需登录。重新查询复制新链接；浏览器里也打不开就直接换来源。 |
| 详情含 `incremental BLOCK OTA package` | 下到了 BLOCK 增量包（含 `boot.img.p` 补丁）。换标有「全量包 / Full OTA」（数 GB）的链接。 |
| 弹窗「物理地址不完整」，或提示附加 `xbl_config` / `uefi` / `vendor_boot` / `dtbo` | 不是链接格式错误，只是包内没有该可选分区。附加本地对应镜像，或按跳过按钮的文字说明选择是否跳过。 |
| 已到「配置已生成」页，但下方出现「警告：此配置面向内核 …，但本机运行 …。在本机使用将无法匹配。」 | 选错了固件版本或地区，包内内核与本机 `uname -r` 不符。**不要保存或运行这份配置**，按 `adb shell uname -r` 核对后换完全匹配的全量包重新生成。 |
| 弹窗「此内核已修复该漏洞」「内核不支持当前利用链」或「无法从该内核恢复符号表」 | 包能正常读取，是**该内核本身**不支持利用链或已修补漏洞，换链接解决不了。若是误选了别的系统版本，换回本机当前版本；若是本机当前内核，说明该内核暂不在支持范围内，无需反复重试链接。 |

---

*文中第三方网站与工具由各作者维护，非 Sesame 官方组件。APK 只从其 GitHub Releases 下载；查找官方 OTA 直链不需要向任何工具输入 Google 或三星账号密码。*
