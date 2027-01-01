# Sesame — 基于GhostLock和InfinityCore Timer的高成功率临时root应用

> English: [README.md](README.md)

为尚未修补 GhostLock（CVE-2026-43499）或 InfinityCore Timer（CVE-2026-98260）漏洞的 5.10 ~ 6.12 安卓内核提供临时 root。
由于可用路线增加从 r12 发布起更名为 Sesame ，寓意芝麻开门。

## 为什么选择 Sesame
1. 内置可靠的配置文件生成器，不依赖内置配置文件。
2. 基于实测实现高度优化的执行成功率。（见[可用路线及成功率](#可用路线及成功率)）
3. 实现多种漏洞利用：GhostLock (CVE-2026-43499) 及 InfinityCore Timer (CVE-2026-98260)，并为 GhostLock 新增3条可用路线，覆盖更多内核版本。
4. 可以绕过部分三星、OPPO机型的安全机制（见[厂商安全防护与绕过](#厂商安全防护与绕过)）

## 可用路线及成功率

每次运行都从全新启动开始；正确的配置能达到该路线应有的成功率。

### GhostLock（CVE-2026-43499）

| 路线 | 实现方式 | 页面依赖 | 来源 | 机型 | 内核 | 完成 | 链路耗时 |
|---|---|---|---|---|---|---|---|
| `select_stack` | 64 位原生 | 免页面 | 来自上游，改为免页面 | OnePlus 13T（`CPH2723`，非 compact） | 6.6.66 | **10/10** | 14.7 秒 |
| `tcp_zerocopy` | 64 位原生 | 基于页面 | 来自上游 | POCO X6 Pro 5G（`duchamp`） | 6.1.138 | **8/10** | 23.3 秒 |
| `multicast_waiter` | 64 位原生 | 免页面 | 来自上游，改为免页面 | Redmi K50 Ultra（`diting`，ksun `-Os` 内核） | 5.10.236（定制） | **8/10** | 25.8 秒 |
| `sigreturn` | 64 位原生 | 免页面 | 本分支新增 | Redmi K50 Ultra（`diting`，保持 CPU） | 5.10.236 | **7/10** | 5.6 秒 |
| `select_stack` | 32 位兼容 | 免页面 | 本分支新增 | POCO X6 Pro 5G（`duchamp`） | 6.1.138 | **10/10** | 15.0 秒 |
| `multicast_waiter` | 32 位兼容 | 免页面 | 本分支新增 | POCO X6 Pro 5G（`duchamp`） | 6.1.138 | **9/10** | 13.5 秒 |

*数字来自 `1c1e5377`，每次执行前重启；链路耗时取为10次执行的中位数。*

### InfinityCore Timer（CVE-2026-98260）

适用GhostLock 路线被修补的新内核（例如Redmi K50 Ultra `5.10.246`、Redmi K90 Pro Max `6.12.69`）。

| 机型 | 内核 | 触发方式 | 完成 | 链路耗时 |
|---|---|---|---|---|
| Redmi K50 Ultra（`diting`） | 5.10.236 | `core_state` | 10/10 | 1 秒 |
| POCO X6 Pro 5G（`duchamp`） | 6.1.138 | `killable` | 10/10 | 12.5 秒 |
| OnePlus 13T | 6.6.66 | `killable` | 10/10 | 2 秒 |

*数字来自 `9ebf2c57`，每次执行前重启；链路耗时取为10次执行的中位数。*

## 支持的内核版本范围

生成器可以为下列内核版本生成配置文件：**5.10 · 5.15 · 6.1 · 6.6 · 6.12**

- 具体机型或内核是否支持由生成器决定。
- 生成器通过 70+ 个内核测试，全部都能准确生成配置，与实机/模拟器结果一致（见 [`docs/DESIGN_ZH.md`](docs/DESIGN_ZH.md)）。
- 5.4 内核目前只有 Xiaomi 11 及 Xiaomi 11 Pro 的实验性内置配置文件，生成器暂不支持。

## 内置配置文件的机型

共 **78 份**内置配置，覆盖 **40 个机型**。完整列表见 [docs/kernel_profiles/BUNDLED_PROFILES_ZH.md](docs/kernel_profiles/BUNDLED_PROFILES_ZH.md)。

## 厂商安全防护与绕过

已在下列内核上测试并绕过厂商防护：

- **OPPO / OnePlus SecureGuard（`oplus_secure_guard`；6.6 为 `oplus_secure_guard_new`，5.10 为 `oplus_security_guard`）**：5.10.246、6.1.134、6.6.66、6.6.89。
  - MediaTek MKP（`mkp`）：6.1.134、6.1.138。
- **三星 KDP（Kernel Data Protection，`CONFIG_KDP`）**：6.12.23（Galaxy A16，SM-A165M）。

vivo/iQOO 的 `vr.ko` 支持仍属实验性，欢迎反馈。

## 使用前提

> [!WARNING]  
> **使用本 App 造成的一切风险由使用者自行承担。**

- 系统为Android 12 或更高。
- 内核及安全补丁尚未修补 CVE-2026-43499 或 CVE-2026-98260 漏洞。
- 提前安装下列 root 管理器之一：KernelSU、KernelSU-Next、BakaSU（曾是ReSukiSU）、KowSU 或 SukiSU Ultra。每个管理器支持临时 root 的首个版本各不相同，尽可能下载新版。**三星手机只能使用**[这个管理器](https://github.com/diabl0w/KernelSU)。

## 快速开始

1. 安装 APK 并打开 App。
2. 首页会检查你的内核。
3. 若显示受支持 / 配置已就绪，保持 App 在前台，点执行。
4. 等到 `KernelSU ready`。`su` 在下次重启前可用。若 App 显示 **建议重启**，请重启手机：本次运行改动了 SELinux 策略能力，root 后的修复未能恢复，重启前网络可能不可用。

## 自行生成配置

> [!WARNING]
配置文件的部分字段来自于本机实测，不要为当前运行内核之外的任何其他内核生成配置文件。

**提示：** 如果你有完整 OTA 包的直链，第 4 步可以直接选 **解析完整包链接** 粘贴链接，无需先下载解压镜像（App 只分段读取所需分区）。各品牌查找可用链接的方法见 [按品牌查找完整 OTA 包链接](docs/finding-ota-url_ZH.md)。选择 **解析本地镜像** 时，也可以直接选 OTA `.zip` 或 `payload.bin` 文件，不必先从压缩包里解压出 `payload.bin`。

1. 记下确切的系统版本。
2. 高通机型：取得同一OS版本的 `boot.img`、`xbl_config.img`、`uefi.img`，联发科机型：取得同一OS版本的 `boot.img`、`vendor_boot.img`、`dtbo.img`（从完整 OTA 的 `payload.bin` ，或 fastboot 包提取），放到手机存储中。
3. 打开 App，点首页的 **生成配置**：

   <img src="docs/images/profile-generation/01-home.png" width="520" alt="首页的生成配置入口">

4. 选择 **解析本地镜像**，再在 **解析来源** 里选择 **boot.img**（或 `payload.bin`）：

   | 生成配置 | 解析来源 |
   |---|---|
   | <img src="docs/images/profile-generation/02-source.png" width="360"> | <img src="docs/images/profile-generation/03-image-type.png" width="360"> |

5. 按提示附加平台镜像（不建议跳过，物理地址可能不准）：
   - 高通：`xbl_config.img`；若物理地址仍缺，再附加 `uefi.img`。
   - 联发科：`vendor_boot.img`；若偏移仍缺，再附加 `dtbo.img`。

   <img src="docs/images/profile-generation/04-physical.png" width="420" alt="高通机型的 xbl_config 提示">

6. 如果 App 询问免页面方案，按行内说明选择。每一行都写明了锚点与取值的区域，可能危险的
   三星串口区域会单独标注：

   <img src="docs/images/profile-generation/06-plan.png" width="420" alt="免页面锚点空间选择">

7. 若出现 **Slab 跨度**，选择标有“已确认”或“结果一致”的值，再点 **使用**：

   <img src="docs/images/profile-generation/07-stride.png" width="420" alt="Slab 跨度选择">

8. **导出**配置，再选择使用。生成的配置未保存退出会消失。

9. 生成过程不会询问路线；生成的配置包含所有可行路线。回到首页，在 **路线** 里选择系统调用、载体（原生 64 位 / 32 位兼容）与锁来源；只有一项可选的不会展开：

   <img src="docs/images/profile-generation/05-route.png" width="420" alt="首页的路线选择">

## 通过 ADB 运行

> [!WARNING]
> 生成和执行期间请保持手机唤醒并解锁（例如开启“充电时保持唤醒”，或运行
> `adb shell svc power stayon usb`），完成后恢复设置。

APK 内也附带命令行前端，无需打开 App 界面即可生成配置并直接执行 GhostLock。
请使用 arm64 APK，并解压到可执行文件系统（如 `/data/local/tmp`），不要解压到 `/sdcard`。
下文的 `Sesame-arm64-v8a.apk` 请替换为实际下载的 APK 文件名；含括号时请保留引号
（例如 `Sesame-v1.2(1163)-arm64-v8a-debug.apk`）。

### 1. 准备解压后的 APK

1. 开启 USB 调试并确认设备连接：

   ```sh
   adb devices
   ```

2. 推送 APK 并在手机上解压：

   ```sh
   adb push "Sesame-arm64-v8a.apk" /data/local/tmp/sesame.apk
   adb shell 'rm -rf /data/local/tmp/sesame && mkdir -p /data/local/tmp/sesame && cd /data/local/tmp/sesame && unzip -q /data/local/tmp/sesame.apk'
   ```

   保持 `lib/arm64-v8a/` 与 `assets/cli/` 的相对位置不变。
   `assets/cli/_common.sh` 会自动定位脚本旁的 native 二进制并设置可执行权限。

3. 两个脚本分别是 `assets/cli/generate_profile.sh` 和
   `assets/cli/execute.sh`，均支持 `--help`。

### 2. 生成配置

1. 将当前运行版本对应的内核镜像推送到手机：

   ```sh
   adb push boot.img xbl_config.img uefi.img /sdcard/Download/
   ```

   联发科机型改为推送 `vendor_boot.img` 和 `dtbo.img`，而不是
   `xbl_config.img` 和 `uefi.img`。从安装包提取的文件可能名为
   `xbl_config.elf` / `uefi.elf`；请改名或直接输入实际路径。

2. 进入交互式 shell 并运行生成脚本：

   ```sh
   adb shell
   cd /data/local/tmp/sesame
   sh assets/cli/generate_profile.sh /sdcard/Download/boot.img \
     --out /data/local/tmp/sesame/profile.conf --lang zh-CN
   ```

   指定 `--out` 会跳过输出路径提示；不指定则按提示输入。`--lang` 用于选择
   提示语言（`en` 或 `zh-CN`，默认 `auto`）。输入格式支持 `boot.img`、
   `payload.bin`、`ota.zip` 或 OTA 链接。

3. 成功后退出码为 0，配置保存在 `--out` 指定的路径（或提示时输入的路径）。
   如需在电脑上保留副本：

   ```sh
   adb pull /data/local/tmp/sesame/profile.conf .
   ```

   配置针对当前运行的内核测量，请勿用于其他内核或系统版本
   （镜像 release 与本机内核不一致时提取器会给出警告）。

### 3. 使用生成的配置运行

`execute.sh` 会校验配置、把选中的链路切分为运行文档，并启动文档指定的后端。
CLI 同时支持 GhostLock 与定时器链路（包括仅定时器的配置）。交接模式下，脚本
会从已安装的应用中解析可用的 root 管理器（支持 late-load 的 KernelSU 系列
管理器，或 Magisk）；有多个可用目标时会提示选择，并为当前 shell 准备好所选
载荷。`--shell`（或 `--endgame shell`）会跳过管理器交接，在 SELinux 修复后
进入交互式 uid-0 shell；SELinux 在重启前保持 permissive，请在交互式
`adb shell` 中运行。

1. 如配置是在另一台电脑上生成的，请推送到手机（在本机生成时已在此路径）：

   ```sh
   adb push profile.conf /data/local/tmp/sesame/profile.conf
   ```

2. 若手机上没有安装受支持的 root 管理器 App，请先安装：其 `libksud.so`
   需支持 `late-load --kmi ... --allow-shell` 并内嵌当前内核 KMI 对应的
   `_kernelsu.ko` 的 KernelSU 系列管理器，或 Magisk。脚本会自行读取已安装的
   应用包，不再提示输入 ksud 路径。

3. 进入交互式 shell 并运行：

   ```sh
   adb shell
   cd /data/local/tmp/sesame
   sh assets/cli/execute.sh /data/local/tmp/sesame/profile.conf
   ```

   需要 root shell 结局时在 `execute.sh` 后加 `--shell`。配置提供多个可选项时，
   脚本会提示选择路线、载体与锁来源；也可以用 `--route`、`--carrier`、
   `--lock-source` 与 `--mode` 直接给出答案。

4. 交接运行成功时会输出 `handoff: ok` 且退出码为 0；`su` 在下次重启前可用。
   定时器运行会输出 `timer verdict=0`（工具在下次重启前保持驻留；退出码 2 表示
   驻留失败，4 表示布局丢失，5 表示时序未命中）。日志位于
   `/data/local/tmp/sesame/work/execute.log`，内核调试输出位于
   `/data/local/tmp/sesame/work/debug/`。

不再需要 CLI 包时，删除 `/data/local/tmp/sesame` 即可。

## 如果运行失败

- **重启后重试。** 全新启动是最有效的手段；每次重启仅尝试一次。
- **若 App 提示建议重启，请重启。** 本次运行改动了 SELinux 策略能力，root 后的修复未能恢复；重启前网络可能被拦截。
- **看方案、路线与 64/32 位选择** 每个选项都有可能产生不同的成功率。
- **导出日志** 并附在 issue 中。同时提交配置文件生成的日志和执行攻击的日志。

## 我们如何改善 GhostLock 成功率

漏洞利用有很多环节，每个环节的失误都会降低全链路成功率。这个分支优化了以下环节：

1. **主要路线不再依赖于"喷射内存页"。** 旧路线泄漏一个页，释放并用受控内容回收，然后祈祷分配器交回同一页；页面被回收会直接造成死机。现在写入用的锁位于内核中一块固定的全零区域，运行直接使用固定的内核区域。（`tcp_zerocopy` 路线除外。）
2. **配置生成时更多使用可测量的事实。** App 更多基于事实填充配置文件，仅在无事实可用时基于经验填充。
   过去"关键字段差几个字节"的配置会在链路中途失败；这一类失败被消除了。
3. **更老的 5.10 内核也有适配的路线。** 两条额外路线覆盖默认路线够不到的内核：一条面向旧
   5.10 布局的路径，以及一个用于 5.10.43 / 5.10.81 / 5.10.101 的 32 位小助手——
   这些内核的栈布局超出了 64 位路线的覆盖范围。两种布局都成立时也会提供这个小助手（例如
   6.1.138 上的第二种 `select_stack` 选择）；内置配置沿用实测的路线顺序。
4. **攻击失败后清理留下的垃圾。** 上一次失败留下的内核状态会干扰下一次尝试。App 在每次尝试
   后解除残留状态并重试早期阶段，一次失败不会拖垮整次运行。
5. **不会无限尝试。** 过去一条永远不会结束的内核遍历会让 App 无限等待。现在无法完成的阶段
   会停止并报告停在哪一步。
6. **基于日志的迭代。** App 尽力以最小延迟记录日志并支持导出。

## 致谢

本仓库是 [YuKongA/ghostlock-app](https://github.com/YuKongA/ghostlock-app) 的分支，可选的DirtyFrag路线参考自 [diabl0w/DFRoot](https://github.com/diabl0w/DFRoot)，
InfinityCore Timer（CVE-2026-98260）参考自 [YuKongA/CVE-2026-98260](https://github.com/YuKongA/CVE-2026-98260)，
采用 Apache License 2.0。上游另致谢：

- [NebuSec/CyberMeowfia](https://github.com/NebuSec/CyberMeowfia)
- [JoinChang/ghostlock-oneplus](https://github.com/JoinChang/ghostlock-oneplus)
- [x-spy/CVE-2026-43499-popsicle](https://github.com/x-spy/CVE-2026-43499-popsicle)
- [lsposed/lspromise](https://github.com/lsposed/lspromise)
- [combeng6th/DirtyInit](https://github.com/combeng6th/DirtyInit)

App 还使用了 [miuix](https://github.com/compose-miuix-ui/miuix)、
[Shizuku](https://github.com/RikkaApps/Shizuku)、
[Typesafe Config](https://github.com/lightbend/config) 与 Apache Commons Compress。
diting 5.10 的偏移最初参考了 OPPO Reno10 Pro+（CPH2521）。

## 许可

Apache License 2.0——见 [LICENSE](LICENSE)。root 是临时的、概率性的。内置配置文件基于实机或模拟器验证，以实际运行结果为准。使用本软件的风险由使用者自行承担。
