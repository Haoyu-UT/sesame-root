# HONOR post-late-load investigation and hardening — plan

**Status (2026-12-29):** Phase 1 landed (fork commit `ac6a7e5d`) and Phase 2 (QEMU T1–T9 test
bench on the exact AMG Image) completed 2026-12-28. `--shell` relay compatibility under the
`--run` CLI contract is fixed in a **separate commit outside this plan's scope** (`6094aba5`,
per operator instruction).
**Phase 4 now runs before Phase 3** (operator direction). Reporter-side validation (Phase 3)
uses **one normal run and the standard report export — no manual A/B experiments for the
reporter** (operator decision 2026-12-29). Phase 4 designs below reflect operator review on
2026-12-29: **P3 is an explicit option with a fixed sequence (no auto-healing / hidden state
machine)**; **P4 is an automatic read-back → narrow action → read-back loop with no extra user
option**; **P5 uses always-on passive `hisecd` forensics by default, and replaces `hisecd`
freeze/resume with candidate kernel anti-root module report/scan neutralization (portable,
fail-closed design in §P5 below; product QEMU gate passed 2026-12-29, HONOR device gate open for Phase 3)**.
**Level:** M for Phase 1 and the QEMU gates; L for Phase 4 items that alter handoff behavior
or load a helper kernel module. Per AGENTS.md, Phase 4 code starts only after this doc is
updated (done here) and per-item design details are settled.

**Related:** `handoff-resolution-plan.md`, `module-sig-enforce-plan.md` (in this directory).
Evidence referenced below comes from the private root repository (not linked because fork
readers cannot open it): `HONOR-ANTIROOT.md`, `MODULE-SIGNING.md`, the 2026-12-17 AMG
sig_enforce QEMU gate, the 2026-12-22 AMG late-load QEMU gate, the 2026-12-28 AMG post-load
QEMU session archive (`honor-amg-postload-observability` — curated README verdicts, excerpts,
oops traces, scripts and summary index; left uncommitted in the private repo alongside other
QEMU session archives), and the issue #40 report archive for kernel `6.1.157-android14-11-g2646292297b1`.


> **Update (2026-12-29):** `handoff-vendor-packs-plan.md` was approved in full by
> the operator and **Commit 1** (vendor packs `oplus.sh`/`honor.sh`, hook registry,
> `HONOR_VENDOR` two-gate model, `handoff.options` + shared `handoff_options.c`,
> generic AIDL `runExploitWithOptions = 10`, timer `$0.conf` `HANDOFF_ASSETS_DIR`
> fix, final P3 strings `Disable existing modules` / `停用现有模块`) is implemented
> and verified on host, OnePlus (`e9b70795` `sgpatch` 3 handlers patched, Gate 1
> closed) and diting (Gate-1-closed default run, UI P3 toggle run, SAF report zip).
> landed on fork `document` as `b6a31639` after all host, OnePlus and diting gates
> passed. Details and hashes: `handoff-vendor-packs-plan.md` §12 and NAS
> folder `ghostlock-builds/2026-12-29-honor-vendor-packs-commit1/`. Commit 2 (P5
> automatic `hshield` Steps A+B) is verified and pending its own commit approval
> (see `handoff-vendor-packs-plan.md` §13).

## 1. Problem and evidence

Issue [#40](https://github.com/Haoyu-UT/sesame-root/issues/40) rc4
(`diting-5.10-r13-rc3-8-gf461cde8`, HONOR GT `AMG-AN00`, `6.1.157-android14-11-g2646292297b1`):
the exploit and handoff report success (`HANDOFF-SUMMARY handoff=ok`, `KernelSU module loaded`,
`enforce=1`), then **every app opened crashes, including the root manager, while the OS stays
responsive**. The report archive in the private repo has no logcat, tombstones, or post-crash
dmesg, so the crash mechanism is unknown.

Reference HONOR temporary-root projects (re-read on disk 2026-12-29 including their docs and
evolution over time — see also §1.4):

- **`Sakuramoe233/magic5-one-click-root`** (HONOR Magic5 `PGT-AN00`,
  `5.15.180-android13-8-g1c54d617912d`, MagicOS 10.0.0.175; repo `main` is older than the V2.1.1
  release ZIP and stays Permissive, while V2.1.1 defaults to a custom LKM and Enforcing):
  - KSU's `apply_kernelsu_rules()` policy rebuild (`policydb_write` → `policydb_read`) on Magic5's
    HKIP SELinux loses network packet labels → packets become `u:object_r:unlabeled:s0` →
    Wi-Fi/data fail under Enforcing. Evolution in V2.1.1: custom KernelSU-Next LKM adds 8 kernel
    rules (`domain`/`kernel` → `unlabeled`) so the phone's own traffic works in Enforcing, and
    hotspot/USB **forwarding** additionally needs `tether.rule`
    (`allow unlabeled unlabeled:* *` via `ksud sepolicy apply`) because forwarding checks the
    packet's own label as subject. It also ships an opt-in Enforcing self-check (`ping` IP/DNS
    retries; on failure capture `logcat` AVC lines and `setenforce 0` rollback). The optional
    BakaSU/ReSukiSU engine still requires Permissive.
  - **HONOR AVC denials go to `logcat`, not `dmesg`** (`/data/misc/audit` absent — explicit note
    in V2.1.1 `kit.ps1`): diagnosing SELinux denials requires `logcat`, not `dmesg`/kmsg alone.
  - HONOR's non-GKI build config changes `task_struct` / `struct module` / `struct inode` /
    `crypto_shash` (`ARCH_DMA_MINALIGN=64`) layouts; stock GKI LKMs crash on Magic5; they patch or
    rebuild the LKM (and in the older branch disabled `ksu_observer_init`). Not observed on AMG
    (Phase 2 T1/T3: stock v3.4.2 LKM works, `struct module` 1088 B matches).
  - Userspace bootstrap in V2.1.1 `kit.ps1` after module `Live` (it too checks `Live` in
    `/proc/modules`): ensure `ksud` installed (`ksud install` if `/data/adb/ksud` missing),
    `chmod 771 /data/adb; chmod 755 /data/adb/ksud` (so a non-root app/manager can traverse into
    `ksud`), `ksud debug mark refresh` (needed for pre-existing shell-spawned processes; real
    apps forked by zygote get marked on `setresuid` via KSU's hook). `clean-device.sh` restores
    `/data/adb` to `0700` on cleanup — `771` is a deliberate trade-off, not neutral hygiene.
  - HONOR kernel runs `hung_task_panic=1` (30 s on Magic5); disarms `hung_task_panic=0`,
    `panic_on_oops=0`, `panic_on_warn=0`; background/detached module load + kmsg mirror; never
    `rmmod`/`ksud unload` KernelSU; permissive-window files lose labels (`restorecon`).
  - Temp-root helper may be killed after KSU loads (noted as normal in their manual): do not rely
    on the temporary-root helper after KSU enforcing returns.
- **`askyh-aa/ROL-W60-temp-root`** (HONOR Pad GT `ROL-W60`, MT8792,
  `6.1.157-android14-11-g8ed20bdebf81` — same `6.1.157-android14-11` family as AMG, non-GKI;
  re-checked `会话状态快照.md`, `_routeB_min.sh`, `lsp_setup.sh`, `docs/ksud补丁说明.md`):
  - `selinux_state` / `sel_netport_hash[255]` adjacency **on ROL-W60**: `bucket[255].list` at
    `selinux_state − 0x10`; the `-7` zero write zeroes `enforcing` and 7 high bytes of
    `bucket255.prev` → bind to `p & 0xff == 0xff` panics in `__list_add_valid`. Much of ROL-W60's
    "policy/manager/app-induced random panic" trail traced back to this `-7` corruption
    (including its 35-minute `keep_frozen` run ending in `__list_add_valid`), plus policy reloads
    (`magiskpolicy`) inserting into broken lists. Not AMG's layout (Phase 2 T8).
  - `hisecd`: early observations and the quoted `HonorRoot` comment said freeze with
    `kill -STOP` for the load window and `kill -CONT` after, warning left-frozen wedges periodic
    scans (`system_server` ~85 s → watchdog). **Later measured results in their own log overturn
    the naive STOP→load→CONT recipe:** (a) their pre-freeze reboots fired at `magiskpolicy`
    policy apply **before KSU loaded**, so a freeze window would have to cover policy writes too;
    (b) `CONT` after `kernelsu` is loaded caused `hisecd` to rescan `/proc/modules` and **reboot
    the device** ("设计行为"); (c) leaving `hisecd` **frozen for the rest of the boot**
    (`keep_frozen`, network on) survived **35 min 36 s** with the user reporting **no UI lag**,
    ending in the `-7` list corruption rather than `hisecd`. So auto-`CONT` into a loaded KSU is
    the worst option — we do not ship `hisecd` freeze/resume (see P5).
  - Worker shell after `insmod` failed to `exec` (`inaccessible or not found`, exit 127 for `sync`
    and `ksud`; root cause never fully isolated — an earlier `errno=1` case was separate SELinux
    denial). Their workaround pre-installed `/data/adb/ksud`, `ksu/bin/{ksud,su}` symlinks and
    `su_compat 1` before `insmod`. **Not observed on AMG:** our root script kept executing after
    `ksud late-load` in rc4.
  - Their 12-byte `ksud` binary patch NOP-ing syscall 142 to avoid `SIGSYS` was **rejected by their
    own final recipe** ("ksud 必须是原版", not `ksud_patched`). Kernel-side seccomp allow-cache is
    the clean mechanism — verified working on AMG in Phase 2 T5.
  - Module/LSPosed (`lsp_setup.sh`): `ksud module install` lands in `modules_update/` until stage
    merge; delete `modules/<id>/update` or KSU skips load; `ksud post-fs-data` starts daemons that
    inherit stdout → adb hangs unless detached (`</dev/null >/file 2>&1` in background + marker
    polling); `lspd` must be running before zygote re-injection (`./lspd` works, `service.sh`
    segfaults); module soft reboot is risky and left to the caller. **We do not automate module
    soft reboots or `lspd` startup.**
  - Android 16 app-domain seccomp blocks syscall 142 (`reboot`) → `SIGSYS(31)` when the manager
    handshakes; HONOR crash forensics live in `/data/log/log.db` and
    `/data/misc/reliability/faultdetect/event.db` (and native tombstones), not pstore.
- **`cookedkids/honor-temp-root`** (research log §§7–11 re-checked on disk):
  - §§8, 10: **persistent `/data/adb` leftovers** (`/data/adb/zygisksu/`, hidden dotfile
    `service.d/.zn_cleanup.sh` missed by `service.d/*` glob, `ksu/.feature_config`,
    `ksu/module_configs/`, `ksu/.umount`, stale `.allowlist`) caused **30–60 s post-`KSU_LOADED`
    reboots on every attempt**. Reinstalling the manager APK did not help. Removing those files
    (`find -mindepth 1 -delete` to include dotfiles, after logging them) stopped the reboots and
    stayed `Enforcing`. Module leftovers are on `/data` and **survive reboots**, but do not loop a
    stock boot — they sabotage **each subsequent temp-root late-load** that activates them.
  - Zygisk `stop; start` soft reboot injected `zn-nsdaemon-zygote`, but restarting the framework
    while the exploit's parked processes remained caused a full reboot → **never automate module
    soft reboots while parked victims exist**.
  - §11: `-7` zero write broke `bucket255`; an off-0 **8-byte zero** write also zeroes
    `initialized` and `policycap[]`, and reloading policy while `initialized=0` builds a fresh
    sidtab (`unrecognized SID` → KSU's `setenforce(true)` kills userspace). Fix: keep
    `initialized` odd/true and **reload stock policy while permissive and `initialized=1`**
    (`sidtab_convert` + `security_load_policycaps`) before `ksud late-load`. **Our chain already
    does this**: W1 is a pointer store at `selinux_state` that rejects even-`initialized` pages
    (`util.cpp`), and `ops.cpp` (`prepare_policy`) / `timer.c` reload `/sys/fs/selinux/policy`
    (with netlink config bits ORed `0xC0`) before `handoff_run`.

### 1.1 Our code: the rc4 handoff verdict was premature (fixed in Phase 1)

State before Phase 1 (kept as record of root cause):

1. `ksud late-load` daemonizes before loading (`late_load.rs:39` calls `utils::daemonize(false)`)
   and the detached child loads the module via `ksuinit::load_module`. Exit status 0 therefore
   means "spawned", not "loaded". Later in `late_load` (`late_load.rs:39–144`) the daemon also
   resets std fds, installs `ksud`, runs `restorecon`, merges module updates, applies sepolicy
   rules and `.feature_config` features, runs module/metamodule stage scripts (`late-load`,
   `post-mount`, `service`, `boot-completed`), and restarts the manager package.
2. `handoff.sh::ksu_ready()` grepped `^kernelsu` in `/proc/modules`; a `MODULE_STATE_COMING`
   module is listed as `Loading`. `HandoffProbeResult::ready()` matched any module state and
   `restore_enforce` wrote `enforce=1` itself. In rc4 run `20261222-151809`, the root script
   declared `handoff=ok` (A+16461 ms) and exited (A+16541 ms) with `enforce=1` (A+16560 ms) while
   `ksu_dup_sepolicy` was still in its second round-trip, and the native's `/dev/kmsg` drain
   stopped — truncating observation, not proving a device freeze.

Consequence fixed by Phase 1: readiness now means `Live` only, no retry while `Loading`, and a
bounded post-`Live` settle window keeps the log drain active before exit.

### 1.2 What QEMU can and cannot reproduce

QEMU reproduces **kernel-deterministic** behavior when booted with the exact Image, its BTF,
right CPU model, real `precompiled_sepolicy`, and loadable vendor modules. It cannot reproduce
behavior whose defining logic lives in HONOR userspace/TEE or in a full MagicOS + HAL + Android
runtime:

| Item | QEMU verdict | Reason / Phase 2 outcome |
|---|---|---|
| `sig_enforce` / `MODULE_SIG_FORCE` | reproduced | 2026-12-17 gate; signed suite loads and `mod-sign` audit fires. |
| KSU LKM ABI / sparse exports | reproduced on AMG (v3.4.2 LKM OK) | AMG `struct module` 1088 B matches stock v3.4.2 LKM; `SHN_ABS` kallsyms patch loads it. Does not generalize to 5.15 Magic5. |
| KSU late-load init + hooks + policy rewrite | reproduced | 2026-12-22 + Phase 2 boots, with signed suite and real policy. |
| `selinux_state` / bucket-255 adjacency | reproduced (layout per Image) | T8: AMG `bucket255.prev` is at `selinux_state + 0x34b0`, not `-0x08`; `-7` write safe for binds; corrupting `bucket255.prev` directly panics in `__list_add_valid`. |
| `hung_task` panic | mechanism reproduced | T6: AMG defaults `hung_task_panic=1`, timeout 120 s; timeout 15 s panics, `hung_task_panic=0` survives; `pause()` child not counted. QEMU-specific D-state vendor `chr_*` kthreads also trigger at short timeouts. |
| `rmmod kernelsu` panic | reproduced | T7: `delete_module` panics in `mod_sysfs_teardown`/`kernfs_remove_by_name_ns` and `fsnotify_mark_destroy_workfn` before returning. |
| Policy-rebuild label loss | reproduced / refuted per kernel | T3: on AMG 6.1.157 SIDs, netif/port SIDs and AVC masks unchanged after `apply_kernelsu_rules()`. Refuted on AMG kernel side; Magic5 5.15 HKIP not testable here. |
| KSU observer / throne / `selinux_hide` status | **closed in Phase 2 (T1/T2)** | Both gaps (`/data/system` staging, `status_page` open/mmap) closed and passed. |
| Manager/seccomp 142 handshake | kernel half reproduced (T5) | `ksu_seccomp_allow_cache` layout works on AMG; manager and allowlisted shell get syscall 142 past `TRAP`/`ERRNO` filters and receive driver fd; non-manager gets `SIGSYS`. |
| `hisecd` reset/freeze, HISEC userspace daemon | no | Daemon + properties + uevents + TEE. In P5 we instrument `hisecd` passively; candidate neutralization targets kernel→daemon module report/scan paths (only kernel half QEMU-testable). |
| Anti-root kernel module neutralization (Steps A/B) | kernel half testable | `kernel_stp` (`g_kernel_stp_kobj` gate, scanner list) and `rscan`/`eima` load in QEMU; `rootscan` (Step C target) does not load without TEE/`tzdriver`/`smem` — Step C is static-verified until device run. |
| TEE `rootagent-ca` / `rootscan` | no | Signed TEE firmware, `tzdriver`/`smem`; responses are an unavailable oracle. |
| "Every app crashes" / Android framework | no | Needs zygote/ART/binder/system_server/netd + HONOR HALs + real `/data` labels/modules. |
| Module/LSP userspace staging scripts | partly (scripts logic only) | Shell decision logic can be unit-tested on host with stub `ksud`/`logcat`; real Android module injection cannot run in `-machine virt`. |
| Race probabilities / timing | no | TCG timing is not device timing. |

QEMU-only artifacts to control for: static bionic SIGSEGV under the real policy (use freestanding
raw-syscall probes or embedded code in PID 1 without exec); D-state vendor `chr_netlink_thr` /
`chr_web_thread` in QEMU tripping `khungtaskd` (disarm `hung_task_panic` or keep boots short);
PID 1's `u:r:kernel:s0` domain losing permissions under AMG Enforcing (post-load privileged
checks run in the `finit_module` caller, which KSU's `escape_to_root_for_init()` puts in
`u:r:ksu:s0` — no host-forced permissive windows used).

### 1.3 Ten HONOR quirks in scope (updated after Phase 2 and reference review)

1. `CONFIG_MODULE_SIG_FORCE=y` / `sig_enforce` resets each boot. (Confirmed.)
2. HISEC/`hisecd` anti-root reaction to `mod-sign` / root state — ROL-W60 reset behavior;
   AMG `hisecd` strings/config showed scan/upload/property actions and no explicit kill string,
   and Phase 2 showed the kernel suite alone does not panic on our unsigned KSU load. Whether
   `hisecd` causes #40's app crashes is open (always-on passive forensics in Phase 4).
3. HISEC static-check chain (`kernel_stp` → `rscan`/`eima` → `rootscan` → TEE `rootagent-ca` and
   `hisecd` uevent/static-check policy). Kernel modules have **no kill/reboot imports**; their
   outputs are uevents (`kernel_stp_upload`) and TEE calls. On device `rootscan` is `[permanent]`
   and pins `rscan`/`eima`, which pin `kernel_stp` — `rmmod` is structurally blocked.
4. HKIP SELinux policy rebuild network label loss under Enforcing (Magic5 5.15 confirmed; BakaSU
   engine still affected in V2.1.1). **Not reproduced on AMG 6.1.157 in T3**; handled by
   conditional automatic read-back/action loop in P4, plus on-device policy probe in logs.
5. `selinux_state` / `sel_netport_hash` adjacency — **build-layout-specific**: `-7` breaks ROL-W60
   bucket 255; on AMG `bucket[255].list.prev` is at `selinux_state + 0x34b0` (T8 + BTF). Our W1
   pointer write at `selinux_state` (`initialized` odd) + pre-`late-load` policy reload with
   `policycap` repair is clean. Do not generalize ROL-W60's `bktfix2.ko` to AMG.
6. HONOR non-GKI ABI/config deviations + sparse exports (~208–232 `SHN_ABS` kallsyms patches).
   Not hit by stock v3.4.2 LKM on AMG (T1/T3); still relevant on other HONOR kernels.
7. `hung_task_panic=1` (default 1 on AMG Image confirmed in T6, timeout default 120 s there, 30 s
   reported on Magic5) + vendor hang modules. P2 disarm gated GO by T6.
8. Post-load SELinux label / exec domain differences: permissive-window files unlabeled
   (`restorecon` on our own files); AMG policy denies `u:r:kernel:s0` fresh opens of
   `/proc/modules`, selinuxfs, `setresuid`, `module_load`, etc. once `enforcing=1` (pre-opened
   fds and `shell`/`ksu` domains still work). Temp-root helper loss after KSU load.
9. Late-load userspace timing and persistent `/data/adb` state activation: **refined** —
   KernelSU-Next v3.4.2's `ksud late-load` itself runs `install`, `restorecon`, module-update
   merge, `sepolicy.rule`, `.feature_config` feature init and module service/boot stages. So
   leftovers in `/data/adb` (Zygisk state, hidden `service.d` dotfiles, feature configs) are
   **activated again on every temp-root late-load**, not skipped cleanly. `sucompat` also needs
   `/data/adb/ksud` (`KSUD_PATH`) to exist and be traversable for `su` to exec. Never soft-reboot
   zygote automatically with parked exploit victims.
10. Never `rmmod` / `ksud unload` KernelSU — confirmed on AMG in T7 (exit teardown panics on
    `kobject_del`'d sysfs and fsnotify work).

Adjacent (not HONOR-only): Android 16 app-domain seccomp blocking syscall 142 (kernel half works
on AMG per T5); MTK `mrdump` `SHT_NOTE` note; HONOR `log.db`/`event.db`/tombstone forensics;
AMG's `/patch_hn` hotpatch overlay (`zygote_next`) absent from base OTA.

## 2. Plan

### Phase 1 — Fix handoff readiness and observation — **LANDED (`ac6a7e5d`)**

Implemented and verified 2026-12-28:

- `ksu_state()` parses field 5 of `/proc/modules` (`none`/`loading`/`live`/`other`), with
  `KSU_PROC_MODULES` override for host tests; `ksu_wait` requires `live` and logs transitions.
- No `lmkd` retry and no second `late-load` while `Loading` (an already-`Loading` module is
  waited on instead of late-loaded again).
- On `Live`: bounded settle (`KSU_POST_LIVE_SETTLE_SEC`, default 3 s), `handoff_post_handoff`
  hook (refreshes debug dump), summary and `restore_enforce` last. KSU's own `setenforce(true)`
  inside `kernelsu_init` still runs before `Live`.
- `handoff_probe` `module_visible` requires `Live` (`module_loading` tracked separately).
- Gates passed: NDK build, `lint-tidy`, `native-host-tests`, `handoff_test.sh` (delayed
  Loading→Live, already Loading, stuck Loading, restore at Live), `cmp_disasm` (route counts
  unchanged), diting clean-boot normal handoff and `--shell` arms. QEMU **T9** also ran the
  literal `handoff.sh` in guest: `none → loading → live` → `handoff=ok` → settle → `enforce=1`.

One small P1 hardening left for the Phase 4 batch (from QEMU finding, §P1 below): distinguish
`EACCES`/open failure on `/proc/modules` from confirmed `none` so a post-Enforcing read denial
can never fall into the `none` retry path.

### Phase 2 — Extend the AMG QEMU gate — **COMPLETED (2026-12-28, T1–T9 all run)**

Ran on the exact AMG Image (sha256 `84de5b00…`), ROM `precompiled_sepolicy` (policyvers 30),
five loadable signed anti-root modules (`libc_sec_dlkm`, `kernel_stp`, `rainbow`, `rscan`,
`eima` all `rc=0`; `kernel_stp` mod-sign audit fires and uploads in guest), KernelSU-Next
v3.4.2 (`33355`, `SHN_ABS` kallsyms-patched). Post-load privileged checks ran inside the
`finit_module` caller under real `enforcing=1` (its context becomes `u:r:ksu:s0` via KSU's
`escape_to_root_for_init()`). Curated archive in the private repo:
session `honor-amg-postload-observability` (README verdicts, per-test excerpts, verbatim oops
traces, `summary.txt` index, scripts, BTF/address notes).

| Test | Verdict | Key measured results |
|---|---|---|
| **T1 observer + throne** | **Pass — Magic5 `inode`/fsnotify crash class not reproduced** | `watching /data/system`, `observer init done`; real official manager APK passed signature check (`is_manager: 1`), `Crowning manager: com.rifsxd.ksunext(uid=10234)`, `GET_MANAGER_APPID` = `10234`; atomic rename on `packages.list` logged `packages.list detected: 128`; 0 faults. |
| **T2 `selinux_hide` status** | **Pass once status opened/mmap'd pre-load; feature toggle works** | `initialize_fake_status initialized: sequence=0, policyload=0, enforcing=1`. `SET_FEATURE` `selinux_hide=1` (`rc=0`, pointer patches succeed); uid 10050 reads fake status `enf=1 seq=0`, uid 0 reads real page. **Observation:** real `status_page` keeps `enf=0` because KSU's `setenforce()` only sets `selinux_state.enforcing`, not `status_page`. |
| **T3 policy round-trip** | **Refuted for AMG — no label/SID loss** | Kernel probe module (`security_context_str_to_sid`/`sid_to_context`/`compute_av_user`/`netif_sid`/`port_sid`): all 13 valid pre-existing context SIDs identical, `canon_eq=1`; netif SIDs = 10 (`netif` type, not `unlabeled`=3); TCP port SIDs = 9; AVC masks identical incl. non-zero `0x7144453`, `0x44412`. KSU adds `ksu`/`ksu_file` types (`class memfd_file does not exist` ×5 warning is non-fatal). Serialized policy grows 1,963,643 → 2,680,722 B. |
| **T4 early `enforce=1` race** | **Refuted ("early enforce breaks init") on AMG** | Delays 0 (fired at ~11 ms pre-entry), 100, 250, 400 ms (`Loading`) all wrote `enforce=1` (`wrc=0`, readback 1) and KSU still completed policy dup, hooks, observer and `Live` (~544–600 ms) with 0 faults. Early `enforce=1` is not an init-corruption cause; Phase 1's value is honest readiness + retained logs. |
| **T5 manager/seccomp 142** | **Kernel half works on AMG — seccomp `cache` layout matches** | Manager uid 10234 with `TRAP` or `ERRNO` BPF filter on 142: after `setresuid` KSU logs `install fd for manager: 10234`, syscall 142 is **not** trapped (`ksig=0`), `fd_valid=1` (driver fd installed). `ERRNO` bypass proves allow-cache skipped BPF. Non-manager 10123 killed by `SIGSYS` (`ksig=31`). No-KSU control traps (`ksig=31` / `reboot_ret=-1 fd_valid=0`). Allowlisted shell uid 2000 also allowed. |
| **T6 hung-task** | **Confirmed mechanism, disarm and AMG defaults** | Defaults `hung_task_timeout_secs=120`, `hung_task_panic=1`, `panic_on_oops=1`. Timeout 15 s + panic=1 → `Kernel panic - not syncing: hung_task: blocked tasks`. Panic=0 → repeated hung-task reports, guest survives (`G-DONE`), `hungtest` clean unload; `pause()` child never listed. QEMU vendor `chr_*` threads also report hung at short timeout. |
| **T7 `rmmod kernelsu`** | **Confirmed panic — never unload** | `delete_module("kernelsu")` panics before syscall returns: WARN/Oops `kernfs_remove_by_name_ns` via `delete_module → free_module → mod_sysfs_teardown → module_remove_modinfo_attrs`, concurrent `fsnotify_mark_destroy_workfn` Oops → `Kernel panic`. Cause: init's `kobject_del` + exit teardown. |
| **T8 `−7` vs pointer write** | **AMG `-7` does not touch bucket 255; bucket corruption mechanism itself confirmed** | `sel_netport_hash` is **above** `selinux_state` (`+0x1cb8`); `struct sel_netport_bkt` 24 B (`list` @+8); `bucket[255].list.prev` at `selinux_state + 0x34b0`. `selinux_state − 0x08` is `avc_latest_notif_update.notif_lock`. After `-7` write: gdb readback confirms `bucket255.prev` unchanged, binds to 511/255/1279 all `rc=0`. Off-0 8-byte zero also safe for binds. Control corrupting `bucket255.prev` high 7 bytes (`prev` = `0xa8`): first bind to 511 panics `list_add corruption. next->prev should be prev ..., but was 00000000000000a8` at `__list_add_valid` via `sel_netport_sid`. |
| **T9 real Phase-1 `handoff.sh`** | **Pass** | Daemonizing `fake-ksud` exits 0 before load; `handoff.sh` in `u:r:shell:s0` logs `none → loading → live`, `[+] KernelSU module loaded`, 2 s settle + `handoff_post_handoff` hook, `HANDOFF-SUMMARY handoff=ok target=ksu`, `restore_enforce before=1 wrote=1 readback=1`, clean poweroff, 0 faults. |

Additional QEMU instrument findings carried into Phase 4 design:

- On AMG policy under `enforcing=1`, `u:r:kernel:s0` cannot freshly `open("/proc/modules")` or
  selinuxfs transactions, `insmod`, or `setresuid` (`EACCES`); pre-opened `/proc/modules` fds
  opened before enforcing continue to read `Live` fine, and `shell`/`ksu` domains read fine.
- `/proc/modules` keeps listing `kernelsu` as `Live` after late-load (KSU removes `/sys/module`
  via `kobject_del`, not the `/proc/modules` list entry).
- HONOR's real `status_page` field stays `enf=0` after KSU enables enforcing (T2).

### Phase 3 — HONOR device validation — **no reporter experiments**

No HONOR unit is at hand; validation goes through reporter(s) on issue #40. Operator decision
(2026-12-29): **do not ask the reporter to run multi-arm or manual diagnostic experiments.**
Earlier D0/D1/D2 manual command lists and manual A/B flags (`--keep-permissive`,
`--hisecd-pause` scripts) are **dropped** as reporter tasks. The old `--shell` vehicle stays
useful for users who voluntarily use the interactive CLI, but Phase 3 does not depend on it.

What Phase 3 actually asks of the reporter:

1. Run the candidate build **once** with default options (or flip a labeled UI option if we ask
   them to compare — at most toggling one visible setting and running again; never shell
   sequences or timed freezes).
2. Export and send back the app's **standard report bundle** — the app already zips top-level
   files in the debug dump directory, and Phase 4 writes all new diagnostics there.

What the single normal run automatically captures (into the exported report zip):

- Phase 1 `Live` readiness log and extended `kernel-dmesg.log` (kernel messages through KSU
  init completion and settle).
- **`logcat` pre/post load** (SELinux `avc: denied` — which are in logcat on HONOR, not dmesg —
  plus `FATAL EXCEPTION`/`AndroidRuntime` stack traces and native crash entries), with a pre-load
  baseline so our own pre-existing boot denials are excluded.
- **`system_server` and `zygote` PID before/after** — separates "apps individually crashing"
  from "framework/zygote restarting (which kills all apps at once)".
- **Latest native tombstones** (backtraces) and bounded text rows from **HONOR `log.db`**
  (`event_info`) and **`event.db`** (faultdetect) where readable.
- **`/data/adb` inventory** (including dotfiles, module `disable`/`update` flags, `.feature_config`
  hex, `.umount`, `module_configs/`, `/data/adb` mode, `ksud -V`) taken **before** load, and
  active KSU feature values after `Live` (so any feature flag read from `.feature_config` is
  recorded).
- **`hisecd` passive timeline** (PID stability/restarts, `/proc/<pid>/status` state and pending
  signals, HISEC-related `getprop` values and `logcat` lines around load timestamps — never
  touching `/proc/kernel_stp`).
- **P4 policy health log** (policy/context SIDs and AVC probes before/after load, `unlabeled`
  network AVC counts, and details of any narrow rule P4 applied plus before/after counts).

Exit: from one ordinary report bundle we can name or sharply narrow the failing layer
(module/Zygisk activation vs `system_server` restart vs SELinux AVC denials vs native crashes
in a library vs HISEC daemon reaction) and decide the next default change.

### Phase 4 — Product changes (run now, before Phase 3)

Shared rules for all Phase 4 code:
- **No reporter experiments, no hidden state machines.** P3 changes happen only when its
  explicit option is enabled; P4 runs a deterministic check → narrow action (only on positive
  signal) → re-check; everything else is passive logging.
- **Never unload `kernelsu` or `hisecd`-adjacent vendor modules; never soft-reboot zygote;
  never auto-leave SELinux Permissive on HONOR** (HONOR `rscan` checks `se-enforcing` against
  `selinux_state`; leaving enforcing=0 invites anti-root reaction).
- **All new instrumentation runs outside the exploit route's critical window** (strictly in
  pre-load/permissive prep or post-`Live` handoff stages — no new syscalls from release to walk
  return). `ops.cpp`/`timer.c` changes pass `cmp_disasm` instruction-count checks.
- **Testability:** external commands/paths used by new script branches (`logcat`, `ksud`,
  `restorecon`, `sqlite3`, `/data/adb` root path, selinuxfs path) get environment overrides in
  test mode like `KSU_PROC_MODULES`, so `handoff_test.sh` exercises every branch with stubs on
  host.
- **New handoff options travel through `run.json` → sidecar, covering UI, CLI and both
  backends (operator confirmation 2026-12-29):**
  - Chain: UI setting or CLI flag → `run.json` key (extend run-doc schema allowlist and
    `RunDocument` parser `src/core/session/run_document.cpp`) → `runtime_config` → handoff
    sidecar `$0.conf`. `handoff.sh` reads **only `$0.conf`** (never process env — DirtyFrag
    init shell and timer fake-cred child do not inherit env), with `${VAR:-0}` default off.
  - Write the sidecar in **both** writers: `ops.cpp` `write_handoff_sidecar()` and
    `timer.c:3753` (`libtimer.so` writer — same edit as P6(a), which removes its hardcoded
    `SAFE_MODE=0` pattern).
  - **CLI (`app/src/main/assets/cli/execute.sh`):** add an explicit flag (e.g.
    `--clean-late-load` for P3; P5 is automatic on HONOR with no CLI flag per operator
    decision 2026-12-29) that passes the value into `--cut-run` / `--resolve-handoff` so it lands in
    `run.json`, and print it in `--help` / usage.
  - **`--shell` / `--endgame shell`:** handoff does not run in shell endgame (drops to uid-0
    shell with SELinux permissive until reboot), so handoff options (P3) do not apply
    there; document this in `execute.sh` usage and log/ignore cleanly rather than failing.
    Forensics and P2/P4 attach to the handoff path (so never in `--shell`); once
    `handoff-vendor-packs-plan.md` lands they are further scoped by the two-gate model
    (P2/P4 and HONOR forensics on HONOR Gate 1; generic read-only forensics per D8).

#### Always-on forensic dump (`dump_debug` extension in `ops.cpp` / post-handoff refresh)

Files are written top-level in `$DEBUG_DIR` with `.txt` (or `.log`) suffix and `chmod 644` so
the app's existing report zip picks them up unchanged (`ops.cpp` notes the export zips
top-level files). Bounded in size/time (`timeout` on `logcat`/`sqlite3` calls, capped line/row
counts). Also captured once before `late-load` for the `*-pre` baselines (while permissive, in
the permissive prep section of the root script or hook):

| File | Contents |
|---|---|
| `logcat-pre.txt` / `logcat-post.txt` | Bounded `logcat -b all -d -t ...` snapshots (pre before `late-load`, post in `handoff_post_handoff` after settle), plus extracted `avc: denied`, `FATAL EXCEPTION` and native crash lines. |
| `sysinfo-post.txt` | `pidof system_server` / `zygote64` pre vs post, `getprop sys.boot_completed`, `getenforce`, `/proc/modules` `kernelsu` line and `Live` state. |
| `tombstones.txt` | Latest 2–3 readable `/data/tombstones/*` files concatenated with headers (`chmod 644`). |
| `honor-events.txt` | Recent bounded rows (e.g. last 30) from `/data/log/log.db` `event_info` and `/data/misc/reliability/faultdetect/event.db` via `/system/bin/sqlite3` when executable, else filtered printable tail; never block if DB locked (`timeout` + `-readonly` uri). |
| `adb-state-pre.txt` / `adb-state-post.txt` | `/data/adb` listing including dotfiles (bounded depth), `module.prop` fields, `disable`/`update`/`remove` flags, `service.d`/`post-fs-data.d` names, `od` hex of `.feature_config` (small), `.umount`, `module_configs/`, `ls -ld /data/adb`, `.allowlist`. |
| `features-post.txt` | Active KSU feature values after `Live` via driver ioctl `GET_FEATURE` on a small C helper or best-effort `ksud feature get` loop (ids 0–6) with timeouts; failures logged, non-fatal. |
| `policy-health.txt` | P4 log (see below): pre/post selinuxfs `context`/`access` probe results, `unlabeled` network AVC counts, action taken and re-check result. |
| `hisecd.txt` | Passive `hisecd` records pre/during/post load: PID(s), `/proc/<pid>/status` `State`/`SigPnd`/`SigCgt`/`Uid`, HISEC/`stp`/`verifiedboot` `getprop` values, `logcat` lines matching `hisecd\|HISEC\|mod-sign\|rootagent\|imonitor` in a small tail. Never write/read `/proc/kernel_stp`. |

#### P1 follow-up (tiny hardening alongside landed Phase 1)

- `ksu_state()` in `handoff.sh` distinguishes open/read failure of `/proc/modules` from
  confirmed absence (`err` vs `none`; keep `live`/`loading`/`other`), and `ksu_wait` treats
  `err` as non-`none` for retry decisions (never `lmkd` bind-mount retry and never a second
  `late-load` on `err`). Covered by `handoff_test.sh` cases (unreadable fixture vs absent
  fixture). No behavior change when `kernelsu` is readable.

#### P2 — HONOR hung-task disarm (**GO — gated by T6**)

- In the root script's permissive preparation (before module load), write `0` to
  `/proc/sys/kernel/hung_task_panic` (and set `hung_task_timeout_secs` to at least `120` when the
  current value is lower or unreadable), logging before/after values; best-effort, non-fatal.
- Keep existing `panic_on_oops`/`panic_on_warn` policy as it is unless separate evidence calls
  for changing them (T6 showed `panic_on_oops=1` on AMG default; Phase 1 keeps logging, T7/T8
  rely on panic visibility rather than suppressing oopses). Scope of P2: `hung_task_panic`
  disarm + timeout floor 120 s (matches plan's P2 item).
- Gates: host test for writes via test sysctl path override, `cmp_disasm` unchanged route
  counts, diting regression.

#### P3 — Clean late-load bootstrap **as an explicit option, no auto-healing** (operator 2026-12-29)

**UI / settings option** (name indicative; exact user-facing text follows the "instructive, not
explanatory" rule — says what to do/expect, no internal mechanism lecture), off by default for
normal runs so a reporter's default run is an unmodified baseline + full logging. Candidate
Final shipped label/summary (2026-12-29): label "Disable existing modules" / "停用现有模块"; summary "Run once, then turn off. Marks existing modules disabled; re-enable them in your root manager." / "运行一次后关闭。会将现有模块标记为停用，完成后请在 Root 管理器中重新启用。"

When **off**: current handoff + all passive Phase 4 logging above.

When **on**: one fixed, deterministic sequence (logged step by step; nothing conditional on
crash loops and no state carried between runs except standard options):

1. Pre-load:
   - Record `adb-state-pre.txt` (always recorded anyway; option log references it).
   - `restorecon` (via `/system/bin/restorecon` when present) on **files and directories we
     staged ourselves** only (e.g. our `ksud` exec copy path and root-script temp files); log rc.
   - **Non-destructive module disable for this load:** create `/data/adb/modules/<id>/disable`
     for each module directory that does not already have `disable` or `remove` flags. Log exact
     list of module IDs disabled (flags delete nothing; user can remove them or use manager to
     re-enable). Record which IDs we newly marked in the run log.
   - **Global `service.d`/`post-fs-data.d` scripts are only logged, not moved or deleted:**
     `ksud late-load` runs global boot/service scripts too, so their names (including hidden
     dotfiles — enumerated with `find`, never `*` globs) and small script contents are already
     captured in `adb-state-pre.txt` for diagnosis. If a global script is later proven to be the
     culprit, that becomes a targeted follow-up — we do not add file-moving/restoration
     bookkeeping to this option.
   - Do **not** `chmod 771` pre-load and do **not** touch `/data/adb` when it does not exist.
2. Post-`Live` (inside `handoff_post_handoff` or explicit option hook, still before/after
   `restore_enforce` with Enforcing kept):
   - If `/data/adb/ksud` is not executable: run staged `ksud install` once with `timeout`, log `rc`
     (v3.4.2 `late-load` already runs `utils::install(None)`, so this is an idempotent fix-up for
     an install failure, part of the fixed option sequence — not a conditional loop).
   - Run `ksud debug mark refresh` once (`timeout 10`, non-fatal; helps already-running shell
     processes; zygote apps are marked via `setresuid` automatically).
   - `chmod 771 /data/adb` and `chmod 755 /data/adb/ksud` (only under this option, so non-root
     apps/manager can traverse to `ksud`), logging `stat`/mode before and after.
   - Verify `/data/adb/ksud -V` with timeout and log output.
- Never run: module soft reboot, `lspd` manual start, `ksud` binary patching, module deletion,
  or `hisecd` freeze. Never touch modules when option is off.

Also propagate the option through sidecar config on routes that carry it (see P6a: timer's
sidecar writer must write the actual flag instead of hardcoding `0`).

#### P4 — Automatic policy health read-back → narrow action → read-back (no user option; stays Enforcing)

Operator decision 2026-12-29: no extra user option — the read-back/action loop is clean and an
option would be a burden. AMG T3 shows AMG 6.1.157 kernel round-trip keeps SIDs and AVCs intact,
so the loop is a **no-op on healthy runs** and only acts when the device itself shows the
`unlabeled` network label-loss signature:

1. **Baseline (before `late-load`, permissive window after our policy reload):** run a small
   selinuxfs transaction probe (or tiny native helper using `/sys/fs/selinux/context` and
   `/sys/fs/selinux/access` — direct kernel transactions, no bionic heaviness) for the T3
   context list (`kernel`, `shell`, `netd`, `untrusted_app`, `unlabeled`, `netif`, etc.) and a few
   `packet`/`netif`/socket class AVC queries. Save SIDs/canonical strings/allowed masks to
   `policy-health.txt`.
2. **Post-`Live` read-back (in `handoff_post_handoff` after `restore_enforce`/Enforcing confirmed):**
   - Repeat the same selinuxfs `context`/`access` queries (run from our root context where
     allowed; record any `-EACCES` explicitly as unreadable rather than policy corruption).
     Compare pre vs post and log `context_diff_count` / `avc_diff_count`.
   - Count **new** post-load logcat AVC denials matching `avc:.*denied` (kernel uses two
     spaces `avc:  denied` — batch A measured single-space grep misses them) with
     `tcontext=u:object_r:unlabeled:s0` and a network `tclass` (`packet`, `netif`, `node`,
     `tcp_socket`, `udp_socket`, `rawip_socket`,
     `socket`). Let AVC lines settle over a bounded window already covered by the post-handoff
     settle (extend default `KSU_POST_LIVE_SETTLE_SEC` modestly only if logcat shows action needs
     settle time — keep total post-`Live` window bounded and synchronous, e.g. 5–8 s max; no
     detached background children).
3. **Action — only on positive evidence:** if `unlabeled` network AVC denials are present in
   post-load logcat (or post policy probe shows netif SIDs flipped to `unlabeled`):
   - Apply Magic5's narrow fallback rule via `ksud sepolicy apply`:
     `allow unlabeled unlabeled:* *;` in a temp rule file we create and clean up afterwards.
     If logcat shows domain→unlabeled network denials too, also apply the narrowly scoped
     network-class rules observed (still restricted to network classes, logged verbatim).
   - Run via `/data/adb/ksud` (fallback staged `ksud` if needed) with `timeout 15`; log `rc` and
     stderr.
   - **Re-check read-back:** after a short bounded wait (2–3 s) re-count `unlabeled` network
     AVCs in new logcat lines and re-run the context probe; log `unlabeled_avcs_before` and
     `unlabeled_avcs_after`, and `policy-health=` status (`ok-noop`, `applied-improved`,
     `applied-still-failing`). Remain **Enforcing** throughout — never respond by flipping
     `setenforce 0` automatically.
4. Remove the temporary rule file afterwards (SELinux policy rules are already applied in
   memory and persist until reboot; the rule file on disk is only transport).

Non-goals: no custom HONOR LKM rebuild (T3 gives no reason on AMG; Magic5's custom LKM was mostly
for 5.15 ABI quirks absent on AMG), no silent permissive fallback. A separate manual user
toggle for Permissive testing already belongs to advanced settings if ever requested — not
part of P4.

#### P5 — HONOR anti-root handling: passive `hisecd` forensics by default; portable kernel-module neutralization (Steps A/B QEMU gate PASSED 2026-12-29; shipping shape updated 2026-12-29: automatic on HONOR, NO user option, Steps A+B first)

**Dropped:** `hisecd` SIGSTOP freeze window and any auto-`CONT` (reference evidence: ROL-W60
`CONT` after load triggers rescan reset; left-frozen risks; AMG `hisecd` behavior differs and
is not QEMU-reproducible). Passive `hisecd` logging (`hisecd.txt` above) is on for every run at
zero risk.

**Candidate neutralization ("silence module reports/scans, do not freeze `hisecd` and do not
unload modules")** — Steps A/B QEMU gate on exact AMG Image + signed suite **PASSED** (see
QEMU gate section below). Operator decisions (2026-12-29, updated per operator review):
- **Ship P5 neutralization AUTOMATICALLY on HONOR — NO user option anywhere** (operator
  decision updated 2026-12-29, superseding the earlier named-option recommendation): no UI
  switch, no CLI flag, no `handoff.options` key, no `$0.conf` toggle. Gate 1 (`HONOR_VENDOR`
  vendor identity) decides whether HONOR pack hooks register; Gate 2 (P5's own target checks:
  exact-`uname -r` `.ko` staged, in-module `core_kallsyms` lookup + semantic checks, not already loaded) decides
  `apply` vs `skip reason=...`. Passive `hisecd.txt` forensics stay always-on on HONOR.
  Operator rationale: the user cannot know these kernel modules' behavior better than us;
  if anything goes wrong we fetch the exact firmware, investigate and improve — never ask
  the reporter to understand or toggle a kernel-module knob. Loaded in `pre_load`
  (synchronous, bounded `timeout`, always returns 0, before `ksud late-load` — updated
  from `post_ksu_live` after AMG QEMU showed `kernelsu_init` calls `setenforce(true)`
  during `late-load`, making post-Live already Enforcing), results
  written to `$LOG` and `hshield.txt` (`chmod 644`, auto-zipped into report).
- First reporter build uses **Steps A+B only** (QEMU-verified, and measured to silence every
  STP upload + scanner dispatch). Step C (`rootscan` timer/work/notifier — static/BTF only,
  TEE prevents any QEMU test) is **deferred** from the first reporter build; revisit only if
  device forensics point at `rootscan` internal scan work still running.
- Product load window constraint: the helper `.ko` load needs `sig_enforce=0` and SELinux
  `system:module_load` (AMG `u:r:kernel:s0` gets `EACCES`/`EPERM` on module load once Enforcing
  is restored — Phase 2 measurement). So neutralization's address resolution and helper LKM
  load run **inside the pre-`restore_enforce` permissive handoff window** alongside KSU's own
  module load (not after Enforcing is restored). Details:

- **Mechanism facts verified from AMG `.ko` ELF symbols + disassembly + Image BTF:**
  - `kernel_stp_upload` starts by loading `g_kernel_stp_kobj` (8-byte pointer at `.bss` symbol
    `g_kernel_stp_kobj`) and branching on `cbz` directly to `return -1` before any `kmalloc` or
    `kobject_uevent`. `saudit_log_end` (used by `hook_security_audit_log_module_sign`) also calls
    `kernel_stp_upload`. Setting `g_kernel_stp_kobj = NULL` therefore stops **all** STP uevents
    (both `mod-sign` audit events and scanner events) without freeing any kobject or touching
    workqueues.
  - `kernel_stp_scanner` and `kernel_stp_scanner_exit` treat `g_stp_scanner_node` as a list head
    (`list_head` at offset 0; loop stops when `next == head`) and lock `stp_scanner_list_lock`
    (`struct mutex`) around list operations. Resetting only `head->next = head; head->prev = head`
    under `mutex_lock`/`mutex_unlock` detaches all registered `rscan`/`eima` scanners without
    freeing nodes; `/proc/kernel_stp` triggers then iterate zero scanners. List stays valid for
    any future `list_add` registration.
  - `rootscan.ko` has no `cleanup_module` (`[permanent]` on device) and pins `rscan`/`eima`,
    which pin `kernel_stp` — `rmmod` fails `EBUSY` across the chain. So neutralization never
    calls `delete_module` on vendor modules and never calls `kobject_put`/`kfree` on their data.
  - Do **not** touch `rainbow.ko` (crash reason/`sreason` reporter — keep our forensic signal)
    or `libc_sec_dlkm.ko` (libc helpers, non-unloadable).
  - Do **not** call `rscan`'s `root_scan_pause()` — disassembly shows it calls `rscan_dynamic()`
    (it runs a scan, despite its name).
  - Never patch kernel `.text` (avoid RO/HKIP text patching). Avoid `tracepoint_probe_unregister`
    on `android_rvh_probe_register` hooks (uses internal `android_rvh_add_func` without a paired
    exported unregister helper — mismatch risk not worth taking when the `g_kernel_stp_kobj`
    NULL gate already silences the downstream uevent).
- **Helper module shape:** a small C LKM built like QEMU `t3probe` against the target kernel's
  IKCONFIG (`modules_prepare`, `module-layout-fix.py` against Image BTF `struct module`, exact
  `vermagic`), with **no `module_exit`** (helper itself becomes `[permanent]` and can never be
  accidentally unloaded) and registering **no** hooks, proc entries, sysfs files or timers of
  its own. Its `module_init` performs the steps once, logs `HSHIELD` results and returns 0
  (staying inert; on validation failure skips the step and logs `HSHIELD-SKIP`, still returning 0).
- **Steps and opaque-kernel-API discipline (zero struct-field layout dependencies except list head):**
  - Step A (`kobj_slot` param): save and `WRITE_ONCE` `NULL` to `g_kernel_stp_kobj` pointer slot.
  - Step B (`scan_list`, `scan_lock` params): `mutex_lock` → count list entries → `head->next =
    head; head->prev = head` → `mutex_unlock`. Nothing freed.
  - Step C (`timer_p`, `work1_p`, `work2_p`, `nb_p` params, all `0`/skipped when unresolved or when
    `rootscan` absent): `del_timer_sync` (kernel's `do/while` loop handles self-rearming timers —
    **no `timer->function` write needed**), `cancel_work_sync` on `teeagent_work` and
    `module_init_work`, `unregister_pm_notifier` on the PM `notifier_block`. All four objects
    passed as **opaque pointers** to standard exported kernel functions (`del_timer_sync`,
    `cancel_work_sync`, `unregister_pm_notifier` are all `EXPORT_SYMBOL` in kernel). No
    `timer_list`/`work_struct` field is read or written by our code. **Header/build notes
    verified in QEMU build:** `unregister_pm_notifier` is declared in `<linux/suspend.h>`
    (not `<linux/pm.h>`); `module-layout-fix.py` expects both `init` and `exit` relocations,
    so a no-`module_exit` helper needs a single-`init`-relocation layout step leaving `exit`
    NULL (verified to yield `hshield ... [permanent], Live` in `/proc/modules`). Never call
    `__traceiter_*` tracepoint iterators through C function pointers (KCFI faulted in QEMU
    test harness; plain module load is the real trigger).
  - Exported kernel functions used by the product helper (`mutex_trylock`, `mutex_unlock`,
    `msleep`) are normal exported C calls (`extern` symbols resolved by the kernel module
    loader at `insmod`, direct `bl` relocations — KCFI-safe). Never cast a `__traceiter_*`
    tracepoint iterator or untyped address to a C function pointer.
- **Portability / zero magic addresses (updated 2026-12-29 for product `sgpatch` shape):**
  - **Never** bake section offsets (`.bss+0x68` etc.), `.text` offsets, or section indices into
    shipped code — those were analysis measurements only (even two on-disk HONOR
    `kernel_stp.ko` files we audited put `g_kernel_stp_kobj` at `.bss+0x68` vs `.bss+0x78`).
  - Product resolution runs **inside `hshield.c` in kernel C**, in `kernel_stp`'s own
    `core_kallsyms` (`sg_module_symbol` helper copied from `sgpatch.c` — handles `LOCAL`
    `b`/`d` static symbols, KASLR already applied by kernel; no `/proc/kallsyms` read, no
    userspace ELF parser). `kernel_stp` built into `vmlinux` falls back to kprobe symbol
    lookup by exact name.
  - Object/code sanity before any write: data symbol address inside `kernel_stp`'s core
    memory range; Step A also verifies a `cbz` instruction appears in `kernel_stp_upload`'s
    first 16 instructions (the NULL guard really exists on this build) and current slot
    value is NULL or kernel-range. Step B uses bounded `mutex_trylock` + `msleep` (≤500 ms)
    so it can never block `module_init` in uninterruptible D-state holding `module_mutex`.
  - **Fail-closed per step, clean module lifetime:** unresolved symbol, range check fail,
    missing `cbz` guard or `lock-busy` → skip only that step and log `HSHIELD-SKIP reason=...`.
    Steps A and B are independent. If neither step newly applies, `module_init` returns
    `-ENOENT` and the kernel unloads `hshield` immediately; only an applied run stays
    resident `[permanent]`. Never write a guessed address under any path.
  - **Adaptation summary:** KASLR slide and `.bss`/`.data` section-offset shifts → automatic
    (`core_kallsyms` gives live addresses); kernel API layout drift → none used beyond
    `list_head` pair and opaque `struct mutex *` pointer passed to kernel's own mutex API;
    symbol rename / code restructure removing the NULL guard → skipped cleanly via symbol
    lookup / `cbz` check; different `kernel_stp` build on same `uname -r` additionally
    constrained by exact-`uname -r` `.ko` asset match and `cbz`/range checks, with `hisecd`/TEE
    behavior unobservable in QEMU and verified via Phase 3 `hshield.txt` bundles.
- **Helper `.ko` loading across kernels:** native kbuild build per supported target Image
  (same `build.sh` recipe and `CONFIG_DEBUG_INFO_BTF_MODULES` layout guard as `sgpatch`),
  exact target `vermagic` via `LOCALVERSION` (AMG kernel enforces `vermagic`,
  `CONFIG_MODULE_FORCE_LOAD` unset), and `.gnu.linkonce.this_module` size verified equal
  to retail `kernel_stp.ko`'s size at asset build time (`sgpatch` `verify()` rule). Asset
  named `hshield-<uname-r>.ko` and matched by `[ -f ]` in shell. Historical prototype notes (kept for record only — superseded by `sgpatch` shape above):
  prototype used `module-layout-fix.py` single-reloc post-link layout and `ulong` address
  params, both dropped in the product helper.

**Product helper shape — `sgpatch` style (operator decision 2026-12-29, simplifies earlier param-based plan):**
The QEMU gate below tested the param-passing prototype (`ulong` address params resolved
externally). The **product** `hshield.c` instead mirrors `tools/secureguard_patch/sgpatch.c`:
**zero `module_param`**, symbol lookup inside kernel in `kernel_stp`'s own `core_kallsyms`
(`sg_module_symbol` pattern, module-core range checks), semantic fail-closed checks inside
the module (`kernel_stp_upload` `cbz` NULL-guard instruction check for Step A; bounded
`mutex_trylock`+`msleep` ≤500 ms and ≤64-node walk for Step B). If neither step applies,
`module_init` returns `-ENOENT` so the kernel unloads the helper immediately (no resident
artifact when nothing was done); if ≥1 step newly applies it returns `0` with no `module_exit`
(`[permanent]`). `honor.sh` shell loader mirrors `sgpatch_load`: staged flat asset
`$HANDOFF_ASSETS_DIR/hshield-$(uname -r).ko` (exact `uname -r` filename because AMG kernel
enforces `vermagic`; first build bundles AMG `6.1.157-android14-11-g2646292297b1` only, built
natively via `tools/honor_shield/build.sh` with `this_module` size check against retail
`kernel_stp.ko`), 3–4 cheap shell checks, `insmod`, `HSHIELD` dmesg readback into `$LOG` and
`hshield.txt` (`chmod 644` into report zip), always `return 0`. Runs automatically from
`honor.sh` on `pre_load` (permissive window before `ksud late-load`) when Gate 1
(`HONOR_VENDOR`) is open. **The product `hshield.c` AMG QEMU gate PASSED 4/4 on
2026-12-29** (positive automatic `HONOR_VENDOR=auto` load → 0 post-shield uploads +
0 KSU-load uploads; Gate 1 closed, asset miss and `-ENOENT` auto-unload negatives;
0 faults, `enforce=1` restored — full record in `handoff-vendor-packs-plan.md` §13).
Real HONOR hardware behavior remains for Phase 3 reporter bundle.

**QEMU gate for neutralization — Steps A/B PASSED (2026-12-29, 8/8 checks, 0 faults, clean poweroff):**
Run on exact AMG Image (`6.1.157-android14-11-g2646292297b1`) + signed
`libc_sec_dlkm`/`kernel_stp`/`rainbow`/`rscan`/`eima` suite (`rc=0` all) + real
`precompiled_sepolicy`, `sig_enforce=0` and W1 `enforcing=0` via test gdb writes as in Phase 2.
Step C params were 0 (not run in QEMU). Results:
- Address cross-check `kallsyms` vs `.ko` `.symtab` + `/sys/module/kernel_stp/sections/{.bss,.data}`
  matched byte-for-byte for `g_kernel_stp_kobj`, `g_stp_scanner_node`, `stp_scanner_list_lock`
  (3/3 `match=1`). This directly validates the zero-magic-address resolution design on target.
- Baseline `hd1.ko` (plain dummy module with only a `printk`) load: `rc=0` and `event upload
  finished. result: 0` observed (`mod-sign` STP uevent upload active).
- `hshield.ko` load: `rc=0`, `HSHIELD-OK`, `g_kernel_stp_kobj` silenced from non-NULL to NULL,
  scanner list `drained count=1 self_linked=1` (one list entry under `stp_scanner_list_lock`;
  `count > 0` confirmed drain did work).
- `/proc/kernel_stp` post-drain write of `"ffffffff;"` (`kernel_stp_trigger(0xffffffff)` →
  `kernel_stp_scanner`) returned `write_rc=9` cleanly, produced **0** new `event upload finished`
  events and 0 faults; `/proc/kernel_stp` reads also succeed cleanly.
- Post-shield `hd2.ko` load: module init ran, **0** new `event upload finished` events.
- KSU LKM loaded **after** `hshield`: `finit_module rc=0`, `kernelsu ... Live` (seen from
  `u:r:ksu:s0` loader), `watching /data/system`, `observer init done`, `K-ENFORCE=1` (SELinux
  Enforcing restored). Helper showed `[permanent], Live` in `/proc/modules`. 0 Oops/BUG/panic,
  clean poweroff.
- Evidence: curated text log + scripts archived in private QEMU session archive
  `honor-amg-postload-observability` (`hshield-gate/` subdirectory). Helper `.ko` pack/load
  plumbing (per-target `struct module` single-reloc layout + vermagic, kernel function
  addresses via `ulong` module params — no per-boot symbol table patching) validated in shape
  on QEMU. **`rootscan` Step C remains static/BTF-verified only, device-gate-open.**

#### P6 — Loose ends (**GO**)

- **P6(a) `SAFE_MODE` / option sidecar plumbing in timer:** `src/timer/timer.c:3753` hardcodes
  `SAFE_MODE=0` into the handoff conf file (unlike `ops.cpp:311`, which writes the configured
  value). Wire the real safe-mode/option value into `timer.c`'s sidecar writer (parameter/global
  plumbed from timer settings; keep existing function signatures clean). Cover with timer
  profile/config host test and `cmp_disasm` (`timer.c` touched — check instruction counts of
  attack-path functions unchanged).
- **P6(b) `/data/adb` lazy creation / cleanup in `handoff_magisk`:** `handoff.sh:393` currently
  runs `mkdir -p ... /data/adb/magisk /data/adb/modules /data/adb/post-fs-data.d /data/adb/service.d`
  on any Magisk target attempt. Only create when actually staging Magisk and/or remove only
  directories we created that remain **empty** (`rmdir`, never recursive delete on failure) so
  a failed/KSU-only attempt does not leave persistent `/data/adb` root-indicator skeleton dirs
  on a device that had none. Track pre-existing `/data/adb` state in a shell var at entry
  (`[ -d /data/adb ]`). Cover in `handoff_test.sh` (fresh `/data/adb` absent → cleaned/never
  created on KSU-only; pre-existing dirs untouched).
- **P6(c) Packaging and commits:** logical commits on `document` with operator approval before
  commit (`type(scope): summary` + co-author line); push candidate APK to NAS
  `ghostlock-builds/<date>-<topic>/` with `BUILD.txt` (md5/sha256 and commit provenance), and
  report device-verified vs QEMU-verified vs static-only items explicitly. HONOR device gate is
  marked open until Phase 3 reports back. Also clean up the temporary baseline worktree
  `/tmp/gl-base-p1` used for Phase 1 `cmp_disasm` once no longer needed.

### Step 4.1 batch A — implementation record (2026-12-29, uncommitted on base `d01a3e7a`)

- **Placement of post forensics (refined by device gate on diting):**
  - `handoff_forensic_pre` runs at start of `handoff_run` **before** `handoff_safe_mode` so
    `adb-state-pre.txt` records original flags. P2 `handoff_hung_task_disarm` runs before it.
  - `handoff_forensic_post` runs on **all** handoff outcomes, **inside a subshell joined by
    `wait` inside the existing `ks_settle` window before `restore_enforce`** (never detached),
    followed by `handoff_post_handoff` (`dump_debug`) after `wait` (no file/chmod overlap).
    Reason measured on diting: native `handoff_probe_run` runs concurrently with root script
    and tears down the root script within ~0.2 s after `handoff complete`; an unprivileged
    (app-uid `untrusted_app`) native post-runner also cannot read `/proc/modules`, `/data/adb`
    or `pidof system_server` under Enforcing. Overlapping forensics with the existing 3 s
    settle keeps root script's `HANDOFF-SUMMARY` / `restore_enforce` / exit timing at Phase 1's
    (~14.7 s from run start on diting) while still writing privileged post files as root.
  - `policy-health.txt` intentionally deferred to batch B with P4.
- **P1 `ksu_state` `err` vs `none`:** `none` only when modules path does not exist (`! -e`);
  path exists but `cat` fails → `err`. `handoff_ksu` refuses blind `late-load` on pre-existing
  `err` (rc 5); post-wait `KSU_LAST_STATE=err` skips `lmkd` retry and second `late-load`.
- **Native `read_enforce_enforcing` fix (`handoff_probe.cpp`):** `!fd.valid()` now counts as
  enforcing **only** for `EACCES`/`EPERM` (previously any `open` failure — e.g. transient
  `EMFILE`/`ENODEV` — returned true, letting native declare `handoff complete` early while
  root script was still pre-`restore_enforce`). `handoff_probe_test` distinguishes
  `ENOENT` (non-SELinux host → not enforcing) from `EACCES`/`EPERM`.
- **Root script signal diagnostics:** single `TERM HUP INT` trap split into
  `root_script_on_signal TERM|HUP|INT` logging `signal=<name>` (prologue string only; route
  instruction counts unchanged).
- **AVC grep spacing gotcha (important for P4 in batch B):** kernel audit prints
  `avc:  denied` with **two spaces**; single-space `'avc: denied'` grep counted **0** on
  diting logcat despite 67 `avc` lines present. All AVC greps must use `'avc:.*denied'` or
  `'avc:[[:space:]]*denied'`. `handoff_logcat_snapshot` fixed.
- **P2:** `hung_task_panic` written `0` and `hung_task_timeout_secs` set to `120` only if
  `<120` or non-numeric/unreadable; before/wrote/after logged. Host test overrides
  `KSU_HUNG_TASK_*_SYSCTL` to per-test fixture files so `handoff_test.sh` never touches host
  `/proc/sys`.
- **P6(a) timer `SAFE_MODE`:** `struct timer_profile.safe_mode` parsed from optional top-level
  `safe_mode` bool (`profile_fields.c`/`profile_fields.h`); `timer.c` `g_safe_mode` set after
  both `timer_profile_load` calls and written to sidecar (`SAFE_MODE=%d`) instead of
  hardcoded `0`. `timer_profile_test.cpp` covers absent→0, true→1, string refused.
- **P6(b) Magisk `/data/adb` skeleton hygiene:** `handoff_magisk` uses `${KSU_ADB_DIR:-/data/adb}`
  and tracks pre-existing `/data/adb` and subdirs; on `magiskd`-absent failure calls
  `handoff_magisk_adb_cleanup` (`rmdir` only on newly created subdirs and `/data/adb` itself
  when newly created — never recursive delete, never touches non-empty or pre-existing dirs).
- **Host gates:** `handoff_test.sh` (13 original + cases 14–22 for P1/P2/P6b/forensics stubs
  incl. `logcat` failure rc logging, `sqlite3` fallback, `NO_INSTR=1`), `native-host-tests`,
  `lint-tidy` all pass; NDK `ghostlock`/`timer` builds 0 new warnings (same 2 pre-existing
  `vrko_tag.c` warnings as baseline). `cmp_disasm.py` vs pre-Phase-4 HEAD baseline: no `DIFF`
  or `SHAPE-DIFF`, instruction counts identical (181/446/495/386/211); only `LAYOUT-SHIFT`
  rodata address annotations and the 3 missing-in-both control symbols (`RESULT: FAIL` from
  the known missing-symbol control).
- **diting gates (build versionCode 1228 on base `d01a3e7a` + working tree):**
  - Fresh-boot app normal handoff: `meta state=completed`, `HANDOFF-SUMMARY handoff=ok`,
    `enforcing restore: reason=handoff` with no `interrupted`, post `enforce=1`, P2
    `hung_task_panic=0` and `timeout=120`. All 9 new `.txt` files present non-empty `0644`,
    labels `u:object_r:app_data_file:s0`, and `run-as com.sesame.app cat` returned rc=0 with
    byte-identical non-NUL counts under Enforcing (app uid can read every file; `RunLogStore`
    JVM `bundleZip`/`zipDir` unit tests pass — top-level `.txt` files go straight into report
    zip). `sysinfo-post` recorded real `system_server`/`zygote64` PIDs and `ksu_state=live`;
    `features-post` queried `/data/adb/ksud` (ids 0/1 value 1; ids 2–6 `Unknown feature`
    rc=1 cleanly logged on ReSukiSU).
  - `--shell` spot check (CLI `execute.sh --shell` as root with CPU hold `0-7`): `uid=0`
    `u:r:kernel:s0`, `exit` → `GhostLock exited code=0`, host `adb` returned immediately
    (`rc=0`). Device restored to Enforcing, CPU hold released afterwards.
  - Candidate APK + `BUILD.txt` pushed to NAS folder
    `ghostlock-builds/2026-12-29-honor-postload-batch-a/` (hash-verified copy).
  - Still open for Phase 4 completion: Step 4.2 (batch B P3 option + P4 loop), P5 Steps A+B
    automatic HONOR integration (batch C), AMG `honor` store entry + Tier-1 product integration
    bench (best run once 4.2 product code exists so one bench covers P1–P5).

### Step 4.2 batch B — implementation record (2026-12-29, uncommitted on base `ccd62d93`)

> **Placement superseded pending review (2026-12-29):** operator review found the inline
> HONOR placement in generic `handoff.sh` and per-flag `run.json`/AIDL/sidecar plumbing
> undesirable before P5 lands. `handoff-vendor-packs-plan.md` (draft, awaiting operator
> approval) moves Phase 4 HONOR policy (P2, P4, `hisecd`/HONOR DB forensics) and OPPO
> `sgpatch` into build-time-concatenated vendor packs behind a common hook registry and
> `handoff.options` transport. Batch B below is verified and **uncommitted**; if that
> plan is approved it is refactored into that shape **before its first commit**, so the
> uncommitted per-flag details below describe pre-refactor verification only.

- **P3 explicit `Clean late-load` option (`CLEAN_LATE_LOAD`, default 0):**
  - UI switch on Run settings (`高级选项` → `运行设置` → `Disable existing modules` / `停用现有模块`),
    in-memory like `safeModeEnabled` (fresh app start always default off). User string
    (instructive rule reviewed): EN `Turn on, run once, then turn off. Marks existing
    modules disabled and prepares ksud. Re-enable modules in your root manager when
    done.` (zh equivalent). Tells user it is non-destructive flags and how to re-enable
    in manager (flags persist, turning option off does NOT clear them).
  - Transport: `RunDocumentCutter.Options.cleanLateLoad` → `ghostlock-extract --cut-run
    --clean-late-load` → top-level `"clean_late_load": true` in `run.json` (Rust clones
    run doc Node so `--stamp-run` and `--resolve-handoff --apply-run` preserve it —
    verified on device). `RunDocument.clean_late_load` bool → `main.cpp` sets
    `GHOSTLOCK_CLEAN_LATE_LOAD` (in `--run` unset list first so per-run clean) →
    `runtime_config.clean_late_load` → `ops.cpp` sidecar `CLEAN_LATE_LOAD=0|1`;
    timer `timer_run_doc.clean_late_load` → `g_clean_late_load` → timer sidecar
    `CLEAN_LATE_LOAD=%d`. Both `json_profile.cpp` `kTopKeys` and `profile_fields.c`
    `top_keys` allowlists include `"clean_late_load"`. Shizuku path uses a new explicit
    AIDL transaction ID `= 10` (`runExploitCleanLateLoad`) delegating to a shared impl
    with `cleanLateLoad=true`, leaving `runExploit` (`= 2`) wire format unchanged.
  - Shell sequence (`handoff.sh` `handoff_clean_late_load_pre/post`): pre runs inside
    `handoff_ksu` **after** `ksu_ready` (never touches modules when KSU already loaded)
    and right after staged `ksud` copy. Non-destructive `touch disable` only on module
    dirs (`find -mindepth 1 -maxdepth 1 -type d`, includes dot dirs, safe ID charset
    check) lacking both `disable` and `remove` flags; exact ID list and counts logged.
    `restorecon` (`timeout 5`) on staged `ksud` paths only. Global `service.d` /
    `post-fs-data.d` names logged-only via `find` (dotfiles included), never moved or
    deleted. Post runs inside the joined settle subshell **before** `forensic_post` so
    `adb-state-post`/`features-post` capture post-P3 state, before `restore_enforce`
    keeps Enforcing: `ksud install` (`timeout 15`) only if installed `ksud` missing,
    `debug mark refresh` (`timeout 10`) once, `chmod 771` `/data/adb` + `755` `ksud`
    (logged before/after modes), `ksud -V` (`timeout 5`) check. Verified CLI names
    against v3.4.2 `cli.rs` (`Install`, `Debug::Mark` `MarkCommand::Refresh`).
  - CLI: `execute.sh --clean-late-load` passes `--clean-late-load` to `--cut-run` on
    handoff runs, prints an explicit ignore message in `--shell` mode (`usage` updated;
    `tools/test_execute_cli.py` ALL PASS).
- **P4 automatic loop (no user option; never touches `setenforce`/drops Enforcing):**
  - Probe binary is a tiny freestanding `-ffreestanding -nostdlib -static` ELF
    (`src/core/handoff/selprobe.c`, ~4 KB stripped in APK, ~2 ms startup — the heavy
    `libghostlock.so --sel-probe` exec measured ~1.5–2 s startup and overran the settle
    window, so it was replaced). Packaged as `lib/arm64-v8a/libselprobe.so` via
    `buildSelprobe` Gradle task + `prepareGhostlockJniLibs` (same packaging/exec-from-
    `nativeLibraryDir` pattern as `libghostlock32.so`); sidecar `SELPROBE_BIN` points to
    its path next to `/proc/self/exe` (`libghostlock.so`), works in app and unzipped CLI
    layouts. Host override `KSU_SELPROBE_BIN` for stub tests.
  - Pre baseline runs before module load: context canonical round-trip (`context`) and
    `compute_av_user` access masks (`access`, class indices read dynamically from
    `class/<name>/index`) saved to temp; `unlabeled` network AVC baseline counted from
    `logcat-pre.txt`. Post runs inside the joined settle subshell after
    `forensic_post` (still before `restore_enforce`).
  - Trigger (positive only): `context_diff_count > 0` (compares **only** contexts with
    `rc=0` in BOTH pre and post via one `awk` lookup) OR post `unlabeled` network AVC
    count (`avc:.*denied` + `tcontext=u:object_r:unlabeled:s0` + network `tclass`) >
    pre baseline. Post `rc=-...` (e.g. `EACCES` on selinuxfs under Enforcing) counts
    as `context_unreadable_count`, **never** `context_diff_count` (avoids false action).
    `avc_diff_count` logged as info only (KSU legitimately adds allow rules).
    P4 logcat snapshots use the **same `-t 800` window** as `logcat-pre.txt` so
    background baseline counts compare like-for-like.
  - Action on positive only: narrow rule file `allow unlabeled unlabeled:* *;` plus
    observed domain→unlabeled network-class rules (types extracted without `u:r:`
    prefix, capped ≤18 extras, network classes only, logged verbatim) applied via
    `timeout 15 ksud sepolicy apply <file>`, temp rule file deleted afterwards, bounded
    recheck (`KSU_P4_RECHECK_SEC` default 2 s, capped ≤10 s) and status
    `ok-noop` / `applied-improved` / `applied-still-failing` with
    `unlabeled_avcs_before` / `unlabeled_avcs_after`. Written to
    `$DEBUG_DIR/policy-health.txt` (`chmod 644`) and summary logged to `$LOG`.
  - `features-post.txt` now runs one `ksud feature list` (`timeout 3`, first 60 lines)
    and falls back to the `feature get` ids 0–6 loop only if `feature list` fails.
- **Host gates:** `handoff_test.sh` (all 29 case groups incl. P3 off/on/already-loaded
  and P4 `ok-noop`/`applied-improved`/`applied-still-failing`/context-flip/EACCES-no-
  false-trigger/temp-cleanup/`feature list` fallback), `native-host-tests` (incl. new
  `RunDocument` bool parse tests), `lint-tidy`, NDK `ghostlock`/`timer`/`selprobe` builds
  0 warnings from new code (same 2 pre-existing `vrko_tag.c` warnings), Python
  `tools/test_execute_cli.py` ALL PASS, Rust `cargo test` all pass (incl. new
  `clean_late_load_run_json_flag` test), Kotlin `:app:testDebugUnitTest` full suite pass.
- **`cmp_disasm` record vs pre-Phase-4 baseline:** all target instruction counts
  unchanged (181/446/495/386/211). Two functions (`consumer_thread`,
  `do_kernel5_fake_lock_route`) report `SHAPE-DIFF` on a single `ldrb [x, #0x340]` vs
  `ldrb [x]` address-fold after `RuntimeConfig` grew one `bool` and shifted
  `g_exploit_session` `.bss` address (`g_exploit_session+0x698` vs `+0x9d8` in `adrp`);
  verified mnemonic sequences identical and `bl/blr/svc` counts identical (32/32 and
  14/14). Zero critical-window instructions/syscalls added. `RESULT: FAIL` also has the
  3 missing-in-both control symbols.
- **diting device gates (build 1229 on base `ccd62d93` + working tree):**
  - Native freestanding `libselprobe.so` on real `/sys/fs/selinux`: 9 valid contexts
    canonical `rc=0`, `u:r:ksu:s0` `rc=-22`, 12 `access` queries `rc=0` (21 `rc=0` lines).
  - Extractor `--cut-run --clean-late-load` writes `"clean_late_load": true`; survives
    `--stamp-run` and `--resolve-handoff --apply-run` (verified on device).
  - Fresh-boot default app run (P3 off): `state=completed`, `handoff=ok`, clean
    `reason=handoff` restore, post `enforce=1`, no interruption; `CLEAN_LATE_LOAD=0`
    sidecar; `policy-health=ok-noop` (`context_checked=9`, `context_diff_count=0`,
    `context_unreadable_count=0`); `run-as` reads `policy-health.txt` non-empty.
  - Real UI switch toggled ON via `checkable=true` node (diting Chinese locale labels):
    run `state=completed`, `handoff=ok`, sidecar `CLEAN_LATE_LOAD=1` — full UI → run.json
    → `RunDocument` → `runtime_config` → sidecar chain proven end-to-end. On diting
    KSU-from-boot P3 pre skipped module flags as designed (real `/data/adb` stayed
    `700`, `/data/adb/modules` absent).
  - **Real SAF report export** (`导出报告` → `不附加，直接导出` → SAF `保存`): produced
    `ghostlock-report-...zip` (175 entries) with all 10 new Phase 4 `.txt` files
    present non-empty inside the app-exported zip under Enforcing.
  - P3 full shell sequence on real diting root shell with real `/system/bin/restorecon`
    and toybox `find`/`stat`/`chmod` on isolated fixture `KSU_ADB_DIR` (`KSU_PROC_MODULES`
    fixture + fake ksud): `mA` newly marked disabled, `mB` (`disable`) and `mC` (`remove`)
    skipped (`marked_new_disabled=1 already_flagged=2`), dotfiles logged-only and kept,
    fixture `ksud install` rc=0, `mark refresh` rc=0, mode `700→771`, `-V` rc=0, empty
    stderr. Cleaned all test fixtures afterwards; diting left Enforcing, KSU `Live`.
  - APK + `BUILD.txt` pushed to NAS `ghostlock-builds/2026-12-29-honor-postload-batch-b/`
    (md5 `f43d83709c2fe4462ae837aee1de7cb7`, hash-verified copy).
- **Not device-gated:** Shizuku runtime P3 path (AIDL + Kotlin compile and unit tests
  pass; shares cut/sidecar/handoff logic after `run.json`); P4 positive action on a real
  failing HONOR device (Phase 3); P5 Steps A+B automatic HONOR integration and AMG `honor` store entry +
  Tier-1 integration bench remain next before Phase 3.

## 3. Order, inputs, risks

Operator-set order (2026-12-28 / 2026-12-29): Phase 4 runs **before** Phase 3; Phase 3 is
reporter confirmation via a **single normal run + standard report export** (no reporter
experiments). QEMU, host tests and diting regressions gate Phase 4 locally; HONOR device gates
are marked open until reporter bundles return.

1. **Phase 1 — done (`ac6a7e5d`).** P1 `ksu_state` `err` vs `none` hardening folds into Phase 4
   batch (small, unit-tested).
2. **Phase 2 — done (2026-12-28, T1–T9).** Recorded in private QEMU session archive
   `honor-amg-postload-observability`.
3. **Phase 4 — next, in dependency order:**
   - **Step 4.0 (neutralization feasibility gate) — DONE (Steps A/B QEMU gate PASS 2026-12-29).**
     P5 shape updated 2026-12-29: automatic on HONOR with no user option, Steps A+B on first build. Helper
     `.ko` pack/load plumbing for Phase 4: per-target `struct module` single-relocation layout
     native kbuild `exit` NULL + exact target `vermagic` with `this_module` size check against
     retail `kernel_stp.ko`; zero `module_param` — symbol lookup inside `core_kallsyms` in
     `hshield.c` like `sgpatch.c`). Helper is loaded by `handoff.sh` (in `honor.sh` on
     `pre_load`) in the pre-`ksud late-load` permissive window, with in-module
     fail-closed per-step semantic checks, `-ENOENT` auto-unload on no-op, and `HSHIELD`
     dmesg readback into `hshield.txt`. Reusable QEMU tests are
     stored in a tracked test directory in the private root repo (indexed from its HONOR
     anti-root and QEMU harness knowledge bases), with measured evidence curated as text in
     the private session archive and binary inputs referenced by hash only.
   - **Step 4.1 (batch A — always-on forensics + P2 + P1 `err` + P6):** `dump_debug` pre/post
     `logcat`, tombstones, HONOR DB text rows, `/data/adb` pre/post inventory, `system_server`/
     `zygote` PIDs, passive `hisecd` and features logs; P2 hung-task disarm; P1 `ksu_state` `err`
     distinction; P6a timer `SAFE_MODE`/option sidecar plumbing; P6b `/data/adb` lazy mkdir
     hygiene. All new branch logic covered by host stub tests in `handoff_test.sh`.
   - **Step 4.2 (batch B — P3 option + P4 automatic loop):** implement the explicit P3 option
     (native module `disable` flags + fixed post-`Live` ksud/mark/`chmod 771`/`restorecon`
     steps; logs global `service.d`/`post-fs-data.d` scripts without moving or deleting them)
     and P4 automatic read-back → narrow
     `ksud sepolicy apply` → read-back loop (never drops Enforcing), plus propagation of P3
     option through route sidecars. Host stub tests for all branches (`ok-noop` on clean AMG-like
     output, action applied once on synthetic `unlabeled` AVCs, re-check counters logged).
     (P5 neutralization — Steps A+B only, AUTOMATIC on HONOR with no user option per
     operator decision 2026-12-29, loaded on `pre_load` in the pre-`ksud late-load`
     permissive window — lands as Commit 2 after the vendor-pack refactor.)
   - **Phase 4 gates for every batch:** NDK build 0 warnings, `make -C src lint-tidy`,
     `make -C src native-host-tests`, `tools/cmp_disasm.py` against pre-Phase-4 baseline (attack/
     route instruction counts unchanged or explained — all new code is outside critical window),
     diting fresh-boot normal handoff regression (`handoff=ok`, `enforce=1`, `state=completed`,
     report export zip contains the new `.txt` files non-empty and app can read them — verify
     `chmod 644` / labels so Kotlin zip reader does not hit `EACCES`!) and `--shell` spot check.
     Note on diting gate: diting runs KSU from boot (`already loaded` path) — KSU `Live`
     post-handoff hooks still run and can be verified for dump files; late-load-only branches
     are covered by QEMU T9-style runs and host tests, **plus the Tier-1 `honor` product
     integration bench** (next bullet).
   - **AMG `honor` Tier-1 product integration bench (approved 2026-12-29, wired alongside
     4.1/4.2 verification):** the generic QEMU harness already has an `honor` vendor option
     (CPU model, MagicOS initcall blacklist token, HONOR guard module list, policy resolution).
     Add AMG `6.1.157-android14-11-g2646292297b1` as a test-kernel store entry (Image,
     `vendor_boot`/`dtbo` sidecars from CDN v875809 range extraction, `sepolicy.bin` pinned to
     ROM `precompiled_sepolicy` sha256 `2b3b93f5…`, `meta.txt` kind detecting `honor`, profile
     offsets for `selinux_state`/`sig_enforce`/BTF) and stage the `vendor_dlkm` signed `.ko`
     suite via `--guard-modules` (no change needed to shared full-chain scripts, which also
     currently carry unrelated uncommitted edits — keep hands off those unless necessary).
     Run the real production chain (exploit → W1 → root script → `handoff.sh`) against AMG
     kernel + signed modules + real policy with seeded synthetic `/data/adb` fixtures
     (dummy module dirs, `.feature_config`, `service.d` files) to verify P1/P2, P4 probe
     plumbing, P3 option steps and automatic P5 Steps A+B helper load inside the permissive
     window. **Explicit limit:** Tier-1 runs on a `vendor_boot` first-stage ramdisk (mksh +
     toybox) without TEE, `hisecd` daemon or Android runtime — it gates our product code's
     behavior on the real kernel/policy, it does not reproduce reporter's framework/TEE layer
     (which stays Phase 3's job via reporter report bundles).
4. **Phase 3 (reporter validation, after Phase 4):** push final candidate APK to NAS with
   `BUILD.txt`; give reporter the APK and one short instruction ("install/update, run once, tap
   export report and send the zip" — P5 runs automatically on HONOR so no P5 toggle run is
   needed; optional at most one extra run toggling labeled P3 `Clean late-load` only if
   baseline bundle warrants it, zero shell commands). Inspect the automatically captured
   `logcat` AVC/crash stacks, tombstones, `log.db`/`event.db`, `/data/adb` inventory, `hisecd`
   log, `hshield.txt` (P5 apply/skip reasons, HSHIELD lines) and policy health log. If P5 or
   another mechanism misbehaves on an exact build, fetch that firmware offline and fix rather
   than adding reporter-facing knobs.
5. **Close:** record confirmed mechanisms and updated HONOR quirk table in `HONOR-ANTIROOT.md`
   (private root repo) and summarize conclusions on public issue #40 (link only public fork /
   issue URLs, never private repo paths). Decide release.

Risks and mitigations:

- **SELinux readability of debug files by the app (zip export runs as app uid, files written by
  root):** `chmod 644` covers DAC, but SELinux on enforcing devices can still deny app domain
  reading root-labeled files in app dirs. Existing `kernel-dmesg.log` already works in report
  zips (written the same way in `$DEBUG_DIR`); still, explicitly verify on diting under
  Enforcing that `logcat-*.txt`/`tombstones.txt`/`honor-events.txt` etc. are included non-empty
  in the exported zip, and `restorecon`/label them consistently with existing dump files if any
  domain check fails. Also `logcat` itself from root shell domain: on HONOR `logcat -b all`
  from our root process should be verified — if root script's domain is blocked from reading
  logcat, record that in `logcat-post.txt` (`logcat rc/err`) so failure is visible rather than
  silent empty file.
- **Reporter turnaround / module state unknown:** all passive forensics runs even with every
  option off, so the very first default report already contains logcat, `/data/adb` pre-state and
  `hisecd` data; reporter need not do anything special.
- **P4 false positive `unlabeled` AVCs:** filter strictly to new post-load `tcontext=u:object_r:unlabeled:s0`
  and network `tclass` lines in logcat (not generic boot noise from permissive window, which is
  excluded by pre-load baseline and post-load-only timestamp window). `ksud sepolicy apply` only
  adds rules; never removes policy rules. Enforcing stays on.
- **P5 neutralization risks without HONOR unit:**
  - Step C (`rootscan` timer/work/notifier) cannot run in QEMU (TEE dependency): **deferred from
    first reporter build (operator decision 2026-12-29)** — first build ships Steps A+B only.
    Step C is only revisited with real-device evidence and stays behind cross-checked symbol
    resolution; never write unverified pointers. Also note Steps A+B silence STP uevents and
    scanner dispatch but do not stop `rootscan`'s internal timers/work from running.
  - Silencing STP uevents also silences HONOR's benign telemetry — acceptable for a temporary
    root session and disappears on reboot (module re-inits fresh, kobject pointer re-assigned
    at init; helper module itself is `[permanent]` only for the current boot and vanishes on
    reboot since nothing loads it at boot).
  - Helper LKM has no `module_exit` (`[permanent]`), so `delete_module` on it is impossible
    — an intended safety property: it stays inert and resident until reboot, when a fresh
    stock module state is initialized anyway.
- **QEMU limits remain:** TCG timing is not device timing (T4 interpreted qualitatively);
  `hisecd`/TEE behavior only observable on real device (now via passive forensics rather than
  blind freeze); Android framework/module-injection failures only fully visible on real device
  via `logcat`/tombstones.
