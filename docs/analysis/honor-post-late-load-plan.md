# HONOR post-late-load investigation and hardening — plan

**Status:** Phase 1 implemented and gated 2026-12-28 (host build/lint/host tests, cmp_disasm
unchanged route counts, diting normal-handoff and shell-arm regressions). Operator direction:
no HONOR device at hand; Phase 1 observability and the Phase 2 QEMU test bench first, and Phase 4
(product fixes gated on QEMU / host / diting evidence) **before** Phase 3 rather than after it.
Phase 3 is reporter-side confirmation of the candidate changes, not a prerequisite.
Note: `--shell` relay compatibility under the `--run` CLI contract (backgrounded `/dev/null`
stdin, route fd range, parked-victim socket retention) is fixed in a **separate commit outside
this plan's scope** per operator instruction.
**Level:** M for Phase 1 (handoff readiness + observation; no profile/wire change) and the QEMU
gates; L for any Phase 4 change that alters handoff semantics, adds profile fields, or ships an
HONOR-specific policy/module path.

**Related:** `handoff-resolution-plan.md`, `module-sig-enforce-plan.md` (in this directory).
Evidence referenced below comes from the private root repository (not linked because fork
readers cannot open it): `HONOR-ANTIROOT.md`, `MODULE-SIGNING.md`, the 2026-12-17 AMG
sig_enforce QEMU gate, the 2026-12-22 AMG late-load QEMU gate, and the issue #40 report archive
under `6.1.157-android14-11-g2646292297b1`.

## 1. Problem and evidence

Issue [#40](https://github.com/Haoyu-UT/sesame-root/issues/40) rc4
(`diting-5.10-r13-rc3-8-gf461cde8`, HONOR GT `AMG-AN00`, `6.1.157-android14-11-g2646292297b1`):
the exploit and handoff report success (`HANDOFF-SUMMARY handoff=ok`, `KernelSU module loaded`,
`enforce=1`), then **every app opened crashes, including the root manager, while the OS stays
responsive**. The export
([`external/github_error_reports/6.1.157-android14-11-g2646292297b1/`](../../../../external/github_error_reports/6.1.157-android14-11-g2646292297b1/README.md))
has no logcat, tombstones, or post-crash dmesg, so the crash mechanism is unknown.

Two external HONOR temporary-root projects document the same post-load territory:

- **`Sakuramoe233/magic5-one-click-root`** (HONOR Magic5 `PGT-AN00`,
  `5.15.180-android13-8-g1c54d617912d`, MagicOS 10.0.0.175; repo `main` is older than the V2.1.1
  release ZIP):
  - KSU's `apply_kernelsu_rules()` policy rebuild (`policydb_write` → `policydb_read`) on HONOR's
    HKIP SELinux loses netdev/secmark type mappings → packets become `u:object_r:unlabeled:s0` →
    network dead under Enforcing; v1 kept permissive, v2.1.1 custom KernelSU-Next LKM adds
    unlabeled fallback rules + `tether.rule` (`allow unlabeled unlabeled:* *` via
    `ksud sepolicy apply`) and runs an enforce/ping rollback self-check.
  - HONOR's non-GKI build config changes `task_struct` / `struct module` / `struct inode` /
    `crypto_shash` (`ARCH_DMA_MINALIGN=64`) layouts; stock GKI LKMs crash (`init_task.mm` NULL,
    `ksu_observer_init` fsnotify mark, `crypto_destroy_tfm`); they patch/rebuild the LKM.
  - Late-load skips post-fs-data: manual `ksud` install, `/data/adb` traversal (`chmod 771`),
    `ksud debug mark refresh`, sepolicy apply; KSU modules (Zygisk-Next/LSPosed) need a manager
    soft reboot and `lspd` before zygote.
  - HONOR kernel runs `hung_task_panic=1` with a short timeout (30 s on their kernel); helper
    disarms `hung_task_panic=0` + timeout 120 s and the loader also zeroes `panic_on_oops` /
    `panic_on_warn`; `insmod` is detached + `O_SYNC` kmsg mirror; never `rmmod kernelsu` (unclean
    exit); permissive-window files lose SELinux labels (`restorecon` while root).
- **`askyh-aa/ROL-W60-temp-root`** (HONOR Pad GT `ROL-W60`, MT8792,
  `6.1.157-android14-11-g8ed20bdebf81` — same `6.1.157-android14-11` family as AMG, non-GKI):
  - `selinux_state` layout and `sel_netport_hash` adjacency: `bucket[255].list` at
    `selinux_state − 0x10`; the `−7` zero write zeroes `enforcing` and the top 7 bytes of
    `bucket255.prev` (`0xa8`) → any bind to a port with `p & 0xff == 0xff` panics in
    `__list_add_valid` (111 of 28232 ephemeral ports, ≈0.39 %). Repair needs a module
    (`bktfix2.ko`) with exact vermagic and a `SHT_NOTE` section (otherwise MTK `mrdump`'s module
    notifier NULL-derefs `notes_attrs`).
  - `hisecd` (HONOR anti-root userspace daemon): treats `sig_enforce` tamper + unsigned module as
    RISK and drives a hard reset. Tools `kill -STOP hisecd` for the load window and `kill -CONT`
    after; left frozen, the periodic root scan wedges `system_server` ~85 s → watchdog soft
    reboot; resumed while `kernelsu` is loaded, hisecd rescans and resets the device.
  - After the module loads, the worker shell loses `exec` (`inaccessible or not found`); their
    scripts pre-install `/data/adb/ksud`, `su` symlinks and `su_compat` before loading.
  - `HonorFne`'s `netfix_packet` README (quoted there) independently confirms the
    late-load policy reload turns netdev/secmark SIDs `unlabeled` (Wi-Fi/data/IMS dead) and that
    `sepolicy.rule` injection is the only reliable fix path.
  - Android 16 app-domain seccomp blocks syscall 142 (`reboot`), which KernelSU uses for the
    driver-fd handshake; older kmod/ksud dies `SIGSYS(31)` when the manager opens.
  - HONOR crash forensics live in `/data/log/log.db` and
    `/data/misc/reliability/faultdetect/event.db`, not pstore.

### 1.1 Our code: the rc4 handoff verdict is premature

The current handoff path declares success before `kernelsu_init()` has finished:

1. `ksud late-load` daemonizes before loading (`external/ksu-next/userspace/ksud/src/late_load.rs:39`
   calls `utils::daemonize(false)`; the first parent exits after the fork handshake) and the
   detached grandchild runs `finit_module`. Exit status 0 therefore means "spawned", not "loaded".
2. `handoff.sh::ksu_ready()` (`src/core/handoff/handoff.sh:105-107`) only greps `^kernelsu` in
   `/proc/modules`. A module in `MODULE_STATE_COMING` is listed there as `Loading`
   (`kernel/module/procfs.c`), so `ksu_wait` (`handoff.sh:110-117`) and `handoff_ksu`
   (`:284`, `:302`) return as soon as the module entry appears — while init is still inside
   `apply_kernelsu_rules()`.
3. `HandoffProbeResult::ready()` (`src/core/session/handoff_probe.hpp:21`) is
   `module_visible || ksu_log_loaded || handoff_ok`, and `kernelsu_module_visible()`
   (`src/core/session/handoff_probe.cpp:58-66`) matches any state; `enforce_ok` only reads
   `/sys/fs/selinux/enforce` (`:49-55`), which the root script's own `restore_enforce`
   (`handoff.sh:80`, called at `:469`) writes.
4. In rc4 run `20261222-151809`, `kmsg-live.txt` ends at 611.413 s, right after the second
   `old config: 1` / `new config: 3221225473` pair in `ksu_dup_sepolicy` (the backup duplicate
   took 611.083→611.330; the working duplicate began at 611.395). The app logged
   `KernelSU module loaded` (A+16256 ms), `handoff-attempt ... ready=1` (A+16458),
   `HANDOFF-SUMMARY handoff=ok` (A+16461), `native exited code=0` (A+16541) and `enforce=1`
   (A+16560). KSU had not yet reached `escape_to_root_for_init()`,
   `ksu_load_allow_list()`, `ksu_syscall_hook_manager_init()`, `ksu_observer_init()` or its own
   `setenforce(true)` (`kernel/core/init.c:158-187`).
5. The kernel log ends mid-init because the native's `/dev/kmsg` drain is torn down at native
   exit — not because the device froze.

Consequence: the rc4 run never observed a completed KSU late-load, and the root script races
`enforce=1` into the middle of `kernelsu_init`. The 2026-12-22 QEMU control kept the proper order
(`P-ENFORCE-AFTER-KSU=1`), so the early-enforce interleaving is untested.

### 1.2 What QEMU can and cannot reproduce

QEMU reproduces **kernel-deterministic** behavior when booted with the exact Image, its BTF,
right CPU model, real `precompiled_sepolicy`, and loadable vendor modules. It cannot reproduce
behavior whose defining logic lives in HONOR userspace/TEE or in a full MagicOS + HAL + Android
runtime:

| Item | QEMU verdict | Reason |
|---|---|---|
| `sig_enforce` / `MODULE_SIG_FORCE` | reproduced | 2026-12-17 gate: `EKEYREJECTED` before the 8-byte write, loads after; `kernel_stp` mod-sign audit fires. |
| KSU LKM ABI / sparse exports | reproducible | Layout comes from the Image's BTF/config; exact Image + LKM exposes mismatches. |
| KSU late-load init + hooks + policy rewrite | reproduced | 2026-12-22 gate: 5 syscalls × 5 domains, no Oops with real policy and signed suite. |
| `selinux_state` / bucket-255 adjacency | reproducible | Pure kernel memory layout + list validation. |
| `hung_task` panic | mechanism reproduced | `khungtaskd` panicked at 120 s in QEMU; exact timeout with HONOR's `honor_hung_task` module not modelled. |
| `rmmod kernelsu` panic | reproducible | Pure kernel exit path on the same Image/LKM. |
| Policy-rebuild label loss | partly | The `policydb_write/read` result can be diffed deterministically; user-visible netd/hotspot behavior cannot. |
| KSU observer / throne / `selinux_hide` status | closable gap | Previous gate lacked `/data/system` (`path not ready -2`) and `status_page`; both can be staged in the guest. |
| Manager/seccomp 142 handshake | kernel half reproducible | Synthetic seccomp filter + manager uid probe; Android's real policy runtime not needed for the kernel hook. |
| `hisecd` reset/freeze | no | HONOR userspace daemon wired to uevent/kernel_stp/properties/HISEC/TEE; the reset decision is likely mediated outside its visible strings. Stubs would test our assumption. |
| TEE `rootagent-ca` / `rootscan` | no | TEE firmware (signed), TrustZone driver, shared memory; `rootscan.ko` cannot init in QEMU; responses are an unavailable oracle. |
| "Every app crashes" / Android framework | no | Needs zygote/ART/binder/system_server/netd + HONOR HALs + real `/data` labels; full MagicOS boot in `-machine virt` is not practical, and a GSI drops HONOR policy/HALs. |
| Late-load userspace bootstrap (modules, lspd, soft reboot) | no | Android userspace absent (`/data/adb`, manager, Zygisk/LSPosed, zygote). |
| Race probabilities / timing | no | TCG timing and no real load; only deterministic consequences are meaningful. |

QEMU-only artifacts to control for: static bionic SIGSEGV under the real policy (seen with and
without KSU; freestanding probes are the control), blocked virtual driver kthreads tripping
`khungtaskd` at 120 s, `status_page not exist`, `/data/system` absent.

### 1.3 Ten HONOR quirks in scope

1. `CONFIG_MODULE_SIG_FORCE=y` / `sig_enforce` resets each boot.
2. `hisecd` mod-sign RISK → hard reset; freeze/resume hazards.
3. HISEC static-check chain (`kernel_stp` → `rootscan`/`rscan`/`eima` → TEE `rootagent-ca`).
4. HKIP SELinux policy rebuild loses netdev/secmark labels under Enforcing.
5. `selinux_state` / `sel_netport_hash[255]` adjacency (`−7` zero write panics on bind).
6. HONOR non-GKI ABI/config deviations + sparse exports.
7. `hung_task_panic=1` + short timeout + `honor_hung_task`/`zerohung`/`hangdetect_*`.
8. Post-load SELinux label / exec breakage (permissive-window files, worker shell after insmod,
   helper killed after load).
9. Late-load skips post-fs-data (ksud install, `/data/adb` traversal, tracepoint marks, modules
   soft reboot, `lspd` before zygote).
10. Never `rmmod kernelsu` (unclean exit).

Adjacent (device/OS family, not HONOR-only): Android 16 app-domain seccomp blocking syscall 142;
MTK `mrdump` NULL-deref on modules without `SHT_NOTE`; HONOR `log.db`/`event.db` forensics;
AMG's `/patch_hn` hotpatch overlay absent from the base OTA.

## 2. Plan

### Phase 1 — Fix handoff readiness and observation (code, independent of root cause)

Files: `src/core/handoff/handoff.sh`, `src/core/session/handoff_probe.{hpp,cpp}`,
`src/core/session/root_child_frontend.cpp`, `src/timer/timer.c` (embedded handoff core),
tests under `src/core/tests/` and `handoff_test.sh`.

1. **Tri-state module readiness.** Replace `ksu_ready()` with no-entry / `Loading` / `Live`
   parsing of `/proc/modules` (state is the token after the dependency field(s); match the exact
   field, not a substring). Keep a test-only path override (e.g. `KSU_PROC_MODULES`) so
   `handoff_test.sh` can cover all three states and the deps/empty fields.
2. **Wait for `Live`.** `ksu_wait` succeeds only on `Live`. If `Loading` is observed, keep polling
   (init includes the policydb round-trip and the per-task `tp_marker` prints) and do not fall
   into the `lmkd` bind-mount retry; retry only when no module entry appears. Log the state
   transitions (`[*] kernelsu state=Loading|Live`).
3. **Do not restore enforcing before init returns.** On the success path, run
   `restore_enforce` only after `Live`. KSU's late-load `kernelsu_init()` already calls
   `setenforce(true)` at its end when permissive (`kernel/core/init.c:184-187`); keep
   `restore_enforce` for failure paths and non-KSU managers.
4. **Probe semantics.** `kernelsu_module_visible()` requires `Live`; add a
   `module_loading` diagnostic to the probe result/logs. `ready()` must not be satisfied by a
   `Loading` module or by the script's own enforce write; `[+] KernelSU module loaded` is printed
   only past `Live`.
5. **Post-handoff observation window.** Keep the native's `/dev/kmsg` drain alive for a few
   seconds after `Live` (profile/constant; e.g. 3–5 s) before exit so the run log includes KSU
   init completion and the first post-load events. Keep the window bounded (phantom-process
   trimmer exposure) and make it skippable in tests.

Gates: `make -C src ghostlock` (0 warnings), `lint-tidy`, `native-host-tests`, `handoff_test.sh`,
`cmp_disasm` (instruction counts unchanged or explained), diting regression (normal + `--shell`;
diting's boot-rooted KSU exercises the already-loaded path — the `Loading` path is covered by
unit tests and QEMU T4/T9). Exit: a rc4-shaped run logs KSU init completion before `handoff=ok`
and writes no enforce before `Live`.

### Phase 2 — Extend the AMG QEMU gate

New session directory under the private repo's `external/port/` (name: `honor-amg-postload-observability`), reusing the
2026-12-22 harness (exact AMG Image, signed anti-root suite, ROM `precompiled_sepolicy`,
KernelSU-Next v3.4.2 late-loaded, control boot).

| Test | Question | Method / expected |
|---|---|---|
| **T1 observer + throne** | Does AMG hit the Magic5 `struct inode`/fsnotify crash class? | Stage `/data/system/packages.list` + manager package before late-load; expect `watching /data/system`, `observer init done`, `track_throne` crowning the manager, no Oops. |
| **T2 `selinux_hide` status** | Does the device-only fake-status path misbehave? | Guest probe opens/mmaps `/sys/fs/selinux/status` before KSU init; expect `initialize_fake_status initialized: sequence=0, policyload=0, enforcing=1`, no fault; optionally toggle the feature. |
| **T3 policy round-trip diff** | Does the Magic5 / HonorFne netdev/secmark label loss happen on AMG 6.1.157? | Test module (like `qtest-fixed.ko`) calling `security_secctx_to_secid`/`sid_to_context` for `netif`, `secmark`, `unlabeled`, `netdomain`, key domains before/after `apply_kernelsu_rules()`, or dump+dump `/sys/fs/selinux/policy` and diff. Kernel-only, no Android needed. |
| **T4 handoff ordering race** | Does early `enforce=1` during `kernelsu_init` break init? | Variants: control waits `Live`; second guest thread writes `enforce=1` at 0/100/250/400 ms after load starts; compare init completion, allowlist load, hook registration, observer, crowning, faults. |
| **T5 manager/seccomp handshake** | Android-16 seccomp 142 quirk at kernel level. | Using the manager uid from T1, install a synthetic seccomp filter blocking syscall 142; `setresuid` → `ksu_seccomp_allow_cache` → `reboot(142)` handshake returns the driver fd; control without the hook; exercise `ksud` SIGSYS handling. |
| **T6 hung-task panic** | Thresholds, disarm, and whether our parked child counts. | Blocked D-state test task; verify panic and `hung_task_panic=0` disarm; load `honor_hung_task.ko`/`zerohung.ko` if extractable and initialisable; verify `pause()`-parked child is not counted. |
| **T7 `rmmod kernelsu`** | Confirm the unclean-exit panic on AMG Image/LKM. | Load then `delete_module`; record panic/clean result. |
| **T8 `−7` vs pointer write** | Confirm bucket-255 adjacency on AMG 6.1.157. | gdbstub/module zero write at `selinux_state−7`; static `bind(255)` probe → expect `__list_add_valid`; control with our pointer write + policy reload → binds pass. |
| **T9 `handoff.sh` literal run** (optional) | Validate the Phase-1 `Live` wait/ordering with the real script. | Stage the script + loader/ksud in the guest; confirm `Loading` → `Live` wait and no early enforce. |

Deliverables: tracked marker excerpts + README verdict per test and controlling artifacts in
the private repo's archive; summarize the conclusions on issue #40 and in
`HONOR-ANTIROOT.md`.
Decision value: T3 decides whether the HONOR policy-rebuild label loss also affects AMG or is
5.15-only; T1/T2 close two paths the previous gate explicitly skipped; T4 tests whether the
readiness race itself produces the broken post-load state. Exit: each hypothesis recorded as
confirmed / refuted / not testable in QEMU.

### Phase 3 — HONOR device diagnostics (reporter-side confirmation; runs after Phase 4 candidates)

No HONOR unit is at hand (confirmed 2026-12-28); this runs through the AMG reporter. The CLI `--shell` arm (commit
`7cc20d5f`) is the vehicle for a no-handoff permissive root shell.

1. **D0 passive capture** (no behavior change): `/data/log/log.db`,
   `/data/misc/reliability/faultdetect/event.db`, `/data/tombstones`, `logcat -b all`, boot-reason
   history; via `--shell`: `ls -laRZ /data/adb` (modules, ksud, perms), `/data/local/tmp` labels,
   `/proc/modules`, `getenforce`, `pidof hisecd` + state, `getprop`; plus a normal handoff export
   with the Phase-1 log window.
2. **D1 crash signature** (the missing rc4 fact): which process/signal/stack for "every app
   crashes"; manager vs arbitrary app; whether adb shell/exec still works. This selects the
   follow-up.
3. **D2 A/B handoff variants** (fresh boot each; small diagnostic CLI flags, no production
   default change):
   - modules disabled (`/data/adb/modules` safe-mode) — module-mounting hypothesis;
   - leave Permissive after handoff (`--keep-permissive` diagnostic) — HKIP enforcing-policy
     hypothesis;
   - `kill -STOP hisecd` for the load window, `CONT` after (or auto-`CONT` timer) — anti-root
     hypothesis; watch the ~85 s `system_server` wedge if left frozen;
   - `chmod 771 /data/adb` + `ksud debug mark refresh` — late-load userspace hypothesis.

Exit: cause layer named (modules / SELinux policy / HISEC / KSU init or hooks / seccomp) or
sharply narrowed.

### Phase 4 — Product changes gated on evidence

Each gets its own design note in this directory and the normal gates (build, lint-tidy, host
tests, `cmp_disasm` for attack-path edits, diting gate, HONOR device gate).

- **P1** Phase-1 readiness + log window (start now).
- **P2** HONOR hung-task disarm in the root script (gated on T6; low risk).
- **P3** Late-load userspace bootstrap (perms/mark refresh/restorecon; safe-mode surface) only if
  D2.
- **P4** Policy-rebuild health check + permissive fallback or allow rules only if T3/D2; a custom
  HONOR LKM (Magic5's route) is a separate later decision.
- **P5** hisecd freeze-window support only if D2; must include resume/timeout safeguards.
- **P6** Loose ends: timer `SAFE_MODE=0` hardcode, `/data/adb` cleanup, release/commit packaging.

## 3. Order, inputs, risks

Operator-set order (2026-12-28): Phase 3 is **not** a gate for Phase 4. QEMU, host tests and
diting regressions gate our fixes; the reporter validates the resulting build on a real HONOR
unit afterwards.

1. **Phase 1:** handoff readiness + post-handoff observation window, host/unit tests, diting
   regression (both normal handoff and the shell arm).
2. **Phase 2:** QEMU test bench on the exact AMG Image — start with T1/T3/T4/T8, then T2/T5/T6/T7
   (and T9 once Phase 1 lands).
3. **Phase 4 (no Phase-3 wait):** land the QEMU/host/diting-verifiable product fixes:
   P2 (hung-task disarm), P3 (late-load userspace bootstrap that does not depend on unknown
   policy facts, e.g. `restorecon`/permissions on our own files and mark refresh where safe),
   P4 (policy-rebuild allow/fallback rules if T3 shows AMG label loss), P6 loose ends; P5
   (hisecd freeze window) only if QEMU-side/static evidence of HONOR daemon behavior plus
   existing ROL-W60 precedent justify a bounded, self-resuming window.
4. **Phase 3 (reporter-side validation):** package a diagnostic/rc APK (pushed to the NAS build
   share with `BUILD.txt` per repo convention) plus a short instruction script for the reporter
   to run the normal handoff and, if still failing, the A/B arms (safe mode, keep-permissive,
   hisecd window); collect `log.db`, `event.db`, tombstones and the extended kmsg window.
5. **Close:** record verdicts and the HONOR quirk table in `HONOR-ANTIROOT.md`; update issue #40
   notes; decide the release.

Risks:
- Reporter turnaround is uncontrolled; all local progress (Phases 1, 2, 4) proceeds without it.
- Phase-1 changes affect handoff timing/retry behavior; keep the fallback paths and cover with
  unit tests + diting regression + QEMU T4/T9.
- TCG timing is not device timing; T4 uses deterministic delay points and interprets results
  qualitatively.
- QEMU-only artifacts (static bionic SIGSEGV, blocked driver kthreads, missing `/data/system` and
  `status_page`) must be controlled in every new test.
- Phase-4 items P3/P5 carry behavioral risk without a HONOR unit: ship them behind explicit,
  reversible settings or conservative defaults and state clearly which were device-verified
  (diting) vs QEMU-verified only.
