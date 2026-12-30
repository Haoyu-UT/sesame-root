# Plan: KSU handoff Live wait and report from `u:r:shell:s0` with builtin-only state reads

Issue: Haoyu-UT/sesame-root #105 — nubia `PQ83A01` (`6.1.145-android14-11-g11c274d0441f-ab14259673`),
r13-rc7 6/6 KSU handoff failure (direct and Shizuku), r13-rc6 direct working / Shizuku intermittent.

Status: gated on host, NDK, QEMU A/B and two physical regression rigs (POCO duchamp 6.1.138 2/2,
OnePlus 13T 6.6.66 2/2 fresh-boot direct-entry GhostLock runs). Nubia reporter device retest open.

## 1. Root cause (measured on QEMU with exact Image + nubia policy + official KSU 3.3.2)

Evidence record: `external/port/issue105-ksu-handoff-qemu-2026-12-30/README.md`.

1. `kernelsu_init()` calls `setenforce(true)` **before** returning, and a module becomes `Live`
   **after** `kernelsu_init()` returns. Measured: `Loading` (`enf=0`) at t=3.54 s, `Live` (`enf=1`)
   at t=4.05 s. Requiring `Live` therefore guarantees the check runs after KSU enforces.
2. Under nubia's Enforcing policy, the script's domain `u:r:kernel:s0` loses:
   - `/proc/modules` read (`EACCES`, also via external `cat` — both open and toybox exec denied);
   - writes to its `LOG` (`app_data_file`) and `kmsg-live.txt` (so logs freeze at `state=loading`);
   - write access to a pipe created by `untrusted_app` (`fd 8` `REPORT_PIPE` — `EACCES`).
3. The app native probe (`untrusted_app:s0`) under the same Enforcing policy gets `EACCES` on both
   `/proc/modules` (→ `kernelsu_module_state()` returns `Absent` → `module_live=0`) and
   `/sys/fs/selinux/enforce` (`read_enforce_literal_one()` returns false → `enforce_ok=0`, logged
   misleadingly as `enforce=0 (still permissive)`).
4. The KSU module itself reaches `Live` and `enforce=1` (module load is not hung). Native times out
   (~33 s: 3 s `module_poll` + 30 s `log_poll`) and exits 255 `handoff: no root manager became ready`.
   On rc6 `ksu_ready` matched the module name during permissive `Loading` and native accepted file
   markers and treated unreadable `enforce` as enforcing — winning the permissive race sometimes
   (direct) and losing it other times (reporter's Shizuku "概率成功").

`u:r:shell:s0` on nubia's policy keeps, after KSU enforces: `/proc/modules` read (observes `Live`),
`enforce` read, and write access to an `untrusted_app`-owned pipe. Precedent: `fac52dc8` moved the
timer handoff Live wait to `u:r:shell:s0` for the same `setenforce(true)` reason and gated it on POCO.

What `shell:s0` does NOT keep on nubia: writing the `app_data_file` `LOG` file and executing external
`toybox` binaries (`cat`/`sleep` hit `execute_no_trans`/exec denials). So switching domain alone is
insufficient — `ksu_state` must not spawn `cat`, and `restore_enforce` must not spawn `cat` to read
the enforce node (its `echo` and `printf` are already shell builtins).

## 2. Change (implemented in `src/core/handoff/handoff.sh` + `handoff_test.sh`)

1. **Context switch near the top of `handoff.sh`** (after `$0.conf` and `handoff_log` exist, and
   **before** `exec 8>>"$REPORT_PIPE"` opens fd 8 and before `handoff_run`'s `<<HANDOFF_TARGETS`
   here-doc temp file is created): guarded to current context `== u:r:kernel:s0` read via builtin
   `read` (`|| true` because `attr/current` has no trailing newline), builtin
   `echo u:r:shell:s0 > "$hk_attr"`, readback + `handoff_log` (LOG is opened/closed per call, so no
   pre-switch open `LOG` fd persists). Test override `KSU_ATTR_CURRENT`.
   - **Why before fd 8 / here-docs:** an intermediate placement inside `handoff_ksu` was tried and
     failed on QEMU: fds opened while `u:r:kernel:s0` carry that SID as file label, and SELinux
     denies `fd:use` (`tclass=fd permissive=0`) once the shell runs as `u:r:shell:s0` (observed on
     `handoff_run`'s `.tmp` here-doc temp file and pre-opened `/dev/null` fd in AVCs). Switching
     before opening fd 8 and before here-docs eliminates those cross-label fds.
2. `ksu_state()`: pure shell builtins — `[ -d ]`/`[ ! -r ]` `test` checks → `err`; then
   `ks_st=$( while read -r ...; do ... printf 'live'|'loading'|'other'; break; done < "$ks_mf" )`
   with `$()` exit-status check (`!= 0` → `err`, empty → `none`). Zero external `cat` or pipeline;
   preserves `err` vs `none` (fail-closed against lmkd retry).
3. `restore_enforce()`: `h_before`/`h_after` read with `IFS= read -r ... || true` builtin instead of
   `$(cat ...)` so `readback` is populated under Enforcing even when external `toybox` exec fails.
4. Native side: **unchanged**. `LOG` file appends may still stop after KSU enforces on locked-down
   policies (accepted; pipe fd 8 is authoritative since `6532ccda`).

## 3. Non-goals

- No revert to name-only `ksu_ready` (keeps the correctness property that `Live` means
  `kernelsu_init()` returned).
- No relaxation of native's `enforce_ok` fail-closed gate and no acceptance of `EACCES` as proof.
- No changes to route critical-window code or profile format.

## 4. Gates

1. `handoff_test.sh` — **PASS** (`all cases passed`), including new cases:
   - `ksu_state` with `cat`/`sleep` hidden from PATH (proves no external binary dependency), Live /
     Loading / absent (`none`) / directory (`err`) / non-writable cwd.
   - `handoff_ksu` context switch from fixture `u:r:kernel:s0` via `KSU_ATTR_CURRENT` writes
     `u:r:shell:s0`, and does not touch other contexts.
2. NDK gates — **PASS**: `make -C src ghostlock` (0 warnings), `make -C src lint-tidy` (rc=0),
   `make -C src native-host-tests` (rc=0). `tools/cmp_disasm.py` baseline `18d743f8` vs candidate:
   present targets `owner_thread` (181), `waiter_thread` (446), `consumer_thread` (495),
   `do_kernel5_fake_lock_route` (386), `do_one_write` (211) all have equal instruction counts and
   equal `layout()` (`LAYOUT-SHIFT` is annotated address operands only, from embedded script string
   size change); `MISSING` entries are `base=False cur=False` (documented control → verdict FAIL only
   from missing symbols).
3. QEMU bench — **PASSED** on exact nubia kernel + nubia `precompiled_sepolicy` + official KSU 3.3.2,
   same clean harness binary for baseline and fixed, full concatenated embedded script
   (`handoff.sh` + vendor packs), `NO_INSTR=0`, `REPORT_PIPE` opened via `$0.conf` on fd 8, script
   starting in `u:r:kernel:s0`, pipe owned by `u:r:untrusted_app:s0`, native `handoff_probe` parse and
   `ready()`/`enforce_ok` formulas simulated in C (`gate-init.c`). Full record:
   `external/port/issue105-ksu-handoff-qemu-2026-12-30/handoff-ab-gate-results.txt`.
   - Baseline `18d743f8`: module `Live` (`enf=1`) per `shell` helper, pipe got only
     `HANDOFF-TOKEN=...`, `NATIVE-SIM pass=0 ready=0 enforce_ok=0 ... script_status=0x100` (exit 1).
   - Fixed: pipe got `[+] KernelSU module loaded`, `HANDOFF-SUMMARY handoff=ok`,
     `ENFORCE-RESTORE reason=handoff before=1 wrote=1 readback=1`;
     `NATIVE-SIM pass=1 ready=1 enforce_ok=1 ... script_status=0x0`, **while `module_live=0`** —
     confirming the pipe contract closes handoff even when native's `/proc/modules` read is blind.
4. Real-device regression gate — **PASSED** (operator approved 2026-12-30). Diting skipped because its
   patched `boot_a` has KSU loaded from boot (`already loaded` path never exercises fresh `late-load`).
   Tested instead on attached fresh-late-load rigs with `adb install -r` debug APK (versionCode 1246,
   sha256 `2fd135be…f78db1`, NAS `ghostlock-builds/2026-12-30-issue105-ksu-shell-handoff/`), no partition
   flashes:
   - POCO duchamp `6.1.138` (`FYPRFEG685EQP7LJ`), direct-entry GhostLock `multicast_waiter`, 2/2 fresh
     boots `state=completed`, `su` `u:r:ksu:s0`. Native `handoff probe` read
     `token=1 module_live=0 log_loaded=1 summary_ok=1 enforce_restored=1 enforce_ok=1` — pipe contract
     carried success while native `/proc/modules` was blind.
   - OnePlus 13T `6.6.66` (`e9b70795`), direct-entry GhostLock `select_stack`, guard armed + sgpatch 3
     handlers patched, 2/2 fresh boots `state=completed`, `su` `u:r:ksu:s0`.
   - Both rigs' script did not start in `kernel:s0` (no switch log), so they verify builtin-only
     `ksu_state`/`restore_enforce` and pipe reporting on passing policies; the `kernel:s0 → shell:s0`
     switch is covered by gate 3 (QEMU nubia A/B). Both rigs restored to original prefs and clean
     unrooted boots afterwards.
   - Open: reporter retest on nubia `PQ83A01` — never mark nubia supported from QEMU alone.
