# KSU handoff exec path (`ksud` probe vs lmkd bind mount) — OnePlus non-regression PASS

Date: 2026-12-29. Branch `fix/ksu-handoff-exec-path` (worktree `ghostlock-wt-ksu-exec`), base
`document` commit `d01a3e7a`. Tracks `Haoyu-UT/sesame-root` issue #94 (split from issue #4,
comment 8157282737).

## Motivation and cause

Reporter on Samsung A16 (`6.12.23-android16-5-abA165MUBS6CYL1-4k`), Sesame `1.2+1166`:
DirtyFrag succeeded (`uid=0(root)`, `context=u:r:sec_system_init_shell:s0`, SELinux permissive,
blocks restored), then the KernelSU handoff failed at the preflight probe
`/data/local/tmp/ghostlock-ksud-<pid> late-load --help` with `rc=137` (SIGKILL, empty stdout)
and returned `4` (`KernelSU late-load interface missing`) before `ksud late-load` ran.

Regression introduced in `918ad560` (first shipped in r12; the reporter's working run was on
build 699 from 2026-11-09). That commit treated `/data/local/tmp` as the universally exempt
exec path: it is the exemption for **OPPO** guards (which block `/data` execs outside it), not
for **Samsung DEFEX** (safeplace whitelists system paths and kills `/data` execs). The
existing DEFEX workaround (bind-mount over `/system/bin/lmkd`) ran only after a `late-load`
that never became Live, which the early `return 4` made unreachable.

## Change summary (`src/core/handoff/handoff.sh`)

- Probe `$hk_run` (`/data/local/tmp/...`) first via `handoff_ksu_probe`; if it fails, retry the
  probe through `mount --bind "$hk_run" "$HANDOFF_LMKD_TARGET"` (`/system/bin/lmkd`).
- Keep the bind mount only if the probe through it passes, set `hk_exec` to that path, and run
  `boot-info current-kmi` and `late-load` on the **same** `hk_exec` path. Unmount lazily with
  `umount -l` right after `late-load` returns (running ksud keeps its exec'd inode).
- `KernelSU late-load interface missing` (return `4`) now applies only to non-signal probe
  exit (`rc < 128`). If probes were signal-killed (`rc >= 128`) and the bind-mount probe could
  not run, attempt `late-load` once without `--package-name`.
- Skip the post-`late-load` lmkd retry when `late-load` already ran on `HANDOFF_LMKD_TARGET`.
- `HANDOFF_LMKD_TARGET` defaults to `/system/bin/lmkd`; like `HANDOFF_EXEC_DIR` it is
  overridable for the host harness only. No Kotlin/Native contract, wire format or attack
  window code changed.

## Static and host gates

- `sh -n src/core/handoff/handoff.sh src/core/handoff/handoff_test.sh`: pass.
- `sh src/core/handoff/handoff_test.sh`: all 17 cases pass (1–13 unchanged, plus):
  - 14 `no_mount_when_data_ok`: `/data/local/tmp` probe works with mount stubbed to succeed —
    `mount`/`umount` never called.
  - 15 `defex_killed_probe`: stub `ksud` self-`SIGKILL`s from any path other than the lmkd
    target (`rc=137` on `/data` probe) — script mounts lmkd, re-probes `--help` and runs
    `late-load --kmi` both via the lmkd target, module Live, exactly one `late-load --kmi`,
    target unmounted afterwards.
  - 16 `defex_killed_no_mount`: `ksud` SIGKILLed everywhere and mount unavailable — no false
    `KernelSU late-load interface missing`, `late-load` attempted (`late-load exit=137`),
    handoff fails cleanly as module-not-loaded.
  - 17 `no_interface_mount_ok`: `late-load --help` exits `1` on both paths with mount
    available — refused as interface missing, `late-load --kmi` never invoked, lmkd target
    unmounted.
- `make -C src native-host-tests`: all targets pass.
- `make -C src ghostlock timer` (ONDK r30.1): zero warnings.
- `make -C src lint-tidy`: exit 0 (0 findings).
- `tools/cmp_disasm.py` (`LLVM_OBJDUMP` = ONDK r30.1 `llvm-objdump`, baseline `make -C src
  ghostlock` before edits vs after): identical instruction counts on every present target
  (`owner_thread` 181, `waiter_thread` 446, `consumer_thread` 495,
  `do_kernel5_fake_lock_route` 386, `do_one_write` 211), only annotated `.rodata` address
  operands differ (embedded script string changed size); `run_main_route_threads` and
  `multicast_*_worker` report `MISSING base=False cur=False` on both binaries.

## OnePlus 13T non-regression gate (PASS)

- Device: OnePlus 13T (`e9b70795`, `PKX110_16.0.2.400(CN01)`), kernel
  `6.6.66-android15-8-g29d86c5fc9dd-abogki428889875-4k`, retail-locked,
  `oplus_secure_guard_new` armed, ReSukiSU `com.resukisu.resukisu` installed. Fresh boot id
  `469345b7-94bf-4438-8489-42faaf04af70` (after a clean reboot to clear residue from an earlier
  app run on that boot).
- Why direct timer: the first attempt through the app (`series-run.sh` + `driver-shizuku.sh`,
  APK build 1228) failed before handoff at `Shizuku UserService did not connect within 3s`
  (×3), then fell back to the GhostLock UMH pipeline which reported `KernelSU ready` from a
  stale Dec 17 `ksu_log_path` and ended without a terminal line (`kernelsu` never present in
  `/proc/modules` afterwards). That is a separate pre-existing UMH-fallback issue, not this
  change; `handoff_ksu` had not written a new log in that run.
- Command: `build/native/timer` (built from this branch, embeds the patched `handoff.sh`)
  pushed to `/data/local/tmp/ksu-exec-gate/timer` and run as shell (`u:r:shell:s0`) on a fresh
  boot with `--run run.json --verdict-stderr`, where `run.json` is the app's own schema-4 timer
  document for this kernel with `work.dir=/data/local/tmp/ksu-exec-gate/work`,
  `work.guard_assets=/data/local/tmp/ksu-exec-gate/sgpatch` (containing this repo's
  `app/src/main/assets/modules/sgpatch-android15-6.6.ko`), and `handoff.targets` = the
  ReSukiSU `ksud` entry. After it parked holding the fake cred page (expected), the phone was
  cleanly rebooted (not SIGKILLed) and the staging directory removed.

Result (1/1 completed):
- `sgpatch: present=oplus_secure_guard_new armed=1 ... 3 handler(s) patched`, readback
  `d503245f d2800000 d65f03c0` (3-word BTI-safe form).
- `worker uid=0 euid=0 ctx=u:r:kernel:s0`, `selinux repair ... enforce=0`, `stage tail: enforce=1`.
- Handoff lines:
  - `ksud exec copy: /data/local/tmp/ghostlock-ksud-12631`
  - `late-load interface confirmed (rc=0 --kmi=1 --allow-shell=1) path=/data/local/tmp/ghostlock-ksud-12631`
  - `kmi: manager answer 'android15-6.6' (resolver 'android15-6.6')`
  - `late-load exit=0`
  - No `retrying via ... bind mount` line: the OPPO-exempt `/data/local/tmp` path was used
    unchanged and no bind mount was created.
- `GLKVERDICT 1 0`; post-run `/proc/modules` shows `kernelsu ... Live`, `/sys/fs/selinux/enforce`
  is `1`, `su -c id` = `uid=0(root) gid=0(root) ... context=u:r:ksu:s0`, `/proc/mounts` has no
  `lmkd` mount, and `su -c ls -la /system/bin/lmkd` shows the stock binary (`-rwxr-xr-x 1 root
  shell 112352`, mtime 2025-12-06).

## Not verified / open

- Samsung DEFEX itself is not reproducible on QEMU (proprietary Samsung kernel LSM plus secure
  world dependencies; GKI QEMU Images lack it) and no Samsung unit is on hand here. Host cases
  15–17 simulate the SIGKILL contract, and the OnePlus gate proves the OPPO/non-DEFEX path did
  not regress. The Samsung A16 live gate remains open on issue #94 for the reporter to run.

## Build artefacts

- Debug APK `Sesame-v1.2(1228)-arm64-v8a-debug.apk` (built from this branch) archived on NAS:
  `ghostlock-builds/2026-12-29-ksu-exec-path/` with `BUILD.txt` (md5
  `e00167df3fb476afb7b77362e3c9143b`). It remains installed on the OnePlus 13T (`e9b70795`).
