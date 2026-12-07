# Timer route — killable-trigger timing stamps and helper self-timeout (plan, 2026-12-07)

Level: **L** — timer attack path (the exec/killer choreography and the helper lifecycle).
Operator approval: this session, for the two items below ("fix the points I have said yes,
and observe the timings in this killable trigger").

**Status 2026-12-07: implemented and device-gated.** Builds `640b11ed…` (stamps + pre-go
timeouts) and `8f060cb4…` (adds the killer's ESRCH deadline) each ran a 3-boot fresh-boot
series on the OnePlus 13T `6.6.66`: 6/6 completed, all 18 stage stores landed (one plant
burst-missed and was retried before its store), child `uid=0`, handoff ok, enforcing
restored; no timeout line fired. The measurement contradicts the original hold hypothesis (see
Measurement). **App entry:** the same HEAD tool through the app's timer-via-Shizuku entry
(HEAD APK build 1023 installed on the rig, screen on, app foreground, Shizuku manager running)
completed 1/1 with the allocator's S1 layout, `vma range: 2000`, the new `[stage]` line
(`kd=7552`), sgpatch, and `HANDOFF-SUMMARY handoff=ok` — so the product entry is not a
confounder on this rig. The run record (root repo, not shipped with the
fork) is `external/port/timer-killable-timing-2026-12-07/`.

## Why

The `#11` report (Xiaomi 15T Pro, 6.6.118 killable) shows the plant's payload HITs but the
`rb_erase` stores miss (1/25 SELinux plants), and one retry then hangs for 600 s. Two gaps
came out of the investigation:

1. **The killable shape is not instrumented.** `stage_mark(1)` is inside the core_state gate
   branch and stages 2–3 are core_state-only; a killable run stamps only stage 4 (entering
   `execve`) and stage 5 (its return). The killer's group SIGKILL — the event that must land
   while the exec is in `exec_mmap`'s `mmap_read_lock_killable` — is not timestamped at all.
   A HEAD build therefore cannot say whether the kill trails the exec's `execve` by more or
   less than the locker hold it must beat.
2. **A helper killed with its target never exits.** On a plant that fails before `g_go`
   (e.g. `victim not captured (recs=0)`), `locker_fn` is still in
   `while (!atomic_load(&g_go)) sched_yield();` with no `g_stop` check and no timeout. The
   `CLONE_VM` helpers are separate processes, survive the target's death, keep the shared mm
   and their copies of the inherited descriptors — including the leak child's go-pipe write
   end. The parent's `waitpid(C)` then never returns, no verdict line is printed, and only
   the app's 600 s guard ends the run (measured in `#11`). The unknown killer's pre-go wait
   has the same shape.

## Change 1 — stamps (diagnostic)

`struct plant_stage` gains `t_kill` (ns), `kill_ret` and `kill_errno`.

- `killer_fn` stores `now_ns()` immediately **before** the group `tgkill(SIGKILL)` and the
  syscall's return/errno immediately after. The killer is a `CLONE_VM` child of the target
  and sees the stage page.
- The killable exec thread marks three points it currently skips, reusing `t[1..3]` with a
  trigger-dependent meaning:
  - `t1` after the ack, before the 4,096 `timer_create` calls;
  - `t2` after the timer block, before the ids write;
  - `t3` after the locker-started wait, before the 5M spin;
  - `t4` remains "entering execve", `t5` "execve returned".
  Core_state keeps `t1` gate-in, `t2` crash released, `t3` crasher seen.
- `log_plant_stage` prints, in every plant:
  - `kill` — `t_kill` relative to `t1` (or absolute when `t1` is unset);
  - `kd` — `t_kill − t4` in µs: the killer's latency after the exec entered `execve`, the
    number the locker hold must beat;
  - `kz` — the parent's observation time minus `t_kill` in µs: the kill→zombie latency at
    the zombie log, kill→reap at the reap log;
  - `krc`/`kerr` — the group `tgkill` return and errno (a failed kill is a plant failure).

Constraints (unchanged from the preflight plan): `now_ns()` is a vDSO read and the fields are
plain atomic stores; no syscall is added to the window. The killable checkpoints are before
the execve call; the killer's stamp is before the `tgkill` it already issues.

## Change 2 — bounded pre-go waits (lifecycle)

`locker_fn` and `killer_fn` wait for `g_go`/`g_exec_tid` with a 5,000 ms deadline
(`HELPER_WAIT_MS`). On timeout they log one line and `_exit(0)`, which closes their
descriptors and releases the shared mm. The normal wait is the parent's capture/arm
(~15–26 ms from the ack to the lockers' start in the measured series), so the deadline is two
orders of magnitude above it; the timeout path only runs when the plant is already dead.

The killer's ESRCH poll (`tgkill(tgid, tid, 0)` until the exec tid vanishes) has the same
unbounded shape and gets the same deadline: if the tid never vanishes, it logs and `_exit(0)`
without issuing the group SIGKILL. In a normal plant the ESRCH arrives with `de_thread`
(milliseconds).

Not changed: the core_state helpers (`crasher_fn`, `gate_fn`, `sentinel_fn`) keep their
current waits; they have the same pattern but no observed hang. The leak-pipe close in the
plant child and a bounded `waitpid(C)` are recorded as possible follow-ups, not in this
change.

## Measurement (the observation the operator asked for)

One killable rig — the OnePlus 13T `e9b70795`, `6.6.66-android15-8-…-4k`, the store's v3
document, ReSukiSU targets, mode `fake`, one fresh boot per run, tool run directly from
`adb shell` (the series protocol).

Per plant, read from the new `[stage]` line: `t2−t1` (4096 timers), `t3−t1` (ids + parent
capture + go), `t4−t3` (spin + arm), **`kd`** (execve→kill), **`kz`** (kill→zombie), plus
`krc/kerr`. The report's hypothesis was that the 2,000-VMA hold (≈0.8 ms on this kernel) is
comparable to the killer's latency after `execve`, and that a larger hold covers it.

**Measured (2026-12-07, first 3-boot series, tool `640b11ed…`):** 3/3 completed, every
SELinux store first-try, child `uid=0` at round 0, handoff ok, `enforce=1` restored. Nine
plants:

| quantity (µs, relative to the ack) | observed |
|---|---|
| t2 (4096 `timer_create`) | 7,751–13,498 |
| t3 (ids + parent capture + go, lockers in) | 14,949–25,796 |
| t4 (entering `execve`) | 60,977–93,413 |
| **kd (execve → group SIGKILL)** | **2,331–160,352** (median ≈ 10.7 ms) |
| kz (kill → zombie detection) | 3,812–19,832, one 198,320 outlier |
| `krc`/`kerr` | 0/0 in every plant |

The hypothesis is **not supported on this rig**: the kill trails `execve` by up to 160 ms,
far beyond the 0.8 ms hold, yet the chain lands every time. The reason is the killer's ESRCH
gate: the group SIGKILL is dispatched when the exec thread's old tid vanishes, which is the
same `de_thread` completion that unblocks the exec's `exec_mmap`; `kd` is dominated by the
old leader's exit (which itself queues on the mmap lock behind the lockers), not by a
post-window killer latency. The hold only has to be present at the instant of the exec's
`mmap_read_lock_killable`, and 2,000 VMAs × 3 lockers supplies that here.

The allocator chose the S1 CPUs for the layout (`victim=0, log=1`, lockers on 2–5) and marked
the fast 4.32 GHz CPUs 6/7 `S3 paused` (`ctl 0/2`), unlike the 2026-11-29 series' victim=6.
The run is therefore also the 2,000-VMA default's first multi-boot check on this rig: no
regression. The second 3-boot series with the ESRCH-bounded killer (`8f060cb4…`) completed
3/3 as well (10 plants, one burst-miss retry); the same `kd`/`kz` ranges, no timeout line.
Across all 19 plants: `kd` 2.1–199.5 ms (median 10.7 ms). The first plant of a run is usually
the slow one — five of six runs read 145–199 ms there (A run-1 is the exception, 14.6 ms) —
while later plants read 2.1–16.3 ms.

The run must keep the route's completion rate (the 2026-11-29 series: 10/10 on this rig) and
the store rate (10/11 SELinux plants). A run that changes the rate is a regression, not a
measurement.

## Gates

- `make -C src timer` with zero warnings (the timer target; the host suite and `lint-tidy`
  for the shared sources), `make -C src native-host-tests`.
- The disassembly gate. `tools/cmp_disasm.py`'s target set is the native exploit's, so the
  timer gate is the same comparison run directly with `llvm-objdump` on the timer's functions
  (baseline = `HEAD:src/timer/timer.c` built with the same command). Counts
  (`640b11ed…`, pre-ESRCH-bound): `exec_thread` 284→326, `killer_fn` 47→96, `locker_fn`
  96→120, `gate_fn` 171→171, `crasher_fn` 106→106, `run_target` 470→470. The only new callees
  are `clock_gettime` (vDSO), `stage_mark` and the timeout-path `logf`/`_exit`; the `syscall`
  callee sets are unchanged (execve / 2× tgkill / mprotect). The final build
  (`8f060cb4…`) adds the killer's ESRCH deadline: `killer_fn` 47→113, same callee rules.
- The device series above; a session record under `external/port/timer-killable-timing-2026-12-07/`
  with the per-plant lines.

## Rollback

The fields are additive; the checkpoints are guarded by
`TRIGGER != TRIGGER_CORE_STATE`; the timeout is one constant. Reverting the commit restores
the old binary; no profile, wire or store change.
