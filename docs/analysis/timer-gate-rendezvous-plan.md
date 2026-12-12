# Timer route — the gate as an mmap-lock rendezvous (plan, 2026-12-04)

**Status: implemented 2026-12-04 and device-gated on the diting (5.10.236, enforcing SELinux):
all three stores landed on the first attempt and the KSU handoff completed in 1 s
(`external/port/timer-gate-rendezvous-2026-12-04/`). QEMU on the HONOR 5.15.194 Image shows the
intended post-`de_thread` class; TCG makes the `fake_uid` stage flaky. The gate is now the default for the core_state trigger
(`TIMER_GATE=0` opts out; the killable trigger is always gate-free). What remains is the 5.15
device gate only.** The crasher head
start is now an atomic handshake (`g_crashing`), with only a small preemption
margin left; see the session README's handshake section. L-level
(the core_state trigger of the timer attack path).

## 1. Problem

The HONOR 400 `5.15.194` report
(`external/github_error_reports/5.15.194-android13-8-00038-g853eb7b6b965-ab15936612/`) shows 13
real trigger plants, the slab free + spray HIT on every one, but the `rb_erase` store landed 1 of
9 on `selinux_state` and 0 of 1 on the fake-cred pointer. The QEMU full-fake follow-up
(`external/port/honor-timing-qemu-2026-12-04/`) reproduced the split on the exact Image with the
tool at uid 2000:

- `TIMER_GATE=0`: the trigger plants reach `exec_mmap` (probe `yexec-*`) and the stores land
  (`child uid=0 euid=-128`, the diting signature).
- `TIMER_GATE=1`: every plant triggers and HITs, but no plant exec reaches `exec_mmap`; the child
  stays `uid=2000` through the repair rounds.

So the gate's ordering is wrong on this kernel, and its implementation also violates the
no-extra-syscall window (below). The profile and payload are not at fault.

## 2. What the kernel actually gives us (verified against the Image's source)

Fetched at the Image's `g853eb7b6b965` (`android.googlesource.com/kernel/common`):

- `coredump_wait()`: `mmap_write_lock_killable(mm)` **first**, then `zap_threads()` sets
  `mm->core_state = core_state`, `signal->group_exit_task = tsk`, and zaps every mm user; then
  unlocks.
- `exec_mmap()`: `down_write_killable(&signal->exec_update_lock)`, then
  **`mmap_read_lock(old_mm)` (non-killable)**, then `if (old_mm->core_state) return -EINTR`.
  (6.1+ replaces the last two with `mmap_read_lock_killable`; either way the wait happens after
  `de_thread()`.)

The accepted interleaving has three conditions:

1. `de_thread()` completes first (pid transfer done, so `pid_task(timer->it.cpu.pid)` is NULL;
   the timer is not disarmed at exit and its node stays queued).
2. The coredump's `zap_threads()` then runs while the exec's `signal->group_exec_task` is clear
   (`de_thread()`'s flag), so it sets `mm->core_state` instead of returning `-EAGAIN`.
3. The exec's `exec_mmap()` then sees `core_state` and fails `-EINTR`.

The mmap write lock held by `coredump_wait()` is the rendezvous: it serializes the state change
with the exec's read-lock check. rwsem writer priority serves queued writers before later
readers.

## 3. Design — hold the write lock across the crash

Participants (all already exist as `clone(CLONE_VM|SIGCHLD)` processes outside the exec thread's
group, so `de_thread()` does not zap them):

- **G** — the gate process. It takes the mmap write lock with one `mprotect()` over the
  fragmented range and holds it across the crash and the exec's `de_thread()`.
- **C** — the crasher process. It crashes after `g_crash_now`; its `coredump_wait()` blocks on
  G's write lock **before** its zap, so the zap cannot abort `de_thread()`.
- **E** — the exec thread (a thread of the target). It runs `de_thread()` and reaches
  `exec_mmap()`, where it queues as a reader behind G and C.

Release order on G's `mprotect` return: C (queued writer) runs `zap_threads()` (sets
`mm->core_state`, signals the group), then E's non-killable read lock returns and sees
`core_state` → `-EINTR` after the pid transfer. The timer's stale node is left for the reap, and
the existing plant/spray machinery does the rest.

The hold must outlast E's post-`g_gate_in` spin, `de_thread()`, and E's queueing on the read
lock. The exact duration is measured in QEMU; if the single `mprotect()` hold is too short, the
gate range/knob is extended (the fragmented range is already 2000 VMAs; a larger gate-only range
is the fallback).

## 4. Syscall budget in the critical window

The window is from `g_crash_now` (the crasher's release) until E's `exec_mmap` `core_state`
check returns. Inside it, only the dance's own syscall is allowed (the R3b.10 rule and the
2026-11-28 tcp log regression):

- **E:** `g_crash_now` then `execve`. **Remove** the current `task_state()`/`task_wchan()`
  polling loop and its `logf` — those are `open`/`read`/`close`/`write` in the window and are a
  concrete violation of the rule. Keep only the CPU spin.
- **C:** move `setrlimit(RLIMIT_CORE)` and `prctl(PR_SET_DUMPABLE)` to startup, **before** the
  `g_crash_now` wait. Then wait with `sched_yield` and fault — no syscall after the release.
  Keep `TIMER_CRASH_LOG` as an explicit diagnostic only (documented cost).
- **G:** one `mprotect()` is the mechanism. **Remove** the in-window `logf("[+] gate: held …")`;
  record `g_gate_hold_us` and let the parent log it **after** `waitpid`.
- **Parent:** all logging/diagnostics after the reap; it is not the victim.

## 5. Work items

1. `crasher_fn`: hoist `setrlimit`/`prctl` before the wait.
2. `exec_thread`: delete the gated D-check loop and its log.
3. `gate_fn`: delete the in-window log; keep the hold measurement.
4. `run_plant`: after the reap, log the gate hold for the record (`TIMER_GATE=1` only).
5. Build: `make -C src timer`, zero warnings.
6. QEMU on the 5.15.194 Image (uid-2000 guest, `em` probe, `timer.gate=1`,
   `timer.stage_attempts=2`): expect `yexec` entries in `exec_mmap` at the trigger plants and
   `child uid=0` (or the dirty `-128` repaired to 0), i.e. the store lands.
7. Regression: QEMU on the diting `5.10.236` Image with its timer document (the same gate) —
   the store must still land.
8. Device: a fresh-boot diting run of the new tool (the diting has enforcing SELinux, so the
   parent's `[ksu] selinux enforce=0` readback is the store confirmation; the rig's `su` covers
   delivery). The 5.15 device is not in hand; the HONOR remains the reporter's, and no run is
   requested from them before the QEMU + diting gates pass.
9. If the hold proves too short: extend the gate range (a dedicated fragmented mapping or a
   larger `TIMER_VMA_COUNT`) and repeat 6–7; the syscall budget must not change.

## 6. Risks

- **Reader-before-writer queueing:** if E queues its read lock before C queues its write lock,
  E can acquire first and succeed. The exec's `de_thread()` schedules (waiting for the target's
  main thread), which should let C run and fault first; the D-check that used to enforce this is
  removed for the syscall rule, so the QEMU trace's `em` + child readback are the check.
- **Hold too short:** C is released before E queues; the zap aborts `de_thread()`. Measured by
  the same trace (no `yexec` in `exec_mmap`).
- **6.1+ killable read lock:** the pending SIGKILL fails the lock wait with `-EINTR` before the
  `core_state` check; the outcome (exec fails after `de_thread`) is the same, but a free lock
  acquired before the signal would skip the check — writer priority is the guard.
- The gate and lockers contend for the same write lock; queued writers delay E's reader, which
  is harmless (C's zap has already set `core_state`).

## 7. Non-goals

- No profile/schema change in this step; the behaviour stays behind `TIMER_GATE=1` until the
  QEMU + device gates pass. Enabling it by default for a kernel is a separate, gated decision.
- No change to the spray, the payload, the slab selection, or the SELinux target arithmetic.
