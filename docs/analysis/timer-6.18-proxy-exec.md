# Timer route — 6.18 GKI proxy execution disables the killable trigger unless `sched_proxy_exec=0`

**Status: established in QEMU 2026-12-18 on the CPH2695 6.18.21 Image; no code change in this
slice.** Applies to every 6.18 kernel built with `CONFIG_SCHED_PROXY_EXEC=y` (GKI
`android17-6.18` has it; 5.10 / 5.15 / 6.1 / 6.6 do not). On the device the requirement is met
by the bootloader: the CPH2695 `vendor_boot` cmdline carries `sched_proxy_exec=0`.

## What happens with proxy execution on

The killable trigger relies on a pending group `SIGKILL` making
`exec_mmap()`'s `mmap_read_lock_killable(old_mm)` return `-EINTR` after `de_thread()`, so
`begin_new_exec()` fails before its successful-exec cleanup
(`posix_cpu_timers_exit(me)` / `exit_itimers(me)`).

With `CONFIG_SCHED_PROXY_EXEC=y` and its static key enabled (the GKI default,
`DEFINE_STATIC_KEY_TRUE(__sched_proxy_exec)`):

1. `rwsem_down_read_slowpath()` sets `current->blocked_on = sem` (type `BO_T_RWSEM`) whenever a
   writer holds the lock, then calls `schedule_preempt_disabled()`. The scheduler treats such a
   task as a blocked donor and keeps it on the runqueue; it does not run its own loop code.
2. `complete_signal()` handles the `SIGKILL`: it sets `pending.signal` SIGKILL and
   `TIF_SIGPENDING`, and `wake_up_state()` returns 1. The task's `blocked_on` is **not** cleared
   by the signal wake.
3. The writer releases the mmap write lock; `rwsem_mark_wake()` sets `waiter.task = NULL`, marks
   the waiter `PROXY_WAKING`, and hands the lock over. The waiter finally runs, and its loop's
   first check is `if (!smp_load_acquire(&waiter.task)) break;` — it exits with the lock acquired
   *before* `signal_pending_state()` is reached.
4. `down_read_killable()` therefore returns `0`, `exec_mmap()` succeeds, and the
   successful-exec path of `begin_new_exec()` dequeues the timer node while the `k_itimer` is
   still allocated. At reap the queue is empty, so no `rb_erase` touches reclaimed memory and
   the write never lands. The failure looks like a clean exec success (the pending SIGKILL kills
   the process only after exec), not a crash.

## What the device does

The CPH2695 `vendor_boot.img` command line contains `sched_proxy_exec=0` (the setup hook in
`kernel/sched/core.c` clears the static key at boot). The sysfs toggle
`/sys/kernel/sched_proxy_exec/enable` is one-way **enable**, so the boot cmdline is the only
way to turn proxy execution off. `/sys/kernel/sched_proxy_exec/enable` also reads back the live
state (`0` when disabled) and can be used as a runtime probe.

## QEMU consequences

`scripts/qemu-timer-run.sh` passes `sched_proxy_exec=0` by default (a hand-rolled QEMU boot
must include it). A 6.18 QEMU boot without the token starts with `sched_proxy_exec: enabled`
and will show plant `HIT frag`s and reaps but no write (and no `timerqueue_del` from
`release_task`).

With `sched_proxy_exec=0` added to the guest cmdline (`EXTRA="sched_proxy_exec=0 …"`), the same
exact Image, profile and timer binary reach the intended path:

- `panic_on_warn=1` oracle: `timerqueue_del+0x68` ← `posix_cpu_timers_exit+0x60` ←
  `release_task+0xd4` ← `wait_consider_task` (the `RB_EMPTY_NODE` WARN on the mode-2 payload,
  immediately before `rb_erase_cached()`).
- `panic_on_warn=0`: fake-cred and selinux-ptr plants reap and execute; the selinux-state
  pointer lands and the next exec faults in `security_compute_sid` in a policy-less guest.

This is not a patched kernel and not a payload/offset problem: `begin_new_exec()` still has
`exec_mmap()` before the POSIX-timer cleanup and the upstream reorder is absent.

## Scope / if a 6.18 device does not pass the token

On a proxy-exec-enabled 6.18 device without `sched_proxy_exec=0`, the current trigger (SIGKILL
sent after the exec thread is blocked on the mmap read lock) will miss. Working there would
need another trigger order — e.g. arranging the fatal signal to be pending before the waiter
enters its `blocked_on`/schedule path, or clearing `blocked_on` on wake — which is not
implemented. See also [`timer-killable-ordered-release-plan.md`](timer-killable-ordered-release-plan.md)
and [`timer-h1-arm-plan.md`](timer-h1-arm-plan.md).
