# Timer route — 6.18 GKI proxy execution disables the killable trigger unless `sched_proxy_exec=0`

**Status: established in QEMU 2026-12-18 on the CPH2695 6.18.21 Image; extractor guard
implemented 2026-12-18.** Applies to every kernel built with `CONFIG_SCHED_PROXY_EXEC=y` whose
`__sched_proxy_exec` static key defaults **enabled** (`DEFINE_STATIC_KEY_TRUE`, the 6.18 GKI
layout) when the timer trigger is `killable`. GKI 6.12 also sets `CONFIG_SCHED_PROXY_EXEC=y`,
but its static key is `DEFINE_STATIC_KEY_FALSE` (default disabled; the QEMU 6.12.69 probe reads
`/sys/kernel/sched_proxy_exec/enable = 0` without a token), so 6.12 profiles are unaffected
unless a cmdline enables it. 5.10 / 5.15 / 6.1 / 6.6 do not carry the option. On the CPH2695
device the requirement is met by the bootloader: the CPH2695 vendor_boot embedded DTBO's
`/chosen/bootargs` carries `sched_proxy_exec=0` (the `vendor_boot` header `cmdline` field itself
only carries `bootopt=64S3,32N2,64N2 nohugevmalloc bootconfig buildvariant=user`).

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

The CPH2695 `vendor_boot.img` embedded DTBO's `/chosen/bootargs` contains
`sched_proxy_exec=0` (the kernel setup hook in `kernel/sched/core.c` clears the static key at
boot). The sysfs toggle `/sys/kernel/sched_proxy_exec/enable` is one-way **enable**, so the
boot cmdline is the only way to turn proxy execution off. `/sys/kernel/sched_proxy_exec/enable`
also reads back the live state (`0` when disabled) and can be used as a runtime probe.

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

## Extractor guard (2026-12-18)

The extractor now refuses to emit a timer block unless the proxy-execution dependency is proven
satisfied:

- **Condition:** the image's embedded IKCONFIG has `CONFIG_SCHED_PROXY_EXEC=y`, the timer
  analysis derived `timer.trigger = killable`, and the effective state is enabled. The effective
  state is the last valid cmdline token, else the image's static-key default, read from
  `__sched_proxy_exec` (`enabled` word = 1 in `.data`; 0 in `.bss` — the 6.12 layout). The
  initial word is read from the Image with the image-relative symbol offset; an unreadable or
  non-0/1 key fails closed.
- **Command-line sources:** the Android boot header `cmdline` (v3/v4 offset 44), the
  `vendor_boot` header `cmdline`, the `vendor_boot` embedded DTBO `/chosen/bootargs`, and
  `dtbo.img` `/chosen/bootargs`; the Image's built-in `CONFIG_CMDLINE` is composed in kernel
  order (`CONFIG_CMDLINE_FORCE` alone, `CONFIG_CMDLINE_EXTEND` prepended, otherwise the
  bootloader line replaces it). The CPH2695 token is in the vendor_boot embedded DTBO.
- **Parsing:** mirrors `setup_proxy_exec()` + `kstrtobool()` — the last valid
  `sched_proxy_exec=` token wins; `0`/`n`/`N`/`f`/`F`/`off` disable, `1`/`y`/`Y`/`t`/`T`/`on`
  or a bare token enable; malformed values are ignored (leaving the previous state); no token
  leaves the image's static-key default.
- **Decision (updated 2026-12-19):** whenever `CONFIG_SCHED_PROXY_EXEC=y` and the trigger is
  `killable`, the command line must be *settled* before the timer block is emitted — the
  static-key default is not enough, because a bootloader token can flip it either way. With
  boot header v3/v4 the carriers are complete only when `vendor_boot` is supplied and parsed
  (its header cmdline and embedded DTB `/chosen/bootargs`; `dtbo` supplies the DTB when
  `vendor_boot` has `dtb_size=0`), and the Image's IKCONFIG supplies `CONFIG_CMDLINE` — without
  IKCONFIG the Image fails closed (the static key's symbol presence still says the config is
  on). A `/proc/cmdline` reading is not part of the offline extractor. When the effective state
  is enabled (or the initial word cannot be read), the timer fragment/evidence/pipeline is
  omitted with a warning naming the reason. On a patched-native image (`facts_only`), the
  extractor exits 6 with the guard reason instead of producing a timer-only profile; on an
  image with a feasible native route, the native profile is still emitted without a timer
  block. The same completeness rule now gates the dynamic `task_struct` size — see
  [`timer-dynamic-task-struct-size.md`](timer-dynamic-task-struct-size.md).
- **Integration:** extracting the CPH2695 Image with
  `devices/OP5EBBL1/{vendor_boot.img,dtbo.img}` logs
  `info: timer: sched_proxy_exec=0 found in vendor_boot dtb /chosen/bootargs
  (sched_proxy_exec=0)` and emits the timer block; flipping the token in a copy to
  `sched_proxy_exec=1` drops the timer block and exits 6 with the guard reason. Re-running the
  full store derivation (all 72 option-bearing entries, baseline vs guarded extractor, on
  temporary store copies) produces identical options for every entry. Unit tests cover the
  `kstrtobool` spellings, last-valid-wins, malformed tokens, static-key default true/false/BSS/
  unreadable, absent/no-cmdline cases, boot/vendor_boot/DTBO cmdline extraction and the
  non-applicable cases.

The runtime sysfs probe remains a useful complement (the timer tool currently does not read
`/sys/kernel/sched_proxy_exec/enable`; a ROM's SELinux policy may deny a shell read). The
extractor guard works offline from the image and sidecars; `sched_proxy_exec=0` in the boot
cmdline is the underlying boot-time guarantee.

## Scope / if a 6.18 device does not pass the token

On a proxy-exec-enabled 6.18 device without `sched_proxy_exec=0`, the current trigger (SIGKILL
sent after the exec thread is blocked on the mmap read lock) will miss, and the extractor guard
refuses to emit the timer route. Working there would need another trigger order — e.g. arranging
the fatal signal to be pending before the waiter enters its `blocked_on`/schedule path, or
clearing `blocked_on` on wake — which is not implemented. See also
[`timer-killable-ordered-release-plan.md`](timer-killable-ordered-release-plan.md) and
[`timer-h1-arm-plan.md`](timer-h1-arm-plan.md).
