# Timer, core_state trigger — hardening the sampled `D` arm (plan, 2026-12-15)

**Status: approved 2026-12-15 (operator); implemented on branch `feat/timer-corestate-d-arm`
(stacked on the killable `d`-arm phase-check slice `feat/timer-d-phase-check` @ `5270b1e4`;
it merges after that slice is in `document`) and the host + device gates passed** — see §12.
Scope: the **core_state** trigger (5.4/5.10/5.15 family, 21 shipped profiles). The killable
trigger's phase check is already done; this plan reuses its helpers.
**2026-12-16 addendum (§14):** the RC5 S2 classification was run in QEMU on the exact HONOR
5.15.194 Image; the cause is an old-mm user fault in the takeover after the gate owns the lock,
and the fix (pre-fault the takeover's post-gate user pages before the gate is armed) is
implemented on branch `feat/timer-corestate-exec-prefault` and QEMU-gated; the HONOR-phone device
gate is still open.

This plan answers the five root causes (RC1–RC4 are code in this slice; RC5 is a bounded
research gate with no unproven schedule shipped). It is written in plain words; the glossary at
the end maps the words to the usual names. Line numbers refer to `5270b1e4`.

## 1. The root causes and what happens to each

| root cause | severity | core_state symptom | fix in this slice |
|---|---|---|---|
| **RC1** the arm decision uses a generic, phase-blind `'D'` | High | a post-exchange `D` (the dying process's `exit_mm`, the takeover's exec read, any wait) arms the second hold after the first hold returned and releases the crash 1 ms later — the 2026-12-10 handoff-window race; `'D'` is any uninterruptible wait and wchan is only recorded | **§2** arm only on a proven pre-exchange `D` (the killable rule, applied to core_state); no wchan gate (the phase is the discriminator) |
| **RC2** helper processes and the shared stage page outlive a failed plant | High | on the exec-succeeded path only the crasher is killed; gate/locker helpers are separate `CLONE_VM` processes that spin forever and a stale slot-0 helper wakes on the next plant's shared `h2_go` and writes stamps into it | **§3** one process group per plant + whole-group kill on every teardown path; a per-plant generation on the shared page so a stale helper cannot act; fail-closed arm wait shortened |
| **RC3** timing guards tied to a cross-process stamp | Medium | the crash is released `t_h2_arm` + 1 ms; the stamp only proves the slot-0 helper began, not that its writer is queued (the 5.10 rwsem writer first optimistic-spins, then queues and sleeps `D`); the arm wait is 200 ms against the killer's 50 ms and slot 0's 5 s; the arm sample itself is an unpinned parent thread sleeping 200 µs per loop (gaps up to ~58 ms seen) | **§4** release on the observed queue entry: wait for the slot-0 helper's state `D` (its writer is in the rwsem wait list behind the leader's read) instead of a 1 ms sleep; the late-arm precondition `t_h2_arm < t_h1_end`; one shared 50 ms arm-wait constant; the observer's scheduling (spare CPU + spin window) and a wider first-hold window as the timing levers |
| **RC4** the phase witness is two reads | Low today, blocks RC1 | `state` comes from `/proc/<T>/stat`, the comm from a later `/proc/<T>/comm` read; the exchange can complete between them (a good pre `D` is labelled post; a failed read is post); the exchange latch is consulted by the probe, but the comm is still a separate, later read | **§5** read state and comm from the same `/proc/<T>/stat` buffer (the stat carries `(comm)`); the latch stays |
| **RC5** no second arm exists for core_state | Medium (structural) | all 21 core_state profiles rest on this one sampled observation; the `h1` arm is invalid for core_state (the crash is an mm writer; the 2026-12-10 refutation) | **§7** observability + a research gate (S1/S2 classification, candidate directions); no new schedule ships without its own design, QEMU proof and device gate |

## 2. RC1 — arm only on a proven pre-exchange `D` (both triggers)

**Change.** In `leader_observer`'s `D` block (`src/timer/timer.c:2799-2827`), the arm condition
drops the killable-only guard:

- today `timer.c:2824-2826`: `if (TRIGGER != TRIGGER_CORE_STATE && timer_d_arm_ok(g_arm_mode, phase))`
  sets `h2_go`;
- after: `if (timer_d_arm_ok(g_arm_mode, phase))` — `timer_d_arm_ok()` (`timer/arm_mode.h`)
  requires `TIMER_ARM_D` **and** `TIMER_D_PHASE_PRE` (from `timer_d_phase_probe()`: the exchange
  latch clear and the same-sample comm a readable non-`yexec`; anything else is `POST`,
  fail-closed).

Core_state always runs `d` (`plant_env_init`, `timer.c:3798-3805`, refuses `h1` for non-killable;
`stage_write`, `timer.c:3205-3216`, never switches a core_state arm), so the check is the whole
rule for core_state.

**Effect of a refusal.** `h2_go` stays clear; the slot-0 helper waits until teardown stops it;
the observer's crash gate (§4) sees no `t_h2_arm`, records `SCHED_ERR_NO_H2` and sends **no**
crash. Without the crash the exec succeeds (the target becomes the tool image with empty argv
and exits): the plant is `CLD_EXITED`, a retryable miss — no wrong-order crash, no timed-out
hold. This is the same fail-closed path the killable slice's forced-post test proved on the
13T/POCO.

**Wchan is not the discriminator.** Evidence: the 13T observer runs show both phases' `D` with
`wchan=do_exit` (`wpre=do_exit`, `wpost=do_exit`); post-exchange waits in the device gate also
showed `begin_new_exec`, `__flush_work` and `folio_wait_bit_common`; the QEMU `de_thread` probe
shows the leader's `exit_mm` read as `do_exit` and the takeover's exec read as `exec_mmap`. The
phase (which task owns the pid: the old leader before the exchange, the takeover after) is the
only invariant. The histogram keeps recording `wpre`/`wpost`/`wpost2` for the record; no arm
decision reads wchan.

## 3. RC2 — helper lifetime and the shared stage page

**The defect in one line.** The target `T` forks helper *processes* (`spawn_vm_helper`:
`clone(CLONE_VM | SIGCHLD)`, `timer.c:2209-2217`); they share `T`'s memory (and `g_stop`) but not
the parent's. On the exec-succeeded path (`run_plant`, `timer.c:4579-4640`) the parent kills only
`ids.crasher` (`4587-4588`); the gate and locker helpers stay alive with `g_stop == 0` and spin
`sched_yield` forever. `g_stage_page` is one `MAP_SHARED` page created once (`timer.c:4074-4085`)
and memset per plant; a stale slot-0 helper is still polling `h2_go` (`timer.c:1874`), so the next
plant's observer setting `h2_go=1` wakes it: it calls `second_hold()` on the old mm and writes
`arm_stamped`/`t_h2_arm`/`t_h2_end`/`h2_hold_us` into the **next plant's** page; on its 5 s
deadline it writes `SCHED_ERR_NO_D`. The same leak exists on every parent abort path that does
`kill(T, SIGKILL)` (`timer.c:4137,4151,4157,4166,4173,4216,4232,4255,4286,4319,4342`), which kills
`T` only. (The killable slice fixed the killer's own fail-closed paths by setting `g_stop` from
inside `T`; those paths still do not cover the parent's aborts.)

**Change 1 — one process group per plant.**

- `T` calls `setpgid(0, 0)` at the top of `run_target` (before any `spawn_vm_helper`); the parent
  calls `setpgid(T, T)` immediately after `fork` as well (the standard idiom; ignore `EACCES`).
  The helpers inherit `T`'s process group.
- A small helper `plant_kill_group(pid_t T)` does `kill(-T, SIGKILL)` then `kill(T, SIGKILL)`
  (fallback if `setpgid` raced). Every parent teardown uses it: the 11 abort sites above and the
  exec-succeeded path (replacing the crasher-only kill). `waitpid(T)` is unchanged.
- `T` gets its own group; the parent's group and the app's processes are untouched. On the normal
  core_state success path the coredump's zap already kills every mm user, so no group kill is
  needed there.

**Change 2 — a per-plant generation on the shared page.**

- `struct plant_stage` (`timer.c:296-400`) gains `_Atomic unsigned gen;`. In `run_plant`, after
  the per-plant `memset(g_stage_page, 0, PAGE)` (`4083`), the parent stores
  `gen = ++g_plant_gen` (a parent static starting at 1; never reused).
- `run_target` copies the current page gen into a static `g_my_gen` (shared with the helpers by
  `CLONE_VM`) before spawning them.
- Every shared-page wait loop checks `gen == g_my_gen` and leaves (`_exit(0)`, no shared-page
  write) on a mismatch: the slot-0 `h2_go` wait (`1874-1886`), the gate idle loop (`1963/1984`),
  the locker idle loop (`1890/1894`), the ordered crasher's spin (`2175-2180`). `second_hold()`
  guards its post-`mprotect` stamps (`1808-1812`) with the same check. The observer is
  parent-side and not affected.
- With the group kill the helpers are gone before the next plant starts; the generation is the
  second line of defence for a helper still in flight when the kill is delivered (the SIGKILL
  takes effect on the return to user mode, before any post-syscall store).

**Fail-closed cost.** With the group kill the CLD_EXITED path stops the helpers at once instead
of leaving 5 s spinners; the observer's arm wait shrinks to the shared 50 ms (§4). Slot 0's 5 s
deadline stays as a backstop only.

## 4. RC3 — timing: the observed queue entry, the arm's precondition, and the observer's slack

**Why the 1 ms guard is weak.** In `leader_observer` (`timer.c:2844-2875`) the crash is released
after `t_h2_arm` appears + `usleep(1000)`. `t_h2_arm` is stored just before the slot-0 helper's
`mprotect` (`second_hold()`, `1800-1806`), so it proves the syscall was *entered*, not that the
writer is queued. In 5.10's `rwsem_down_write_slowpath` (`kernel/locking/rwsem.c`) a writer first
optimistic-spins while the owner is on-CPU (`rwsem_can_spin_on_owner` / `rwsem_optimistic_spin`)
and only on spin failure (e.g. `need_resched()` — up to a timeslice) inserts its waiter with
`list_add_tail` and sleeps `TASK_UNINTERRUPTIBLE` (`D`). Before that point the crash's own
coredump writer could enter the wait list before the second hold's, i.e. the 1 ms sleep does not
establish the wait-list order it is there to establish.

**Change 1 — one arm-wait constant.** `#define ARM_WAIT_MS 50` next to `HELPER_WAIT_MS`
(`timer.c:87`). Used by: the killable killer's wait for `t_h2_arm` (today the literal
`50000000ull`, `2059`), the core_state observer's wait for `t_h2_arm` (today `200000000ull`,
`2851`), and the new queue-entry wait. The measured `h2a − d` is 1–11 µs (13T) and 6–783 µs
(POCO), a shared-page poll; 50 ms is ≥60× the worst observed and equals the killer's existing
bound.

**Change 2 — wait for the slot-0 helper to be queued (`D`).**

- Extend `struct plant_ids` (`timer.c:220`) with `int locker0;`. To make the slot-0 helper's pid
  known, `locker_fn` takes its slot as the `clone` argument (passing `i` through a new
  `spawn_vm_helper_arg(fn, arg)`; today the child races for the slot with
  `atomic_fetch_add(&g_locker_cpu, 1)`, `1821`); `run_target` records the pid of the slot-0 spawn
  and `exec_thread` puts it in `ids.locker0` (`2262-2269`). The parent already reads `ids`
  (`4144`); copy `locker0` into `struct leader_obs`.
- In the observer's crash gate for core_state (`2844-2875`):
  1. wait ≤ `ARM_WAIT_MS` for `t_h2_arm`; timeout → `SCHED_ERR_NO_H2` (2), **no crash**;
  1b. **the timing precondition (the d-mode analogue of the h1 mode's `t4 < h1`):** the arm
     request must have been issued while the first hold still owned the lock. If `t_h1_end` is
     stamped and `t_h1_end < t_h2_arm`, the request landed after the first hold returned (the
     observer sampled a `D` just before `h1`, or the parent was descheduled between the sample
     and the `h2_go` store → slot-0 wake → `mprotect` entry) → new `SCHED_ERR_LATE_ARM` (4),
     **no crash**. The phase label cannot catch this: a pre-exchange `D` is still `PRE` after
     `h1` (the exchange happens after the leader's exit, i.e. after `h1`);
  2. if `o->locker0 > 0`, poll `task_state(o->locker0)` until the state is `'D'`, bounded by
     `ARM_WAIT_MS` from the stamp; the `D` is the proof that the second-hold waiter is in the
     mmap lock's wait list. Record the instant as `t_h2_queued` (new shared-page stamp) and, for
     the record, the helper's wchan string (`/proc/<pid>/wchan`, diagnostic only); timeout or a
     missing pid (`locker0 <= 0`, ordered mode) → new `SCHED_ERR_H2_NOT_QUEUED` (3), **no
     crash**;
  3. send `kill(o->crasher, SIGSEGV)` only after the `D`; the `usleep(1000)` is removed.
- The same timing precondition goes into the killable killer's `d` mode (`killer_fn`): before the
  group `SIGKILL`, if `t_h2_arm >= t_h1_end` (both present), record `kill_reason=no-arm`,
  set `g_stop` and send no kill — the `d`-mode counterpart of the existing h1-mode
  `t4 < h1` check (`2082-2095`).
- The resulting wait-list order (5.10 rwsem, `list_add_tail`): first hold (granted), the leader's
  read (queued when the pre-exchange `D` was observed), the second hold writer (queued at its
  `D`), the crash writer (queued after the signal). At the first hold's release the leader's read
  is granted and the second hold is next; the crash write waits behind it.
- The parent's `/proc` polls are in the parent process, outside the critical window (same rule as
  every existing observation).
- Fail-closed: if the queue entry is not observed in the bound (e.g. the helper was preempted or
  the first hold already returned), the plant sends no crash; the exec succeeds and the plant
  retries with the core_state verdict (§6).

**Change 3 — observer scheduling (the arm-path sample).**

The hardened checks above make a late sample *fail closed*; they cannot recover it. The delayed
sample itself is a scheduling question, and there are two levers:

- **Dedicated CPU for the observer.** The observer is a parent-process thread that inherits the
  parent's placement (it is not one of the allocated carrier roles). It picks a spare verified
  CPU (from `g_avail`, excluding the planned victim, logger, gate, crash and locker CPUs) and
  pins itself (`pin_cpu(oc, "observer")`); the landing CPU is logged
  (`[cpu] observer landed cpuN`). A pin failure or no free CPU keeps it unpinned (best effort,
  logged) — an unpinned observer is today's behaviour. (Implemented as the spare-CPU choice in
  `timer.c` rather than a new row in the CPU-allocator request table, so the existing planned
  layouts are not perturbed.) The observer is not in the critical window (parent process), so
  this does not touch the no-syscall rule.
- **Spin the arm window instead of sleeping.** Today the observer does `usleep(200)` per loop,
  plus several `/proc` opens per sample; the debug histogram adds another stat + comm read in
  front of the arm block. In `d` mode, while the exec has entered (`g_stage_page->t[4]`
  stamped), the first hold has not returned (`t_h1_end == 0`) and `seen_d == 0`, skip the
  `usleep(200)` and poll the stat read back to back — the `TIMER_OBS_SPIN` shape, bounded to
  the arm window instead of the whole `t4`→exchange span. Before `t4` and after `seen_d`/`h1`
  the 200 µs cadence stays. The single-stat-read change (§5) already removes the histogram's
  extra stat and comm reads from every iteration; the wchan reads remain diagnostic and only
  happen on a `D` sample.
- The parent runs as shell uid `2000`: it cannot raise its scheduling class (no negative nice,
  no RT), so CPU choice and not sleeping are the available levers. A cgroup/cpuset throttle of
  the parent's group can still freeze the whole observer; the `[obs]` `gap` field is the
  measurement that says whether this matters on a rig.
- Gate: the normal core_state run logs the observer CPU, `gap`, `firstD` and `h1 − h2a`; the
  diting series quotes them. The pin + spin is kept if it heals a measured gap class or strictly
  reduces `firstD − t4`; otherwise it is a small no-regression change.

**Change 4 — widen the first-hold window.**

The `D` window's upper bound is `h1`. The leader queues 0.14–0.44 ms after `t4` and stays `D`
until the first hold returns, so the observer's slack is essentially the remaining first-hold
time. The hold is the gate's `mprotect` walk over `g_gate_vmas` VMAs: 50,000 for core_state
(`GATE_VMAS_DEFAULT`, `timer.c:284`), 60,000 for killable (`KILLABLE_GATE_VMAS`, `289`);
measured holds 24–117 ms (13T), 86–255 ms (POCO), 23.8–249 ms (15T, median 36.5 ms) — against
observer gaps of 1–7 ms (13T) and up to ~58 ms (POCO debug build).

- Raise the core_state default (to 60,000, matching killable, as a starting value) so a
  descheduled sample has more time to land before `h1`. The construction already fails soft:
  `prepare_gate_range()` halves the count down to `GATE_VMAS_FLOOR` (4,000) when the mapping is
  refused (`vm.max_map_count` is unreadable to the app), and `TIMER_GATE_VMAS` / tuning still
  overrides; the log's `hold=`/`vmas=` and the checker's `h1`/`h2h` stamps measure the effect.
- Cost: the hold is linear in the VMAs (~20% longer at 50k→60k), paid on every plant; `B` (2 ms)
  and `exit_files` (6000) are unchanged. A constant change is one-sided — the device gate
  compares the store rate and per-plant time on the diting before it is kept.
- This does not bound the observer's starvation; a gap longer than the hold still ends in the
  late-arm precondition and a retry. It only enlarges the window the observer has.

## 5. RC4 — the phase witness from the same stat read

**Change.** `/proc/<pid>/stat` already begins `pid (comm) state ...`. Add a pure parser
`timer_stat_state_comm(buf, &state, comm, comm_n)` (new `src/timer/stat_line.h`, included by
`timer.c` and the host test): the comm is between the first `(` and the last `)` (a comm may
contain spaces and `)`; the trailing fields contain no `)`), the state is the letter after `) `.
`task_state()` becomes `task_state_comm(pid, comm, n)`; the arm block (`timer.c:2800-2827`)
derives `state` and `comm == "yexec"` from that one read: `timer_d_phase_probe(seen_gone,
comm_yexec)`. A read failure still yields state 0 (not `D`); a parse failure on a `D` sample is
`comm_yexec = 1` (post, fail-closed). The `seen_gone` latch stays (polled by
`task_comm_yexec()`); once latched the probe is post regardless of the comm value (a comm that
changes after a successful exec can no longer turn a post `D` into pre).
The histogram's `task_state_times()` (`2555`) returns the comm too and its phase uses the
same-read comm (it drops its separate `/proc/<T>/comm` read; the histogram's latch stays).

**Why it is sound.** The stat reader resolves the pid to a task once and reads the state letter
and comm from that task; the exchange changes which task owns the pid, not the comm of a task
mid-read. The old two-read path could sample `stat` before the exchange and `comm` after it; the
single-read path cannot.

## 6. The explicit core_state verdict

Today the exec-succeeded path (`run_plant`, `timer.c:4579-4640`) classifies from
`kill_reason`, a field only the killable `killer_fn` writes; core_state therefore reports
`killer-missing` for every miss. With RC1 a core_state refusal becomes a routine event and needs
a true verdict:

- `timer/arm_mode.h`: add outcomes `TIMER_PLANT_CRASH_NOT_RELEASED = 7` (the arm stamped but the
  crash gate refused/timed out) and `TIMER_PLANT_EXEC_SUCCEEDED_CRASH = 8` (the crash was released
  and the exec still completed — the cover/late class), with names; pure helper
  `timer_core_state_outcome(int arm_stamped, int crash_released)`:
  `arm_stamped == 0` → `arm-not-stamped`; `1` + not released → `crash-not-released`; `1` +
  released → `exec-succeeded-crash`. Host-tested.
- `run_plant`'s CLD_EXITED block: for `TRIGGER == TRIGGER_CORE_STATE` set the outcome from the
  helper using `arm_stamped` and `t_crash_flag != 0` (the killer-reason wait and switch become
  killable-only); `d_phase` and `arm` are recorded as now. The `[stage]` line already carries the
  facts (`h2a` = the arm stamp, `cf` = the crash flag, `arm= dph=`, `serr=`); add `h2q=` for
  `t_h2_queued`.
- The retry log line (`stage_write`, `3205-3216`) already prints for both triggers; core_state's
  `next` stays `d` (no alternate arm — §7).

## 7. RC5 — the second arm: boundary, observability, research gate

**The boundary, restated.** The core_state schedule orders the crash's coredump **write**
behind the second hold; the 2026-12-10 refutation showed a second hold requested after the first
hold's return can be overtaken in the rwsem handoff window by the crash's write. `h1` is
therefore not available for core_state, and 5.4/5.10/5.15 `exec_mmap` has no killable read for
the `killable` trigger to substitute. All 21 shipped `core_state` profiles depend on the sampled
pre-exchange `D`.

**What this slice adds for RC5 (no new schedule):**

1. On any shipped core_state kernel whose plants refuse, the log distinguishes the cases:
   `arm=d dph=post|none` with `outcome=arm-not-stamped` or `crash-not-released`, and the `[obs]`
   line has the observer's own timeline (`pre` D count, `firstD`/`lastD`, `CPU` tick deltas,
   `wpre`) — i.e. the evidence the S1/S2 classification in the histogram rationale
   (`timer-arm-observer-histogram-rationale.md` §3) was built for.
2. The decision table for a real refusal (uses the existing diagnostic markers on a test rig, the
   fields in the field):
   - `pre D > 0` and the arm refused → the observer saw a pre `D`; with RC4/RC1 in place this is
     not an arming failure (check the forced diagnostic marker, or a logic defect).
   - `pre D == 0`, pre `R` ticks > 0 → the leader ran in the window but its read did not show as
     a queued `D`: S2 (reader granted/stealing past the hold) or the read arrived after the hold.
     The schedule's premise is false for that device — a different ordering design is needed.
   - `pre D == 0`, pre `R` ticks == 0 → the leader was starved/descheduled (S2 by schedule); a
     placement/hold-size question, not the arm.
   - `pre D == 0`, large `gap` spanning the window → the observer itself was descheduled (S1
     observer miss); the observation levers (observer CPU + spin window, wider hold window) are
     in this slice (§4 Changes 3–4), so this row is a check for a residual, not a new design.
3. A **research gate** before any code: reproduce the classification on a device/Image whose
   core_state profile fails (the two 5.15.194 Images are in `external/test-kernels/`; the
   `de_thread` QEMU probe is the existing model), decide S1 or S2, and bring a separate plan for
   the chosen direction (S1: the §4 changes above, if a residual remains after them; S2: a new
   ordering proof with its own QEMU and device gate). Candidate S2 directions are listed for
   the discussion only — the `h1`-after-return shape is refuted, a second-hold request made
   before the leader's read would head the wait list, and a reader-probe helper needs its own
   proof; none is approved here. **Done 2026-12-16:** S2 reproduced in QEMU on the exact
   5.15.194 Image; the cause and the pre-fault fix are §14.

## 8. What stays the same

- No profile, document, wire-format or store change; the 21 core_state goldens unchanged.
- No change to the killable trigger's default `h1`, its constants, or its d-arm failure paths;
  the shared edits (same-stat comm parse, generation guard, group kill, `ARM_WAIT_MS`) also cover
  the killable abort paths.
- No new syscall in the critical window: every new observation is the parent's `/proc` read or a
  shared-page store by the parent/observer. The helpers only check one extra shared word in their
  existing spin loops.
- No new schedule for core_state; the ordered release's sequence, the exit lever, the crash
  signal and the checker are unchanged. The first hold's VMA default is the one timing constant
  a candidate widening touches (§4 Change 4); `B` and `exit_files` stay.

## 9. Tests and gates

**Host** (`src/core/tests/timer_arm_test.cpp`, plus the new parser test):
- `timer_stat_state_comm`: normal stat line, comm with a space, comm with `)`, truncated long
  comm, missing parens, `yexec` match.
- `timer_core_state_outcome` truth table; new outcome names.
- Existing `timer_d_phase_probe`, `timer_d_arm_ok`, `timer_arm_next` tests unchanged.

**Device — diting 5.10.236 (core_state; the app is currently build 1096, install the new APK):**
one fresh boot per run, the debug build's `TIMER_OBS_HIST=1` gives the `[obs]` line:
1. **normal core_state run** (`timer.arm_d` for the log line): completed, all stores,
   `HANDOFF-SUMMARY handoff=ok`; every plant `arm=d dph=pre`, `h2a > 0`, `h2a < h1` (the timing
   margin `h1 − h2a` and `h2a − d` quoted from `[stage]`), `h2q − h2a` recorded (the queue-entry
   latency), `cf > h2q` (the crash released only after the queue entry), `serr=0`. The run also
   quotes the observer's placement line (`[cpu] observer landed cpuN`), the `[obs]` max `gap`,
   `firstD − t4`, and the `vmas=`/`hold=` from the possibly widened first hold.
   A second run with `TIMER_GATE_VMAS=50000` is the control for the widened hold.
2. **forced post** (`timer.arm_d timer.obs_post`): every plant refused (`dph=post`, `h2a=-1`,
   `cf=-1`, no crash, no `CLD_DUMPED`), outcome `arm-not-stamped dphase=post`, retry keeps `d`;
   the run ends without writes; after it, no surviving plant helper processes (`ps`/`/proc`
   check for the timer image's comm) — the RC2 cleanup.
3. **forced no-D** (`timer.arm_d timer.obs_no_d`): the same with `dph=none`.
4. **killable non-regression** (13T 6.6.66 and POCO 6.1.138, one run each): default `h1` and a
   `timer.arm_d` run still complete (`worker uid=0`, `handoff=ok`), `dph=pre` on the `d` arm;
   no stale helpers after a failed/aborted plant.
5. **QEMU 5.15.194** (the Images in `external/test-kernels/`): if the timer QEMU harness covers
   the ordered release, one non-regression run; the new stat parse and wait-list condition are
   kernel-generic.

**Gates:** `make -C src timer` and `make -C src ghostlock` zero warnings, `make -C src lint-tidy`,
`make -C src native-host-tests`, `tools/cmp_disasm.py` on the final shape before any PR; the
device runs archived under `external/port/<session>/` with the `[stage]`/`[obs]` lines.

## 10. Work order

1. Approve this plan (L-level gate).
2. Implement, in this order: the stat-line parser + same-read witness (RC4); the process group
   and generation guard (RC2); the shared `ARM_WAIT_MS` + queue-entry release + `ids.locker0`
   and the late-arm precondition (RC3); the observer's CPU role + arm-window spin and the widened
   first-hold default (§4 Changes 3–4); the core_state phase gate + core_state verdict
   (RC1/§6). Host tests; build gates. (RC1 must not ship without RC2: the refusal path is the
   exec-succeeded path.) **Done 2026-12-15:** `src/timer/stat_line.h`, `arm_mode.h`, `timer.c`,
   `timer_arm_test.cpp`, Makefile; zero-warning timer/ghostlock builds, `lint-tidy`,
   `native-host-tests`.
3. Device gate on the diting (including the observer `gap`/`firstD − t4` measurement and the
   VMA control); killable non-regression on the 13T/POCO; QEMU 5.15.194 if the harness covers
   it. **Done 2026-12-15** (diting before/after series, forced-post/no-`D`, 13T/POCO h1 + d;
   QEMU harness does not cover the ordered-release plant — §12).
4. Archive the record; merge into `document` (after `feat/timer-d-phase-check`). **Record
   archived** (`external/port/timer-corestate-hardening-2026-12-15/`); merge open.
5. RC5: only on a real shipped-rig refusal (`dph != pre`); run the classification, open the
   research spike and bring a separate design before any fallback code.

## 11. Risks and open questions

- **The queue-entry bound.** The rwsem writer's optimistic spin can last up to `need_resched()`
  (a timeslice); the first hold is 24–117 ms on the 13T and 86–255 ms on the POCO (killable
  measurements) and tens of ms on the diting. `ARM_WAIT_MS = 50` must cover the spin-to-`D`
  latency on the core_state rigs; the device gate records `h2q − h2a`. If a rig's spin outlasts
  the bound, the plant fails closed (no blind release) and the bound/placement is revisited with
  data.
- **The `D` letter of the slot-0 helper.** It is expected from `rwsem_down_write_slowpath`'s
  `TASK_UNINTERRUPTIBLE` sleep; the gate records the helper's wchan for the record. A vendor
  rwsem hook (the 15T-style `metis`/`android_vh_rwsem_*` path) could change the wait shape; the
  bound fails closed rather than releasing early.
- **`setpgid` failure/race.** Parent sets `T`'s pgid right after fork and `T` sets it before
  spawning; `plant_kill_group` falls back to `kill(T, SIGKILL)`. Verify no helper survives on the
  abort paths in the device gate.
- **Shared page generation.** `memset` zeroes `gen` before the new value is stored; a stale
  helper checking during that moment sees 0 ≠ its gen and exits without writing — the intended
  behaviour.
- **`dph=pre` is not proof of the read.** The decision uses the phase only; a pre-exchange
  uninterruptible wait other than the leader's `exit_mm` read would still arm. The leader's exit
  path after the zap reaches `exit_mm`'s read first, so the assumption is strong and the wchan is
  recorded; no wchan whitelist is gated on across kernels.
- **Forced markers on core_state fail the run by design** (`timer.obs_post` / `timer.obs_no_d`
  leave no arm and no alternate): the gate asserts fail-closed and no leak, not a completed run.
- **The late-arm precondition is a backstop, not a fix for observer starvation.** `h2a < h1` only
  refuses a window the observer missed (the parent descheduled across it — the `[obs]` `gap`
  field). The two levers that lower the miss rate are §4 Change 3 (observer CPU + spin window)
  and Change 4 (a wider first hold); neither bounds an arbitrary descheduling (a cgroup/cpuset
  throttle of the parent's group can still freeze the observer for longer than any hold). If a
  device's gaps routinely reach the hold duration even after the levers, that is the S1 residual
  of §7, not a constant to tune.
- **Observer pin failure / cgroup limits.** The parent runs as shell uid `2000`: it cannot raise
  its scheduling class; `pin_request` can fail if the allowed cpuset has no spare stable CPU
  (then the observer stays unpinned, logged, today's behaviour), and a cpu-cgroup quota throttle
  is outside its control. The gate's `gap` measurement decides whether the pin/spin paid off.
- **The widened hold is paid on every plant.** Going from 50k to 60k VMAs lengthens the first
  hold (and every plant) by roughly 20%; the mapping may be refused at the higher count and
  `prepare_gate_range` halves it back (logged `vmas=`). The control run shows whether the extra
  slack is worth the time.

## 12. Device results (2026-12-15)

Archive: `external/port/timer-corestate-hardening-2026-12-15/` (private repo). Before build:
`document` @ `3f3ee877`, APK `Sesame-v1.2(1108)` md5 `11bae943c93c0e173c37fd9125f6617a`
(old phase-blind `d` arm, 50,000-VMA gate). After build: working tree on `5270b1e4`, APK
`Sesame-v1.2(1109)` md5 `3ee191e14b5a27e04572ba63bb45bbda`.

**Diting 5.10.236 (core_state), 3 fresh-boot runs / 10 plants each, `timer.arm_d`:**

| quantity (µs, range, median) | before (50k) | after (60k) |
|---|---|---|
| first hold | 38,624–71,907 (46,540) | 42,183–66,096 (48,682) |
| `d` | 342–760 (573) | 207–364 (277) |
| `h2a − d` | 3–37 (4) | 31–193 (41)* |
| `h1 − h2a` | 38,077–71,334 (46,016) | 41,626–65,804 (48,400) |
| `h2q − h2a` | — | 23–169 (99) |
| `cf − h2q` | — | 6–182 (14) |
| `h1 − h2q` | — | ≥ 41,457 |
| `h2h` | 88,969–159,968 (117,023) | 105,592–222,442 (151,585) |
| `gone` | 69,936–114,298 (83,880) | 70,738–113,743 (89,447) |
| `arm= dph= serr=` | `d`/`pre`/0 ×10 | `d`/`pre`/0 ×10 |
| pre-phase `D` samples | 92–174 (112) | 143–244 (177) |

\* The after `d` is stamped at the sample's start (the same read that carries the comm), the
before `d` after its separate comm read; the delta is the stat read. `wq=rwsem_down_write_slowpa`
on the plants; one plant showed `wq=msm_minidump_update_reg` (`msm_minidump_update_region`, the
minidump `sched_switch` tracepoint hook in the schedule path) while in the same `D` wait — the
state + phase are the gate, not wchan. Observer pinned: spare CPU `cpu5` (runs 1, 3) / `cpu7`
(run 2); before build had no observer pin.

- **Forced post** (`timer.arm_d timer.obs_post`): 8/8 attempts refused (`arm=d dph=post`,
  `h2a=-1 h2q=-1 h2e=-1 cf=-1`, `serr=0`, `outcome=arm-not-stamped -> d`), stage exhausted,
  `state=failed`, no crash, no write; only the parked parent and its leak child remained (no
  helpers) — the RC2 teardown verified.
- **Forced no-`D`** (`timer.arm_d timer.obs_no_d`): 8/8 with `dph=none`, same fail-closed end.
- **Killable non-regression** (after build, one fresh boot each): 13T default `h1` and
  `timer.arm_d` completed (3 plants each, `serr=0`, `handoff=ok`); POCO default `h1` and
  `timer.arm_d` completed (same).
- Not run: QEMU 5.15.194 (`scripts/qemu-timer-run.sh` covers probe/ids/leak/fake only).

## 13. Follow-up hardening (2026-12-15, after the §12 gate)

The §12 gate left four unconditional hardening points; all four are implemented and
device-tested (`external/port/timer-order-guards-2026-12-15/`, APK 1110 md5
`271b0d131c209322064a8614c3545478`):

1. **Leader-still-`D` proof at the queue entry.** `observer_queue_entry()` (the shared sequence
   `observer_release_crash()` now calls) re-reads the target's `/proc/<T>/stat` after the slot-0
   helper shows `D` and requires state `D` and comm != `yexec`; a non-`D` state or the exchange
   means the leader's read was granted (the first hold released, even if the gate thread's
   `t_h1_end` store is still pending) → `SCHED_ERR_LATE_ARM`, no crash. Closes the stamp-lag
   race in the late-arm guard and the case where the hold expires during the queue wait.
2. **Killable `d` arm: strict `h1` wait + queue-entry requirement.** The observer now runs the
   same `observer_queue_entry()` sequence in `d` mode even without a crasher (records
   `t_h2_queued`, no SIGSEGV); the killer waits (≤ `ARM_WAIT_MS`) for `t_h1_end` to appear,
   requires `t_h2_arm < t_h1_end`, and requires `t_h2_queued != 0` with `sched_err == 0`; any
   failure records `kill_reason=no-arm`, sets `g_stop` and sends no kill. The h1 default is
   untouched.
3. **Post-plant ordering invariants.** `timer_order_violations()` in `arm_mode.h` (pure,
   host-tested) compares the recorded stamps: d-arm `d_phase == pre`, `d` present, `d < h1`,
   `h2a < h1`, `h2q > h2a`, crash only after `h2q`; h1-arm `h2a >= h1`; both `gone > h1`,
   `h2e > h2a`; and `h2e >= gone + B` when the second hold's end was recorded. `log_plant_stage`
   adds `mv=%u` to `[stage]` and logs `[!] order model-failed plantN: mviol=…` once at zombie
   when non-zero.
4. **Fail-fast on the queue wait.** `observer_queue_entry()` checks `t_h1_end` on every poll
   iteration and fails closed (`SCHED_ERR_LATE_ARM`) as soon as the first hold returns, instead
   of waiting out the 50 ms bound.

Device results (1110): diting core_state 2/2 runs completed (3 plants each: `arm=d dph=pre
serr=0 mv=0`, all `h2a < h2q < cf < h1 < gone`, no `model-failed`); forced post 8/8 refused
(`mv=0`, no crash, no helper left); 13T and POCO killable `d` and `h1` runs completed
(`serr=0 mv=0`; `d` runs record `h2q` 29–164 µs (13T) and 1.5–12 ms (POCO) after `h2a`, all
`h2q < h1`; `wq=__arm64_sys_mprotect` on 6.6). One POCO trial hit the app-side `another
GhostLock process is already running` (duplicate UserService connection) and completed on a
fresh-boot retry.

## 14. RC5 — the S2 cause and the exec pre-fault fix (2026-12-16)

**Status: implemented on branch `feat/timer-corestate-exec-prefault` (stacked on
`feat/timer-corestate-d-arm` @ `2ecdbb61`), QEMU-gated on the exact 5.15.194 Image, and
non-regression-gated on the diting and the 13T/POCO killable rigs (2026-12-16); the HONOR 400
device gate is still open.** Records: `external/port/honor-s2-prefault-2026-12-16/` and
`external/port/timer-corestate-prefault-device-2026-12-16/` (private repo). Host gates pass
(`make -C src timer`, `make -C src ghostlock` zero warnings, `make -C src lint-tidy`,
`make -C src native-host-tests`).

### What S2 is, localized

The HONOR 400 1105 series is S2 (`pre D=0` 23/23), and its stage stamps say where the takeover
waits: `t4 = 0` — the takeover does `stage_mark(1)` and `stage_mark(4)` at once and then blocks
inside `execve` **before `de_thread()`**. The old leader therefore stays `R` with CPU ticks (it
sits in the `sched_yield()` loop after the exit-lever prep), is killed only after `h1`, and the
crash's `D` and the takeover's exchange all fall after the hold releases (`gone > h1`); the exec
succeeds. On the diting the same plant shows `pre D = 143–244` samples, `d = 279–364 µs`.

The block is a **user-memory fault in the old mm while the gate's `mprotect` owns
`mmap_write_lock`**. In 5.15 the speculative fault path is gated by the per-mm `mm->mmap_seq`:
`mmap_write_lock_killable()` makes it odd for the whole write-lock hold
(`include/linux/mmap_lock.h`, `__mmap_seq_write_lock()`), and `do_page_fault()`
(`arch/arm64/mm/fault.c:616`) aborts SPF on an odd seq. A user fault in the mm — even on a VMA
the gate's walk never touches — then fails `mmap_read_trylock()` (the writer holds) and sleeps
in `mmap_read_lock()` until `h1`. A fault taken by a kernel-mode user copy (`getname` /
`copy_strings` reading the pathname and argument strings from the old mm) never attempts SPF
(SPF requires `FAULT_FLAG_USER`) and takes `mmap_read_lock()` directly, so it blocks the same
way. The takeover parked in the fault never reaches `de_thread()`, the old leader is never
killed, and the arm never sees a pre-exchange `D`.

In 5.10 the SPF validity unit is the per-VMA `vm_sequence`
(`mm/memory.c:___handle_speculative_fault`), so a user fault on an unrelated VMA can complete
while the gate holds the write lock, and the diting's victim role runs on CPU7 (3.19 GHz) where
the relevant pages are resident. The schedule must not rely on either accident.

### QEMU reproduction and the fix

QEMU on the exact Image with the reporter 1105 profile (sha256 `47d4d750…`), `timer.arm=d`,
`timer.obs_hist=1` and the `timer.fault` / `timer.rwsem` / `timer.order` probes:

- **Before (pre-fix timer, `cortex-a57`, `exit_files=6000` hitting the TCG prep timeout,
  `files=0`):** `pre D=0`, `t4=414258 ≈ h1=414561`, `dph=none`, `exec succeeded`. The rwsem
  trace shows `yexec` in `rwsem_down_read_slowpath` from `do_page_fault` (25.928924) returning at
  the gate's release (26.342511); the fault is the `stage_mark(1)` store to `t[1]`
  (`addr=stage+0x18`, flags `0x255`). The leader had not yet written the stage page (prep timed
  out), so the takeover's store hit a clean PTE and, without hardware dirty-bit management, took
  a write fault.
- **After (`exec_prefault()`, same `exit_files=6000`/`files=0`/`cortex-a57`):** 3/3 plants
  `arm=d dph=pre serr=0 mv=0`, `d` 3.3–21.7 ms, `t4` 1–439 µs, and the full fake chain completes
  (three writes, child `uid=0 euid=-128`, worker exit `0x7f00`, `enforce=0`).
- **After, normal (`exit_files=1500`; `cortex-a57` and `-cpu max`):** 3/3 `dph=pre`, `mv=0`, full
  chain. The rwsem trace shows the intended order: the old leader's `exit_mm` read queues 12 ms
  after the gate entered (matching `d`), is granted at `h1`, and the takeover's `exec_mmap` read
  queues behind the second hold and is granted at `h2e`.
- Caveat: QEMU's initramfs rootfs keeps the binary's file pages in page cache, so fault-around
  maps its 64 KB rodata window on the child's first string-page fault; the pre-fix build also
  passes `-cpu max` and `exit_files=1500`. The phone's `t4=0` says its stage store is clean, so
  its block is inside `execve`'s old-mm user copies (pathname / `argv[0]` pages). The pre-fault
  maps the exact bytes `execve` passes and covers that class as well; the phone remains the
  device gate.

### Implementation (`src/timer/timer.c`)

`exec_prefault()` runs in the takeover after the helper liveness spin and before `g_gate_go`
releases the gate:

1. reads the first and last bytes of the static pathname and the `argv[0]` byte (`g_exec_path`,
   `g_exec_arg0` — the same addresses passed to `execve`), mapping the pages the kernel's
   `getname` / `copy_strings` copy from;
2. writes one zero to `g_stage_page->err`, giving `stage_mark`'s stores a writable PTE (the
   `files=0` QEMU run above depends on this);
3. calls `now_ns()`, warming the `clock_gettime`/vDSO pages `stage_mark` uses.

The window's `close` / `execve` calls become `syscall(SYS_close, ...)` /
`syscall(SYS_execve, ...)` whose wrapper was already used for `SYS_gettid` before the gate;
`write` was used before the gate by the ready/tid handshakes. No syscall is added to the
critical window and every pre-fault is plain user-memory access before `g_gate_go`.

### Gates

Non-regression passed 2026-12-16 on the connected phones (APK build 1112, md5 `996b4760…`,
installed `libtimer.so` md5 `53a647f0…`; record
`external/port/timer-corestate-prefault-device-2026-12-16/`):
- diting 5.10.236 core_state `arm=d`: 2 fresh-boot runs, 3 plants each, all `dph=pre serr=0
  mv=0`, `d` 289–6998 µs, `worker uid=0`, `handoff=ok`.
- 13T 6.6.66 killable `h1` (4 plants) and `d` (3 plants): `dph=pre krsn=killed serr=0 mv=0`,
  `handoff=ok`.
- POCO 6.1.138 killable `d` (3 plants) and `h1` clean repeat (3 plants): `dph=pre krsn=killed
  serr=0 mv=0`, `handoff=ok`. One earlier POCO `h1` attempt hit the known missed-burst retry
  and a `mv=512` hold-short model warning on a retry plant while landing its write; kept in the
  record.

Still open: the device gate on the HONOR 400 DNY-NX9 5.15.194 (fresh-boot series with the
reporter's build); then the branch merges after `feat/timer-corestate-d-arm`.

## Glossary

- **core_state trigger** — the 5.4/5.10/5.15 timer path: the crash's coredump sets
  `old_mm->core_state`; `exec_mmap` takes the mmap read lock and sees it.
- **the `d` arm** — the second hold is requested when the parent observes the old main thread
  blocked (`D`) on the first hold; the request queues behind the leader's read.
- **`h1`** — the first hold's `mprotect` return; valid only for the killable trigger.
- **queue entry (`t_h2_queued`)** — the slot-0 helper is seen in state `D` (its writer waiter is
  in the rwsem wait list behind the leader's read).
- **exchange (`yexec`)** — `de_thread` swaps the takeover thread into the process's pid; the
  takeover's comm is `yexec` until the exec replaces it.
- **the phase** — pre or post the exchange, as classified from the same `/proc/<T>/stat` read as
  the `D` letter; anything not proven pre is post (fail-closed).
- **generation** — a monotonic per-plant number stored in the shared page; a helper from an
  older plant exits on mismatch instead of acting on the new plant's page.
