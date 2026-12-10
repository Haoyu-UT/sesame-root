# Timer, core_state trigger — a staged release schedule with fixed, one-sided constants (plan, 2026-12-09)

**Status: the ordered release is implemented and device-gated on the diting (2026-12-09/10); the
schedule was corrected twice by measurement and the final shape passes its held gate — 3/3 runs,
9/9 plants, each stage's write on its first plant.** The holds, the parent's observations and the
timeline instrumentation are in `src/timer/timer.c`; host gates pass. The first shape (two holds
requested back to back, a faulting crash) was a regression (1/3 runs, 7/33 plants); the kprobe
runs then settled two ordering facts (§12): a faulting crash needs the mmap *read* lock — it either
waits out a second hold that already owns the lock, or its coredump write steals the rwsem handoff
window at the leader's read release — and a second hold requested *after* the first hold's return
can reach the lock too late. The final schedule: **the second hold is requested while the first
hold still owns the lock** (a second gate, on the parent's `D` observation), so it queues behind
the first hold and behind the leader's read; and **the crash is a parent-sent SIGSEGV**, not a page
fault, released after the second gate, so `do_coredump` takes the write lock directly and queues
behind the second hold. The lockers idle in this path. Held diting: the intermediate shapes lost
0/3 and 1/4 plants (probed), the final shape 3/3 probed plants and **3/3 plain runs with 9/9
plants** (3–4 s per run); the stamp-gated release (2026-12-11, the parent waits for the second
gate's stamp instead of a fixed delay) reproduced it — 3/3 probed plants and 3/3 plain runs with
9/9 plants; the 1 ms guard then gave 3/3 plain runs and 10/10 ordering-class plants
(`held-guard1k`). The 2026-12-11 rank relief (gate `PIN_STABLE`, crash `PIN_LOW`) changes the
placement; its held and unheld arms are pending. The old single hold remains 3/3 runs but with retries (13 plants for 11 store-class). A is removed. The gate's first hold runs on an S0 core (the stock pauser's S0 is the little; under the hold a gold is also S0, and the gate's stable rank may use one); the second gate uses
a locker CPU (little). The full record is
[`external/port/timer-order-2026-12-10/`](../../../port/timer-order-2026-12-10/README.md). This is
an L-level change (the timer attack path for the `core_state` trigger). The profile, the profile
store and the wire format do not change: the profiles describe *where* things are, this plan
describes *when* things happen.

The plan is written in plain words on purpose; a short glossary at the end maps the words to the
usual names for a future technical pass.

## 1. The problem, and what the last report told us

On the HONOR 400 (5.15.194) the final write misses every time. Every piece does run: the timer's
page is freed and captured, the crashing thread crashes, and the takeover thread gets to the
handover. What goes wrong is *when* the crash happens relative to the handover.

The crash's "stop this process" signal arrives while the takeover is still in the middle of
becoming the process. The takeover is stopped before it finishes that handover, so the timer is
cleaned up in the normal way instead of being left behind — and the write has nothing to write to.

The old delay device (the gate) fires on its own clock and has no idea whether the takeover has
finished the handover. In the 2026-12-09 report (build 1033, 13 real attempts on the phone) the
takeover reached the handover in 12 of 13 attempts, no attempt timed out, the gate did engage, and
yet 0 of 6 writes landed. So this is not a step that never happens; it is the order and timing of
three steps that queue for the same thing.

Picture it as three people and one turnstile (the turnstile is the lock that guards the process's
memory layout):

1. the **old main thread** must go through one last time (it is exiting);
2. the **crash** must go through next, and it marks the process "being dumped";
3. the **takeover** must go through last and find that mark — but only *after* it has already
   taken over the process's identity.

That last point is what the exploit needs: the timer was made for the takeover thread's original
identity. Once the takeover has taken over the old identity, the original id no longer points at
it, so the normal cleanup cannot find the timer, and the timer is left behind for the write to
land in.

There are two hard requirements hidden in that picture:

- the crash's stop signal must arrive **after** the takeover has passed its last "am I being
  killed?" check — once it has seen the old main thread's exit, it stops checking;
- the crash's turn at the turnstile must be **before** the takeover's next turn, so the crash can
  set the "being dumped" mark while the takeover is still busy.

The current schedule gets both wrong because it lets the crash happen first and relies on a fixed
delay.

## 2. What we will build

A fixed sequence of stages for the `core_state` trigger. The release points are events we can
actually see. The schedule is made of a required margin (B) and one lever (the old main thread's exit work), both one-sided and bounded; the app checks its own work and reports when the model is violated.

| stage | what happens | how it is triggered |
|---|---|---|
| P0 | the takeover enters the handover — **without** waiting for the crash | immediately |
| P1 | the gate takes the first hold; wait until the old main thread is visibly **blocked** on its read | seen in the process table |
| P2 | a second gate requests the second hold **while the first hold still owns the lock**, so the request queues behind it and behind the leader's read | the parent's `D` observation |
| P3 | the crash: a core-dumping signal (SIGSEGV) to the crasher, so its coredump write is a pure writer queued behind the second hold | the parent's signal, gated on the second gate's stamp (`t_h2_arm`) + a 1 ms guard |
| P4 | wait until the old main thread is **gone**, then wait **B** | seen in the process table |
| P5 | the second hold returns (its own mprotect walk ends); the parent records when, and the checker verifies it came after Z + B | the second gate's mprotect |
| P6 | the existing spray and write | unchanged |

Why this order works, in plain words:

1. P1–P2 make sure the old main thread is first in the queue: it is already waiting for the gate
   when the gate releases, so it goes through first and can finish exiting.
2. **P2's second hold does NOT put the crash between the old main thread and the takeover — that
   claim is wrong, measured 2026-12-10.** The gate can only issue the second hold *after* the
   first hold's mprotect returns. The second hold queues behind the old main thread's `exit_mm`
   read (and any lockers still queued), so its acquisition comes after that read is granted —
   3.4–8.8 ms after the request in the kprobe run, not microseconds. What it buys is not the
   leader's delay: it is a long write hold granted at the leader's read release. The crash and the
   takeover both queue behind it, and their order is decided by arrival — but the crash's arrival
   is the fragile part. If it lands in the rwsem's *handoff window* at the leader's read release
   (between the holder's count release and the wake path's `RWSEM_FLAG_HANDOFF`), it takes the
   momentarily free lock ahead of the already-queued second hold and zaps before Z; the takeover
   dies inside `de_thread` and the plant is lost (§12). When the crash arrives while a holder
   holds, it queues and the intended order follows. The implemented schedule removes the race
   structurally (§12): the second hold is requested while the first hold still owns the lock, so
   it is queued before the crash can matter, and the crash is a parent-sent SIGSEGV (not a page
   fault), released after that request, so its coredump write is a pure writer queued behind the
   second hold. The old main thread's read is then the only reader ahead, granted at the first
   hold's release; the takeover's read follows the crash's write at Z + ~20 µs.
3. P4 makes sure the crash's stop signal is not sent until the takeover has had time to pass its
   last check. That is what fixes this phone.
4. When the second hold releases, the crash goes first (it marks the process "being dumped"), and
   the takeover goes next and finds the mark — after the identity handover. The timer is left
   behind and the write lands.

### The two numbers, and why only one of them is a real choice

- **A is gone — and the crash is no longer a fault.** The crash is a core-dumping signal sent by
  the parent after the second gate's stamp (`t_h2_arm`, stored just before its mprotect) plus a
  1 ms guard, not a page fault: a fault's
  handler needs the mmap *read* lock, and that either waits out a holding second hold or
  synchronises the coredump's write with the readers' release (both measured, §12). The second
  gate requests its hold on the same `D` observation, while the first hold still owns the lock, so
  the request is queued behind the first hold and behind the leader's read. Nothing is added to
  the no-syscall window: the sender is the parent, not a window thread; the crasher only yields
  until the signal. **The crash must be asked for after the second gate has begun its request**
  (the stamp + guard) so its write is behind the second hold in the wait list; the probe measured
  the insertion gap at 1.09 ms (1 ms guard). The stamp proves the gate began; it does not prove the queue
  insertion (the mprotect does not return until it owns the lock), so the two preludes remain
  covered by the guard, and the fail-closed path sends no crash if the stamp never appears. Both
  are far inside the first hold's remaining time.
- **B — the minimum margin the second hold must still provide after the old main thread is
  gone.** Its only job is to let the takeover get scheduled and pass its last check. B is
  one-sided: a fixed minimum, verified against the hold's measured end. With the queue placement
  above, the crash's write is already behind the second hold before the takeover's read is issued
  at Z + 20 µs, so the ordering no longer depends on the exit work: `release → Z` was 13–22 ms
  with N=6000 (exit_files 4–8 ms plus the rest of `do_exit`) and the second hold measured
  42–125 ms. The exit work is kept as a margin (N=6000), not a load-bearing lever; the second
  hold must outlast Z + B, which caps N from above only if the hold is short (the checker
  verifies). The first hold runs on an S0 core (the stock pauser's S0 is the little; under the
  hold a gold is also S0) and the second gate on a locker CPU (little); both are bounded and
  neither is exposed to the user. The gate's rank no longer needs the slowest S0: the first hold
  only covers the `D` window, and the second hold is the C1 cover. The implementation uses **B = 2 ms**
  (`TIMER_ORDER_B_US`) and **exit_files = 6000** (`TIMER_EXIT_FILES`, 0–13000). B is verified by
  the checker, not acted on, because the second hold's release is the gate's own mprotect return
  (a single mprotect cannot be ended early on command — see §7).

## 3. The checker

After each attempt the engine reads the recorded timeline and compares it with the expected
picture. The comparison is a **fixed decision table**, deterministic: no randomness, no learning
model, no external service.

| what the record shows | what it means | adjustment |
|---|---|---|
| the crash's write was granted within microseconds, the second hold never held (`h2h=0`), and the takeover stopped inside `de_thread` (no `exec_mmap`, `gone` absent) | the crash reached the lock before the second hold was queued or held (the handoff-window class, §12) | check the schedule: the second gate must queue while the first hold holds, and the crash is sent after it; report `model-failed` if the order recurs |
| the crash queued behind the second hold but was granted before Z + B, and the takeover stopped inside `de_thread` | the second hold was too short | lengthen the walk (if already long, `model-failed`) |
| the crash queued but the takeover reached `exec_mmap` and its read was granted before the crash's write | the exit work did not separate the crash from the takeover's read | raise exit_files (§7) |
| write landed | the schedule worked | keep the constants |
| page not captured, or credential lookup failed | not a timing failure | leave the constants alone |

Rules:

- the schedule is a set of fixed, one-sided constants; the checker only *nudges* the exit-work amount inside fixed limits, and stops at the limits with `model-failed` in the
  export rather than searching forever;
- the first attempt of a run always uses the shipped constants, so a healthy device is never
  worse off;
- if a full sweep inside the limits never lands, the export says so — that is our signal that the
  model is wrong for that kernel, not that the user should tune something.

## 4. What the app records

For each attempt, in the run log and in the export:

- was the old main thread seen **blocked**? **gone**? (and when)
- when the second hold was armed, when the crash happened, when each hold was released;
- how the attempt ended (write landed / takeover succeeded / page missed / credential lookup
  failed);
- B and the exit-file count used.

This is what makes the decision table possible, and it is what makes a reporter's export
comparable between devices. Nothing new is needed from the user and no root is involved — these
are ordinary userspace timestamps plus reads of the process table done by the parent, outside the
critical window.

## 5. What stays the same

- The profile, the profile store and the wire format — no field is added or changed.
- The futex routes and the `killable` trigger — the new pipeline is for `core_state` only.
- The 21 shipped `core_state` goldens remain valid. Their profiles were never a promise about
  execution timing; they describe offsets, and those do not move. (Some are QEMU-level, some
  device-tested — either way this plan changes neither.)
- The no-extra-syscall rule: inside the window the helpers only spin in userspace; the
  process-table reads are done by the parent, which is not in the window.
- The existing spray and write machinery.

## 6. Safety rules

- **Fail closed.** If "blocked" or "gone" never appears, abort the attempt cleanly and retry;
  never release a hold blind.
- **Never release the crash before the second hold is actually armed.** The engine checks the
  event, it does not assume it from a timer.
- **The crash and the gate need distinct, stable CPUs — fixed 2026-12-10.** The allocator now
  gives the timing group (victim, gate, crash) the free stable CPUs before the lockers, the
  runtime pins the plan as-is (`pick_free_cpu` removed), the crasher has the terminal logger share
  (the gate has none, because it requires a free S0), and each role logs its landing CPU. On the HONOR that is victim 0, logger 1,
  gate 2, crash 3, lockers 4,5,6 (`timer-cpu-allocation-spec.md` §3 and V7). The after-zombie
  spray still covers every CPU by design — it runs after the timing dance. The early spray is a
  best-effort list built from the verified CPUs minus the victim, logger and lockers and pinned
  with `pin_role`; it does not use the allocator's `early-spray` row (that row is a host/timeline
  vector). This is a precondition, not a setting.
- **Parked attempts.** A failed attempt parks a process until reboot. The search must stop before
  the parked budget forces a reboot mid-run, and it must count only attempts that reached the
  scheduling stages (page misses and credential failures do not consume search steps).
- **Bounded adjustments.** The wait and the exit-work amount can only move within fixed, documented ranges.

## 7. The lever: widen the gap before the takeover's next request

This is the one real lever. The crash's request must reach the queue before the takeover's next
request, and the takeover cannot make its next request until the old main thread finishes exiting.
The gap is the leader's own exit path, from its read release in exit_mm to the point where de_thread wakes the takeover.

**Correction (kprobe and device, 2026-12-10).** The exit work is *not* what orders the crash:
the decisive events are the second hold's queue position (requested while the first hold still
holds) and the crash being a pure writer (a parent-sent signal) queued behind it. The exit work
only delays Z; in the final schedule it is kept as a margin (N=6000; Z at 13–22 ms after the
leader's read release, the second hold 42–125 ms) and could be reduced. What follows describes
the mechanism and its measured cost — the lever's history and bounds, not the schedule's
ordering device.

**The lever is more clean-up work on the old main thread's exit — with one missing step: it must
unshare first.** Every per-process resource is shared by the thread group and released only by the
*last* thread, so the old main thread's `exit_files()`/`exit_fs()`/`exit_sem()` normally only drop
a reference (the takeover thread is still alive). But the kernel lets a thread take a private copy
of the file table (`unshare(CLONE_FILES)`), and a thread created *after* that shares the leader's
new table — so the unshare must happen **after the exec thread exists**. Then the leader opens N
files of its own; at exit its `exit_files()` (between `exit_mm` and `exit_notify`) closes them and
delays Z by N × close. The rig allows it (`RLIMIT_NOFILE=32768`, `Seccomp: 0`). Measured on the diting little cluster: 0.7 µs/fd at 2k rising to 1.2 µs/fd at 16k (the fd-table teardown is cache-bound), so **N = 6000 → D ≈ 5.4 ms**; the C1 ceiling at the little's ~22–25 ms hold caps N at ~13000. The leader must run on a little (the away option pins it to a locker CPU); the target's main thread signals "prep done" so the parent releases the plant only after the opens.

**The lockers' pre-grant hold is NOT the lever — falsified 2026-12-10.** A longer/fatter locker
range (10k locker / 40k gate VMAs, held rig) lengthened every plant and produced 0/16 store-class
plants, failing both runs; the pre-grant wait of the second hold does not delay Z. The 2026-12-04
2,000-VMA default is right for the old single-hold schedule and stays.

The release of the second hold itself is the gate's mprotect return, not a command: a single
mprotect syscall cannot be ended early from userspace, so P5 is an observed event that the
checker verifies (§3), not an action the parent performs. If a device's walk is too short for
Z + B, the checker reports `model-failed`; the remedy is a longer walk (more VMAs; pre-faulting the range's page tables lengthens only H1, because H1 already zapped them before H2), not a smaller B.

## 8. How we will know it works

| gate | what it shows |
|---|---|
| host unit tests | the decision table produces the expected adjustment for made-up timelines |
| HONOR 400 (reporter) | the write lands; if not, the export names the setting the table would move |
| diting 5.10.236 | the new pipeline's own rate; the old 10/10 is history, not a promise for the new code |
| a 5.10 rig that previously missed (5.10.226/209) | the pipeline is not a 5.15-only fix |
| QEMU | **only** if a sweep never lands anywhere — to check whether the model is wrong |

There is no fallback to the old schedule: the profiles never guaranteed it, and keeping two
schedules doubles the paths to test. The old behaviour's device results are re-measured with the
new code.

## 9. Risks and open questions

- **Boot-to-boot variation.** The phone's own timings varied a lot within one run (the crash's
  wake-up was 16 µs–45 ms late). That is why the constants are generous rather than exact, and
  why the exit-work amount is the piece most likely to need a per-family value.
- **Process-table polling rate.** How fast the parent sees "blocked" and "gone" sets the floor on
  B. If the poll is too slow, B's effective range shrinks. This needs a measurement in the first
  instrumented build.
- **5.10 differences.** The handover details were read from the exact 5.15.194 source. The 5.10
  family is expected to behave the same way, but the plan treats it as a measurement, not an
  assumption.
- **Attempt cost.** Each search step costs one plant and one parked process; the budget decides
  how wide the search can be per run.
- **Defaults.** The first values must come from the runs we already have; the plan does not
  pretend to know them precisely.

## 10. Work order

1. **Instrumentation only** — done in the same build as item 3: the timeline stamps and the
   "blocked"/"gone" observations exist; the `[stage]` line carries them, and the gate-off /
   `TIMER_ORDER=0` paths keep the old shape as the control.
2. **CPU placement** — done 2026-12-10: the timing group is allocated before the lockers, the
   runtime pins the plan as-is (no `pick_free_cpu`), the gate requires S0 and preferred the slowest core (`PIN_SLOW`; **relieved to `PIN_STABLE` on 2026-12-11 — see the note after item 7**); the landing CPUs are logged. The device run followed (top status).
3. **The staged pipeline** — implemented 2026-12-10: P0–P6 with the two holds, the parent's
   `D`-armed transition, the crash-release handshake, the fixed B and the exit-work lever.
4. **The lever** — implemented 2026-12-10: the leader's `unshare(CLONE_FILES)` + N opens with the prep-done handshake, default N=6000; the lockers' pre-grant hold was tested and falsified. The gate's request required an S0 core (`PIN_SLOW`; **relieved to `PIN_STABLE` on 2026-12-11**). In the single-hold shape the gate's hold covered the enlarged Z + B; in the ordered release the second hold is the C1 cover (§2). The held ordered runs then lost to the barging race, and the 2026-12-10 kprobe run settled it (§12). The next step at the time was the parent's "leader left D" release; that was refuted (the crash's fault handler needed the mmap read lock), and the final release is the second gate's stamp + 1 ms guard (§2). The held ordered arm was re-run with the probe kit.
5. **The checker** — the decision table of §3, the bounds, host tests and the `model-failed`
   report.
6. **Persistence and export** — record the constants and the timeline verdict with the attempt.
7. **Device series and record** — the three devices above, with the session evidence. The diting
   is recorded in [`external/port/timer-order-2026-12-10/`](../../../port/timer-order-2026-12-10/README.md);
   no series starts until the lever flips the ordered arm's store rate.

**2026-12-11 rank relief.** The gate's rank changed from `PIN_SLOW` to `PIN_STABLE` (the first
hold only covers the `D` window; the second hold is the C1 cover) and the crasher's from
`PIN_FAST` to `PIN_LOW` (the second hold covers its prewait). The class ceilings (S0 gate, S1
crasher) stay as the liveness floors; the held and unheld arms must be re-run before the new
plans are claimed as measured.

## 11. Implementation notes (2026-12-10)

- The parent observes the old main thread with two cheap `/proc` reads per poll (200 µs): the
  state letter (first `D` sets the gate's second-hold arm) and the tgid's `comm` (`yexec` after
  `de_thread()`'s pid exchange — a persistent marker; the leader's own `Z` is too brief to rely
  on, and the tid is taken over by the takeover at the exchange). The reads are in a separate
  process, so they are outside the no-extra-syscall window by construction.
- Fail-closed paths: the gate takes no second hold and sets `sched_err=NO_D` if the leader was
  never seen blocked; the crasher never faults without the second hold (it times out after 5 s);
  a plant that degrades to an exec-succeeded retry is the existing retry class.
- The `[stage]` line adds `h1=` (first hold returned), `h2a=` (second hold armed), `h2e=` (second
  hold returned — usually absent/0 on a working plant, since the crash's zap kills the gate at
  the return), `h2h=` (second hold duration, when recorded), `d=` (leader blocked seen), `gone=`
  (pid exchange seen), `serr=`, `ord=`, `files=` (the exit-work descriptors opened) and `un=` (the unshare succeeded), all relative to the gate-in stamp in µs.
- The gate's second hold is a second `mprotect` over the same 50,000-VMA range (PROT_NONE →
  PROT_READ). H1 and H2 are two entries of the same walk; the lockers' queued requests are what
  place the leader between H1 and H2.
- Diagnostics only, never app-set: `TIMER_ORDER=0` (old single-hold shape with the gate on),
  `TIMER_EXIT_FILES`, `TIMER_ORDER_B_US`, `TIMER_GATE_DIAG`.

## 12. The kprobe measurement (2026-12-10) and the corrected release point

The diting run with 16 probes in a private trace instance (`instances/order`; the global trace
buffers belong to the tool's page-event pairing) measured every request on the target mm's rwsem.
Four plants: one lost, three intended. The record, the kit and the raw timelines are in
[`external/port/timer-order-2026-12-10/`](../../../port/timer-order-2026-12-10/README.md).

- **Lost plant.** The gate requested the second hold at H1's return; the request queued behind the
  old main thread's `exit_mm` read and the lockers. The crash's `do_coredump` ran 2.8 ms later; its
  `down_write` entered the slowpath 20 µs after the leader's read was granted and **was granted
  1 µs later, between the read's count release and the rwsem's handoff flag**, ahead of the
  already-queued second hold. `zap_threads` ran immediately; the second hold was woken 640 µs
  later and returned `-EINTR` (killable, SIGKILL pending) without ever holding the lock. The
  leader reached Z 22.0 ms after the zap; the takeover was killed inside `de_thread` (no
  `exec_mmap`, no pid exchange — `gone` absent).
- **Intended plants.** The crash's `down_write` arrived while a holder held (the leader's read in
  one plant, 9 µs before its release; the second hold or a held locker in the others), so it
  queued. The second hold was granted at the leader's read release and held 41.9–59.4 ms; the
  crash's write was granted at its release, 24.9–43.1 ms after Z; the takeover's read, queued at
  Z + 20 µs behind the crash's write, was granted after the zap and returned `-EINTR`.

**Corrections this forces.**

1. The crash–takeover order is not `T_coredump_prewait` against `Z + tail`: the decisive event is
   the crash's arrival against the rwsem handoff window at the leader's read release (§2.2).
2. The exit work is downstream of that window and cannot change it; it only widens `release → Z`
   (12.8–22.0 ms measured with N=6000).
3. The tool's "exec succeeded" retry class is the de_thread kill (a C1 violation), not an exec:
   the parent's wait status on the target pid is CLD_EXITED/0 because the group's status is
   decided after the exec thread's death. The checker must use the `gone` observation and the
   `exec_mmap` return, not the wait status.

**Implemented design and validation (2026-12-10).** The schedule changed in three ways: (1) the
second hold is requested by a second gate (locker slot 0) on the parent's `D` observation, while
the first hold still owns the lock, so the request queues behind the first hold and the leader's
read; (2) the crash is a core-dumping SIGSEGV sent by the parent after the second gate's stamp
(`t_h2_arm`) plus a 1 ms guard — a pure writer with no fault-handler read — so its coredump
write queues behind the second hold;
(3) the lockers idle in the ordered path, and the first gate takes the first hold only. Measured
on the held diting: the probed run (`held-probe5/`) 3/3 plants, the crash's write granted
39.4–42.7 ms after Z and the pid exchange observed in all three; the plain arm (`held-kill/`,
3 fresh boots) **3/3 runs completed in 3–4 s, 9/9 plants in the zap class, each stage's write on
its first plant**. The stamp-gated release (`held-probe6/`, `held-stamp/`, 2026-12-11) reproduced
both: the trace's queue is `[leader's read] → [second gate] → [crash]` with the second gate's `wr`
1.09 ms before the crash's, the crash granted 43.6 ms after Z; the plain arm 3/3 runs and 9/9
plants. For comparison the same day: the faulting-crash shapes lost 0/3 (`left D`) and 1/4 (arm
release) probed plants; the old single hold 3/3 runs but 13 plants for 11 store-class.
The unheld arm and the HONOR 400 build are the next gates; the checker and the tool's
`exec succeeded` label (correction 3) follow.

## Glossary (for the technical pass; not needed to review the plan)

| plain word | usual name |
|---|---|
| turnstile / door | the lock that guards the process's memory layout (`mmap_lock`) |
| old main thread | the target process's original thread-group leader |
| takeover | the thread that execs, and its identity handover (`de_thread()`/pid exchange) |
| crash | the thread that faults and produces the core dump (`coredump_wait()`/`zap_threads()`) |
| gate / holds | the helper that holds the lock with `mprotect()` over a large range |
| "being dumped" mark | `mm->core_state` |
| last "am I being killed?" check | the fatal-signal check in `de_thread()`'s wait loop |
| blocked / gone | process-table states `D` / `Z` |
