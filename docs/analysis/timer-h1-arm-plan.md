# Timer, the `h1` arm — the ordered release without the `D` observation (plan, 2026-12-14)

**Status: approved 2026-12-14 (operator); the first slice, the gate-self-hold, the structured
verdict and the `h1` default are implemented on this branch and the device matrix passed.** The `TIMER_ARM=d|h1` mode, the `h1` arm (the
gate thread itself issues the second hold on its return; `second_hold()`), the fail-closed
`t4 >= h1` and missing-arm checks, the per-run escalation, the `[stage] arm=` field and the host
state-machine test (`timer_arm_test`) are in. The timer build is zero-warning; the host tests and
`lint-tidy` pass. Device results are in §11: both arms and the forced-no-`D` escalation completed
on the 13T and the POCO; with the gate-self-hold the `h1 → h2a` gap is 4–7 µs on both rigs
(13–41 ms with the locker-driven second hold). **The QEMU gate and the profile field are
pending.** Branch `feat/timer-h1-arm`, cut from `document` @ `5c074389`.

**Operator direction (2026-12-14):** the `h1` arm is the intended **replacement** for the `D`
arm on the killable trigger **if the A/B justifies it** — not merely a fallback. The `D`
observation stays as a diagnostic/confirmation and as an A/B mode. The core_state trigger is out
of scope for this slice.

The plan is written in plain words on purpose; a short glossary at the end maps the words to the
usual names.

## 1. The problem

The current ordered release arms its second hold when the parent observes the old main thread in
`D` inside the first hold (`timer.c`, `leader_observer`: the first `D` sets `h2_go`; locker slot 0
waits on it and then requests the second `mprotect`). On the 15T Pro (6.6.118, issue #11) that
observation never happens inside the hold:

- the r13-rc1 (1036) reporter series: 20 boots, 86 plants, 76 payload captures, **0/57
  SELinux-state writes**, no crash and no permissive leave;
- `h2a < h1` in **0/83** plants and `d < h1` in **0/83**; the first `D` is after the pid exchange
  in 82/82. The arm fires on the takeover's wait, not the old leader's;
- the 13T (6.6.66) run shows what that first post-exchange `D` is: `wchan=do_exit`, the dying
  process's `exit_mm` read, not `exec_mmap`. So the `ed` stamp (`t_exec_d`) is the death read and
  the "`ed >= 0` ⇒ the exec read queued" checker is invalid;
- the 13T run also shows the designed order is achievable where the observation works: the
  pre-exchange `D` 0.14–0.44 ms after the exec's entry, a 23.6–24.5 ms window, 67–72 samples.

The best fit for the 15T (unproven): the vendor rwsem hooks (`mi_locking` plus the
`android_vh_rwsem_*` set; `metis.ko` registers it and loads on the device) let the reader take or
spin for the lock without entering the queue, so `/proc/<pid>/stat` never shows the old leader
`D`. The same Image under QEMU with the modules loaded still shows a normal reader queueing, so
the model is not confirmed.

The kernel gives no second door on 6.1+: `exec_mmap()` replaced the `old_mm->core_state` check
with `mmap_read_lock_killable()`. The core_state trigger cannot be ported to this family — the
flag is no longer consulted — so the only abort is a pending fatal signal on a read that has to
queue.

## 2. What the kernel requires

The killable store needs **a granted writer in front of the exec read** at the read's instant:

- the read first tries a lockless `__down_read_trylock` with no signal check, and its slowpath can
  steal a just-freed reader slot; a merely *queued* writer can be barged past (measured in QEMU,
  2026-12-12);
- only a **granted** writer forces the read into the queue, where the pending group `SIGKILL` is
  seen and `exec_mmap` aborts with `-EINTR`;
- the exec read follows `de_thread()`, which waits for the old leader's exit; the leader releases
  its `exit_mm` read *before* the rest of its exit path, and the exit-work lever widens that
  interval. The second hold's grant must complete inside that interval.

The current design meets this by observing the leader `D`, so the second hold queues *behind* the
leader's read and is granted at the read's release. The fallback must meet it without observing
the read's queue position.

## 3. The design: arm on the first hold's return (`h1`)

The second hold is requested when the **first hold returns**, not when the parent sees `D`. The
gate already stamps this instant (`t_h1_end`, `timer.c`; the stamp is published after the
`mprotect` returns, in the same no-logs block as `gate_hold_us`).

Why this works:

1. At `h1` the gate has released the lock. If the leader's `exit_mm` read was queued behind it,
   that read is what the release grants; a writer request issued after `h1` therefore either
   queues behind the read or is granted immediately because the read has already let go. Either
   way the second hold is granted **at or after the read's release**, which is before the leader's
   exit work and therefore before the exec read exists.
2. The exec read arrives at least the exit lever (and `de_thread()`'s completion) after the
   read's release. The second hold does not need to be *queued* while the gate holds; it needs to
   be **holding by the time the exec read arrives**. Its own `mprotect` walk is the cover: a
   60,000-VMA hold lasts tens of ms, against a lever measured at ~26 ms on this device.
3. The 2026-12-10 refutation of "request after `h1`" was about the **core_state** trigger: the
   coredump's *write* stole the rwsem handoff window at the leader's read release, ahead of the
   queued second hold. The killable trigger's group `SIGKILL` is not an mm writer; it only has to
   be pending when the exec read queues. The refutation must not be inherited without testing it
   here — that test is a gate of this plan (§6).

The implementation shape (implemented):

- **gate-self-hold**: in `h1` mode the gate thread issues the second hold itself, immediately
  after its first `mprotect` returns and the `t_h1_end` stamp (a shared `second_hold()` routine);
  no locker wake and no cross-thread latency;
- locker slot 0 serves the `d` mode only (it waits on `h2_go`, as before); in `h1` mode it idles;
- the shared routine stamps `t_h2_arm` just before its `mprotect` and records
  `h2_hold_us`/`t_h2_end` after it; the parent's kill keeps its `ESRCH` + `t_h2_arm` gating —
  never a blind kill;
- the gate's first hold is unchanged; the observer's `D` branch is untouched for the `d` mode and
  for the core_state trigger, but it is not in the `h1` path;
- the `t4 < h1` precondition is a fail-closed condition: the exec must have entered inside the
  first hold, otherwise the read may arrive after the gate released and the second hold is not
  in front of it.

## 4. The selection trigger: when the fallback is used

**Mode.** `arm = d | h1`, internal tuning first (`TIMER_ARM`), never app-set. **Default `h1`**
(the flip, 2026-12-14): the gate-self-hold arm runs first; the `d` arm is the conditional retry
(`h1 → d` only on `arm-not-stamped` + a pre-exchange `D`) and the A/B mode (`TIMER_ARM=d` / the
`timer.arm_d` marker).

**Per-run escalation.** After a plant that ends with the gate returned (`t_h1_end` present) and
**no pre-exchange `D`** (`d` absent or after `gone`), the tool does not kill, reaps, sets
`arm = h1` for the rest of the run, logs `arm=h1 (no D at h1)` with the histogram gap, and
retries. Every later plant in that run uses `h1`. A kill is never sent from a failed `d` plant.
The histogram gap is logged for the S1/S2 reading; it does not gate the escalation, because `h1`
does not use the observation.

**Profile/kernel field.** After the 15T device gate, the timer document can carry the arm mode as
a per-kernel fact (the existing document already carries the trigger). This is a later L-level
step (profile/schema + `ship_golden_profiles.py --check`); the runtime escalation covers unknown
MTK builds until then.

**Cache scope.** Per-run sticky is the MVP (one wasted plant per run on a no-`D` device). A
boot-scoped cache is a follow-up only if series data shows the one-plant cost matters.

**Decision rule.** If the three-rig A/B (§6.2) shows `h1` at least as good as `d`, the default
flips to `h1` and the `D` arm becomes a diagnostic/confirmation and an A/B mode; a later change
can delete the sampled arm entirely. If `h1` is worse, `d` stays primary and `h1` remains the
escalation. The core_state trigger keeps its `D` arm in every case: its crash is a coredump
*writer*, which is the exact case the 2026-12-10 handoff-window refutation covers, so porting
`h1` there is a separate design and gate.

**Structured verdict (implemented).** The decision no longer compares timestamps. The actors
record the facts in the shared page: the observer's `d_phase` (none / pre / post, classified by
its own `comm` read at the `D`), the killer's `kill_reason` (killed / no-arm / t4-after-h1 /
tid-timeout / tid-never-vanished, set in every branch), and `arm_stamped` (set by
`second_hold()`). `run_plant` fills a `plant_outcome` (`ok`, `exec-succeeded-killed`,
`arm-not-stamped`, `t4-after-h1`, `killer-missing`, `retry-other`, `terminal`), and
`stage_write` calls the pure `timer_arm_next(arm, outcome, d_phase)`: `d → h1` when the failed
`d` plant showed no pre-exchange `D`; `h1 → d` only on `arm-not-stamped` with a pre-exchange `D`;
cover/t4 failures keep the arm. The parent waits briefly (≤120 ms) for the killer's recorded
reason after a reap, so the classification sees the helper's verdict, not a race. The `[stage]`
line carries `arm= dph= krsn=`; a retry logs `arm: outcome=… dphase=… kill=… arm=… -> …`.

## 5. The margins and the constants

The trigger choice does not remove the margin; it exposes it more clearly.
`hold_duration > lever + de_thread + scheduling` is the condition for the second hold to still be
granted when the exec read arrives.

| quantity (15T, 1036 series) | value |
|---|---|
| first-hold duration (`hold=`) | 23.8–249 ms, median 36.5 ms |
| exit lever at `files=13000` | ~25.8 ms (one plant's pid exchange one lever after the hold) |
| `h1 − t4` | −2.2 / 26.6 / 247.8 ms (min / median / max; one plant has `t4` after `h1`) |

So the median hold covers the lever with ~10 ms of margin, and the **minimum hold (23.8 ms) does
not**. The branch must measure the second hold's own duration (`h2_hold_us`) against the lever on
the 15T and, if the margin is insufficient, take one of the one-sided levers:

- raise the second hold's VMA count (the current env clamp is 60,000; a dedicated larger range is
  the clean shape if the clamp cannot move without touching the first hold);
- revisit the lever's size per family (its role is to delay the exec read past the grant; a
  shorter lever lowers the cover requirement, but the 13k value was tuned on other rigs);
- measure `de_thread()`'s completion latency on this Image (the QEMU probe on the klimt Image
  gives the order: `release_task` 50–70 µs, the exec read ~140 µs later, `exec_update_lock` never
  contends on an idle guest).

Every constant change needs its own device series; none is assumed from another family.

## 6. The test plan

The fallback is testable on our own rigs: it is an alternative arm event, not a behaviour that
needs the `D` bug to exist. The `h1` path never reads `D`, so a rig with a working pre-exchange
`D` exercises the same code.

**6.1 Host (no device).** The mode/state machine: default `d`; the escalation sets `h1` once and
sticks; a failed `d` plant produces no kill; a missing arm stamp and `t4 > h1` fail closed; the
checker's fields (`arm=`, `h1`, `h2a`, `h2e`/`h2_hold_us`) parse as before. New host tests next
to the existing timer tests.

**6.2 Local device A/B (the killable rigs: POCO 6.1.138 and 13T 6.6.66).** Run `arm=h1` against
`arm=d` with identical constants; a `timer.arm_h1` marker file forces the initial mode for the
run. Compare the store rate and the `[stage]` stamps, and confirm the exec read queues and aborts
(`-EINTR` on the probe build). The diting 5.10 is a core_state non-regression control — its
trigger keeps the `D` arm and the h1 mode is refused there by design. If `h1` is at least as good
on the killable Qualcomm rigs, the fallback is hardware-valid and may become the primary; if it is
better everywhere, the `D` dependency can be deleted in a follow-up (simpler code, no sampled
observation).

**6.3 Forced no-`D` (the escalation).** A diagnostic lever suppresses the observer's `D` branch
(`TIMER_OBS_NO_D` or the `timer.obs_no_d` marker; the `TIMER_OBS_SPIN` shape, never app-set). The plant then ends exactly as a 15T plant
does — gate returned, no pre-exchange `D`. Assert: no kill; `arm=h1` set and logged; the retry
lands on `h1`; the checker reports the escalation. This tests the selection path on real
hardware.

**6.4 Negative controls.**
- `TIMER_GATE_VMAS=256` (the hold shorter than the lever): the exec read arrives after the second
  hold released; the plant must fail closed with no kill and retry.
- `leader_away=0` on the killable path: reproduce the `t4 > h1` plant (one exists in the 1036
  series) and verify the `h1` arm refuses rather than landing blind.
- A deliberately slowed observer (an S1 simulation): the fallback still fires on `h1`, showing
  the escalation is not specific to a missed sample.

**6.5 QEMU on the exact 15T Image.** Run the `h1` arm with the exact Image and profile; the arm /
hold / kill sequence is observable even if a normal reader still queues. Reproducing the no-`D`
behaviour itself needs an active test module or patch that forces the vendor
`read_trylock_failed`/`direct_rsteal` path for the test task (the `metis` module alone did not
change a normal reader). This is optional for the mechanism and required only if the reporter
run is not available first.

**6.6 The 15T reporter run (the final gate).** The branch build carries the arm mode and the
histogram; one series decides the fallback on the device that motivated it.

## 7. Work order

1. Approve this plan (L-level gate).
2. Implement the `arm` mode, the `h1` arm, the stamps and the fail-closed paths; host tests;
   zero-warning build and `lint-tidy`. **Done 2026-12-14** (`src/timer/arm_mode.h`,
   `src/timer/timer.c`, `src/core/tests/timer_arm_test.cpp`).
3. The three-rig A/B (§6.2).
4. The forced no-`D` and negative controls (§6.3–6.4).
5. QEMU on the 15T Image (§6.5), or go directly to 6.
6. The reporter's 15T series (§6.6); archive the record.
7. Decide the default (keep `d`; make `h1` primary; add the profile field) from the A/B and the
   device result. The profile/schema change is a separate L-level step.

## 8. Gates

- Native attack path: `make -C src ghostlock` with zero warnings, `make -C src lint-tidy`,
  `make -C src native-host-tests`, and `tools/cmp_disasm.py` on the final shape before any PR.
- Device: the canonical driver and one fresh boot per run; the A/B rows and the negative
  controls; an archived record with the `[stage]` lines.
- The first slice changes no profile, no document field and no wire format. Step 7's profile field
  is its own change (extractor/store regeneration, `ship_golden_profiles.py --check`).

## 9. Risks and open questions

- **The vendor reader model is unproven.** The `h1` arm's validity does not depend on the cause,
  but the escalation's meaning does: if the 15T's no-`D` is not a queued-read failure, the `h1`
  arm still meets the kernel requirement (a granted writer at the read's instant) and is the right
  response. Record whatever the histogram shows.
- **The hold-vs-lever margin on the 15T** is the first measurement; the minimum hold is below the
  lever at the current constants.
- **The `h1` arm on the Qualcomm rigs** may be equal, better or worse than `d`; the A/B decides
  whether this is a fallback or the new primary.
- **The gate's grant before `t4`** is inferred from the `t4 < h1` margin; a probe can confirm it.
- **The kill timing** (`ESRCH` + the arm stamp) is unchanged; the read must still queue behind the
  second hold in time.
- **One wasted plant per run** on a no-`D` device under the per-run escalation;
  a boot-scoped cache is the follow-up if it costs.

## 10. Non-goals

- No change to the core_state trigger or its gate rendezvous.
- No new route, no profile/wire/schema change in the first slice.
- No app-side change; the mode is internal tuning until step 7.
- Not a claim that the `D` arm is wrong on the rigs where it works; it stays the default and the
  strongest observation.

## 11. Device results (2026-12-14)

| rig | arm | result |
|---|---|---|
| 13T 6.6.66 | `d` | completed: `enforce=0`, worker `uid=0 euid=0`, `handoff=ok`; the pre-exchange `D` present |
| 13T 6.6.66 | `h1` | completed: `arm=h1`, `h1 → h2a` 4–5 µs with the gate-self-hold (3–23 µs locker-driven), `h2h` 45–60 ms, all stores, `handoff=ok` |
| 13T 6.6.66 | forced no-`D` | completed: first `d` plant fails closed (no kill), escalation line, `h1` retries land, `serr=0` throughout |
| POCO 6.1.138 | `d` | completed: 3/3 plants, `d → h2a` 4–300 µs, `serr=0`, all stores, `handoff=ok` |
| POCO 6.1.138 | `h1` | completed: `h1 → h2a` 4–7 µs with the gate-self-hold (13–41 ms locker-driven), `h2h` 101–123 ms, `serr=0`, `handoff=ok` |
| POCO 6.1.138 | forced no-`D` | completed on the fixed build and on the gate-self-hold: first `d` plant fails closed, escalation, `h1` retries (`h2a` 4–6 µs) land, `serr=0`; one gate-self-hold rerun hit an unrelated `victim not captured (recs=0)` capture miss; the pre-fix build had failed at the SELinux stage (stale-helper `NO_D`, no-kill arm) |

Two fixes came out of the series:

1. **The observer's crash-gate block ran in killable mode.** It waits up to 200 ms for
   `t_h2_arm` after a `D`; in `h1` mode that stamp follows `h1` (41 ms after on the POCO), so a
   pre-exchange `D` more than 200 ms before `h1` produced a false `NO_H2`. The block now runs only
   when the observer has a crasher (core_state); the killable killer gates on `t_h2_arm` itself.
2. **A failed plant's helpers were not stopped.** The killer's fail-closed paths now set
   `g_stop`, and slot 0's wait honours it, so a lingering `d`-mode waiter cannot write `NO_D`
   into the next plant's shared stage page.

**Structured-verdict run (2026-12-14, 13T, verdict build `6138b2a2…`).** `d` baseline: every
plant `arm=d dph=pre krsn=killed`, the request 0.4 ms after the `D` and before `h1`, completed.
Forced no-`D`: the blinded plant logs `outcome=arm-not-stamped dphase=none kill=no-arm arm=d ->
h1` (the killer-reason wait closed the earlier `killer-missing` race), then the `h1` retries
(`dph=none krsn=killed`, `h2a = h1 + 3–4 µs`) complete the chain. `h1` arm: `dph=none`
(observer blinded in that run) `krsn=killed`, completed.

**The series' cred-leak misses (13T, 2/5 runs) were a specific-commit regression and are fixed.**
The leak scans the per-CPU trace buffer of the CPU in the child's hello, but the hello was
written in `wait_child_main`, after the startup work; this commit's added marker probes
(`obs_no_d`, `arm_d`, `arm_h1`) ran in that window and widened it enough for the leak child to
migrate, so the parent scanned a CPU other than the exec's. Leak-only A/B on the 13T, alternating
in one window: the pre-commit build 10/10, this build 3/10. The fix (`99b39e61`) captures the
CPU at main's entry and passes it to the hello: 30/30 probes, all first-attempt, and the full app
run `attempt=0 recs=1`.

The A/B is complete for one run per arm per rig: both arms completed on both killable rigs, with
the `d` arm's request arriving microseconds after `D` (13T and POCO) and the `h1` arm's request
4–7 µs after `h1` on both rigs with the gate-self-hold (13–41 ms on the POCO with the
locker-driven second hold). The `d` arm's phase-blind post-exchange `D` caused a missed plant
and a replant in the 13T `d` baseline; the POCO `d` baseline had the pre-exchange `D` on every
plant and no replants. A rate series (n ≥ 5–10 boots per arm per rig) is still needed before
flipping the default; the `d` phase check and the profile
field remain.

## Glossary

- **h1** — the first hold's `mprotect` return: the gate has released the mmap write lock.
- **second hold** — the writer requested by locker slot 0 in `d` mode and by the gate thread
  itself on its return in `h1` mode; it must be granted when the exec read
  arrives.
- **lever** — the old main thread's exit work (unshared file table plus N opens), which widens the
  interval between its `exit_mm` read release and `de_thread()`'s completion.
- **the exec read** — the takeover's `mmap_read_lock_killable(old_mm)` in `exec_mmap()`; it must
  queue and return `-EINTR` for the store.
- **D** — the process-table state of a task blocked in the kernel; the current arm's observation.
- **`t4`** — the exec thread's entry into `execve`, stamped before the syscall.
- **`gone`** — the pid exchange (`de_thread`), observed through the takeover's `comm`.
