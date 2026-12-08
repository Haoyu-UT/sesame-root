# Timer route — CPU allocation specification (2026-12-06)

**Status: implemented 2026-12-07; gatherer extracted and the compat placement added 2026-12-08.**
The pure allocator and the ranked fallback are in `src/core/support/cpu_alloc.{c,h}` (96 host
checks); the shared gatherer (16-probe census, cpufreq, `core_ctl`) is in
`src/core/support/cpu_facts.{c,h}`; the timer backend wiring is in `timer.c` over that gatherer
(`cpu_alloc()`, the `pin_planned`/`pin_mask` apply with the fallback, the hello/`ids` actual-CPU
reports, the exact victim/crasher checks, exit 4, and the target-side error propagation). Two 4-core device runs
complete (`external/port/timer-alloc-wiring-2026-12-07/`). The app-side mapping of exit 4 is in
(`TimerVerdict.LayoutLost`, the dedicated dialog, the notification text, the en/zh strings; the
JVM test is 7/7). 2026-12-08: the layout strings were shortened and no longer claim a specific
cause ("paused"); the reboot stays mandatory because a layout-lost run leaves the one-attempt
boot latch armed. Still pending: the injection tests and a device UI check of the dialog. This is the single description of how the
timer's threads are placed. It turns `timer-cpu-layout-coherence-plan.md` and
`timer-cpu-layout-detection-draft.md` into a deterministic algorithm and a test list. The allocation
is a **pure function**; the syscalls are a thin gather/apply layer.

## 1. Facts (inputs)

The allocator consumes one `struct cpu_fact` per CPU (0..TRACE_CPUS-1) and a trigger:

| field | source | meaning |
|---|---|---|
| `allowed` | `sched_getaffinity(0)` | the process may use this CPU |
| `probe_ok` | `cpu_pin_exact(cpu)` | an exact single-CPU pin succeeded |
| `freq` | `cpu_max_freq(cpu)` | kHz, 0 unknown |
| `ctl_present`, `ctl_cluster`, `ctl_enable`, `ctl_min`, `ctl_max`, `ctl_active`, `ctl_need`, `ctl_paused`, `ctl_busy`, `ctl_not_preferred` | `/sys/devices/system/cpu/cpuN/core_ctl/*` (best-effort) | the vendor controller's own state |
| `probes`, `refusals` | the availability census (N exact pins over ~160 ms) | measured availability |

A CPU is **verified** when `allowed && probe_ok && probes > 0`.

## 2. Stability classes

| class | rule |
|---|---|
| **S0** | refusals = 0 **and** (`ctl_enable == 0` or `ctl_max - ctl_min == 0` or controller absent) **and** not paused |
| **S1** | refusals = 0 **and** controller enabled with headroom, `ctl_need >= ctl_active`, not paused |
| **S2** | refusals = 0, but `ctl_active > ctl_need` (shrinking) |
| **S3** | refusals > 0, or paused at the sample, or `ctl_min == 0` (the prime trap) |

Three rank orders:

- `rank_fast`: `(freq desc, class asc, refusals asc, cpu asc)` — the **victim** (speed first within
  the stable set).
- `rank_stable`: `(class asc, refusals asc, freq desc, cpu asc)` — the **logger** and the
  **gate/crasher** (the most stable first; among equals the fastest).
- `rank_low`: `(class asc, refusals asc, cpu asc)` — the **lockers** and the **wake** (the most
  stable first; among equals the low IDs, i.e. the little cluster — the busy loops leave the gold
  cores to the trigger).

## 3. Roles, shapes, requirements

| role | shape | count | rank | must avoid | requirement |
|---|---|---|---|---|---|
| **victim** (exec, leader by default, non-gate crasher) | exact | 1 | `rank_fast` | — | S0/S1; the fastest frequency band containing an S0/S1 CPU |
| **logger** (parent) | exact | 1 | `rank_stable` | victim | first; S3 only if nothing better (logged; the readers follow) |
| **lockers** | exact, round-robin over the chosen list | 3 processes | `rank_low` | victim | up to 3 non-victim CPUs, preferring non-logger; if only the logger remains, share it; the slots wrap |
| **gate** | exact | 1 | `rank_fast` over the free stable | victim, logger, lockers if possible | first free S0/S1; else the logger (which must be S0/S1) |
| **crasher** | exact | 1 | `rank_fast` over the free stable | victim (gate arm) | the next free S0/S1 after the gate; else the logger if S0/S1; else the gate |
| **wake** (leak spin) | exact | 1 | `rank_low` over the free | victim, logger, lockers, gate, crasher | first free S0/S1; else the logger |
| **leak child** | mask (2–3) | 1 | `rank_stable` | logger | excluding the logger; the child reports its actual |
| **sentinel** | attached | 1 | — | — | a locker's CPU (it only parks) |
| **spray** | set | 8 threads | — | trigger roles | early: verified CPUs outside victim/logger/lockers/gate/crasher; after-zombie: all |

`killable` trigger: no gate and no crasher; the killer shares the victim.

## 4. Algorithm

Deterministic, in this order. `claim()` adds a CPU to the set later roles must avoid.

```
alloc(facts, trigger):
    verified = {c: allowed(c) && probe_ok(c) && probes(c) > 0}
    if verified empty: FAIL E_NO_CPU

    victim = first(rank_fast(verified) where class <= S1)
    if none: FAIL E_VICTIM            # no stable fast band
    claim(victim)

    logger = first(rank_stable(verified) where c != victim)
    if none: FAIL E_LOGGER
    claim(logger)

    locker_list = first 3 of rank_low(verified) where c != victim && c != logger
    if locker_list empty: locker_list = [logger]        # 2-core path: share the logger
    lockers = round_robin(locker_list, LOCKERS)          # slot i -> list[i % n]
    claim(locker_list)                                   # the CPUs, not the slots

    free = rank_fast(verified) where class <= S1 && !claimed
    if trigger == core_state:
        gate  = free[0] else logger
        crash = free[1] else (class(logger) <= S1 ? logger : gate)
        if (gate == logger || crash == logger) && class(logger) > S1:
            FAIL E_TRIGGER                                # cannot share an unsafe logger
        claim(gate); claim(crash)
    else:
        gate = crash = -1

    wake = first(rank_low(free after the claims)) else logger
    leak_mask = first 2-3 of rank_stable(verified) where c != logger
    early_spray = verified where c not in {victim, logger, lockers, gate, crash}
    if early_spray empty: early_spray = verified where c != victim
    after_spray = verified
    leader = victim (default) or first free (leader_away)
    sentinel = lockers[0]

    return plan
```

The plan is a snapshot. The pipeline refreshes the facts (sysfs + census) at each stage:

| stage | when | uses |
|---|---|---|
| startup | before the first pin | victim band, logger (pinned here) |
| leak | before the leak fork | leak_mask |
| plant | before `run_plant`'s fork | gate, crasher, lockers, wake, spray (the logger's actual is claimed) |

The victim band and the logger are fixed at startup; the later roles avoid the logger's **actual**
CPU, not its planned one.

### 4.1 The runtime fallback

The plan is a snapshot; a planned CPU can be refused between the plan and the pin. The apply layer
calls `cpu_alloc_fallback(facts, n, role, avoid, n_avoid, taken, n_taken)`:

- the role's rank: victim/gate/crash `rank_fast`, logger/leak `rank_stable`, lockers/wake
  `rank_low`;
- the role's class limit: victim/gate/crash/wake ≤ S1, lockers ≤ S2, logger/leak any;
- it skips the role's `avoid` set and the CPUs other roles already hold (their actuals);
- the refused CPU is passed in `avoid`/`taken`, so the fallback never returns it — retrying it is a
  separate, explicit step (and only after a new census);
- no candidate returns the role's failure: `E_VICTIM` / `E_TRIGGER` / `E_NO_CPU`, which the caller
  maps to sharing the logger or failing the run.

This is where the fallback diversity lives: the replacement walks the same rank the plan used, not
`g_avail` ascending, and the claims keep two roles off the same CPU. The test vectors cover a
refused logger (the next stable CPU, not the victim or the refused one), a refused victim (the
remaining gold, then a little as the spec's S0/S1 limit), a refused gate (the role failure), and the
4-core logger/locker replacements.

### 4.2 Execution model

A stage's plan is a snapshot and is applied **as-is**; the allocator is not re-run for the same role
mid-stage.

- Availability is re-measured only at the stage boundaries: startup (victim band + logger), before
  the leak fork (leak mask), and before the plant fork (gate, crasher, lockers, wake, spray). The
  victim band and the logger are fixed at startup; the later stages avoid the logger's **actual**
  CPU.
- Inside a stage, a refused pin means the snapshot is stale for that role. A role that may fall back
  calls `cpu_alloc_fallback()`; the result is that role's actual CPU, recorded, and the readers
  follow it.
- The choreography roles are not silently re-arranged: the exec's exact pin must hold the planned
  victim, otherwise the plant fails closed (exit 4). A mid-stage availability change therefore
  becomes a logged fallback or a failure, never a different run.
- A plan only goes outdated at a boundary (or as a refusal at a pin); the next stage's fresh
  census/sysfs read is what sees a changed availability.

## 5. Invariants and failures

- **I1** `class(victim) <= S1` and the victim's band is the fastest band with any S0/S1 CPU.
- **I2** `logger != victim`; every later role avoids the logger's actual CPU.
- **I3** The lockers never include the victim; the slots are a round-robin over the chosen CPUs.
- **I4** For `core_state`, the gate and crasher are each on a free S0/S1 CPU or on a S0/S1 logger.
- **I5** Every trace reader reads the CPU the producer reports (discovery/base: `sched_getcpu`;
  leak: the hello; plant: `ids`).
- **I6** A failure is terminal: exit 4 (`TimerVerdict.LayoutLost`), nothing planted.

Failure codes: `E_NO_CPU`, `E_VICTIM`, `E_LOGGER`, `E_TRIGGER` (no S0/S1 for the gate/crasher and
the logger is S2/S3). There is no `E_LOCKER`: with a logger present the lockers can always share a
non-victim CPU.

## 6. Expected layouts

The logger prefers S0 and, among S0, the fastest; the lockers prefer S0 and then the low IDs (the
little cluster); the gate/crasher prefer the fastest free stable CPU.

**V1 — diting, 8 CPUs, stock pauser** (cpu0–3 S0 little; cpu4,6 S1 gold; cpu5 S3 paused; cpu7 S3
`min=0` paused; the 5/7 probes fail):

| role | CPU |
|---|---|
| victim (fastest S0/S1 band = gold) | 4 |
| logger (S0 little, id order) | 0 |
| lockers (S0 low IDs) | 1, 2, 3 |
| gate (fastest free S1) | 6 |
| crasher (no second free S1 → the logger) | 0 |
| wake | 0 |
| leak mask (rank_stable excluding the logger) | 1, 2, 3 |
| early spray (none outside the roles → non-victim) | 0, 1, 2, 3, 6 |

**V2 — diting, 8 CPUs, CPU-active hold 4,7** (the hold makes min=max, so cpu4–6 and cpu7 are S0;
all verified): victim 7 (the fastest band = prime); logger 4 (S0, fastest); lockers 0,1,2 (S0, low
IDs); gate 5 (fastest free S0); crasher 6; wake 3; leak 7,5,6; early {3}.

**V3 — 4 CPUs `{0,1,4,6}`, held** (little 0,1 S0; gold 4,6 S0 by the hold):

| role | CPU |
|---|---|
| victim | 4 |
| logger (S0, fastest) | 6 |
| lockers (S0 low IDs; 3 slots over 2 CPUs) | 0, 1, 0 |
| gate (no free → the logger) | 6 |
| crasher (the logger, S0) | 6 |
| wake | 6 |
| leak mask (excluding 6; the victim allowed) | 4, 0, 1 |
| early spray (none → non-victim) | 0, 1, 6 |

**V3b — 4 CPUs `{0,1,4,6}`, no hold** (little 0,1 S0; gold 4,6 S1): victim 4; logger 0 (S0 before
S1); lockers 1, 6, 1; gate 0; crasher 0; wake 0; leak 1, 4, 6; early 0, 1, 6.

**V4 — 2 CPUs `{0,1}`** (cpu0 little, cpu1 big): victim 1; logger 0; lockers 0,0,0; gate 0;
crasher 0; wake 0; leak 1. The measured floor is 4 CPUs; V4 is a hypothesis to test, not a support
claim.

**V5 — every CPU S3**: FAIL `E_VICTIM`.

**V6 — controller absent** (the census is the only class input): a non-refusing CPU is S0, a
refusing one S3. On the 8-CPU stock case the little cluster is no longer distinguished, so the
logger becomes 6 (fastest S0 after the victim) instead of 0; the key assertion is that the census
refusals put 5 and 7 in S3 without the sysfs.

## 7. Implementation split (testability)

- `src/core/support/cpu_alloc.{c,h}` — the pure allocator. Inputs: the fact array, the trigger,
  LOCKERS. Output: the plan + a failure code + a reason string. No syscalls, no I/O. Also
  `cpu_alloc_carrier()` (the carrier's map; `carrier-cpu-placement-spec.md` §3).
- `src/core/support/cpu_facts.{c,h}` — the shared syscall/sysfs gatherer: the affinity, the exact
  probe census, the cpufreq and the `core_ctl` reads. Used by the timer and by the compat helper
  (`CPU_FACTS_ALLOWED_MASK` / `CPU_FACTS_ALLOWED_PROBE`).
- `src/timer/timer.c` — the apply layer: `cpu_alloc()`, the pins (`pin_exact`/`pin_set`),
  `cpu_alloc_fallback()` on a refusal, and the actual-CPU reports (`sched_getcpu`, hello, ids).
- Host test `core/tests/cpu_alloc_test` — feeds V1–V6 and the compat vectors and asserts the plans
  and the failure codes (96 checks). Added to `NATIVE_HOST_TESTS`.
- Device tests: the injection (`cpu:probe`, `cpu:role[:who]`) and the 4-core series; the compat
  acceptance is the QEMU G1 `INIT_PIN_CPU=0` arm (§9).

## 8. Policy notes (measured, not normative)

- **The victim's frequency band is a preference, not a hard limit.** The fallback may leave the
  band within S0/S1 (e.g. both gold cores gone → a little S0); the apply layer logs the band drop
  and continues. The hard limits are the stability class (S0/S1) and the exact choreography. The
  band's cost is the trigger margin (the gate hold vs the exec's path to `exec_mmap`, 28–40 ms vs
  ~8–19 ms on the measured rigs); a little-victim run is a measurement (the 4-core series), and the
  response to a poor result is the preflight/gate tuning, not a hard allocator rule.

- **V2 matches the 8-core series' measured layout** (victim 7, logger 4, lockers 0,1,2, gate 5,
  crasher 6; 10/10 with the hold). The class-first order is not a change there, because the hold
  makes the gold and prime cores S0 and the logger's frequency tie-break picks 4.
- **V3 (held) matches the 2026-12-06 4-core run's layout** (victim 4, logger 6, lockers 0,1,0,
  gate/crasher/wake on 6; 3/3 stages, n=1). So the spec reproduces the only measured 4-core
  arrangement.
- **V1 (stock, unheld)** is where the spec changes behavior: the old code picked the second-fastest
  gold (5, paused) as the logger; the spec puts it on the S0 little (0), which the T3x failure
  argues for. V1 is the test that would confirm the stability change.
- **V3b (4 CPUs, unheld)** is the stability-first 4-core variant (logger 0, not 6); untested.
- The 4-core series (n≥10) is still the measurement that decides the degradation row; V3/V3b are
  hypotheses until then.


## 9. The compat carrier's placement (2026-12-08)

The GhostLock carriers (native and compat) use the same facts, classes, ranks and
gatherer with a separate role map (waiter / consumer / driver), fail-closed at the
pin, and the same placement across every route. The only share is the driver on the
consumer when only two stable CPUs exist (the waiter is never shared). Their
normative specification — role tables, pin stages, failure semantics, degradation
policy and test vectors — is
[`carrier-cpu-placement-spec.md`](carrier-cpu-placement-spec.md). The timer's own
best-effort fallbacks (§4.1) are deliberately not reused there.
