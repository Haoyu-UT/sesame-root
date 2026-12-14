# Timer route — CPU allocation specification (2026-12-06)

**Status: implemented 2026-12-07; gatherer extracted and the compat placement added 2026-12-08;
co-residency relation and the timing-group-first order 2026-12-10; the ordered release's rank
relief 2026-12-11 (the gate no longer needs the slowest S0 and the crasher no longer needs the
fastest CPU — the classes stay the floors).**
The pure allocator and the ranked fallback are in `src/core/support/cpu_alloc.{c,h}` (177 host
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
| `ctl_present`, `ctl_cluster`, `ctl_enable`, `ctl_min`, `ctl_max`, `ctl_active`, `ctl_need`, `ctl_paused`, `ctl_busy`, `ctl_not_preferred` | `/sys/devices/system/cpu/cpuN/core_ctl/*` (best-effort; sampled **after** the census, 2026-12-13 — see the carrier spec §3) | the vendor controller's own state |
| `ctl_samples`, `ctl_changed` | the post-census `core_ctl` stability read | how many samples, and whether the controller moved |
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

- `rank_fast`: `(freq desc, class asc, refusals asc, cpu asc)` — the **victim**, and the
  **gate/crasher** over the free stable CPUs (speed first within the stable set).
- `rank_stable`: `(class asc, refusals asc, freq desc, cpu asc)` — the **logger** and the
  **leak** (the most stable first; among equals the fastest).
- `rank_low`: `(class asc, refusals asc, cpu asc)` — the **lockers** and the **wake** (the most
  stable first; among equals the low IDs, i.e. the little cluster — the busy loops leave the gold
  cores to the trigger).

## 3. The model — status, requests, layout

Two runtime objects and one rule table:

- **`struct cpu_status`** — the factful CPU status: the census, one `cpu_fact` per CPU, read-only.
- **`struct pinning_layout`** — the planned and actual assignment: two CPU masks per request
  (`planned[]`, `actual[]`; bit *i* is CPU *i*) plus an **`active` mask**. Only the active requests
  consume or conflict CPUs, so a stage adds what it needs and removes what it has retired; the
  inactive requests' masks are zero. Counts, state and sharing are derived; nothing is stored
  twice.
- **`struct pinning_request`** — one requester's rules, and nothing else:

| field | meaning |
|---|---|
| `name` | the request's identity; the relation refers to names (no numbered bitmask) |
| `shape`, `count` | `PIN_EXACT` (up to count CPUs), `PIN_MASK` (up to count), `PIN_SET` (all eligible), `PIN_ATTACHED` (copy another request's first CPU) |
| `cls_max` | the stability class limit |
| `rank` | `PIN_FAST` / `PIN_STABLE` / `PIN_LOW` / `PIN_SLOW` (slow is currently unused by the shipped tables; the gate used it until 2026-12-11) |
| `fail` | the status when no CPU and no share is possible |
| `conflict[]` | requester names this one must never share a CPU with (checked both ways) |
| `may_share[]` | requester names this one may share with, **terminal fallback only** |
| `attach` | `PIN_ATTACHED`: the request whose first CPU is copied |
| `empty_except` | `PIN_SET`: if no CPU is eligible, every verified CPU except this request's |
| `stage_first`, `stage_last` | the lifetime interval; two requests compete only while their intervals overlap |

The timer's `core_state` request table, in allocation priority order:

| # | request | shape | count | class | rank | fail | conflicts | may share | note |
|---|---|---|---|---|---|---|---|---|---|
| 0 | victim | exact | 1 | S1 | fast | `E_VICTIM` | — | — | the exec thread |
| 1 | logger | exact | 1 | S3 | stable | `E_LOGGER` | victim, gate, crash, locker, wake | — | the trace reader |
| 2 | gate | exact | 1 | **S0** | stable | `E_TRIGGER` | victim, logger, crash, locker | — | the first hold: S0 is the no-pause floor; the C1 cover is the second hold (locker slot 0), so the slowest is not needed |
| 3 | crash | exact | 1 | S1 | low | `E_TRIGGER` | victim, logger, gate, locker | logger | the second hold covers the coredump prewait; S1 stays the liveness floor |
| 4 | locker | exact | 3 | S2 | low | `E_NO_CPU` | victim, logger, gate, crash, wake | logger | the slots wrap over the planned list |
| 5 | wake | exact | 1 | S1 | low | `E_NO_CPU` | victim, logger, gate, crash, locker | logger | |
| 6 | leak | mask | 3 | S3 | stable | `E_NO_CPU` | logger | — | the timing group is allowed (the leak precedes the plant) |
| 7 | early-spray | set | — | S3 | fast | `E_NO_CPU` | victim, logger, gate, crash, locker | — | `empty_except = victim` |
| 8 | after-spray | set | — | S3 | fast | `E_NO_CPU` | — | — | deliberately all (post-dance) |
| 9 | sentinel | attached | 1 | S2 | low | `E_NO_CPU` | victim, logger, gate, crash | locker, logger | `attach = locker`; it only parks |
| 10 | leader | attached | 1 | S2 | low | `E_NO_CPU` | logger, gate, crash | locker | `attach = victim`; the away option pins a locker |

**The `early-spray` row is a host/timeline vector, not a runtime pin.** `plan_plant_cpus`
activates `after-spray` but not `early-spray`; the timer builds the early spray's CPU list from
the verified set minus the victim, logger and lockers and pins those threads with the best-effort
`pin_role`. The early-spray masks in §6 are the allocator's vectors, not the runtime placement.
The `after-spray` row is activated and used.

The `killable` table has no crasher (the killer shares the victim) and adds the ordered
release's gate ahead of the lockers — the gate takes the first hold, locker slot 0 the second.
The gate's class floor is **S1**, not the core_state row's S0: on rigs whose vendor core_ctl is
active on every CPU (the 13T: S1 needed, S3 paused) an S0 ceiling leaves the gate with no
eligible CPU; `PIN_STABLE` still prefers S0 where it exists (the diting/Xiaomi class the pauser
cannot touch). The killable conflicts also name `gate`; the counts are logger 4, gate 3,
locker 4, wake 4, early-spray 4, sentinel 3, leader 2. The 2026-12-12 QEMU run plans the
killable layout on the same 8-CPU guest as `victim 0, logger 1, gate 2, lockers 3–5, wake 2`.

**Co-residency is the `conflict` / `may_share` pair, by name.** A conflict declared in either row
applies (the check is both ways, so the table does not repeat it); the requester's `may_share` is
the only exception, and only as the terminal fallback. The class and rank say what is acceptable
and preferred; the relation says who may stand on whose CPU. The table is validated at plan time
(names resolve, no self-conflict, class/shape/count, attach and empty targets) — a bad table is
`E_REQUEST`, never a device surprise.

## 4. The planner

`pinning_plan(status, requests, n, layout)` is deterministic and takes the requests in table
order — that order is the priority.

```
for each request r in order:
    if r.shape == ATTACHED:
        layout.planned[r] = first_cpu(layout.planned[r.attach])
        continue
    m = eligible(r, planned only)     # verified, class <= r.cls_max, and not the
                                      # planned CPU of a conflicting request
    if m == 0:
        for p in r.may_share:         # the terminal share
            if planned[p] and class_of(planned[p]) <= r.cls_max:
                m = first_cpu(planned[p]); break
    if m == 0 and r.empty_except:
        m = verified & ~planned[r.empty_except]
    if m == 0: FAIL r.fail
    layout.planned[r] = (r.shape == SET) ? m : best(m, r.count, r.rank)
```

`eligible()` is the same function the runtime uses; there it also excludes the conflicting
requests' **actual** CPUs and the call-time `avoid` CPU. The conflict check is both ways; the
share is the requester's `may_share` only. The plan is a snapshot; the actual masks start empty.

### 4.1 The pin and the fallback

`pinning_pin(layout, status, req, cpu)` validates a landed CPU: verified, within the request's
class limit, and not held by a conflicting request (both ways) — except the request's `may_share`
partner. It records the CPU in `actual[req]`.

On a refused planned CPU (or a pin refused by the relation), the apply layer calls
`pinning_fallback(layout, status, req, refused)`:

- the same eligibility over the planned **and** actual masks, excluding the refused CPU;
- the best CPU by the request's rank; if none,
- the request's `may_share` partner's actual (or planned) CPU, when the class limit admits it and
  that CPU is still verified and is not the refused one; if none,
- else the request's failure code (`E_VICTIM` / `E_LOGGER` / `E_TRIGGER` / `E_NO_CPU`).

A `PIN_MASK`/`PIN_SET` planned mask is a **view, not a held CPU**: only the exact/attached
requests reserve their planned CPU, so a spray set cannot block a pin. A pinned actual stays
reserved. The pause/fallback host test checks each request in its own stage: the victim has no
share (fail), the gate fails closed (no share; it requires a free S0), the crash's fallback is its
rank pick and its terminal share is the logger, a share never returns the paused CPU, and every
replacement is verified, within the class and conflict-free.

The terminal share is directional and logged (`pinning_shared_with`): the crash, locker and wake
may share the S0/S1 logger, the sentinel may share the locker or the logger, and the leader the
locker; the **gate has no share** (it requires a free S0 — I4), and the victim, logger and leak
have none. A refused fallback is the request's failure: the timer maps gate/crash/exec failures to
exit 4 (layout lost); the lockers keep a last-resort direct logger pin, logged.

The apply layer logs every landing (`[cpu] gate landed cpuN`, `[cpu] crasher landed cpuN`,
`[cpu] who shares cpuN with logger`). The `[cpu] layout` line is the plan.

### 4.2 Execution model

- The status is the census snapshot; the layout is the decision. The parent plans and pins the
  logger before the target fork; the target inherits that layout, the `CLONE_VM` helpers share it,
  and the parent's copy is a pre-fork snapshot — the actuals come back through the run log.
- **One census, no reload.** `gather_facts()` runs once at startup; every stage planner
  (`plan_leak_cpus`, `plan_plant_cpus`) reuses that same status. There is no re-gather and no
  re-plan from newer facts. The one gather now takes its `core_ctl` class sample **after** the
  census (two consecutive agreeing samples, up to three) so the class reflects the controller
  under the census's load; the census counts themselves are unchanged
  (`carrier-cpu-placement-spec.md` §3). The only fresh evidence is each pin's exact readback
  (`cpu_pin_exact`) and each role's reported actual CPU; a changed layout is handled at pin time
  by `pinning_fallback` over the startup snapshot, and a pin that cannot be replaced is the
  request's failure (exit 4).
- **The stage API.** `pinning_init` builds a layout over the validated table;
  `pinning_activate(name)` adds a request; `pinning_deactivate(index)` removes it (call it only
  after the thread retired); `pinning_plan_active(status)` plans every active request without an
  actual, in table order, against the active planned/actual masks; `pinning_pin`/
  `pinning_fallback` work on the active set. The timer's stages: **startup** (victim + logger),
  **leak** (leak + wake), **plant** (gate/crash/lockers/after-spray/sentinel/leader, reactivated
  per attempt). A pinned actual stays across stages.
- **Lifetimes, not reservations.** Each request's interval is `[stage_first, stage_last]`; two
  requests compete only while their intervals overlap, and a CPU used by an ended request is
  reusable. The timer's intervals: victim/logger 0–2, leak/wake 1, the plant set 2. The leak and
  the wake are **deactivated at the plant**, so the gate/crash/lockers reuse their CPUs; no future
  request is reserved across a disjoint interval. A request that spans stages keeps its planned CPU
  (`pinning_plan_new` skips it). The table order is the preference *within* an interval; across
  intervals the lifetime decides.
- **One batch can produce the timeline.** `pinning_plan_timeline(status, table, n, n_stages,
  layouts)` walks the stages, frees the ended requests, keeps the continuing plans, plans the newly
  active requests, and returns one layout per stage. The staged API is the timer's manual version
  of the same computation.
- **The wake is optional.** It is a spin-page hint; if it cannot be placed, the leak stage drops it
  (`pinning_deactivate`) and `wake_cpu()` falls back to the logger, rather than failing the stage.
- **The gate-off diagnostic** (`TIMER_GATE=0`) keeps the original crash-first shape: the gate and
  crash requests are not activated, and the crasher pins the victim's CPU directly (the parent's
  `!g_gate_env` check).
- A refused planned CPU moves only that request, through `pinning_fallback`; the other plans stay
  reserved.
- The exec's victim pin must hold the planned CPU; a failure is layout lost (exit 4). The
  choreography is never silently re-arranged.

## 5. Invariants and failures

- **I1** `class(victim) <= S1` and the victim's band is the fastest band with any S0/S1 CPU.
- **I2** A request's `conflict` row (checked both ways) keeps it off every conflicting request's
  CPU, in the plan and at the pin; the only exception is the requester's `may_share` partner.
- **I3** The lockers never include the victim; the slots are a round-robin over the planned list.
- **I4** For `core_state`, when the verified set has three distinct S0/S1 CPUs the victim, gate and
  crasher are **pairwise distinct**; otherwise the crasher may share the S0/S1 logger (the logged
  terminal fallback). The gate never shares: it requires a free S0 CPU. No timing request is
  placed on an S2/S3 CPU.
- **I5** Every trace reader reads the CPU the producer reports (discovery/base: `sched_getcpu`;
  leak: the hello; plant: `ids`).
- **I6** A failure is terminal: exit 4 (`TimerVerdict.LayoutLost`), nothing planted.
- **I7** No request is placed by a class-blind walk; the plan's CPU is pinned as-is and validated,
  and a refused CPU is replaced only through `pinning_fallback` (the request's rank, class limit,
  conflicts and actuals).
- **I8** The request table is validated at plan time: names resolve, no self-conflict, the class,
  shape and count are in range, and the attach/empty targets exist. A bad table is `E_REQUEST`,
  never a device surprise.

- **I9** The gate's planned CPU is S0 (`cls_max = S0`, `rank = stable`): the first hold's job in
  the ordered release is to keep the old main thread visible in `D` until the parent observes it
  and the second gate requests its hold -- a millisecond window. The long C1 cover is the second
  hold (locker slot 0), not the gate's. S0 remains the **no-pause floor** (a paused first hold can
  stall the release); the slow rank is gone, so any S0 is acceptable and a gold/prime fallback is
  still excluded by the class. No free S0 is a terminal `E_TRIGGER` (fail closed).
- **I10 (ordered-release detail, 2026-12-10).** The *second* hold of the `core_state` ordered
  release is requested by locker slot 0 on its locker CPU (a little in the expected layouts), and
  slots 1–2 idle in that path: their mprotect contention delayed the leader's read at the first
  hold's release, which is what left a write holder at the crash's fault in the earlier runs. This
  changes no request or check: the gate request above is the first hold (the long one, S0), the
  second hold reuses a locker CPU, and the lockers' `E_NO_CPU`/share rules are unchanged (they
  still must be planned; one of them runs the second `mprotect`).

Failure codes: `E_NO_CPU`, `E_VICTIM`, `E_LOGGER`, `E_TRIGGER` (no S0 for the gate, no S0/S1 for
the crasher, the logger S2/S3), `E_REQUEST` (bad table), `E_CARRIER`. There is no `E_LOCKER`: with a logger
present the lockers can always share a non-victim CPU.

## 6. Expected layouts

The tables below are `pinning_plan` over a table with **every request active** — the host
vectors. The timer plans by stage (§4.2); a stage can therefore move a low-priority request (the
wake is planned at the leak stage, before the plant's lockers), and the later stage follows it.

The logger prefers S0 and, among S0, the fastest; the lockers prefer S0 and then the low IDs (the
little cluster, whose slower mprotect makes the second hold longer); the **gate prefers S0** (the
no-pause floor for the first hold; any S0, no slow extreme) and the **crasher prefers the lowest-id
eligible CPU** (the second hold covers its coredump prewait, so the fastest is no longer needed).

**V1 — diting, 8 CPUs, stock pauser** (cpu0–3 S0 little; cpu4,6 S1 gold; cpu5 S3 paused; cpu7 S3
`min=0` paused; the 5/7 probes fail). This is **one rotation phase**: the vendor pauses one of the
gold trio and re-picks; the 2026-12-11 device sample had cpu4,5 S1 with 6,7 paused (see §8).

| role | CPU |
|---|---|
| victim (fastest S0/S1 band = gold) | 4 |
| logger (S0 little, id order) | 0 |
| gate (stable free S0 = little) | 1 |
| crasher (lowest-id free S0) | 2 |
| lockers (class-first; 2 CPUs, slots wrap) | 3, 6, 3 |
| wake | 0 |
| leak mask (rank_stable excluding the logger) | 1, 2, 3 |
| early spray (none outside the roles → non-victim) | 0, 1, 2, 3, 6 |
| sentinel (lockers[0]) | 3 |

**V2 — diting, 8 CPUs, CPU-active hold 4,7** (the hold makes min=max, so cpu4–6 and cpu7 are S0;
all verified): victim 7 (the fastest band = prime); logger 4 (S0, fastest); gate **5** (the fastest
free S0 -- a gold, since the hold makes every CPU S0); crasher 0 (the lowest-id free S0 = little);
lockers 1,2,3 (S0, low IDs; slot 0 = 1 carries the second hold); wake 6; leak 7,5,6; early {6}.

**V3 — 4 CPUs `{0,1,4,6}`, held** (little 0,1 S0; gold 4,6 S0 by the hold):

| role | CPU |
|---|---|
| victim | 4 |
| logger (S0, fastest) | 6 |
| gate (fastest free S0) | 0 |
| crasher (next free S0) | 1 |
| lockers (none left → the logger; 3 slots) | 6, 6, 6 |
| wake | 6 |
| leak mask (excluding 6; the victim allowed) | 4, 0, 1 |
| early spray (none → non-victim) | 0, 1, 6 |
| sentinel | 6 |

**V3b — 4 CPUs `{0,1,4,6}`, no hold** (little 0,1 S0; gold 4,6 S1): victim 4; logger 0 (S0 before
S1); gate **1** (the only free S0); crasher 6 (the only free eligible); lockers 0 (none left → the logger);
wake 0; leak 1, 4, 6; early 0, 1, 6.

**V4 — 2 CPUs `{0,1}`** (cpu0 little, cpu1 big): victim 1; logger 0; **the gate finds no S0 CPU
distinct from the victim/logger, so the plan fails closed (`E_TRIGGER`)**. The hard S0 requirement
makes a two-CPU `core_state` layout unsupported; V4 is the fail-closed row, not a support claim.
claim.

**V5 — every CPU S3**: FAIL `E_VICTIM`.

**V6 — controller absent** (the census is the only class input): a non-refusing CPU is S0, a
refusing one S3. On the 8-CPU stock case the little cluster is no longer distinguished, so the
logger becomes 6 (fastest S0 after the victim) instead of 0; victim 4, gate 0, crasher 1, lockers
2,3. The key assertion is that the census refusals put 5 and 7 in S3 without the sysfs.

**V7 — HONOR 400 (the build 1033 census), 8 CPUs** (little 0–3 S0; big 4–6 S2, active > need; 7 S3
because `min_cpus = 0`; every CPU verified): victim 0; logger 1; gate 2; crasher 3; lockers 4,5,6
(S2 — 7 is S3 and never eligible); wake 1; leak 0,2,3; early {7}; after 0–7; sentinel 4. This is
the layout the 2026-12-10 co-residency fix targets: with the old order the lockers took 2,3 and the
timers fell back to the logger (the logged `gate=1 crash=1` plan), and the runtime then bypassed
the plan with `pick_free_cpu` onto S2/S3 cores. The distinct timing group is the precondition for
the phone's ordered-release schedule.

## 7. Implementation split (testability)

- `src/core/support/cpu_alloc.{c,h}` — the model: `struct cpu_status` (the facts),
  `struct pinning_request` (the rules), `struct pinning_layout` (the planned/actual masks + the
  active set); `pinning_init`, `pinning_activate`, `pinning_deactivate`, `pinning_plan_active`,
  `pinning_plan_new`, `pinning_plan_timeline`, `pinning_plan` (the full-table convenience),
  `pinning_pin`, `pinning_fallback`, `pinning_shared_with`, the `pinning_find`/planned/actual/mask
  accessors, `cpu_timer_layout_init`, and `cpu_alloc_carrier()` (the carrier's own three-request
  table; `carrier-cpu-placement-spec.md` §3). Pure functions; no syscalls, no I/O.
- `src/core/support/cpu_facts.{c,h}` — the shared syscall/sysfs gatherer: the affinity, the exact
  probe census, the cpufreq and the `core_ctl` reads. Used by the timer and by the compat helper
  (`CPU_FACTS_ALLOWED_MASK` / `CPU_FACTS_ALLOWED_PROBE`).
- `src/timer/timer.c` — the apply layer: gathers the facts into the status, initializes the layout
  (`cpu_timer_layout_init`), activates the stages (`plan_leak_cpus`, `plan_plant_cpus`,
  `pinning_plan_active`), then `pin_request()`/`pin_at()` (the pin, the fallback, the share) and
  the actual-CPU reports (`sched_getcpu`, hello, ids). The layout is inherited by the target and
  shared by the `CLONE_VM` helpers.
- Host test `core/tests/cpu_alloc_test` — feeds V1–V7 and the compat vectors and asserts the
  planned masks and the failure codes (177 checks). Added to `NATIVE_HOST_TESTS`.
- Planned device tests: the injection (`cpu:probe`, `cpu:role[:who]`) and the 4-core series; the
  compat acceptance is the QEMU G1 `INIT_PIN_CPU=0` arm (§9).

## 8. Policy notes (measured, not normative)

- **The victim's frequency band is a preference, not a hard limit.** The fallback may leave the
  band within S0/S1 (e.g. both gold cores gone → a little S0); the apply layer logs the band drop
  and continues. The hard limits are the stability class (S0/S1) and the exact choreography. The
  band's cost was the old single-hold trigger margin (the gate hold vs the exec's path to
  `exec_mmap`, 28–40 ms vs ~8–19 ms on the measured rigs); in the ordered release the C1 cover is
  the second hold, so that number is historical. A little-victim run is a measurement (the 4-core
  series), and the response to a poor result is the preflight/gate tuning, not a hard allocator
  rule.

- **V2 is the held 8-core layout; the 2026-12-08 series measured a different plan.** That series
  measured victim 7, logger 4, lockers 0,1,2, gate 5, crasher 6 (10/10 with the hold), before the
  2026-12-10 timing-group order. The current plan is victim 7, logger 4, gate 5, crasher 0,
  lockers 1,2,3; the held series must be re-run before this plan is claimed as measured. The hold
  makes the gold and prime cores S0, so the gate's stable rank chooses 5 and the crash's low rank
  chooses the little 0.
- **V3 (held) is superseded by the 2026-12-10 timing-group order.** The 2026-12-06 4-core run
  measured gate/crasher on the logger (6) with the lockers on 0,1 (3/3 stages, n=1). The timing
  group is now allocated first, so V3 is victim 4, gate 0, crasher 1, the logger and the lockers
  on 6. The 4-core series must be re-run before this layout is claimed as measured.
- **V1 (stock, unheld)** with the 2026-12-11 ranks: the crasher takes the lowest-id free S0 (2)
  and the lockers take 3 and 6 in the {4,6} phase (the logger and the timing group are claimed
  first). The 2026-12-11 one-shot device sample (cpu4,5 S1, 6,7 paused, effective mask 0–5) gave
  gate 1, crash 2, lockers {3,5}, the leak mask {1,2,3} and the leak-stage wake 1; the full-table
  vector's wake 0 is the terminal logger share. The stock layout has no measured series; V2 (the
  hold) is the measured one.
- **V3b (4 CPUs, unheld)**: victim 4, logger 0, gate 1, crasher 6, lockers on the logger; untested.
- **V7 (HONOR 400)** is the layout the co-residency fix targets. It is derived from the build
  1033 census, not yet measured on the phone; the next reporter run is its gate.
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
