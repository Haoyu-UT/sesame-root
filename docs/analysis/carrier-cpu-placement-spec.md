# GhostLock route — CPU placement specification (all carriers, 2026-12-08)

**Status: both carriers' placements are implemented (2026-12-08, 177 host checks), and a
terminal layout loss reaches the app as its own verdict (exit 5).** The compat
apply layer is in `src/core/compat/carrier_engine.cpp` (QEMU A/B: pre-fix 0/5 W1 writes,
post-fix 3/3, the walk reads the anchor; the two-CPU degradation arm is 3/3). The native apply
layer is `core/session/backend/cve_2026_43499_backend.cpp` (`run_setup`: census + plan + driver
pin), `core/race/threads.cpp` and `PiRace` (waiter/consumer/owner pins). The shared facts,
stability classes and ranks are specified in `timer-cpu-allocation-spec.md` §1–§2 and implemented
once in `src/core/support/`; this document does not redefine them. Open gates: the reporter's
compat device series, and the native device series on the existing rigs.

## 1. Scope — the route and its carriers

The **GhostLock route** is CVE-2026-43499's futex-PI dance and the write it delivers. Two
carriers run that dance:

| carrier | where it runs | what it serves |
|---|---|---|
| **native** | in-process, 64-bit (`race::run_main_route_threads` → `PiRace`) | every native route: `SelectStack`, `TcpZerocopy`, `MulticastWaiter`, `Sigreturn` |
| **compat** | an AArch32 helper process (`compat::run_compat_carrier` → `carrier_engine.cpp`) | the same dance when the profile's stamp home is 32-bit: mode `Run` (`_newselect`) and mode `Multicast` (`MCAST_BLOCK_SOURCE`) |

The native route's *release mechanism* differs per `RouteKind` (the select buffer, the zerocopy
send with its crafted lock, the setsockopt copy, the sigreturn frame), but **every native route
uses the same engine and therefore the same thread layout and placement**: the route changes what
the waiter does inside the dance, not where the threads run. The compat carrier has one engine
shared by its two dancing modes; `Smoke` and the pair test are diagnostics and run no dance.

Out of scope: the **timer route** (CVE-2026-98260) and **DirtyFrag** (CVE-2026-43284) are
different exploits with their own engines. The timer's allocator specification
(`timer-cpu-allocation-spec.md`) remains the normative source of the shared primitives this
document uses; its role policy is not the carriers' policy (§5).

## 2. The common placement model

Every carrier needs the same three functional roles:

| role | function | requirement |
|---|---|---|
| **waiter** | holds the stamped stack; parks in the release syscall | the most stable CPU; nothing else may run there during the dance |
| **consumer** | drives the PI walk | a distinct, fast CPU; its scheduling latency is the window |
| **driver** | creates/owns/polls the dance (and takes the target lock in the native engine) | a CPU that is **not the waiter's** |

The hard rule is the third row: **the driver must never share the stamp holder's CPU**. The QEMU
A/B measured why: with the fork parent on the waiter's CPU, the driver's poll/wake preempted the
spinning waiter and the walk read a clobbered `waiter->lock` (0/5 W1 writes); with the driver on a
third CPU the write landed 3/3 and the walk read the anchor. The consumer sharing the waiter's CPU
was already excluded by the carriers' pair rule (a same-CPU EL0 preemption writes its PC into the
strip).

Placement is **fail-closed at the pin**: a planned CPU that refuses the exact pin ends the attempt
(retryable step 34) instead of moving the role to a guessed CPU. The retry unit is a fresh census:
the compat helper is re-exec'd per attempt; the native census is per process (§4.3). Every carrier
role must be verified and `class <= S1`.

### 2.1 Stages and the minimum

The carriers' three planned roles are fixed for the whole attempt; the stage variation is
**auxiliary**, not a replan. One route task appears between stages and raises the practical floor:

| stage | native (min stable CPUs) | compat (min stable CPUs) | what else runs |
|---|---|---|---|
| heap prep (page-based writes) | — not a carrier stage | — not a carrier stage | up to 8 spray children, retired before the route |
| W1 / W1p / leaf writes | **2** (3 preferred) | **2** (3 preferred) | the dance threads only |
| **W2** (credential write, `preserve_child`) | **3** — waiter, consumer, spin child; the driver shares the consumer | **2** in the helper (driver shares the consumer), plus the native-side spin child | the victim spin child (`spawn_victim` in `w2()`), alive from `spin_child_ready` through the release |
| after the write | 1 | 1 | the parked child + the parent; the carrier is done |

The W2 row is the only place the number moves (2 → 3 for the native), and it moves because of a
task the carrier does not plan:

- **Native, two-CPU degradation.** The spin child cannot find a non-pair CPU, so it inherits the
  route main's mask — the driver's CPU, i.e. the consumer's in the degradation — and today the
  `SCHED_IDLE`/nice-19 branch runs only when it *did* find a non-pair CPU, so it spins there at
  **normal priority**, competing with the consumer the window depends on. Candidate fix (device
  test): set `SCHED_IDLE`/nice 19 unconditionally; the child only has to notice the release and can
  do that on a mostly-idle CPU, but it must never be a normal-priority spinner on a dancer.
- **Compat, cross-process.** The child lives in the native process and avoids the *runtime pair*
  (`page->main_cpu` / `page->consumer_cpu`), not the helper's plan; the helper's census cannot see
  it. The two placements are independent and are benign only because the child is idle-class once
  pinned. On a two-CPU helper the child has no non-pair CPU either — the same `SCHED_IDLE`
  requirement as the native case applies. If that ever changes, the helper's plan must be passed
  to the native side.

## 3. Shared primitives (normative pointers)

- **Co-residency**: the shared relation lives in `timer-cpu-allocation-spec.md` §3 (which roles
  may share a CPU, the terminal share rule, and the no-class-blind-re-pick rule). The carrier's
  instance is §2's hard rule — the driver never shares the waiter, and may share the consumer only
  when no third stable CPU exists.
- **Facts**: `core/support/cpu_facts.{c,h}` — one `sched_getaffinity`, cpufreq, the vendor
  `core_ctl` sysfs, and the **16-round × 10 ms exact-pin census** (~160 ms). `verified` =
  `allowed && probe_ok && probes > 0`; the gather restores the caller's mask.
- **Facts order — the class is the post-census sample (2026-12-13).** The gather runs the
  census first, then reads `core_ctl`: the census's own 160 ms of exact pins is the first load
  the process applies, so the class describes the vendor controller's state after it has been
  exercised, not its idle state. The read is repeated until **two consecutive samples agree**
  (up to `CPU_FACTS_CTL_SAMPLES` = 3, `CPU_FACTS_CTL_GAP_US` = 10 ms apart); the final sample is
  the class, and `ctl_samples`/`ctl_changed` on each `cpu_fact` record how many samples were
  taken and whether any ctl field moved (logged by all three callers). This closes the 13T
  failure class: the pre-census snapshot caught a cluster resize in progress
  (`active=5, need=4`, S2) that the post-census state, and the two-sample rule, settle to S1.
  The census availability is unchanged (`allowed`/`probes`/`refusals`); a refusal is still S3
  and a round-0 refusal is still a sticky `allowed=0`. The S0/S1 rule is untouched, and the
  exact role pins remain the runtime backstop for a controller that moves after the sample.
- **Allowed modes**: `CPU_FACTS_ALLOWED_MASK` (unpinned caller — the timer) and
  `CPU_FACTS_ALLOWED_PROBE` (a pre-pinned caller: round 0's exact single-CPU probe decides
  `allowed`; from a 32-bit task it also filters CPUs without AArch32 EL0). **Both carriers use
  PROBE**: the compat main inherits the native main's pin, and the native main may carry a pin from
  an earlier stage. The exact pin, not the current mask, is the authority.
- **Classes**: S0 (controller absent/disabled or no headroom), S1 (enabled with headroom,
  `need >= active`), S2 (`active > need`), S3 (any census refusal, paused, or `ctl_min == 0`).
- **Ranks**: `rank_fast` (freq desc, class, refusals, id), `rank_stable` (class, refusals, freq
  desc, id), `rank_low` (class, refusals, id).
- **Class limit for every carrier role: S1.** S0 is acceptable (it means no controller rather than
  a hostile one); S2/S3 are not. No carrier role accepts a CPU with a refusal, a pause, or the
  `ctl_min == 0` prime trap.

## 4. The native carrier (implemented 2026-12-08)

### 4.1 The gap the placement replaces (before 2026-12-08)

This table records what the placement replaced; the text below describes that old state.

| role | before | where |
|---|---|---|
| pair | one exact-probe round, frequency descending | `cpu_select::available_candidates` / `select_pair` |
| waiter | `main_cpu`, verified exact pin, best-effort ranked fallback | `pin_role_verified` → `resolve_cpu(main_cpu, -1, 4)` |
| consumer | `consumer_cpu`, same fallback excluding the waiter | `race/threads.cpp` |
| owner | **never pinned** (the log says `(unpinned)`) | `owner_thread` |
| route main | pinned to `main_cpu` in `run_setup` | `cve_2026_43499_backend.cpp` |

`PiRace::start_threads` creates **consumer → owner → waiter** from the route main, and a new thread
inherits the creator's affinity. Because the main is pinned to `main_cpu`, the owner is born on the
**waiter's CPU** and is never moved; the main itself stays there and polls (`PiRace::run`). That
violates §2's hard rule in the same shape the compat A/B convicted. It is **unmeasured at native
rates** (the native routes pass on the current rigs), so this is a correctness argument from the
measured mechanism, not a device failure report.

### 4.2 Roles, shapes, requirements

| role | stage | shape | count | rank | must avoid | requirement |
|---|---|---|---|---|---|---|
| **waiter** (the release thread; holds the stamp) | dance (every write) | exact | 1 thread | `rank_stable` | — | S0/S1; the most stable CPU, fastest among equals; pinned at thread entry; a refusal is step 34 |
| **consumer** (drives the PI walk) | dance (every write) | exact | 1 thread | `rank_fast` over the free stable | waiter | S0/S1; the fastest free stable CPU; pinned at entry; a refusal is step 34 |
| **owner** (target lock + chain futex) | dance (every write) | exact | 1 thread | `rank_low` over the free stable | waiter | S0/S1; a third distinct stable CPU, else the consumer's (never the waiter; logged); inherits the route main's pin and verifies it at entry |
| **route main** (orchestrator; the driver's creator) | setup → join | exact | 1 thread | same as the owner | waiter, consumer | S0/S1; pinned to the driver before `start_threads`, so consumer and owner inherit it |
| **victim spin child** (auxiliary; waits on the release) | W2 (credential write) | exact, first accepting CPU | 1 process | id ascending | waiter, consumer, driver | any CPU that accepts an exact pin; `SCHED_IDLE`, nice 19 (today only when it finds a non-pair CPU — §2.1); the inherited mask is not the allowed set |
| **spray** (heap prep; outside the carrier) | heap prep | set | 8 threads | — | trigger roles | best-effort, log-only; not part of the dance; retired before the route |

The driver role is the **route main + owner pair**: one CPU, one decision (§4.1's gap is that the
owner currently rides the waiter's CPU instead). The classes and ranks are the shared ones (§3);
the requirement column's S0/S1 is the whole class limit — no carrier role accepts S2/S3.

### 4.3 The placement

One facts gather per native process, in `run_setup` immediately before the existing main pin, and
one plan:

- same three-role algorithm as the compat (`cpu_alloc_carrier()`; no second copy);
- waiter = the plan's waiter, consumer = the plan's consumer, driver = the plan's driver;
- **pin the route main to the driver before `start_threads`**, so consumer/owner inherit it; the
  owner verifies the driver at entry and refuses on a mismatch;
- the waiter and consumer pin to the plan exactly; `resolve_cpu`'s ranked fallback is **not** used
  on the planned path. `cpu_select` remains for the profile recommendation, the pair test, and the
  compat command's preference.

The plan is route-independent: every native `RouteKind` delivers through
`route::middleware::run_middleware_route` → `race::run_main_route_threads`, so one plan covers
select, tcp, multicast and sigreturn. The victim spin child's avoid set
(`page->main_cpu`, `page->consumer_cpu`, `page->driver_cpu`) includes the driver.

Implemented in `cve_2026_43499_backend.cpp` (the census and the plan, stored in
`RuntimeConfig.main_cpu/consumer_cpu/driver_cpu`; the main pinned to the driver), `threads.cpp`
(`pin_exact_planned()` for the waiter/consumer/owner; the owner is no longer unpinned), `PiRace`
(`driver_cpu`), and `victim_process.cpp` (the spin child's third avoid CPU).

### 4.4 Degradation when there is no third stable CPU

Uniform for both carriers:

> The driver may share the **consumer's** CPU when no third S1 CPU exists. The driver must never
> share the **waiter's** CPU. The share is logged; the plan reports `driver == consumer`.

Rationale: the stamp is on the waiter's stack; a driver wake on the consumer's CPU can delay the
walk but cannot overwrite the waiter's strip. The QEMU arm with the driver on a non-waiter CPU
(PIN=2) landed 4/5, while the waiter's CPU (PIN=0) landed 0/5. A two-CPU device then still runs,
and only a single verified CPU refuses.

The rule is implemented in `cpu_alloc_carrier()` (the compat carrier now; the native calls the
same function): `driver = consumer` when no third stable CPU exists.
`CPU_ALLOC_E_CARRIER` now means fewer than two distinct stable CPUs.

### 4.5 Pin stages

| # | stage | rule |
|---|---|---|
| 1 | `run_setup`, before the main pin | census + plan (once per process; survives every route attempt) |
| 2 | before `start_threads` | pin the route main to the driver |
| 3 | thread entry | waiter/consumer/owner pin to the plan; refusal → `pin_failure_status()` (step 34) |
| 4 | the existing per-call checks | verification-only (same rule as the compat's stages 3–4) |

### 4.6 Invariants

- **N1** waiter/consumer distinct; driver distinct from the waiter; `driver == consumer` only under
  the §4.4 degradation and only when logged.
- **N2** every role verified and `class <= S1`.
- **N3** the route main and the owner are on the same CPU, and that CPU is not the waiter's.
- **N4** the effective pair is what the victim spin child avoids; the driver joins that avoid set.
- **N5** a refusal is step 34; no ranked fallback on the planned path.

### 4.7 Gates

- host: the §6 vectors plus the §4.4 degradation vector (3 CPUs, one S3 → driver = consumer);
- QEMU G1: the `INIT_PIN_CPU=0` arm remains the regression test for the driver placement;
- device series: diting 5.10.236 (8 CPUs, hold 4/5), POCO 6.1.138, OnePlus 13T 6.6.66; the MTK
  6.1.128 reporter series covers the compat.

## 5. The compat carrier (implemented 2026-12-08)

### 5.1 Roles, shapes, requirements

| role | stage | shape | count | rank | must avoid | requirement |
|---|---|---|---|---|---|---|
| **waiter** (holds the stamp; blocks in `_newselect` / `setsockopt`) | dance (every attempt) | exact | 1 thread | `rank_stable` | — | S0/S1; the most stable CPU, fastest among equals; `plan.waiter`; pinned at thread entry; a refusal is step 34 |
| **consumer** (drives the PI walk) | dance (every attempt) | exact | 1 thread | `rank_fast` over the free stable | waiter | S0/S1; the fastest free stable CPU; `plan.consumer`; pinned at entry and re-verified before each drive; a refusal is step 34 |
| **owner** (target lock + chain futex) | dance (every attempt) | exact | 1 thread | `rank_low` over the free stable | waiter | S0/S1; a third distinct stable CPU, else the consumer's (never the waiter; logged); `plan.driver`; created by the main, so it inherits; verifies at entry |
| **helper main** (orchestrator, log, thread creation) | attempt start → join | exact | 1 thread | same as the owner | waiter, consumer | S0/S1; `plan.driver`; pinned before `setup_fds` and before any thread exists |
| **pair-test waiter/consumer** (diagnostic) | diagnostic | exact, best-effort | 2 threads | frequency | each other | no plan (`plan = {-1,-1,-1}`); the legacy `resolve_cpu` path; never used by a real attempt |
| **smoke** (diagnostic) | diagnostic | — | 1 process | — | — | runs the syscall set; no dance, no placement |

The waiter is the stamp holder (any preemption lands in the window), the consumer's latency is the
window, and the driver's poll/wake must stay off the waiter's CPU. The waiter and consumer are
always **distinct**; the driver is a third CPU when one exists, otherwise the consumer's (never
the waiter's), logged. There is no ranked fallback. `cpu_alloc_carrier()`
(`core/support/cpu_alloc.h`) returns `CPU_ALLOC_E_CARRIER` ("no stable compat pair") when fewer
than two distinct stable CPUs exist. Both dancing modes (`Run`, `Multicast`) use this same placement; only
the waiter's blocking syscall and the stamp bytes differ.

### 5.2 The driver role is two threads, one decision

- The helper main is pinned to `plan.driver` **before `setup_fds` and before any thread is
  created**, so every pthread it creates inherits the driver CPU.
- `owner_main` verifies `plan.driver` at its entry and refuses the dance on a mismatch; the owner
  is created by the main, so the verify is a read-back, not a second allocation.
- Why not a fourth role: the main (orchestrator, `sleep_poll`) and the owner (target lock,
  `chain_futex`) are two instances of the same requirement — an orchestration thread whose wake
  must never run on the stamp holder's CPU. Co-locating them costs nothing (one sleeps while the
  other works) and preserves a CPU on 4–6-core devices.

### 5.3 Failure semantics — fail-closed at three points

1. **Fewer than two distinct stable CPUs** → `CPU_ALLOC_E_CARRIER` → step 34, `ROUTE_RETRYABLE`;
   `setup_fds` never runs. The two-CPU degradation is not a failure: the driver shares the
   consumer and the attempt proceeds.
2. **Driver pin refused** in the helper main (exact read-back) → step 34; no thread exists yet.
3. **Waiter / consumer / owner pin refused** at thread entry → `cpu_error` + stop flags → step 34.

No role falls back to a ranked CPU and no role shares the waiter; the only share is the driver on
the consumer (§4.4). The **retry is a fresh helper process**,
which re-runs the census; a retry never reuses a guessed CPU. The native side
(`run_compat_carrier`) owns that retry and still sends the runtime pair in the command, but the
command pair is a preference only — the plan is authoritative. The pair test (`run_pair_test`,
`plan = {-1,-1,-1}`) keeps the old `resolve_cpu` path; it runs no dance.

### 5.4 Pin stages and timing

| # | stage | code | rule |
|---|---|---|---|
| 1 | attempt entry, before `setup_fds` | `run_carrier_attempt` | census + `cpu_alloc_carrier` + driver pin |
| 2 | dance-thread entry | `waiter_main`, `consumer_main`, `owner_main` | exact pin / verify of the plan CPU, before the pair handshake |
| 3 | waiter, after `socket()`, immediately before `setsockopt` | `waiter_main` | re-read `sched_getcpu`, re-pin, exact-verify; safe because the stamp is placed by the copy below, so this syscall cannot clobber anything |
| 4 | consumer, before each drive syscall | `consumer_main` | `sched_getcpu() == plan.consumer` and re-pin; runs on the consumer's stack, so it can delay the walk but cannot overwrite the waiter's stamp |

The **census is the attempt-level replan unit**. It is not re-run between stages or between
consumer calls: ~160 ms of `sched_setaffinity` inside the dance would delay the window, and the
per-stage checks only need to confirm the plan, not replace it.

### 5.5 Invariants

- **C1** waiter and consumer are distinct; the driver is a third CPU or the consumer (§4.4).
- **C2** every role is verified and `class <= S1`.
- **C3** the driver's poll/wake never runs on the waiter's CPU (the measured clobber).
- **C4** no ranked fallback and no waiter sharing; the driver may share the consumer (§4.4); any
  refusal is step 34, never a different CPU.
- **C5** the census is the exact-pin census in PROBE mode; one authority, one restore.
- **C6** the re-pin checks (3) and (4) confirm the same plan and never re-plan.
- **C7** the census runs and the driver is pinned **before** the dance threads exist; no log or
  syscall is added between the copy and the walk.

### 5.6 The layout-lost verdict (2026-12-08)

A terminal layout loss — fewer than two distinct stable CPUs, or the driver refused at setup — is
a clean outcome: nothing was placed, nothing was planted. It reaches the app as **exit 5**,
distinct from the generic failure (1) and from the timer's layout code (4):

- the compat helper reports `kCarrierStepLayoutLost` (35) at attempt entry when
  `cpu_alloc_carrier()` fails; **step 34 stays the retryable pin refusal** (pair handshake, worker
  entries), and the native side stops the attempt loop on 35;
- the native `run_setup` sets `exploit_session.layout_lost` on the plan failure or the driver
  refusal;
- `route/pipeline.hpp` maps `StageResult::Failed` + the flag to `RunCode::LayoutLost`, and
  `main.cpp` returns 5.

The app (`RunVerdict.LayoutLost = 5`) shows "Route did not start — not enough usable CPUs. Retry;
reboot if it persists." and **no** boot latch / dirty-boot notice: unlike the timer, the carrier
has no one-attempt-per-boot contract, and the vendor's CPU state can change between attempts (the
OnePlus measured 2 → 4 ≤ S1 cores on a wake). The cause itself is left to the log (the per-CPU
fact block and the allocator's status name); the UI states only the observable fact and the
action. The timer keeps its reboot wording, because a layout-lost timer run leaves
`TimerBootContract` armed and only a run that never reached the tool clears it.

## 6. Test vectors and expected layouts

The vectors are in `core/tests/cpu_alloc_test.cpp` (part of the 177 checks). The fact notation is
`fact(cpu, freq, enable, min, max, active, need, paused, probes, refusals)`.

| vector | facts | plan (waiter, consumer, driver) |
|---|---|---|
| **V1 diting stock 8** | 0–3 little S0; 4,6 gold S1; 5 paused+refused S3; 7 `min=0`+paused S3 | **0, 4, 1** — the little S0 waiter beats gold S1 on class; the fastest stable consumer is gold; the low-ID driver is little |
| **V2 held 4,7** | every CPU S0 (the hold sets `min == max`) | **7, 4, 0** — freq breaks the S0 tie for the waiter (prime 7); 4 is the next-fastest; 0 the low-ID driver |
| **V3 held 4 cores {0,1,4,6}** | 0,1 S0; 4,6 S0 | **4, 6, 0** |
| **V3b unheld 4 cores** | 0,1 S0; 4,6 S1 | **0, 4, 1** — the little S0 waiter beats the gold S1 |
| **V4 two CPUs** | 0 S0, 1 S1 | **0, 1, 1** — the driver shares the consumer (§4.4) |
| **refused3** | 0,1 S0; 4 S1 with one refusal (= unverified) | **0, 1, 1** — the unverified third is not eligible; same degradation |
| **single stable** | one verified CPU, the rest refused | `E_COMPAT` — no distinct pair |
| **QEMU G1 (4 vCPU, no controller, freq 0)** | all S0, no freq | **0, 1, 2** (observed in the acceptance run) |
| **degradation (3 CPUs, one S3)** | 0 S0, 1 S1, 4 S3 | both carriers: **0, 1, 1** (driver = consumer) |

Acceptance: on the reporter's 6.1.128 Image (`0xa8` geometry) the pre-fix arm — fork parent on the
waiter's CPU — lands 0/5 W1 writes and the walk reads a clobbered `waiter->lock`; post-fix it
lands 3/3 and the walk reads the anchor (the `compat-multicast-waker-ab-2026-12-07` QEMU G1
session, root repo).

## 7. Relationship to the timer route

The timer route (CVE-2026-98260) is a different exploit with a different role set (victim, logger,
lockers, gate, crasher, wake, leak, spray). It shares the facts, classes, ranks and gatherer, and
its logger/leak/locker roles are deliberately best-effort: a bad reader placement costs a log
line, not the exploit. **None of that best-effort policy is reused here**; the carriers are
fail-closed at the pin for every role (the only share is the driver on the consumer, §4.4). The
timer's normative description remains
`timer-cpu-allocation-spec.md`.

## 8. Implementation split and tests

| file | role |
|---|---|
| `core/support/cpu_facts.{c,h}` | the gatherer (shared; no policy) |
| `core/support/cpu_alloc.{c,h}` | the classes/ranks, `cpu_alloc()` and `cpu_alloc_fallback()` (timer); `cpu_alloc_carrier()` (both carriers) |
| `core/compat/carrier_engine.cpp` | the compat apply layer (§5.4) |
| `core/race/pi_race.*`, `core/race/threads.cpp` | the native apply layer (§4.5) |
| `core/session/backend/cve_2026_43499_backend.cpp` | the native gather + plan (§4.3) |
| `core/tests/cpu_alloc_test.cpp` | V1–V6, the carrier vectors and the degradation vector |

## 9. Non-goals

- No re-census per stage or per consumer call; the attempt (compat) or process (native) is the
  replan unit. The one gather's `core_ctl` sample is post-census and stability-checked (§3); that
  is not a re-census.
- No ranked fallback, and no sharing of the waiter; the driver-on-consumer degradation (§4.4) is
  uniform and is the only share.
- No change to the timer's role policy or to the DirtyFrag route.
- No change to the per-route release mechanics (select/tcp/multicast/sigreturn); placement is
  orthogonal to the anchor and the copy.
- No change to the pre-existing per-copy/per-call checks beyond verifying the plan.
