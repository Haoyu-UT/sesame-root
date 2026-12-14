# Carrier CPU audit — cores, classes and timing

**Status 2026-12-13. Code + record audit; the fix landed the same day (§7).** Question: for the
GhostLock carrier (native and compat), how many CPUs of which stability class are needed, and at
which instant of the dance is each one load-bearing? This is the audit behind the 13T's
`no stable carrier pair` refusal in the 2026-12-13 README reproduction (build 1096). Sections
1–6 describe the pre-fix state that motivated the change; §7 records the post-fix measurement.

Sources: `src/core/support/cpu_alloc.{c,h}` (classes, carrier request table),
`src/core/support/cpu_facts.c` (facts gather and order), `src/core/race/threads.cpp`
(waiter/owner/consumer pins), `src/core/race/pi_race.{h,cpp}` (lifecycle and windows),
`src/core/compat/carrier_engine.cpp` (compat pins and copy→walk), the cke
`docs/analysis/carrier-cpu-placement-spec.md` and the 2026-12-13 CN 13T run logs
(`external/port/readme-repro-2026-12-13/cn13t-select-64/`).

## 1. The roles and the minimum

Every carrier is the same PI dance; the route changes the waiter's blocking syscall, not the
thread layout.

| role | threads | function | pinned | class | count |
|---|---|---|---|---|---|
| **waiter** | 1 | holds the stamped kernel stack; parks in the release syscall | thread entry, exact | S0/S1 | 1 |
| **consumer** | 1 | drives the PI walk (`sched_setattr` on the waiter's tid) | thread entry, exact; distinct from the waiter | S0/S1 | 1 |
| **driver** | 1 CPU = route main + owner thread | census/pin, target + chain futexes, poll/join | before `start_threads`, inherited by the owner | S0/S1 today | 1, may be the consumer's CPU |
| **victim spin child** | 1 process | holds the W2 credential target while the write lands | first accepting CPU, avoids waiter/consumer/driver | any (SCHED_IDLE) | W2 only |

Minimum at the dance (W1/W1p/leaf): **two distinct S0/S1 CPUs** — waiter and consumer; the driver
may share the consumer's CPU (`driver == consumer` is logged). Three preferred: the driver on a
third stable CPU. The driver must never share the waiter (`w_driver_c` in `cpu_alloc.c:764`;
the QEMU A/B, `carrier-cpu-placement-spec.md` §2: driver on the waiter's CPU 0/5 writes, on a
third CPU 4/5).

W2 adds the spin child: a third distinct CPU when one exists; with only two stable CPUs the child
inherits the route main's mask and today runs at normal priority on a dancer (spec §2.1's
candidate fix: unconditional `SCHED_IDLE`).

## 2. The timeline

| phase | when | what runs | CPUs in use | requirement |
|---|---|---|---|---|
| facts gather | process start (`run_setup`) | affinity, cpufreq, 16 × 10 ms exact-pin census (~160 ms), then the post-census `core_ctl` stability pair | 1 (the main) | none; **the class is the post-census sample** (two agreeing samples, up to 3 × 10 ms; pre-fix the order was the reverse — §4 and §7) |
| plan + pins | after the gather | `cpu_alloc_carrier()`; main → driver; consumer → owner → waiter created (consumer first) | 1 → 3 | 2 distinct S0/S1 |
| setup | `race.setup_settle_us` = 50 ms | owner locks target then chain; waiter locks chain; consumer waits for the waiter's CPU | 3 roles | pins verified |
| dance (per write) | W1/W1p/leaf, up to 15 attempts | waiter parks in the release syscall (`select`: `enter_delay_us` 50 ms, `timeout_us` 200 ms; wait `route_wait_ms` 1000 ms); the route's syscall copies the stamp; `consumer_go`; consumer's `sched_setattr` → `rt_mutex_adjust_prio_chain`; the walk reads the waiter's stack; drain; disarm | waiter + consumer (+ driver) | waiter and consumer stable through the copy→walk |
| W2 | the credential write | as above + the victim spin child (from `spin_child_ready` through the release) | +1 | child not on the three |
| park | after the route | waiter keeps its kernel stack; owner keeps the target futex | — | — |

Measured windows:

- **The walk itself: 10–140 µs** (8 `pulse tid=… us=` samples on CN 13T run 1, median 63 µs; the
  `sched_setattr` call's own duration).
- **The stamp/copy interval: ~500 µs** on 5.10.236 (saturated; `+0x188` evidence, `strip-clobber/`).
- **The stamp window: ~30 ms** (`PiRace::kConsumerDrainMs`'s comment: "generous against the 30 ms
  stamp window"); the waiter's frame is held by `select.timeout_us` 200 ms and the waiter's
  `route_wait_ms` 1000 ms.
- **The poll interval: 1 ms** (`race.state_poll_interval_us=1000`), the driver/owner's cadence.
- **The census: 16 × 10 ms ≈ 160 ms**, followed by no re-read of `core_ctl`.

## 3. What each class means, and which window needs it

`cpu_alloc.c:36–51`:

| class | condition | meaning |
|---|---|---|
| S0 | no `core_ctl`, disabled, or `ctl_max == ctl_min` | no controller, or no headroom to expand/shrink |
| S1 | `ctl_need >= ctl_active` | controller enabled, no headroom: it will not shrink the cluster now |
| S2 | `ctl_active > ctl_need` | controller has headroom: it may pause/migrate a CPU |
| S3 | a refusal, `Paused`, or `ctl_min == 0` | not usable (already paused/refused or the prime trap) |

Per-role requirement as the code enforces it is **all three roles ≤ S1, for the whole attempt**.
The timing audit separates that coarse rule into what each role actually needs:

- **waiter — hard S0/S1, from the release copy until the walk returns (and the disarm).** The
  stamp lives on this thread's kernel stack; a context switch caused by the vendor pausing/migrating
  the CPU in that window is the measured `+0x188` clobber. This is the load-bearing one.
- **consumer — hard S0/S1 during its `sched_setattr` call** (10–140 µs). The walk runs in its
  context and holds rq locks; a pause/freeze mid-walk is the freeze class. Between calls (the
  idle gap) the code already re-checks and re-pins a moved consumer (`threads.cpp:310–323`).
- **driver/owner — must not be the waiter's CPU; its S0/S1 floor is conservative.** Its poll/wake
  and its target/chain futex ownership can be *delayed* by a pause but cannot overwrite the
  waiter's strip. The measured A/B convicts the waiter-sharing, not a paused driver. A time-scoped
  relaxation for this role would be defensible, but it does not solve the 13T: the pair still
  needs two S1 CPUs.
- **spin child — any CPU**, exact pin accepted, away from the three; SCHED_IDLE in the ideal.

## 4. The snapshot is coarser than the requirement

*(Pre-fix order; the change landed the same day — §7.)*

`cpu_facts_gather()` (`cpu_facts.c:167–190`) does, in this order:

1. read the affinity and cpufreq;
2. `read_core_ctl()` — one `core_ctl/global_state` snapshot per CPU (active/need, paused, min/max);
3. `census_facts()` — 16 rounds × 10 ms (= ~160 ms) of exact single-CPU pins, interleaved.

So the stability class used by the plan is a **pre-census sample** of a dynamic vendor controller.
The census itself pins the caller to every CPU for 160 ms and is a load; the `core_ctl` state is
never re-read after it. One plan is made per native process (per compat attempt) for all writes;
the requirement in §3 is window-scoped.

The 13T data (CN 13T, build 1096, row 1 select, 6 boots before the series was stopped):

| boot | `ctl=present/enable/min/max/active/need` | class | outcome |
|---|---|---|---|
| 1 | 1/1/4/6/4/4 | S1 (`need == active`) | finished, 20.0 s |
| 2 | 1/1/4/6/5/4 | **S2** | `no stable carrier pair`, exit 255 |
| 3 | 1/1/4/6/5/4 | S2 | same |
| 4 | 1/1/4/6/5/4 | S2 | same |
| 5 | 1/1/4/6/5/4 | S2 | same |
| 6 | 1/1/4/6/5/5 | S1 | finished |

The same rig's controller later read `active=4 need=4` idle and `active=6 need=6` under six
pinned busy loops — i.e. the settled states are S1, and the `5/4` sample is a transition. The
census was taken at `A+0.55 s`; the controller is reacting to the app launch/wake at exactly that
time. The refusal is correct **for the sample**; the sample is the defect.

## 5. Findings

- **F1.** The hard requirement is **two distinct S0/S1 CPUs** (waiter + consumer); a third is
  preferred and only the W2 spin child needs a fourth/any CPU. The failure is not a missing third
  core: the 13T S2 boots have **zero** S1 cores at the sample instant.
- **F2.** The class check is a **single pre-census snapshot, re-used for the whole process**,
  while the requirement is a µs–ms window per role. The census's own load is not reflected in the
  class used to plan.
- **F3.** The 13T S2 window is transient (`active > need` resolves to `active == need`); a
  post-census (or second) sample would likely be S1. **The minimal safe fix is to re-read
  `core_ctl` after the census, or require two consecutive S0/S1 samples, before planning** —
  keeping the S0/S1 rule intact.
- **F4.** If a post-census sample is still S2, the state is persistent for that attempt; then the
  options are a bounded settle/load, a fallback route, or a deliberate S2 relaxation. The last
  needs a measurement: **does the vendor pause a CPU inside the copy→walk window** (µs) on this
  rig? Nothing in the records measures that yet.
- **F5.** The driver's S0/S1 floor is conservative (§3). Relaxing it alone would not recover the
  13T, because the waiter and consumer still need the two S1 CPUs.
- **F6.** The S3 gold CPUs 6/7 on the 13T (`ctl_min == 0`, the prime trap) leave only CPUs 0–5
  as candidates; the boot's little-cluster headroom decides the whole row.

## 6. Order of work this implies

1. **Class sample after the census** (or a two-sample rule) — native `run_setup` and the compat
   gather share `cpu_facts_gather`. Host tests plus a device arm on an S2 boot (13T) and
   diting/duchamp non-regression. This is an attack-path change (plan + `cmp_disasm` + device
   gates).
2. If S2 survives step 1, **measure the vendor's pause against the dance window** (trace
   `core_ctl` transitions and the waiter's context switches), then decide whether a
   time-scoped S2 admission for the driver (and only the driver) is warranted.
3. Until then, the CN 13T select row on 1096 is **conditional**: it completes on an S1 boot and
   refuses cleanly on an S2 one (2/6 sampled). The README row should say so, not 10/10.

## 7. Post-fix measurement (2026-12-13)

**Change under test.** `cpu_facts_gather()` now runs the census first and samples `core_ctl`
after it, requiring two consecutive agreeing samples (up to 3, 10 ms apart); the final sample is
the class. The S0/S1 rule and the runtime exact pins are untouched
(`carrier-cpu-placement-spec.md` §3). Build: `Sesame-v1.2(1096)` md5 `582bbf1e…`.

**CN 13T select (the failing row):**

| arm | n | completed | census sample |
|---|---|---|---|
| pre-fix, untraced (before the change) | 6 (stopped) | **2/6** | 4 boots S2 `5/4`, 2 boots S1 |
| post-fix, 50 ms core_ctl tracer | 10 | **10/10** | every run `ctl=4/4` (one `6/6`), S1, `samples=2 changed=0` |
| post-fix, untraced (decisive) | 10 | **10/10** | every run S1, `samples=2 changed=0` |

**Non-regression:** diting 5.10.236 select **5/5** (all little CPUs S0, plan unchanged);
POCO 6.1.138 select **5/5** (controller absent, S0); POCO compat select covered separately.

**What the tracer saw (CN run 1, 50 ms sampler of `global_state`):** the controller is never
settled — it oscillates `4/4 ↔ 6/6 ↔ 5/4`. The S2 state (`active=5, need=4`) occupied ~7.2 s of
the ~48 s trace in four bursts (0.05 s, 2.11 s, 0.46 s, **4.35 s**), two of them *during* the
route, and the run still completed. Consequences:

- The two-sample rule does **not** reject a sustained S2 window (a 2–4 s burst is "stable" for
  two samples 10 ms apart). The run succeeded because the post-census sample itself read S1, not
  because the pair filtered a change.
- The class is a conservative proxy: the S2 windows during the run did not break the dance in
  this sample, consistent with the controller often shrinking an unused CPU (the plan uses 0, 1,
  4). A pause landing on the waiter/consumer remains the residual, unmeasured risk.

**Timer gate closed by the schema move (2026-12-13).** The timer uses the same gatherer; on 1096
its app-side document carried the KDP `umh` block at the document's **top level**, which the
timer's C parser rejected (`profile: umh is not a known key`, 5/5 before the route). The block is
GhostLock-stage state, so it was moved under `ghostlock` (app/native/extractor/bundled profile/
docs; the timer parser already tolerates the `ghostlock` block and does not descend into it). After
the move the diting timer gate is **5/5 `timer verdict=0`** with the timer's own post-census
layout logs (`samples=2 changed=0`, one run `samples=3 changed=1`), so the shared-gatherer
non-regression is closed.
