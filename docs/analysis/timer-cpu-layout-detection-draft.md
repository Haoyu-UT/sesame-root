# Timer route — CPU layout detection (implementation draft, 2026-12-06)

**Status: superseded 2026-12-07 by [`timer-cpu-allocation-spec.md`](timer-cpu-allocation-spec.md).**
The inputs described here are implemented in `support/cpu_facts.c` and the class rules are in the
spec §2; this draft is kept as the design record. The original status was "draft for review, no
code".

## 1. The information we have

Per CPU, from three sources, in this order of authority:

| source | how | what it gives |
|---|---|---|
| **affinity + exact probe** | `sched_getaffinity(0)`, then `cpu_pin_exact(cpu)` (the same syscall the role pin uses) | the CPU is allowed and currently pinnable |
| **WALT `core_ctl`** (best-effort, read-only) | `/sys/devices/system/cpu/cpuN/core_ctl/{global_state,min_cpus,max_cpus,need_cpus,active_cpus,enable,not_preferred}` | the controller's own state: per CPU `Paused`, `Is busy`, `Busy%`, `Not preferred`; per cluster `min/max/need/active/enable` |
| **availability census** | N exact probes per CPU, interleaved over ~160–200 ms | measured refusal rate — the local truth |

Live diting 5.10.236, as `shell` (the files are `0444/0644`, no root needed):

```
cpu0 (little):  min=1 max=4 act=4 need=4 enable=0   ← core_ctl disabled: never pauses
cpu4 (gold):    min=2 max=3 act=2 need=2 enable=1   ← one of 4/5/6 paused
  CPU4 active, CPU5 Paused:1, CPU6 active; not_preferred all 0
cpu7 (prime):   min=0 max=1 act=0 need=0 enable=1   ← can be fully off; Paused:1 now
hyp_core_ctl:   enabled=0, thermal_cpus=            ← not a source here
```

The 60 s sample from `external/port/cpu-active-hold/`: CPU4 never paused, CPU5 ~61 %, CPU6 ~36 %,
CPU7 ~90 %, little cluster 0 %. `not_preferred` is all zero on this rig, so the discriminator here
is the cluster config + `Paused` + the census, not the not-preferred mask.

Where the files are closed (6.1.138 POCO: `0400/0600 root`; 6.6.66 OnePlus: absent), the source is
skipped silently and the census carries the decision.

## 2. Stability classes

From the snapshot + census, each verified CPU gets a class (lower is safer):

| class | condition |
|---|---|
| **S0** | census refusals = 0 **and** (cluster `enable = 0` **or** `max − min = 0` **or** cluster files unknown) **and** not `Paused` |
| **S1** | census refusals = 0 **and** cluster enabled with headroom, `need ≥ active` (stable/expanding), not `Paused` |
| **S2** | census refusals = 0, but `active > need` (shrinking) or `Is busy` ambiguous |
| **S3** | census refusals > 0 **or** `Paused` at the sample **or** `min = 0` with headroom (the prime trap) |

`min = 0` is deliberately S3 even when the census is momentarily clean: the prime can be switched
off at any time, and the sample shows it paused 90 % of the time.

## 3. Temporal order, criticality and the CPU budget

The roles do not pin at the same time, and that decides the assignment:

- **startup** — the victim's frequency band is planned, then the **logger** pins (mask). It is the
  first thread to hold a CPU and it is followed by the readers, so it is the role that can absorb
  the risky CPUs.
- **leak** — the leak child pins (mask, excluding the logger's actual); it reports where it ran.
- **plant** — the gate, crasher (gate arm), three lockers, sentinel, exec/leader and spray pin. They
  pin later, so they can avoid the logger's actual and the planned victim.

The stable budget on the live diting is 6 CPUs (little 0–3 + gold 4/6) against the plant's five
timing roles (gate, crasher, 3 lockers) plus the victim. The policy:

1. **The victim never takes a risk** — S0/S1 only, and never the prime trap (`min=0`). If the
   fastest band has no stable CPU, the layout fails.
2. **The gate and crasher never take S3.** They decide the trigger's ordering; a layout that cannot
   give them S0/S1 fails closed.
3. **The logger prefers the CPUs the timing roles do not need** — the non-reserved set (on the
   diting: gold 5, prime 7, and anything else not in the victim/gate/crash/locker plan). It is
   robust by construction (reader-follow), so it is the role that takes the risky CPUs. If that
   spare set is unusable at startup, the logger takes the best reserved CPU and the plant's locker
   set shifts to the risky one (logged; the lockers have cadence redundancy, the gate/crasher do
   not).
4. **The lockers may take S2** (best remaining); **the sentinel and wake share** (their placement
   does not decide the store); **the spray is a set** over the non-trigger CPUs (early) or all
   (after-zombie) — the freed page is zone-shared, so no spray thread needs a named CPU.
5. If the logger's mask has no usable member at all, it takes the best remaining verified CPU and
   logs the degradation; if there is none, the layout fails.

The victim's frequency band still matters: the prime (7) is the fastest but S3 on this rig, so the
victim comes from the gold band (4/6). If the gold band has no S0/S1 CPU, the layout fails rather
than putting the trigger on a little core.

### 3.1 Busy windows — who actually needs a core of their own

"Needs a dedicated core" is really "is CPU-bound at the same time as another role". The roles split
by their active interval:

| role | busy window | shape | can share with |
|---|---|---|---|
| exec (victim) | go → `exec_mmap` | exact | nothing during the window |
| gate | release → hold return | exact | nothing |
| crasher | crash → coredump | exact | nothing |
| lockers ×3 | go → stop (mprotect loops) | exact ×3 | nothing (CPU-bound loops) |
| leader | start → crash | exact victim, or an away set | the victim by design; with `leader_away` a non-trigger set |
| sentinel | parked | set | anything (it only holds a SIGKILL target) |
| logger (parent) | discovery/base, **trigger polling**, plant scans | mask | nothing during the trigger (its 1 ms `wait_zombie` wakeups preempt the role it shares with — the measured R3b.3 cost) |
| leak child | exec at the leak, then the spin | set; reports its exec CPU | the wake set |
| spray ×8 | early and after-zombie bursts | **set** | each other and idle roles; the freed page is in the zone's shared buddy lists, so **no spray thread needs the victim exactly** |
| wake spin | plant | set | the risky spares |

Two consequences:

- The exact set is the six trigger roles (exec, gate, crasher, 3 lockers). Everything else —
  leader, sentinel, leak child, spray, wake — takes a **set** and is robust by reporting or by
  being idle outside its window. The "spray-on-victim must hold the victim" rule in the coherence
  plan §4.4 was over-strict: the free is zone-shared, so the spray is a set role and its refusal
  is not a layout failure.
- The logger is the one role that is busy across every window (its trigger-time polling preempts
  whatever it shares with), so it needs a core outside the six. On the diting that is the risky
  spare set `{5,7}` (followed), or a code change that moves the parent's trigger-time polling to a
  helper thread on a spare, freeing a stable core for the logger (P2).

### 3.2 Placement table

`c1..c6` are six distinct CPUs (one owner each). `S1` is the set of CPUs outside `c1..c6`; `S2` is
all verified CPUs, used only after the trigger window. "Attached" means the workload runs on a
trigger CPU it does not own; its window does not add a core.

| workload | busy window | placement |
|---|---|---|
| exec (victim) | trigger | **c1** |
| gate | trigger | **c2** |
| crasher | trigger (gate arm) | **c3** (non-gate: c1) |
| locker ×3 | trigger | **c4, c5, c6** |
| leader | start → crash | c1 (attached to the victim) / c4 (attached, `leader_away`) |
| sentinel | parked | c4 (attached to locker 1) |
| logger (parent) | all windows | **S1** |
| leak child — exec | leak | **S1** |
| leak child — spin / wake | plant | **S1** |
| spray ×8 — early burst | trigger | **S1** |
| spray ×8 — after-zombie | post-trigger | **S2** (all CPUs) |

Live diting instantiation: `c1..c6 = 4, 6, 3, 0, 1, 2`; `S1 = {5, 7}` (the only CPUs outside the
six). The logger, the leak child and the wake share `S1`; the runtime claim keeps the logger and
the leak child on different *actual* CPUs while both are live (the logger takes the better spare,
the leak child the other, the wake reuses what the leak releases). `S2` overlaps `c1..c6` only
temporally: the after-zombie spray runs when the trigger roles have released their cores. On a
device with more than eight CPUs, `S1` holds more than two members and the sharing becomes freer.

### 3.3 The minimum is not six

The six-dedicated table is the diting's *preferred* arrangement, not a requirement. The code
already degrades: `g_cpus.n_locker` can be 1..3 and the three locker processes wrap
(`slot % n_locker`); `pick_free_cpu()` falls back to the log; the leader and sentinel share. The
per-trigger minimum is what must run **concurrently** at the trigger:

| trigger | must run concurrently | minimum distinct CPUs |
|---|---|---|
| `core_state` (the gate arm) | exec, gate, crasher | **3** |
| `killable` | exec (the killer shares the victim) | **1** |

The lockers are best-effort: up to three, sharing when fewer. Their job is the mmap contention
(`VMA_COUNT_DEFAULT` 2,000, a measured 4× margin), so a shared locker cadence is a degradation,
not a layout failure. The logger needs one CPU outside the trigger set, because its 1 ms
`wait_zombie` polling would otherwise preempt a role it shares with (the measured R3b.3 cost).
Practically:

| device cores | `core_state` | `killable` |
|---|---|---|
| ≥ 7 | the full table (six dedicated, S1 spares) | victim + killer share; the rest free |
| 5–6 | 3 trigger roles + logger; the lockers share the rest | victim + logger; the lockers share |
| 4 | 3 trigger roles + logger; the lockers share the logger's CPU | victim + logger; the lockers share |
| 2–3 | no CPU for the logger outside the trigger set → fail closed (or the P2 polling split) | victim + logger; the lockers share |

So the detection's feasibility check is the required set, not the six: if the three trigger CPUs
(all S0/S1) and one logger CPU cannot be found, the layout fails with the layout verdict; if they
can, the lockers/the rest degrade and the run logs it.

**Measured 2026-12-06 (n=1):** a 4-CPU affinity (`{0,1,4,6}`, taskset 53, CPU-active hold 4,6) ran
the current frequency layout — `victim=4 log=6 lockers=0,1,0`, the gate/crasher/wake on the logger's
CPU 6 — and completed all three stages on the first attempt (child `uid=0 euid=-120`, worker
`u:r:kernel:s0`, enforce restored). So a 4-core phone is a candidate, not an exclusion, and even the
worst sharing the current code can produce was tolerated once. Record:
[`external/port/timer-4core-2026-12-06/`](../../../external/port/timer-4core-2026-12-06/README.md).
The current layout's duplicate locker (`0,1,0`) and the free-CPU fallback are still bugs to fix; a
4-core series (n≥10) is the next measurement.

## 4. Assignment

```
choose_layout(plan):
    probe_all()                      // allowed + exact pin, as today
    read_core_ctl()                  // best-effort, per cluster
    census(rounds=16, gap=10ms)      // interleaved exact probes
    cls[cpu] = classify(cpu)

    // victim: fastest band with an S0/S1 cpu; never S3
    band = max frequency among {cpu: cls <= S1}
    victim = argmax over {cpu: cls <= S1 and freq == band} (census refusals, -freq, id)
    if none: layout failure (exit 4)

    // logger: the spares the timing roles do not need, best first
    spares = {cpu: cpu != victim, not planned for the plant}
    log_mask = top 2–3 spares by (cls, freq desc)
    if no usable spare: log_mask = best remaining cpu; log "degraded"
    log = pin_set(log_mask, who="main", avoid=victim); g_cpus.log = actual

    // leak child (at the leak stage, fresh census)
    leak_mask = top 2–3 {cpu != g_cpus.log} by (cls, freq desc)

    // plant (fresh census; the child inherits the plan)
    if TRIGGER == core_state:
        gate  = first {cls <= S1, != victim, != log}
        crash = first {cls <= S1, != victim, != gate, != log}
        if gate or crash missing: layout failure (exit 4)
    else:                            // killable: the killer shares the victim
        gate = crash = -1
    lockers = first 3 {cls <= S2, != victim, != gate/crash, != log}
              (best-effort: fewer than 3 shares, and the run logs the degraded cadence)
    spray  = sets: early over S1 (the CPUs outside c1..c6, the gate/crash CPUs
             reported in ids), after-zombie over all; no exact role, no fail-closed
    wake   = first {outside victim/log/lockers/gate/crash}, preferring the risky spares
             (it is the leak child's spin CPU after the hello; competing with a critical
             role there is not acceptable); else log
    leader = the victim (default) or a set away from it (`leader_away`)
    sentinel = a set (it only parks)
```

The stage refreshes the census and re-derives the class table, but the **victim band and the logger
are fixed at startup** (the logger already holds its CPU; the plan only shifts the later roles
around it).

## 5. Pin shapes, claims, fallback

- `pin_exact(cpu)` for the victim, gate, crasher, lockers, target leader.
- `pin_set(mask)` for the logger and the leak child; `sched_setaffinity` succeeds while any member
  is active; the thread reports `sched_getcpu()` before it is used.
- Claims: a role claims what it actually holds, not the alternates in a mask (the alternates stay
  available for the next role; if the logger later migrates onto a locker's CPU, the reader samples
  start/end and the scans filter by pid — a logged, tolerated case).
- Fallback: walk the rank for the first verified CPU not `avoid` and not claimed; the fallback
  shape is the same class as the role (a critical role takes the best remaining stable CPU; the
  logger takes the next mask member).
- A refusal on a critical role that requires its exact CPU (victim) → the plant fails closed (exit
  4). The gate/crasher/lockers may take a ranked fallback, but a gate/crash on an S3 CPU is logged
  and the plant is failed (the trigger's ordering cannot be trusted there).

## 6. Per-stage refresh

The rank is a snapshot; the controller moves on a ~100 ms scale. The detection pipeline runs:

| stage | when | consumes |
|---|---|---|
| startup | before the first pin | logger mask, victim band, locker list, spray list |
| leak | immediately before `leak_cred`'s fork | leak mask |
| plant | immediately before `run_plant`'s `fork()` (the child inherits the plan) | victim, gate, crash, lockers, spray, wake |

The census adds ~200 ms per stage (~0.6 s total). All probes run at stage start, never inside the
critical window.

## 7. Worked example (live diting state)

Assume the census confirms 5 and 7 refuse, and 0–4/6 are clean:

| role | pin | CPU(s) |
|---|---|---|
| victim | exact, gold band | 4 |
| logger (startup) | mask over the **spares** `{5,7}` → follows | e.g. 7 (risky by design; the reader follows) |
| leak child (leak stage) | mask `{6,5}` (best remaining, excludes the logger) → reports; then re-pins to the wake CPU after the hello | 6 → 5 |
| gate (plant) | exact, S0/S1 away | 6 (after the leak child has moved to the wake CPU) |
| crasher (gate arm) | exact, S0/S1 away | 3 |
| lockers (plant) | exact ×3 | 0, 1, 2 |
| sentinel | shares a locker (parks) | 0 |
| spray ×8 | S1 (early) / all (after) | `{5,7}` / all |
| wake (leak spin) | risky spare outside the roles | 5 |
| leader | shares the victim | 4 |

The leak child's mask CPU is only where its exec ran (the cred allocation); after the hello it
re-pins to the wake CPU, so the gate can take the mask CPU later.

If `{5,7}` are both paused at startup (the mask pin fails), the logger falls back to the best
remaining CPU (e.g. 6) and the plant's third locker takes the risky spare (5 or 7) — the gate and
crasher keep S0/S1. The failure is logged either way.

If the logger's risky CPU pauses mid-scan, the reader-follow (§4 of the coherence plan) reads the
actual CPU(s); the discovery/base work from wherever the thread ran. If the logger cannot hold any
CPU at all, it is the one role allowed to fail the run before the plant with the layout line.

## 8. Edge cases

- sysfs unreadable/absent → all clusters unknown → S0/S1 from the census + frequency; the prime
  is no longer flagged by `min=0`, so the census must catch it (the prime refuses ~90 % in the
  sample; 16 probes over 160 ms will).
- every CPU S3 → layout failure (exit 4), UI dialog.
- one stable CPU only → victim from it; the logger mask = that CPU or the leak child shares it (the
  reader follows); the run is logged as degraded.
- `--cpu <n>` diagnostic override: if the CPU is verified, it wins the victim slot; otherwise it is
  ignored with a line (as today).

## 9. Tests

The injection from the plan gets the two phases:

- `cpu:probe` — the census sees the refusal and the CPU drops to S3; the layout avoids it.
- `cpu:role[:<who>]` — only the role pin refuses; the fallback/reader-follow/fail-closed branches
  are exercised.

The sysfs parser is host-testable from the captured diting samples; a device run with the real
files confirms the read path; a run on the 5.15 rig (where `CONFIG_SCHED_WALT=m` and the perf HAL is
unported) measures whether `sched_walt.ko` loads and what `min/max` it leaves, before the layout's
sysfs prior is trusted there.
