# Timer route — the CPU layout must follow the CPUs the threads actually hold (plan, 2026-12-05)

**Status: proposed, no code yet. L-level** — it changes the timer route's execution layout and the
CPUs its trace readers scan. Awaiting operator approval before implementation.

## 1. Problem

The vivo T3x 5G report (`external/github_error_reports/5.10.246-android12-9-00032-gc8d19ae79d9f-ab15925918/`,
issue `Haoyu-UT/sesame-root#10`) shows the timer route dying twice, in two different places, from one
cause:

| run | planned roles | failed pin | result |
|---|---|---|---|
| `20261205-041929` | victim 4, log 5 | **main thread** → log CPU 5 (`EINVAL`) | moved to CPU 0; the page churn landed on 0 but `read_cpu(g_cpus.log)` read 5 → `no page event ids (pairing unreachable …)` |
| `20261205-041450` | victim 5, log 6 | **leak child** → victim CPU 5 (`EINVAL`) | moved to CPU 0; its exec allocations landed on 0 but the parent scanned 6 and 5 → `recs=0` ×4 → `cred leak failed` |

The pin itself is not stale: `cpu_pin_probe()` and `pin_role()` both call
`cpu_pin_exact()` → `sched_setaffinity(0, {cpu})` with an exact read-back. CPU 5 accepted that pin
during the layout probe and refused the same call 1 ms (`041929`) or 224 ms (`041450`) later —
the vendor CPU pauser (or hotplug) took the CPU out of the active set between the two calls.

What is stale is the **layout**: `derive_cpus()` reads the affinity mask once, fills
`g_cpus.victim`/`g_cpus.log`, and the rest of the run uses those as constants. When a pin falls
back, `pin_role()` logs the new CPU and returns success, but nothing updates the layout, so every
trace read keeps targeting the CPU that was refused.

## 2. Today's call sites

| where | today |
|---|---|
| `src/timer/timer.c:397` `pin_cpu` | returns 0/-1; logs the refusal |
| `:418` `pin_away` | pins away from a *planned* avoid CPU; returns 0/-1 |
| `:434` `pin_role` | falls back through `g_avail`; logs the move; returns 0/-1 |
| `:462` `derive_cpus` | reads `sched_getaffinity` once, probes each CPU, then `pin_role(g_cpus.log, "main")` |
| `:886` `discover_page_types` | churn by the main thread; reads `read_cpu(g_cpus.log)` at `:913` |
| `:1226` `calibrate_base` | timers by the main thread; reads `read_cpu(g_cpus.log)` at `:1249` |
| `:1530` `exec_thread` | `pin_role(g_cpus.victim, "exec")`; the plan is never checked again |
| `:1556` plant ids | sends `{tid, crasher, sentinel}` to the parent |
| `:2406` plant victim capture | `read_cpu(g_cpus.victim)` for the exec thread's timer allocations |
| `:2954` leak child | `pin_role(g_cpus.victim, "leak child")` |
| `:3074` `wait_child_main` | sends the bare `int CHILD_HELLO`, then re-pins to the wake CPU |
| `:3005` `leak_cred` | reads `g_cpus.log` then `g_cpus.victim` |

## 3. Rule

1. **A trace read names the CPU the producer actually ran on**, as reported by the producer at use
   time — not the CPU the role was planned for.
2. **A role the choreography depends on is either held exactly or the stage fails.** The victim
   (exec, crasher, spray-on-victim) is the timing design; a fallback there is a different run.
3. **A refusal is data, not a silent re-route.** Every pin returns where the thread landed; the
   layout and the readers consume that value; an unsatisfiable layout is a failure, not a retry.

All reporting happens **outside** the exploit's critical window: at thread start, before the go, or
after the walk. No new syscall enters the window.

## 4. Design

### 4.1 Pins report the landed CPU

`pin_cpu()` returns the CPU it holds (the exact read-back already proves it) or `-1`; `pin_role()`
and `pin_away()` propagate that. Existing callers that do not need the value ignore it (no
`warn_unused_result`). `pin_role()` gains an `avoid` argument for the roles that must not share the
victim (the logger, and the roles `pin_away` already guards).

### 4.2 The logger (main thread)

`derive_cpus()` pins main to the planned logger with `avoid = victim`. If the fallback lands
elsewhere, **update `g_cpus.log` to the landed CPU** (so `wake_cpu()`, `pick_free_cpu()`, the early
spray exclusion list and the late fallbacks all see the real logger), log one line, and continue.
If no verified CPU other than the victim accepts the pin, `derive_cpus()` returns -1 and the run
exits 1 with:

```
[-] layout: no CPU for the logger (victim cpu%d); retry on a fresh boot
```

The reader then follows the actual logger (§4.3), so the fallback is safe as long as it is not the
victim.

### 4.3 Readers follow the producer

- **Page discovery** (`discover_page_types`): sample `sched_getcpu()` immediately before the page
  churn and again immediately after it. Read the buffer of each CPU sampled (one read when they
  match; both when a migration split the churn). The ids themselves are global, so only the records
  need this.
- **Base calibration** (`calibrate_base`): same start/end sample around the 512 `timer_create`
  calls; read the sampled CPU(s).
- **Leak child**: `pin_role(victim, "leak child")` returns the child's exec CPU. `wait_child_main`
  captures `sched_getcpu()` **before** it re-pins to the wake CPU and sends it in the hello:

  ```c
  #define CHILD_HELLO_CPU 0x52445932   /* bumped: magic, cpu, ok */
  struct child_hello { int magic; int cpu; int ok; };
  ```

  The parent reads the child's hello record (not a bare int), uses `cpu` as the buffer to scan for
  the exec cred allocation, and treats `ok == 0` (no CPU accepted) as a layout failure, not a race
  miss. The parent's own fork/task allocation buffer is the parent's `sched_getcpu()` at fork time
  (the logger's actual CPU). `[cred]` gains `ecpu=%d`.
- **Plant victim capture** (`:2406`): `struct plant_ids` gains `int cpu; int crasher_cpu;` (and
  `killer_cpu` for the killable trigger). The exec thread fills `cpu` with its landed CPU; the
  crasher/killer publish theirs in shared atomics and the exec waits briefly (outside the window)
  before sending the ids. The parent scans `read_cpu(ids.cpu)`.
- **Spray** (P1.5): each spray thread stores its landed CPU in a shared array; the parent waits
  (bounded) before the release and checks that a thread planned for the victim actually holds it.

### 4.4 Fail-closed layout checks

These are terminal for the run (exit 1, distinctive line, no same-boot retry — the CPU is gone):

- **Exec thread not on the victim.** The timer's trigger (crasher sharing the victim CPU, spray on
  the victim, the free event on the victim) is arranged around `g_cpus.victim`. If `ids.cpu !=
  g_cpus.victim`, fail before the route:

  ```
  [-] plant%d layout: exec landed cpu%d, victim cpu%d; retry on a fresh boot
  ```

- **Crasher relation.** Non-gate core_state: `crasher_cpu == victim` (it must share the exec's
  CPU); gate arm: `crasher_cpu != victim` (it must not compete). Fail the plant otherwise.
- **Logger shared with the victim** — already excluded by §4.2.
- **Spray-on-victim** — if no thread planned for the victim holds it, fail the plant (§4.1 P1.5).

`pin_away()` call sites (lockers, gate, sentinel, target-leader-away) already exclude the planned
victim; in P1 they keep the plan, and the fail-closed checks above catch the cases that matter.
Their own actual-CPU reporting and relationship checks are P2 (§6).

### 4.5 Unchanged

The route/primitive, the profile fields, the windows and their syscall budget, the spray schedule,
and the app's Kotlin contract. The hello and ids structs are internal to the one static binary, so
their shape can change with no compatibility path.

## 5. Failure verdicts

The tool exits 1 (the app's existing `failed`/`verdict=1` path) and logs a `[-] layout:` line naming
the role, the planned CPU and the landed CPU. No Kotlin change is required; the exported log carries
the retry guidance.

## 6. P2 (not this change)

- Report and check the remaining roles' actual CPUs: target leader, lockers, gate, sentinel, killer
  (killable), the rest of the spray set.
- Re-derive the layout between stages when a role moves, instead of failing, if a target device
  shows the pauser changing too often for fail-closed to be usable.
- Remove the `g_cpus` plan/actual duplication once every consumer reads actuals.

## 7. Tests and gates

- `make -C src timer` (NDK static aarch64, `-Wall -Wextra`, zero warnings).
- `make -C src lint-tidy`, `make -C src native-host-tests` (the shared `cpu_pin_test` covers the pin
  core; `timer.c` is not host-buildable because of raw syscalls).
- **Fault injection**: `TIMER_REFUSE_CPU=<n>` makes `pin_cpu(n)` return `EINVAL` without a vendor
  pauser, so the fallback-and-follow path is testable in QEMU and on the diting:
  - refuse the log CPU → discovery/base still find their ids; the logger follows; the run proceeds
    to the plant;
  - refuse the victim CPU → discovery/base fine, the leak child follows and reports its CPU, and
    the plant fails closed with the layout line (no crash, no wedge).
- **QEMU**: the HONOR 5.15.194 timer rig (`external/port/honor-timing-qemu-2026-12-04/`), with and
  without the injection.
- **Device**: diting with `SKIP_CPU_HOLD=1` (the WALT pauser runs) around a timer run; then the
  T3x reporter retries the next build. Evidence in a tracked session directory (minimum kit:
  `dmesg-tail.txt`, `kmsg-polled.txt`; excerpts for any cited conclusion).

## 8. Risks

- A fail-closed check that fires too eagerly turns working runs into failures; it only fires when a
  role lands on a CPU other than the one the design requires, so a run that holds its CPUs is
  unchanged.
- The logger fallback can pair a big-core victim with a little-core logger; the tool's scan is a
  bulk writer and the design never required the two fastest cores, only distinct verified ones.
- `sched_getcpu()` is vDSO; all new calls are outside the critical window.
- The `child_hello`/`plant_ids` changes are internal to one binary; a stale staged tool from an
  older build fails the magic check and is replaced by the app's normal push.
