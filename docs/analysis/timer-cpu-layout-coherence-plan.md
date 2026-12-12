# Timer route — the CPU layout must follow the CPUs the threads actually hold (plan, 2026-12-05)

**Status: superseded 2026-12-07 by [`timer-cpu-allocation-spec.md`](timer-cpu-allocation-spec.md).**
The problem record below (the vivo T3x plan/pin mismatch) is kept as history; the implemented
algorithm, the stability classes, the fallback, the failure codes and the device wiring are in the
spec, and the gatherer is `support/cpu_facts.c`. The original plan status was "proposed, no code
yet"; that is no longer the state.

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
   (exec, crasher) is the timing design; a fallback there is a different run. The spray is a set
   role: the freed page is zone-shared, so it is not part of the exact set.
3. **A refusal is data, not a silent re-route.** Every pin returns where the thread landed; the
   layout and the readers consume that value; an unsatisfiable layout is a failure, not a retry.
4. **A refusal falls back to the best free verified CPU, not the lowest ID.** The fallback uses the
   same preference as the plan — the measured stability rank, with frequency as the tie-break —
   skips the CPUs the role must avoid and the CPUs another role already holds, and claims what it
   takes. No candidate left is the layout failure in rule 3.

All reporting happens **outside** the exploit's critical window: at thread start, before the go, or
after the walk. No new syscall enters the window.

## 4. Design

### 4.1 Pins report the landed CPU; the fallback and the choice share one measured rank

`pin_cpu()` returns the CPU it holds (the exact read-back already proves it) or `-1`; `pin_role()`
and `pin_away()` propagate that. Existing callers that do not need the value ignore it (no
`warn_unused_result`).

**How the preference is formed.** The rank is not just `cpu_max_freq`; it is the best estimate of
"this CPU will be active when the thread needs it", from three sources:

1. **The controller's own bias, where exposed.** The WALT 5.10 attributes are world-readable
   (`kernel-bsp/kernel/sched/walt/core_ctl.c:407`: `0444` reads, `0644` writes), so the app's shell
   can read `core_ctl/not_preferred`, `global_state`, `active_cpus`, `need_cpus`, `min_cpus` and
   `max_cpus`. Prefer `not_preferred=0` CPUs (core_ctl pauses the not-preferred ones first); a
   cluster with `min_cpus == max_cpus` has no headroom to pause; `need_cpus >= max_cpus` (or
   `need > active`) is stable; `active > need` is about to shrink. The diting's measured sample is
   not uniform — CPU 4 was never paused, CPU 5 ~61 %, CPU 6 ~36 %, CPU 7 ~90 % — so "first fastest,
   second fastest" (4/5) is a bad draw. Where the files are closed (the 6.1.138 POCO is
   `0400/0600 root`, the 6.6.66 OnePlus has no node), skip this source.
2. **A short availability census.** Probe each verified CPU N times (e.g. 16–32) over ~200–300 ms
   and count `EINVAL`s. This measures the same bias with no sysfs and no root, and it is the
   portable source. Run it **immediately before the stage that pins** — the controller changes state
   on a ~100 ms scale and the layout is a snapshot.
3. **Frequency, as the tie-break only.** The victim needs a fast core; the logger does not.

The result is `g_rank[]` for that stage. Both the plan and every fallback use it, and the rank is
recomputed before each stage rather than once at startup.

**Pin shapes.** Two shapes, both report where the thread actually is:

- `pin_exact(cpu)` — the **choreography roles** (victim/exec, crasher, gate, lockers, target
  leader): one CPU. A refusal takes the ranked fallback; if the role requires the victim and lands
  elsewhere, the plant fails closed (§4.4).
- `pin_set(mask)` — the roles that only need *a* stable CPU (the **logger** and the **leak child**):
  a mask of the best 2–3 candidates (the logger excludes the victim). `sched_setaffinity` succeeds
  while any member is active, and the thread reports its actual CPU with `sched_getcpu()`; the
  reader uses that. This is the vendor's own shape — PERFD pins `{4,5,6}` several times a second and
  never failed across the samples, while the exploit's singleton `{5}` did.

A per-process claim bitmap (`g_claimed`, one bit per verified CPU) records what a role already
holds; a mask claims its set. The fallback walk is:

1. try the preferred CPU/mask, unless it is in `avoid` — claims do **not** veto a planned CPU,
   because the exec and the non-gate crasher share the victim by design;
2. on refusal, walk `g_rank` for the first verified CPU other than `pref` that is not in `avoid`
   and not claimed;
3. on success, claim it, log `moved from cpu%d to cpu%d`, and return it;
4. if no candidate exists, return `-1` (the layout failure).

The claim scope is per process. The main process holds the logger and the spray threads; the leak
child inherits a copy and claims its own exec CPU (the parent learns it from the hello); the target
process holds the leader, exec, lockers, crasher and sentinel (the `CLONE_VM` helpers share the mm).
The parent still checks the planned relationships against the reported actuals (§4.4).

`pin_away()` is the same walk with the victim in `avoid`; its callers keep their own extra
exclusions (the gate must not take the crasher's CPU, etc.).

### 4.2 The logger (main thread)

The logger is **stability-first**, not speed-first: it is a bulk scanner, and a stable little or
mid core is better than a fast core the pauser is about to take. `derive_cpus()` pins main with the
ranked mask (`pin_set` over the best 2–3 candidates, `avoid = victim`) and sets `g_cpus.log` to the
landed CPU (so `wake_cpu()`, `pick_free_cpu()`, the early spray exclusion list and the late
fallbacks all see the real logger). A migration inside the mask is expected; the discovery/base
readers sample start and end (§4.3).

If no verified CPU other than the victim accepts the pin, `derive_cpus()` returns -1 and the run
exits 4 (`TimerVerdict.LayoutLost`; §5) with:

```
[-] layout: no CPU for the logger (victim cpu%d); nothing was planted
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
- **Leak child**: the child is pinned with the ranked `pin_set` mask (the best candidates with the
  logger in `avoid`) — it needs *a* stable CPU, not a named one — and returns its exec CPU.
  `wait_child_main` captures `sched_getcpu()` **before** it re-pins to the wake CPU and sends it in
  the hello:

  ```c
  #define CHILD_HELLO_CPU 0x52445932   /* bumped: magic, cpu, ok */
  struct child_hello { int magic; int cpu; int ok; };
  ```

  The parent reads the child's hello record (not a bare int), uses `cpu` as the buffer to scan for
  the exec cred allocation, and treats `ok == 0` (no CPU accepted) as a layout failure, not a race
  miss. The parent's own fork/task allocation buffer is the parent's `sched_getcpu()` at fork time
  (the logger's actual CPU). `[cred]` gains `ecpu=%d`. A refusal inside the mask takes the ranked
  walk and claims its CPU; the hello carries the landed CPU.
- **Plant victim capture** (`:2406`): `struct plant_ids` gains `int cpu; int crasher_cpu;` (and
  `killer_cpu` for the killable trigger). The exec thread fills `cpu` with its landed CPU; the
  crasher/killer publish theirs in shared atomics and the exec waits briefly (outside the window)
  before sending the ids. The parent scans `read_cpu(ids.cpu)`.
- **Spray** (P1): each spray thread pins a **set** — the early schedule over the verified CPUs
  outside the trigger roles, the after-zombie schedule over all. The freed page is in the zone's
  shared buddy lists, so no spray thread needs the victim exactly; there is no spray fail-closed.
  The threads do not need to report their CPUs (their allocations are not scanned).

### 4.4 Fail-closed layout checks

These are terminal for the run — **exit code 4** (`TimerVerdict.LayoutLost`), a distinctive line, no
same-boot retry (the CPU is gone; §5 shows the user-facing result):

- **Exec thread not on the victim.** The timer's trigger (crasher sharing the victim CPU, the free
  event on the victim) is arranged around `g_cpus.victim`. If `ids.cpu != g_cpus.victim`, fail before
  the route:

  ```
  [-] layout: plant%d exec landed cpu%d, victim cpu%d; nothing was planted
  ```

- **Crasher relation.** Non-gate core_state: `crasher_cpu == victim` (it must share the exec's
  CPU); gate arm: `crasher_cpu != victim` (it must not compete). Fail the plant otherwise.
- **Logger shared with the victim** — already excluded by §4.2.
- **No candidate for a role** — the ranked walk of §4.1 exhausted the verified CPUs (all avoided or
  claimed); the same layout result.

The tool does not park on this path: it kills the leaked child (`C`) and the plant target, then
exits 4. The `CLONE_VM` helpers (lockers/crasher/sentinel) can outlive the target in today's
failure paths, so the run still counts as boot-dirty and the UI asks for a reboot. A clean
same-boot retry is P2 (§6).

`pin_away()` call sites (lockers, gate, sentinel, target-leader-away) already exclude the planned
victim; in P1 they keep the plan, and the fail-closed checks above catch the cases that matter.
Their own actual-CPU reporting and relationship checks are P2 (§6).

### 4.5 Unchanged

The route/primitive, the profile fields, the windows and their syscall budget, and the spray
schedule. The hello and ids structs are internal to the one static binary, so their shape can change
with no compatibility path.

## 5. UI wiring — the new outcome is a user-visible result, not a log line

The exit code alone is not enough: today any non-zero timer code takes the generic
`timer_reboot_first` notice and a "Root was not obtained" notification, so the user cannot tell a
paused CPU from a failed plant. The layout result gets its own path end to end:

| layer | change |
|---|---|
| native (`src/timer/timer.c`) | print `[-] layout: …` and `_exit(4)`; nothing parked |
| `app/.../shizuku/TimerVerdict.kt` | `const val LayoutLost = 4`; `of(line)` maps the `[-] layout:` marker too (the tailer may see the line before the process exit) |
| `app/.../shizuku/GhostlockUserService.kt` | the terminal line becomes `timer verdict=4 (a CPU was paused; nothing was planted)` instead of the "parked tool" wording; return the code |
| `app/.../ui/GhostlockViewModel.kt` (`runTimerNow`) | `code == LayoutLost` → specific result line, and show `timer_layout_lost_title/message`, **suppressing** the generic `timer_reboot_first` notice (the failure is a layout refusal, not a parked miss) |
| `app/.../ui/GhostlockViewModel.kt` (`finishRunStatus`) | layout message for the status notification (`run_notif_layout_text`), same non-rooted status |
| `app/src/main/res/values/strings.xml` + `values-zh` | `timer_layout_lost_title`, `timer_layout_lost_message`, `run_notif_layout_text` |

String copy (en / zh):

- title — "CPU paused during the run" / "运行中 CPU 被暂停"
- message — "Android's CPU controller paused a core the timer route had picked, so the run could
  not start. Reboot to reset the CPU layout, then try again." / "系统的 CPU 控制器暂停了定时器路线
  选用的核心，本次运行无法开始。请重启以重置 CPU 布局后重试。"
- notification — "The timer route did not start: a chosen CPU was paused. Reboot and try again." /
  "定时器路线未启动：所选 CPU 被暂停。请重启后重试。"

The run log keeps the exact cause (`[-] layout: exec landed cpu0, victim cpu5`, plus the new
`ecpu=` field on the leak lines), so the exported report still carries the measurement. The Home
"last run" chip stays `RunStatus.Failure` — **operator decision 2026-12-05: a layout failure is a
failure** — so no `RunStatus`/run-store change; the dialog and the notification are the UI contract.

## 6. P2 (not this change)

- Prove the helper cleanup (`CLONE_VM` lockers/crasher/sentinel) and then allow a same-boot retry
  (clearing the boot-attempt marker) when the pauser rotation allows it.
- Report and check the remaining roles' actual CPUs: target leader, lockers, gate, sentinel, killer
  (killable), the rest of the spray set.
- The exact-victim choreography over a mask: let the exec land in the ranked mask and arrange the
  crasher/spray around the reported CPU (the crasher waits for the exec's report in shared memory,
  outside the window) instead of failing closed.
- The load lever: a short busy thread on the chosen cluster during setup (stopped before the
  critical window) to raise `need_cpus`/busy%, measured against the census.
- Re-derive the layout between stages when a role moves, instead of failing, if a target device
  shows the pauser changing too often for fail-closed to be usable.
- Remove the `g_cpus` plan/actual duplication once every consumer reads actuals.

## 7. Tests and gates

### 7.1 Build gates

- `make -C src timer` (NDK static aarch64, `-Wall -Wextra`, zero warnings).
- `make -C src lint-tidy`, `make -C src native-host-tests` (the shared `cpu_pin_test` covers the pin
  core; `timer.c` is not host-buildable because of raw syscalls).
- **App**: `./gradlew --offline :app:assembleDebug` (JDK 25) and the JVM test
  `:app:testDebugUnitTest --tests 'com.sesame.app.shizuku.TimerVerdictTest'`, extended with the
  `[-] layout:` → `LayoutLost` mapping and a veto check that the layout result never reads as
  success.

### 7.2 Deterministic — the refusal injection (tests the logic, not the kernel)

The injection names a CPU and a **phase**, so each lever can be tested alone:

- `cpu:probe` — the probe/census path refuses it. The census down-ranks the CPU and the layout does
  not choose it (lever 2: the measured choice).
- `cpu:role[:<who>]` — only the role pin refuses it. The probe and the census still see the CPU, so
  this is the "verified, then taken away" race: the ranked fallback, the reader-follow, and the
  fail-closed branches (levers 1/3).

The role phase lives in `pin_cpu`/`pin_set`; the probe phase in `cpu_pin_probe`. Two carriers:

- direct / QEMU: environment `TIMER_REFUSE_CPU=<cpu>[:<phase>[:<who>]]`;
- the Shizuku/app path: a file `<workDir>/timer-refuse` (the UserService's environment cannot be set
  by the lab), same syntax, read once at startup.

| injection | expected |
|---|---|
| `5:probe` | the census sees CPU 5 refusing and down-ranks it; the logger/victim are chosen from the remaining CPUs; no role pin to 5 is attempted |
| `5:role:main` | `[cpu] main: cpu5 refused`, the mask/fallback lands on the next-ranked CPU (e.g. 6), `[ids]` names the landed CPU and the pairing succeeds |
| `5:role:leak child` | the child reports `ecpu=<next-ranked>`; `[cred] … ecpu=<cpu> recs>0`; the leak reaches the plant |
| `5:role:exec` | the exec's exact pin refuses, the fallback takes another CPU; `[-] layout: plantN exec landed cpuX, victim cpu5`; exit 4; the app shows the layout dialog and notification |
| `5:role:crasher` (gate and non-gate) | the relationship check fails the plant before the route |
| all CPUs `:probe` | the layout has no candidate; exit 4 with the logger/candidate line |

CPU numbers in the table are the T3x's; the QEMU rig has its own verified set (use its reachable
CPUs in the injection), and the app-side UI is verified on the device (7.4).

**The sysfs rank (lever 1)** is host-testable: the parser takes a captured `global_state` /
`not_preferred` / `min_cpus` / `max_cpus` / `need_cpus` sample (the diting's files are in
`external/port/cpu-active-hold/`) and returns the expected order; a device run with the real files
confirms the read path. When the files are unreadable (6.1 POCO) or absent (OnePlus), the code must
fall through to the census without error.

### 7.3 Real kernel refusal — the diting's WALT pauser

The class is the vendor `core_ctl`, already measured and countered by
`scripts/cpu-active-hold.sh`: it keeps `min_cpus` of each cluster in `cpu_active_mask` and rotates
which, while `/sys/devices/system/cpu/online` and the cpusets still look perfect. The readout is
`/sys/devices/system/cpu/hyp_core_ctl/status` (`active_cpus=` vs `online_cpus=`).

- **Natural reproduction:** run the timer without the hold (`SKIP_CPU_HOLD=1`, or
  `sh scripts/cpu-active-hold.sh off` before the run). The pauser then removes CPU 4/5/6 for
  seconds at a time; repeat fresh-boot runs until `[cpu] … refused` appears. The diting's timer
  series was 10/10 **because** the hold (`CPU hold 4,7`) was taken; removing it is the A/B.
- **Give the pauser headroom deterministically:** as root, lower the cluster's `min_cpus`
  (`echo 1 > /sys/devices/system/cpu/cpu4/core_ctl/min_cpus`; the stock values are recorded by
  `cpu-active-hold.sh`). It still rotates *which* CPU, so it reproduces the class but not a chosen
  CPU.
- **Choose the CPU and the moment:** CPU hotplug is the direct stop —
  `echo 0 > /sys/devices/system/cpu/cpu5/online` (root), verify with `taskset 20 true` (toybox
  parses `20` hex = CPU 5; it must fail `EINVAL`), then `echo 1` to restore. Whether the vendor
  lets a gold CPU go offline is unmeasured (the pauser works without changing `online`); if it is
  refused, a cgroup cpuset that excludes CPU 5 (write the timer process into it after the layout
  probe) is the equivalent lever. Both are timed against a probe→pin window of ~1 ms, so they are
  best-effort; the injection in 7.2 is the deterministic version of the same refusal.
- The T3x reproduces it naturally; the reporter's retry of the next build is the real-device gate,
  with the export's `[cpu]`/`[ids]`/`[-] layout:` lines read as the measurement.

### 7.4 UI wiring

On the diting with the instrumented build and a `timer-refuse` file (`5:exec` is the reliable
fail-closed), one timer run must show: the layout dialog (not the generic reboot-first notice), the
layout notification, and `timer verdict=4 (a CPU was paused; nothing was planted)` in the run log.
A second run with `5:main` must NOT show the dialog and must proceed past discovery — that is the
reader-follow path.

Evidence in a tracked session directory (minimum kit: `dmesg-tail.txt`, `kmsg-polled.txt`;
excerpts for any cited conclusion).

## 8. Risks

- A fail-closed check that fires too eagerly turns working runs into failures; it only fires when a
  role lands on a CPU other than the one the design requires, so a run that holds its CPUs is
  unchanged.
- The logger is now stability-first, so it can be a little core while the victim is a big one; the
  scan may be slower, but the design never required the two fastest cores, and the reader follows
  the actual CPU.
- The sysfs rank is best-effort and device-dependent: world-readable on the diting 5.10
  (`0444/0644`), root-only on the 6.1.138 POCO (`0400/0600`), absent on the 6.6.66 OnePlus. The code
  must fall through to the census silently, never fail the run because the files are missing.
- The diting's 60 s sample (4 never paused, 5 ~61 %, 6 ~36 %, 7 ~90 %) is one sample, not a law;
  the per-stage census is the local truth, and the sysfs rank is only its prior.
- The census adds ~200–300 ms per stage (logger, leak, exec) — ~1 s on a one-attempt-per-boot route.
  It runs at stage start, never inside the critical window.
- `pin_set` can migrate between its members during a stage (even without a pause); the discovery and
  base readers sample start and end, so a split churn is read from both buffers.
- `sched_getcpu()` is vDSO; all new calls are outside the critical window.
- The `child_hello`/`plant_ids` changes are internal to one binary; a stale staged tool from an
  older build fails the magic check and is replaced by the app's normal push.
- Exit code 4 is a new Native↔Kotlin contract: the app must recognize it before the tool is
  shipped, or the user sees the generic failure notice. Ship the native and the app in the same
  build (they already are).
- A layout failure still leaves the boot dirty (the `CLONE_VM` helpers), so the UI keeps the reboot
  guidance; only P2 may relax it after the cleanup is proven.
