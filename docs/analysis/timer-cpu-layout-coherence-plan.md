# Timer route — the CPU layout must follow the CPUs the threads actually hold (plan, 2026-12-05)

**Status: proposed, no code yet. L-level** — it changes the timer route's execution layout, the CPUs
its trace readers scan, and the Native↔Kotlin outcome contract (a new terminal timer result that the
UI must show). Awaiting operator approval before implementation.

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
4. **A refusal falls back to the best free verified CPU, not the lowest ID.** The fallback uses the
   same preference as the plan (fastest first), skips the CPUs the role must avoid and the CPUs
   another role already holds, and claims what it takes. No candidate left is the layout failure in
   rule 3.

All reporting happens **outside** the exploit's critical window: at thread start, before the go, or
after the walk. No new syscall enters the window.

## 4. Design

### 4.1 Pins report the landed CPU, and the fallback is ranked and claimed

`pin_cpu()` returns the CPU it holds (the exact read-back already proves it) or `-1`; `pin_role()`
and `pin_away()` propagate that. Existing callers that do not need the value ignore it (no
`warn_unused_result`).

`derive_cpus()` also builds `g_rank[]`: the verified CPUs ordered by the plan's preference
(descending `cpu_max_freq`, ties by lower ID, CPUs with no cpufreq last). This is the order **both**
the plan and every fallback use.

A per-process claim bitmap (`g_claimed`, one bit per verified CPU) records what a role already
holds. `pin_role(pref, avoid, who)` becomes:

1. try `pref`, unless it is in `avoid` — the claim bitmap does **not** veto a planned CPU, because
   the exec and the non-gate crasher share the victim by design;
2. on refusal, walk `g_rank` for the first verified CPU other than `pref` that is not in `avoid`
   and not claimed;
3. on success, claim it, log `moved from cpu%d to cpu%d`, and return it;
4. if no candidate exists, return `-1` (the layout failure).

Today every refusal falls through `g_avail` in ascending order, so the main thread, the leak child
and the spray all land on CPU 0 — the slowest core, and one buffer shared by unrelated roles. The
ranked fallback keeps the replacement as close as possible to the plan: on the T3x with victim 4 and
logger 5 refused, the logger moves to **CPU 6**, not 0; with victim 5, logger 6, the leak child moves
to **CPU 4**. The claim bitmap keeps two roles off the same CPU.

The claim scope is per process. The main process holds the logger and the spray threads; the leak
child inherits a copy and claims its own exec CPU (the parent learns it from the hello); the target
process holds the leader, exec, lockers, crasher and sentinel (the `CLONE_VM` helpers share the mm).
The parent still checks the planned relationships against the reported actuals (§4.4).

`pin_away()` is the same walk with the victim in `avoid`; its callers keep their own extra
exclusions (the gate must not take the crasher's CPU, etc.).

### 4.2 The logger (main thread)

`derive_cpus()` pins main to the planned logger with `avoid = victim`. A refusal takes the ranked,
claimed fallback (§4.1) — the next-fastest verified CPU that is not the victim — and **updates
`g_cpus.log` to the landed CPU** (so `wake_cpu()`, `pick_free_cpu()`, the early spray exclusion list
and the late fallbacks all see the real logger). One line records the move; the run continues.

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
- **Leak child**: `pin_role(victim, "leak child")` returns the child's exec CPU. `wait_child_main`
  captures `sched_getcpu()` **before** it re-pins to the wake CPU and sends it in the hello:

  ```c
  #define CHILD_HELLO_CPU 0x52445932   /* bumped: magic, cpu, ok */
  struct child_hello { int magic; int cpu; int ok; };
  ```

  The parent reads the child's hello record (not a bare int), uses `cpu` as the buffer to scan for
  the exec cred allocation, and treats `ok == 0` (no CPU accepted) as a layout failure, not a race
  miss. The parent's own fork/task allocation buffer is the parent's `sched_getcpu()` at fork time
  (the logger's actual CPU). `[cred]` gains `ecpu=%d`. A refused victim takes the ranked walk with
  the logger in `avoid` (so the exec allocations and the parent's scans stay on separate buffers)
  and claims its CPU; the hello carries that CPU.
- **Plant victim capture** (`:2406`): `struct plant_ids` gains `int cpu; int crasher_cpu;` (and
  `killer_cpu` for the killable trigger). The exec thread fills `cpu` with its landed CPU; the
  crasher/killer publish theirs in shared atomics and the exec waits briefly (outside the window)
  before sending the ids. The parent scans `read_cpu(ids.cpu)`.
- **Spray** (P1): each spray thread stores its landed CPU in a shared array; the parent waits
  (bounded) before the release and checks that a thread planned for the victim actually holds it.
  Non-victim spray threads take the ranked, claimed fallback — they spread across the free verified
  CPUs instead of stacking on CPU 0. The thread planned for the victim is a choreography role: its
  refusal is fail-closed (§4.4), not a diverse fallback.

### 4.4 Fail-closed layout checks

These are terminal for the run — **exit code 4** (`TimerVerdict.LayoutLost`), a distinctive line, no
same-boot retry (the CPU is gone; §5 shows the user-facing result):

- **Exec thread not on the victim.** The timer's trigger (crasher sharing the victim CPU, spray on
  the victim, the free event on the victim) is arranged around `g_cpus.victim`. If `ids.cpu !=
  g_cpus.victim`, fail before the route:

  ```
  [-] layout: plant%d exec landed cpu%d, victim cpu%d; nothing was planted
  ```

- **Crasher relation.** Non-gate core_state: `crasher_cpu == victim` (it must share the exec's
  CPU); gate arm: `crasher_cpu != victim` (it must not compete). Fail the plant otherwise.
- **Logger shared with the victim** — already excluded by §4.2.
- **Spray-on-victim** — if no thread planned for the victim holds it, fail the plant (§4.3).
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

`pin_cpu(cpu, who)` refuses `cpu` when the injection names it; `cpu_pin_probe()` does **not** go
through `pin_cpu`, so the layout probe still verifies the CPU and only the role pin fails — the
"verified, then taken away" signature, without a vendor pauser. Two carriers:

- direct / QEMU: environment `TIMER_REFUSE_CPU=<cpu>[:<role>]` (role is the `who` string, e.g.
  `5:main`, `5:leak child`, `5:exec`);
- the Shizuku/app path: a file `<workDir>/timer-refuse` (the UserService's environment cannot be set
  by the lab), same `cpu[:role]` syntax, read once at startup.

| injection | expected |
|---|---|
| `5:main` | `[cpu] main: cpu5 refused`, `moved from cpu5 to cpu6` — the next-fastest free CPU, **not** CPU 0; `[ids]` names CPU 6 and the pairing succeeds; the run continues |
| `5:leak child` | the child reports `ecpu=4` (next-fastest free; the logger's CPU is in `avoid`); `[cred] … ecpu=4 recs>0`; the leak reaches the plant |
| `5:exec` | the exec's ranked fallback takes `cpu4`; `[-] layout: plantN exec landed cpu4, victim cpu5`; exit 4; the app shows the layout dialog and notification |
| `5:crasher` (gate and non-gate) | the relationship check fails the plant before the route |
| `5` with no role | every pin that names CPU 5 is refused; the logger path and the plant path both exercise their fail-closed branches |
| `5:main` + `5:leak child` (two entries) | the two fallbacks claim different CPUs (6 and 4), not both CPU 0 — the claim bitmap |

CPU numbers in the table are the T3x's; the QEMU rig has its own verified set (use its reachable
CPUs in the injection), and the app-side UI is verified on the device (7.4).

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
- The logger fallback can pair a big-core victim with a little-core logger; the tool's scan is a
  bulk writer and the design never required the two fastest cores, only distinct verified ones.
- `sched_getcpu()` is vDSO; all new calls are outside the critical window.
- The `child_hello`/`plant_ids` changes are internal to one binary; a stale staged tool from an
  older build fails the magic check and is replaced by the app's normal push.
- Exit code 4 is a new Native↔Kotlin contract: the app must recognize it before the tool is
  shipped, or the user sees the generic failure notice. Ship the native and the app in the same
  build (they already are).
- A layout failure still leaves the boot dirty (the `CLONE_VM` helpers), so the UI keeps the reboot
  guidance; only P2 may relax it after the cleanup is proven.
