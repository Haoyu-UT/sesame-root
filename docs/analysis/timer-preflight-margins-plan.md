# Timer route — preflight margins, stage timing and the gate VMA count (plan, 2026-12-06)

Level: **L** — core_state trigger, attack-critical path. Plan first, then code
(`AGENTS.md`); this document is the operator-approval artifact.

Status: **implemented 2026-12-06 (`bf588e59`, `54593875`, `71fb94d2`); device-gated on the
diting 5.15.41 (both A/B arms carried the chain) and on the 5.10.236 stock (the route
completed); see `device-gates/timer-preflight-ab-2026-12-06.md`. The preflight is an
always-on diagnostic: it logs the store→fault gap (104–417 ns on the rigs) but its margin is
not wired into the window — the exec thread keeps the iteration spin. The gate count is
50000 with the shrink fallback. Remaining: the POCO/OnePlus values and the session
records.**

## Baseline

- Branch `document`. The timer route's core_state trigger runs the gate by default
  (`timer-gate-rendezvous-plan.md`).
- The waits in the path are iteration counts: `g_gate_spin = 50000`, the 5 000 000-iteration
  pre-gate spin, and the `g_crash_wait = 50000000` bound. The same iteration count is a
  different wall-clock duration on every CPU and device. Measured on the diting 5.15.41
  rig: the 50 000 spin is ~0.26 ms; the 5 000 000 spin is ~5.8 ms.
- The checkpoint build (filed as a patch, not in the tree) records only the stage *number*.
  The diting 5.15 session measured the accepted interleaving: the old leader's `exit_mm`
  read must queue before the crasher's `coredump_wait` write; the gate release must follow
  the leader's queueing. Both measured failure edges are there: a 0.99 ms gate hold (release
  before the exec side queued) and a +5.8 ms exec delay (the exec side queued after the
  crasher). Every control plant that reached stage 4 and stored died with `status=0xb` —
  that is the *intended* class (the zap sets `mm->core_state`, `exec_mmap` then returns
  `-EINTR` after `de_thread`); "exec succeeded" is the retryable miss.
- The gate hold at 8000 VMAs measured 0.84–11.00 ms on the diting; the failed control
  plant was the one whose hold collapsed to 0.99 ms (the release preceded the exec side's
  queueing). On the HONOR's own Image in QEMU, 8000 pages lost the ordering and 40000
  completed, so that kernel's hold floor is likely above 8000.
- The pre-exploit profiling (diting dry runs, 2026-12-06) validated `/proc` first-`D`
  observation against kprobes: the instrument's own error is the poll phase (~50–100 µs);
  the larger 0.3–0.6 ms differences on 5.10 are the function-entry→block path, not
  measurement noise. It also showed the rehearsal's load is not the plant's load (the gate
  hold collapses from 4–11 ms in situ to ~0.9 ms without the payload), so a rehearsal's
  numbers are floors/margins, not a schedule.

## Goal and constraints

Goal: measure the device's timing with an **in-process preflight** that runs after the
execution button press and before the first real plant, raise the gate's hold floor to the
VMA count the device needs, and stamp the stages in every real plant so the stages, the hold
and the measured gap are visible in situ. The measurement is diagnostic: the exec thread
keeps the iteration spin, and the parent uses the stage word to decide proceed-vs-replant.

Constraints:

- No new syscall in the critical window. The clock is vDSO
  `clock_gettime(CLOCK_MONOTONIC)` (already used by the gate helper; the test shows it is
  available and equivalent to `cntvct_el0` on all three rigs, read cost 64–134 ns). The
  stage page is created and pre-faulted before the plant. The window gains only plain stores
  and userspace clock reads.
- The preflight must not leave a process behind: its helpers are killed by process group
  (`setpgid` in the target, `kill(-T, SIGKILL)`), because the gate/locker helpers otherwise
  loop on `g_stop` in a dead mm.
- The preflight never gates the plant: a failed rehearsal logs and the window keeps the
  iteration spin. There is no off switch (the rehearsal costs two short target lifetimes).
- No change to the lockers, the CPU layout, the choreography, or the killable trigger.
  The gate range's VMA count becomes a parameter (step 7); its structure — the fragmented
  memfd range and the one long `mprotect` — is unchanged.

Non-goals (v2 candidates, explicitly out of this change): locker tuning; CPU re-placement;
the crasher-side pre-fault delay; adaptive tuning across the stage attempts.

## Changes (per file)

`src/timer/timer.c`:

1. `now_ns()` — vDSO `clock_gettime(CLOCK_MONOTONIC)`, warmed once in `main()` before any
   plant. Returns `unsigned long long` ns.
2. Extend the checkpoint page (the filed `timer-ckpt.patch`) to
   `struct plant_stage { unsigned stage, errno, timeout; unsigned long long t[6];
   unsigned long long t_crash_flag, t_crash_fault; }`. The exec thread stores `now_ns()` at
   its five stage points; the crasher stores `t_crash_flag` at the handshake store and
   `t_crash_fault` immediately before the fault. The parent logs the times at the zombie
   and at the reap.
3. `static unsigned long long g_preflight_margin_ns` — the measured post-handshake margin;
   a plain global inherited by each plant's fork.
4. `preflight_run()` — one rehearsal of the same target choreography, no payload:
   fork `T` (child does `setpgid(0,0)` then `run_target()`); the parent runs the existing
   ready/ack/ids handshake and releases the timer-go pipe; it waits for the target to exit,
   reads the stage page, and computes
   `margin = clamp(k * (t_crash_fault - t_crash_flag), floor, cap)`, `k = 3`,
   `floor = 200 µs`, `cap = 2 ms`. Two rehearsals (`TIMER_PREFLIGHT_N` via the tuning), take
   the max gap; the result is logged for diagnosis only.
   The clamp is two-sided: the floor keeps a small or lucky sample from shortening the
   margin below the known-working ~0.26 ms spin; the cap keeps a preemption outlier from
   reproducing the +5.8 ms perturbation that inverted the order.
   Then `kill(-T, SIGKILL)` and reap. Called after the base calibration and the credential
   leak, immediately before the first `run_plant()`, for the core_state trigger with the
   gate; there is no off switch.
5. No consumption: the exec thread always runs the `for (i < g_gate_spin)` loop after the
   `g_crashing` handshake. The preflight's margin is stored and logged for diagnosis only;
   the window's behavior is the pre-change behavior, plus the stage stamps.
6. Internal tuning, not the config schema: a `struct timer_tuning` holding the compiled
   defaults for every knob (gate VMA count, preflight N, factor, floor/cap, fallback spin,
   crash wait, stage attempts, spray schedule, leader-away, kill-dump). The tool reads an
   optional **internal** JSON document (`--tuning <path>`, parsed with the existing `gl_json`)
   — a private file, not part of the profile, not exposed to the user, not in the goldens; the
   app never needs to know it. Validation and bounds live in one loader; an invalid document
   logs and falls back to the defaults; the effective tuning is logged once. The legacy
   `TIMER_*` environment variables stay as the diagnostic/A-B override the harness already
   uses, but they are no longer the interface.
7. Gate VMA count: `g_gate_vmas` becomes `TIMER_GATE_VMAS` (default 50000). The count must
   satisfy the measured floor — the hold's low tail above the exec side's queue time
   (0.68–0.73 ms dry, up to ~12 ms loaded; a few × the typical) — and the hard resource
   limits: `N_gate + 2000 (fragment range) + the process's other maps <= vm.max_map_count`
   (65530 on the diting; unknown on the HONOR; the tool cannot read it — the file is denied
   to shell), ~200 B of kernel metadata and 4 KB of VA per VMA, and the ~linear walk time
   (8000 → 0.84–11 ms; 50000 ≈ 6×). `prepare_gate_range()` therefore shrinks on failure:
   try the requested count, and on a failed `mmap` munmap and retry at half down to a floor
   (4000), logging the count it settled on; the `_exit(117)` path remains only if even the
   floor fails. The gate helper writes its measured hold and the chosen count into the
   stage page so the parent logs both without root.

## Data flow / control flow

```mermaid
sequenceDiagram
    participant App as App (button)
    participant N as Native main
    participant T as Rehearsal target (fork)
    participant P as Stage page (MAP_SHARED)
    participant E as Exec thread (real plant)
    App->>N: start (mode fake/real)
    N->>N: derive_cpus(), profile load
    N->>T: preflight_run(): fork + setpgid
    N->>T: ready/ack/ids handshake, timer-go
    T->>P: stages, t_crash_flag, t_crash_fault
    N->>N: read page, margin = clamp(k*gap, floor, cap)
    N->>T: kill(-T, SIGKILL), reap
    N->>E: real run_plant(): fork inherits the stage page (margin is diagnostic)
    E->>P: stages with timestamps (real plant)
    N->>N: log stages + margin; verdict
```

The stage page is created by the parent before each plant and is inherited through the fork
(the crasher is a `CLONE_VM` child and sees it). The rehearsal and every real plant run the
same gate count; the chosen count and the measured hold are logged with the stages. The
margin is diagnostic only — it is never read in the window, which keeps the iteration spin.
Nothing in the window does a syscall.

## Compatibility and rollback

- No separate diagnostic build: the in-run measurement ships with this change. The checkpoint
  patch filed on 2026-12-06 is archive evidence only and is not applied to the tree; nothing
  from it needs reverting.
- `TIMER_PREFLIGHT=0` or a failed rehearsal reproduces today's iteration spin byte-for-byte
  in behaviour; the stage page stays additive.
- No profile/wire format change: the tuning is internal to the tool (its own JSON file or
  the compiled defaults), not a section of the profile document. No route change; the killable
  trigger never runs the preflight.
- The preflight adds 2–3 rehearsal target lifetimes before the first plant; measured in the
  verification matrix, with the rehearsal's coredump noted as a normal self-crash.

## Verification matrix

| step | command / setup | expected |
|---|---|---|
| build | `make -C src ghostlock` | 0 warnings |
| lint | `make -C src lint-tidy` | exit 0 |
| window | `cmp_disasm.py <baseline> <new>` | per-target instruction counts; exec thread's syscall set unchanged |
| diting 5.15 A/B | preflight on vs off (the off arm used the then-available tuning switch; the final build has no off switch) | stage-4 store class not worse than the 5/6 checkpoint control; the logged gap and hold |
| diting 5.10 | the standing rig's timer series | no regression (the route's 10/10 baseline) |
| gate count | `TIMER_GATE_VMAS=8000 / 20000 / 50000` on the diting 5.15 | the hold's low tail rises; the stage-4 store class is not worse than the 5/6 baseline; the chosen count and hold are logged; plant time and memory stay within budget |
| map-count fallback | a count above the device limit (e.g. 60000 on the diting) | `prepare_gate_range()` shrinks, logs the chosen count, and the plant still runs |
| tuning doc | `--tuning` with a bad document and with a valid document | invalid falls back to the defaults and logs; valid values are the ones logged and used |
| cross-kernel | POCO 6.1.138 / OnePlus 6.6.66 | the preflight's gap and margin differ per kernel; the run logs show the adapted margin and hold |
| record | device-gates entry | PASS/FAIL with logs, margin and stage times |

Acceptance criterion for this change: the preflight's gap/margin is logged on every run and
in every plant; the gate hold and chosen count are logged; the window's behavior is the
pre-change iteration spin; the stage-4 store rate does not regress at the chosen count. It is
not a new pass class — the intended plant still dies with `status=0xb`.

## Kept

The gate's fragmented-range structure and single long `mprotect` (the VMA count becomes a
parameter), the three lockers, the CPU layout, the crash-first handshake, the crasher's
fault target, the killable trigger, the profile and route formats.

## Progress

- [x] operator approval of this plan
- [x] implement steps 1–7
- [x] build, lint; window `svc` counts unchanged (the timer's own disassembly check; `cmp_disasm` targets the ghostlock symbols)
- [x] diting 5.15 A/B and gate record (`device-gates/timer-preflight-ab-2026-12-06.md`)
- [x] diting 5.10: the route completed with the moved preflight (a single run; the CPU-pause class noted)
- [ ] POCO / OnePlus preflight values
- [ ] file the session records
