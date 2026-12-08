# Timer parked holder — protection and truthful verdict wording

Status: approved (operator, 2026-12-08, pre-approved with the request). Implementation follows this
note; no profile, offset, wire or route change.

## Problem

After a successful timer run the tool parks (`hold_forever`, `src/timer/timer.c`). That process is
the **lifetime of the fake cred page**: its socket buffers hold the reclaimed order-1 page, and the
stale timerqueue node in that page makes a reboot the only cleanup. Killing it frees the page while
the kernel may still touch it — measured as the reset class in
`external/port/timer-series-2026-11-29/README.md` §Harness findings 1 (SIGKILLing the marker: diting
9/10 with 1 reset, POCO 4/10 with 6 resets; left parked: 10/10 and 7/10).

Nothing currently protects the holder. It has no OOM adjustment and stays in the Shizuku
UserService's session/process group, so lmkd or a teardown kill can reach it — the same failure with
an innocent cause. Separately, the app's success line (`timer verdict=0 (a parked tool is left
running)`) reads like a fault report, when a parked helper after a hit is the expected state.

## Change 1 — holder protection (best effort, cannot fail the run)

In `timer.c`:

- `holder_protect()` called once at startup, before any trigger:
  - write `-1000` to `/proc/self/oom_score_adj` (the GhostLock victim's rule,
    `src/core/session/victim_process.cpp`), so lmkd cannot select it;
  - `setsid()` (fall back to `setpgid(0, 0)` if it is already a group leader) so a process-group
    kill aimed at the Shizuku/UserService tree does not reach it;
  - ignore `SIGTERM` and `SIGHUP` (SIGKILL is uncatchable — that is what the reboot contract is for);
  - log one line: `[+] holder: oom_score_adj=… session=…`.
- `child_restore_signals()` at the exploit's fork sites (the two plant-target children and the leak
  child): an ignored disposition survives `execve`, and the handoff worker must keep default signal
  semantics. The worker inherits the restored disposition from the leak child. The leak child then
  re-execs this binary as `wait`; `holder_protect()` is skipped for that mode, or it would re-ignore
  the signals inside the handoff path.
- `hold_forever` keeps the marker prefix `[+] done; fake cred page held` (the app parses it) and
  states the expectation: `… until reboot (expected)`.

Placement is startup/fork time only — no syscall is added between the waiter stamp and the PI walk,
so the "no extra syscall in the critical window" rule is untouched.

Failures are logged and ignored: if the oom write is refused (raised `oom_score_adj_min`, SELinux) or
`setsid` fails, the run proceeds exactly as before. There is no new way to fail a run.

## Change 2 — verdict wording

`GhostlockUserService.kt`: the verdict note is chosen per outcome instead of one string for every
non-layout result:

| outcome | note |
|---|---|
| `Success` | success; the parked helper holds the fake cred page until reboot (expected) |
| `ParkedFailure` | failed; the parked helper holds the failed plants until reboot |
| `LayoutLost` | a CPU was paused; nothing was planted (unchanged) |
| no verdict | no verdict; reboot before retrying |
| other exit | the tool exited; reboot before retrying |

The tool's hold line is updated to match; `TimerVerdict.of` / `rootedEvidence` keep their prefix
matches, and the unit-test fixtures move to the new line (plus a direct `Success` classification
test).

## Non-goals

- Unlinking the stale timerqueue node or moving the page to a kernel-persistent reference. That is
  the only complete fix, and it is a research change (a reaped uncontrolled node panics).
- A redundant second holder process. Cheap to add later (dup the page-holding fds into a second
  session), but it doubles the parked processes and is not needed for the two realistic killers.
- Any change to the exploit, profile, geometry or handoff.

## Gates

- `make -C src timer` — zero warnings (the NDK gate).
- `make -C src lint-tidy`, `make -C src native-host-tests`.
- App: `TimerVerdictTest` (updated fixtures + the new classification test) and a Kotlin compile.
- Device: a safe `probe` run as shell uid reads back `[+] holder: oom_score_adj=… session=…` (no
  root, no reboot); a full timer run is a separate device gate.

## Gate result (2026-12-08)

- `make -C src timer`: built with the ONDK r30.1 clang, zero warnings (binary md5
  `b9669a6f3662a0d24439da2815075948`).
- `make -C src lint-tidy` rc 0; `make -C src native-host-tests` rc 0 (all targets).
- `:app:testDebugUnitTest --tests com.sesame.app.shizuku.TimerVerdictTest` green (compile + tests).
- Device probe, diting `cb7548c8`, 5.10.236, adbd shell uid 2000, `probe` mode: the startup line
  read **`[+] holder: oom_score_adj=-1000 session=detached`** — both guards land on the shell-uid
  path (the profile also matched the running kernel). No root, no plant, no reboot. The `wait`
  re-exec (what the leak child actually runs) prints no holder line, so the handoff worker keeps
  the default dispositions.
- A full `fake` run on a device is open; the changed actions are startup/fork-time only, so the
  probe is the targeted gate for them.
