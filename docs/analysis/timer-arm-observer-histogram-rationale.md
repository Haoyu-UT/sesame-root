# The arm observer's blind spot — an opt-in state histogram (M-level)

Status: 2026-12-14, diagnostic rationale. No attack-path change, no wire/profile change, no new
route; the instrument is off unless `TIMER_OBS_HIST=1` is in the native's environment.

## 1. What the failing series showed

The 6.6.118 reporter series (r13-rc1 build 1036) is unambiguous on one point: the ordered
release's arm never lands inside the first hold. In 83 plants the second hold's request
(`h2a`) is 11.6–85.6 ms **after** the first hold returned (`h1`), and the first `D` the parent
records (`d`) is likewise after `h1` and after the pid exchange (`gone < d` in 82/82). The
exchange itself follows `h1` by about one exit-work lever, so the old leader's exit path ran
*after* the first hold's release, not before it.

That leaves two readings, and the existing stamps cannot separate them:

- **S1 (observer):** the leader *was* blocked on the first hold, but the parent's
  `/proc/<T>/stat` poll (one sample per ~200–500 µs plus syscalls) missed a short `D` window.
- **S2 (scheduling):** the leader was not running at all during the hold (`R`/`S`), so it had
  no `D`; its read was granted at the release.

The steal reading ("reader runs while the gate is still queued") is already excluded by the
data: it would exit the leader *before* `h1`, and `gone > h1` by the lever instead. What
remains is whether the missing `D` was never there (S2) or was there and unseen (S1). A third
question rides along: the first `D` the arm actually fires on is now the **takeover's** wait
(after the exchange), and nobody has read its `wchan` to know whether it is the exec's
`mmap_read_lock_killable` or something else in `de_thread`/`release_task`.

## 2. What the instrument adds

`TIMER_OBS_HIST=1` turns the existing parent observer (a thread of the parent process, not a
carrier; none of its reads is in the critical window) into a state recorder:

- one `/proc/<T>/stat` sample per loop iteration, classified as `R`, `S`, `D`, `Z`/`X`,
  vanished, or other;
- the sample is phase-labelled **pre** or **post** the pid exchange by the observer's own
  `/proc/<T>/comm` read (`yexec`), independent of the arm's `seen_gone` state, so the phase
  label is this sample's;
- the letter **transitions in time order** (32 slots, overflow counted) — a compact timeline
  of what the old leader and then the takeover actually did;
- the first and last `D` of each phase, the first `R` before the exchange, total samples and
  the **maximum gap between samples** (the observer's own blind stretch);
- the thread's **CPU-tick delta** across each phase, so an `R`-only timeline separates "ran in
  the window" (the read was granted and the exit progressed) from "merely runnable"
  (starved — a flat delta);
- the `/proc/<T>/wchan` string of the first `D` in each phase, **and of the first `D` of
  the second post-exchange streak** (`post2D`/`wpost2`): the arm fires on the first post
  streak, so the second one is the `ed` candidate — its `wchan` is what says whether the
  exec read is actually queued. (The observer is the parent, so it has ptrace access.);
- `TIMER_OBS_SPIN=1` drops the 200 µs sleep from the exec's `t4` (entering `execve`) to the
  exchange, so the sampler runs at ~µs cadence through exactly the window in question. This
  burns one CPU; it is a diagnostic, never a default.

The arm block is untouched: it keeps its own `task_state()` read, its stamp order, and its
release logic. The histogram only observes. It is printed once per plant, at the `zombie`
stage log, as a `[obs] ...` line.

## 3. How to read it

| observation | reading |
|---|---|
| `pre` has `d > 0`, `firstD` < `h1`, small `gap` | **S1** — the leader was blocked and the shipped cadence missed it; the tight-poll arm decides whether cadence alone can carry the arm |
| `pre` has no `d`, many `R`/`S`, small `gap` | **S2** — the leader was not blocked on the first hold; the schedule's premise is false on this device |
| `pre` is `R` with `cpu > 0` | the leader ran in the window; its read was granted (or it was stealing past a queued gate) |
| `pre` is `R` with `cpu = 0` | merely runnable — starved/descheduled through the window |
| large `gap` spanning the window | the observer itself was descheduled; the series cannot distinguish S1 from S2 until the sampler is made uninterruptible (tight poll, or a pinned observer) |
| `postD` with `wchan=exec_mmap` | the takeover's exec read — it really queued behind a granted writer |
| `postD` with any other `wchan` | the arm is firing on a non-read wait (release_task internals, a mutex, an LSM hook); the `ed >= 0` reading of the series is invalid and the checker must not treat it as "the read queued" |
| `post2D` present with `wpost2=exec_mmap` | the **second** post-exchange `D` is the exec read: the abort state exists, and the store miss is downstream of the lock |
| `post2D` present with another `wpost2` | a second non-read wait; the read never queued and the arm's hold did not meet it |
| `post2D` absent | the takeover had one `D` streak only; if `wpost` is not `exec_mmap`, the read was never observed queued |
| `tr` shows `D` only after the exchange | the arm's first `D` is the takeover's, as suspected; a pre-exchange `D` never existed in view |

The `wchan` mapping comes from the 2026-12-14 QEMU `de_thread` probe: there the leader's
`exit_mm` read waits with **`wchan=do_exit`** (the function is inlined into `do_exit`), the
takeover's `exec_mmap` read with **`wchan=exec_mmap`**, and `release_task` lasts 50–70 µs and
never sleeps in the idle guest. `rwsem_down_read_slowpath` is the kprobe symbol, not the
`wchan` string.

The decision table: S1 → fix the observation (cadence/pinning or a different arm event)
before touching the schedule. S2 → the trigger itself is wrong on this device; the release
redesign (an exchange-armed hold over a held chain, or a leader-side stamp) is the discussion,
not a cadence fix. Either way, `wchan` of the takeover's `D` decides whether the store-miss
class is downstream of the lock at all.

## 4. Run recipe

```
TIMER_OBS_HIST=1 TIMER_OBS_SPIN=1 <native> ...
```

and, to measure the shipped cadence separately, one arm with `TIMER_OBS_HIST=1` only. The
`[obs]` line lands in the same `timer.txt` as `[stage]`/`[holds]`; the checker parses the
numeric fields as before (all new fields are after the existing ones, and the line is separate).

Because the app does not forward arbitrary environment variables, the native also honours
**marker files** — `timer.obs_hist` and `timer.obs_spin`, looked up in `GHOSTLOCK_HOME`,
`/sdcard` and `/data/local/tmp` at startup. That is the delivery route for a user series: the
timer runs as the shell uid on the Shizuku path, so

```
adb push timer.obs_hist timer.obs_spin /sdcard/
```

enables the measurement for the next run without an app change; delete the files to return to
the shipped cadence. On a rooted rig the same files can be dropped in the run's home
(`…/files/`) or `/data/local/tmp`.
