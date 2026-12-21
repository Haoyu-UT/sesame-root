# Timer route — timing verifier, adaptive exit lever, and app surfacing (plan, 2026-12-21)

**Status: draft for operator approval — no code yet.** Level: **L** (attack-critical path: the
plant/store gate in `src/timer/timer.c`; cross Native↔Kotlin contract for a new terminal marker
and the app's outcome/UI). This plan is the follow-up to the issue #60 diagnosis
(`external/github_error_reports/6.6.127-android15-8-g9219fdbf541a-ab16467006-4k/README.md`):
on a vivo V80 6.6.127 every plant reaped and logged `write mode=…` but **no store landed**
(`enforce=1` on 6/6 SELinux plants) because the killer's `SIGKILL` arrived after the gate's
second hold had returned (`kill − h2e` = +3.5…+99.8 ms in 12/12 plants). The rendezvous miss is
deterministic from stamps the tool already records; today `run_plant()` still sets
`res->ok = 1` and `TIMER_PLANT_OK` on the reap.

## 1. Problem

- `run_plant()` treats a successful reap as a successful store. A plant whose rendezvous missed
  (`t_kill ≥ t_h2_end`: the hold had already returned, so the exec thread's
  `mmap_read_lock_killable()` takes the free lock via the lockless trylock — no signal check —
  exec succeeds, `begin_new_exec` removes the timers, and `cleanup_timerqueue()` at reap finds
  an empty queue) still logs `write mode=…` and proceeds.
- Only slots with a readback (SELinux `enforce`, `panic_on_warn`, the child's uid round) notice
  the miss; slots with no readback (vr.ko tag clear, `fake_cred`) proceed as if the store landed.
  In issue #60 the tool burned 6 SELinux plants (2 plants per attempt) before parking with
  `verdict=2`, and three earlier boots died hard with no explanation.
- The order model already exists — `timer_order_violations()` in `src/timer/arm_mode.h`, the
  `mv=` stamp and the `order model-failed` line (from `2ecdbb61`), including
  `TIMER_ORDER_HOLD_SHORT` (`h2e < gone + B`, B = `TIMER_ORDER_B_US`, default 2 ms) — but it is
  **log-only** and never feeds `res->ok`, the retry path, or the terminal verdict.
- Per trigger the only useful magnitude lever in the current design is `TIMER_EXIT_FILES`
  (0–13000; defaults 13000 killable / 6000 core_state): the gate hold is at its 60000-VMA cap
  near `vm.max_map_count` and would only lose coverage if shortened. On the V80 the lever
  (`gone − h1` = 135–282 ms at 13000) outlasts the hold (`h2e − h1` = 108–188 ms); on the gated
  rigs it is 22–43 ms (13T) and 41–95 ms (POCO) against holds of 73–108 ms / 400–513 ms.

## 2. Goals and non-goals

**Goals**

1. Never mark a plant as stored when the recorded rendezvous stamps show the store could not
   have landed.
2. Recover automatically within the run when the miss is the lever-outlasts-the-hold class, by
   retuning `TIMER_EXIT_FILES` from the measured hold and lever (down only in this slice).
3. Keep readback ground truth authoritative where it exists (a direct contradiction between the
   timing predictor and a verified readback is logged and the readback wins).
4. Surface the outcome in the run log and in the app (terminal outcome code, dialog,
   notification, localized strings, export) so a retune-exhausted parked failure is not shown as
   a generic `verdict=2`.
5. Keep the critical-window rule: no new syscalls or logs in any actor (exec thread, killer,
   gate, locker, leader, observer); the verifier and the retune are parent-side, after the
   reap/zombie and outside the window.

**Non-goals**

- No user-facing setting or UI control for `TIMER_EXIT_FILES`, `gate.vmas`, or any timing
  knob. Defaults and the in-run retune are product behaviour; a diagnostic env may stay
  lab-only, never app-set.
- No profile/schema change (no per-kernel timing field in this slice; see §7).
- No change to the hold mechanism, the killer's trigger, the arm semantics (`h1`/`d`), the
  spray, or CPU allocation.
- No change to the native GhostLock/DirtyFrag route or to the profile extractor.

## 3. Verifier design (native)

### 3.1 Inputs (all stamps already recorded in `g_stage_page`)

All times ns, already relative-printed as µs in `[stage]`:

- `t[4]` (`t4`, exec entered `execve`), `t_h1_end` (`h1`), `t_h2_arm` (`h2a`),
  `t_h2_queued` (`h2q`), `t_h2_end` (`h2e`), `t_kill` (`kill`), `t_leader_d` (`d`),
  `t_leader_gone` (`gone`), `t_exec_d` (`ed`), `t_crash_flag` / `t_crash_fault` (core_state),
  `d_phase`, `kill_reason`, `arm_stamped`, `sched_err`.
- `B = g_order_wait_b_ns` (default 2 ms, `TIMER_ORDER_B_US`; checker threshold only).
- `g_arm_mode` (killable: `h1` default / `d`), `TRIGGER`.

### 3.2 Pure verdict (new in `src/timer/arm_mode.h`, host-testable)

```c
enum timer_timing_class {
    TIMER_TIMING_OK = 0,
    TIMER_TIMING_HOLD_SHORT = 1,  /* t_kill >= t_h2_end: hold returned before the kill */
    TIMER_TIMING_NO_HOLD = 2,     /* kill present, second hold never completed */
    TIMER_TIMING_NO_KILL = 3,     /* no kill (arm-side; existing outcome classes win) */
    TIMER_TIMING_ARM = 4,         /* existing arm-side violation (t4>=h1, d/h2q, ...) */
};
struct timer_timing {
    int cls;
    unsigned long long hold_ns;      /* h2e - h1 when both present */
    unsigned long long lever_ns;     /* kill - h1 when both present (includes dispatch) */
    long long margin_ns;             /* h2e - kill; negative = hold-short */
    unsigned long long dispatch_ns;  /* kill - gone when both present (diagnostic) */
    unsigned mv;                     /* timer_order_violations() bits */
};
```

Rules (in order):

1. Existing arm-side outcomes (`arm-not-stamped`, `t4-after-h1`, `killer-missing`) keep
   precedence from the current `plant_outcome` logic; no retune on them.
2. If `t_kill && t_h2_end && t_kill >= t_h2_end` → **HOLD_SHORT**. This is the deterministic
   miss: the second hold's mprotect returned at `h2e`, so the mmap write lock was free when the
   exec thread's read arrived (the pending signal does not stop the lockless trylock), and the
   exec read was granted. It is the issue #60 class.
3. If `t_kill && !t_h2_end` → **NO_HOLD** (a kill with the hold never returning; retryable
   timing miss, no retune; existing arm outcome may already cover it).
4. `mv != 0` other than the hold-short bit → **ARM** (logged; retry as today).
5. `t_kill && t_h2_end && t_kill < t_h2_end` with `mv` hold-short clear → **OK** (the hold was
   still held at the kill; the read queues behind it and the pending SIGKILL aborts
   `exec_mmap` with `-EINTR`).
6. `ed` (`t_exec_d`) is recorded as diagnostic only: a fast aborted wait can return `-EINTR`
   without the observer ever sampling `D`, so `ed = -1` is not a miss predicate; `ed` present
   is useful in the `[verify]` line and for field data.
7. Add `TIMER_ORDER_HOLD_SHORT` to the existing `h2e < gone + B` check unchanged; the
   `kill >= h2e` rule is the hard predicate (kill is stamped by the killer, not polled; `gone`
   may be `-1` when the observer misses the exit).

The existing `timer_order_violations()`/`mv=`/`model-failed` stay; this function decides
acceptance, not just logging.

### 3.3 Acceptance flow in `run_plant()` / `stage_write()`

- After `waitpid(T)` (the existing reap point) and **before** setting `res->ok = 1` and logging
  `write mode=…`:
  - Evaluate `timer_timing`. On **OK**: `res->ok = 1; res->outcome = TIMER_PLANT_OK;` as today;
    log `[+] plant%d write mode=…` unchanged. No new log on the healthy path (optionally
    `mv=0` already in `[stage]`).
  - On **HOLD_SHORT / NO_HOLD**: do **not** log `write mode=…`; log (parent-side, after reap)
    ```
    [verify] plant%d timing-miss class=%s hold_us=%llu lever_us=%llu margin_us=%lld exit_files=%d
    ```
    and hand back a retryable result with the new outcome `TIMER_PLANT_HOLD_SHORT` (extend
    `enum timer_plant_outcome` in `arm_mode.h`; `timer_arm_next()` leaves the arm unchanged for
    it — the arm is not the problem in this class).
- `stage_write()` gains an optional readback probe:

  ```c
  typedef int (*stage_probe_fn)(void *ctx); /* 1 = landed, 0 = not, -1 = unavailable */
  static int stage_write(unsigned long long target, int mode, const char *what,
                         unsigned char *raw, struct plant_res *out,
                         stage_probe_fn probe, void *probe_ctx);
  ```

  - On a timing-miss plant: if `probe` exists and returns 1, accept the plant (log
    `[verify] plant%d readback=landed (timing predictor contradicted; readback wins)`) and
    return 0. Ground truth wins; this is also the field measurement of the predictor's false
    positive rate.
  - Otherwise retry (existing `g_stage_attempts` budget), applying the retune first (§3.4).
  - Callers with an immediate readback pass it: `selinux` (`read_enforce() == 0`),
    `panic_on_warn` (`read_panic_on_warn() == 0`). Callers without one pass `NULL`:
    `vrko_clear` (tag clear), `fake_cred`, `fake_uid` (the child's verified-repair round is the
    check; a timing-miss plant is retried instead of feeding a guaranteed dirty uid).
  - When the retry budget is spent (or the lever is at its floor and cannot satisfy the
    verifier), emit one terminal line before returning failure:
    ```
    [!] timing: %s, retune exhausted (hold_us=%llu lever_us=%llu exit_files=%d)
    ```
    (stable prefix `[!] timing:` for the app — §4.1) and return −1 so the caller's existing
    stage failure / `park_forever()` follows.

### 3.4 Adaptive exit lever (retune)

State: parent-side globals, reset per run (the process is fresh per run), seeded by the current
per-trigger defaults: `g_exit_files` (killable 13000, core_state 6000). The forked target child
reads `g_exit_files` at its exit-lever prep each plant (it is forked in `run_plant` after the
parent updates the value; verify in the implementation and rely on the existing `[stage] …
files=` prep count as the per-plant proof). Never raised in this slice; `gate.vmas` untouched.

On a verified `TIMER_TIMING_HOLD_SHORT` with `hold_ns = h2e − h1` and
`lever_ns = kill − h1` (fallback `gone − h1` if `kill` is absent; both computed from the
stamps above):

```
target_lever = TIMER_LEVER_ALPHA * (hold_ns - B)        /* fraction of a new/fresh plant */
new_files    = floor(g_exit_files * target_lever / lever_ns)
new_files    = clamp(new_files, TIMER_EXIT_FILES_FLOOR, g_exit_files)
```

- Constants to approve: `TIMER_LEVER_ALPHA = 1/2` (target lever ≤ half the hold; 1/3 is the
  more conservative alternative), `TIMER_EXIT_FILES_FLOOR = 512` (do not drive the lever to
  zero: it must still cover the second hold's grant and the killer's dispatch), and a per-run
  retune cap `TIMER_RETUNE_MAX = 3`.
- V80 numbers for the record: hold 110 ms, lever 136 ms, 13000 files → target 55 ms → ~5200
  files; hold 188 ms, lever 282 ms → target 94 ms → ~4300 files.
- If `new_files < g_exit_files` by less than a small delta (already at/under target), no-op;
  if the lever is already at the floor and the class persists, emit the `[!] timing:` line and
  fail closed.
- Log once per retune (parent-side, after reap):
  `[verify] retune exit_files %d->%d (hold_us=%llu lever_us=%llu margin_us=%lld)`.
- Sticky for the rest of the run; the next plant uses the new value and its `[stage] … files=`
  must show it. No cross-run/boot persistence in this slice (§7).
- Core state trigger: classification and the `[verify]` lines apply to it, but the automatic
  retune is **enabled for `killable` in this slice**; `core_state` stays log/verifier-only
  until its own device/QEMU gate (its crash-release ordering has its own invariants,
  `t_crash_flag > t_h2_queued`). The pure `timer_lever_retune()` is shared and host-tested.

### 3.5 No-window and safety rules

- Actors (exec thread, killer, gate, locker, leader, observer) are **not modified**; no new
  syscall or log between the carrier stamp and the walk. All verifier logging is in the parent
  after `waitpid`/reap (or after `wait_zombie`, where the existing `[stage]` zombie line
  already logs).
- Do not add a log call before the reap; `write mode=…` is logged only on acceptance (the
  reaped path still has the existing `[+] plant%d reaped status=…` line).
- No new stamp is required; reuse `g_stage_page` fields. `stage_attempts` stays the outer
  budget; the retune cap bounds the extra plants.
- Readback probes are parent-side file reads (as `read_enforce` / `read_panic_on_warn` already
  are), outside the window.

## 4. App / UI design

The app already tails the timer log (`GhostlockUserService.tailTimerLog`), displays every line
on the log screen, and exports the log in the report. So the verifier lines (`[verify] …`,
`[!] timing: …`) are visible and exportable with **no log-screen change**; the UI work is the
terminal outcome and the user-facing failure text.

### 4.1 Native↔Kotlin marker contract

- New native terminal line, emitted only when the timing retune is exhausted and the tool is
  about to fail the stage:
  `[!] timing: <class>, retune exhausted (hold_us=… lever_us=… exit_files=…)`
  It precedes the caller's existing `[!] <stage> failed -- parking without reap (zombie held)`
  line.
- The app detects this line before the generic park match. Old apps keep mapping it to
  `ParkedFailure = 2` (the generic pattern still matches); new apps map it to a new code.

### 4.2 Kotlin changes

| file | change |
|---|---|
| `app/src/main/kotlin/com/sesame/app/shizuku/TimerVerdict.kt` | add `const val TimingMiss = 5`; in `of(line)` check `line.contains("[!] timing:")` before the generic `parking without reap` branch; update the doc comment |
| `app/src/main/kotlin/com/sesame/app/shizuku/GhostlockUserService.kt` | the `note` `when (outcome)` gains code 5: "timing rendezvous missed; automatic tuning ran out" (the log line `<b> timer verdict=5 (…)` is produced as today) |
| `app/src/main/kotlin/com/sesame/app/ui/GhostlockViewModel.kt` | the timer `when (code)` result line: `5 -> "result: timer route failed (timing rendezvous missed)"`; show a Notice dialog with the new timing title/message (instead of the generic reboot-first text); `finishRunStatus` picks `timer_notif_timing_text` for code 5 |
| `app/src/main/res/values/strings.xml`, `values-zh/strings.xml` | `timer_timing_title`, `timer_timing_message`, `timer_notif_timing_text` (en + zh); message: the write missed its timing window and automatic tuning ran out; reboot before retrying, and export the report if it repeats |
| `app/src/test/kotlin/com/sesame/app/shizuku/TimerVerdictTest.kt` | new cases: the `[!] timing:` line before the park line → 5; old-native log (no timing line) → 2; a timing line after the park line is not needed (first verdict wins); existing cases unchanged |
| `app/src/main/kotlin/com/sesame/app/data/RunLogStore.kt` / `AndroidGhostlockRepository.kt` (optional, slice 2) | append `timer.timing=hold-short` (and the final `exit_files`) to the run `meta` when the terminal `[!] timing:` line is seen, so exports carry it without grepping the log |

**UI explicitly not changed / not added**

- No setting, switch, or profile field for `TIMER_EXIT_FILES` / gate VMAs / timing mode. The
  defaults plus the in-run retune are product behaviour; a debug-build-only env override (in
  the `BuildConfig.DEBUG` block beside `TIMER_OBS_HIST`) is acceptable for lab series only and
  never set in release.
- No new screen; the log screen shows the `[verify]`/`[!] timing:` lines as plain log lines.
- The existing "reboot first / one attempt per boot" gate is unchanged — a timing-miss park
  still leaves the boot dirty (`ParkedFailure` semantics), and the timing dialog says so.
- `rootedEvidence()` is unchanged; code 5 is a failure, never rooted.

## 5. Tests and gates

- **Native host**: `timer_arm_test` extended for `timer_timing` (OK / HOLD_SHORT / NO_HOLD /
  NO_KILL / ARM, `kill < h2e` vs `kill >= h2e`, missing `gone`, `ed` ignored) and
  `timer_lever_retune` (the V80 vectors, floor clamp, no-up, already-target no-op, `B`
  subtraction, zero inputs); `make -C src ghostlock` 0 warnings; `make -C src lint-tidy` exit 0;
  `make -C src native-host-tests` all targets.
- **App**: `:app:testDebugUnitTest` (TimerVerdictTest and the existing suite); offline
  `assembleDebug` (JDK 25); both string files compile.
- **QEMU**: on the gated killable Images (13T 6.6.66, POCO 6.1.138) and the core_state Image
  (diting 5.10.236), run the timer `fake` with the verifier on: every healthy plant classifies
  OK, no retune fires, the chain still completes (no regression), and no contradiction line
  appears. Force the miss path with a diagnostic-only `TIMER_GATE_VMAS=4000` (tiny hold) to see
  `[verify] … timing-miss`, the retune log, and eventually `[!] timing:` + park; confirm the
  parent-side logs stay after reap and the actor syscall sequence is unchanged.
- **Device**: a fresh-boot run on a gated rig with the diagnostic tiny hold (lab build only)
  to observe the retune on real hardware; and, once the exact V80 `boot.img` is in hand, a
  store-gated run showing `[verify] retune exit_files 13000->…` followed by landing
  (`enforce=0`, child `uid=0`, handoff ok).
- **Logs/no-window audit**: diff shows no change in the exec/killer/gate/locker/observer
  functions; `[stage]` line fields unchanged; `[verify]` lines only after reap/zombie.

## 6. Risks and mitigations

- **Predictor false positive** (a store lands despite `kill >= h2e`, e.g. another writer held
  the lock): readback probes win and log the contradiction; no-readback slots are retried and
  can be logged as misses without a store; `TIMER_VERIFY=0` (diagnostic env, never app-set)
  disables the verifier for an A/B.
- **Retune overshoot / oscillation**: down-only, α headroom (1/2, or 1/3), floor 512, cap 3,
  sticky per run; lever never raised by the retune. The per-plant `files=` in `[stage]` proves
  the applied value.
- **Interaction with arm escalation**: arm outcomes (`h1`/`d`) keep precedence; only
  `HOLD_SHORT`/`NO_HOLD` retune; burst misses and `exec succeeded` stay as today.
- **Version skew**: new app + old native never sees code 5 (timing line absent); old app + new
  native falls back to code 2 via the generic park match. Both are safe; tests cover both.
- **Core-state retune**: deferred pending its own gate; classification only, so no behaviour
  change there in this slice.
- **Plant cost**: a first miss on a new device costs one plant (~1–2 s on the V80) and then
  retunes; the value is not persisted across boots in this slice (next boot pays one retune
  again) — acceptable, or follow-up per §7.

## 7. Open questions for the operator

1. Retune constants: α = 1/2 vs 1/3, floor 512 vs 1024, retune cap 3 — approve or adjust.
2. Core-state retune: gate it now with the same QEMU/device work, or keep core_state
   log-only in this slice (proposed)?
3. App outcome: distinct code `TimingMiss = 5` + timing dialog/notification strings
   (proposed), or keep `ParkedFailure = 2` and only change the note text?
4. Persistence of the retuned seed across runs/boots: defer (this plan) or add a
   `/data/local/tmp/ghostlock-app` cache / a future profile field later?
5. Early rejection: at the zombie line (`wait_zombie`) a `t_kill >= t_h2_end` plant is already
   known to be a miss; skipping the spray/reap would save 1–2 s per missed plant, but reaping
   without the payload relies on the successful exec having removed the timers. Proposed:
   defer this optimization (measure the verifier first); keep the existing spray+reap path.

## 8. Files to change (implementation, after approval)

- `src/timer/arm_mode.h` — `timer_timing_class`, `timer_timing`, `timer_timing_eval()`,
  `timer_lever_retune()`, new `TIMER_PLANT_HOLD_SHORT` outcome and its `timer_arm_next()`
  entry, host-testable constants.
- `src/timer/timer.c` — verifier call after reap; `stage_write()` probe parameter and retune
  state/log; `[verify]` and `[!] timing:` lines; per-run retune counter; no actor changes.
- `src/core/tests/timer_arm_test.cpp` — vectors for eval/retune/outcome.
- `app/src/main/kotlin/com/sesame/app/shizuku/TimerVerdict.kt`,
  `GhostlockUserService.kt`, `ui/GhostlockViewModel.kt`,
  `app/src/main/res/values/strings.xml`, `values-zh/strings.xml`,
  `app/src/test/kotlin/com/sesame/app/shizuku/TimerVerdictTest.kt` (and the optional
  `meta` slice).
- Docs after implementation: update the issue #60 memo's "what would change the verdict" and
  the timer route docs; no profile/store changes (`ship_golden_profiles.py --check` unchanged).

## 9. Rollback

Native: revert the `arm_mode.h` / `timer.c` commits (behavior with the verifier off or on
healthy plants is identical to today; the only new behavior is on a detected miss). App: revert
the Kotlin/string commits (old apps already accept the new native line as generic
`ParkedFailure`). No data, profile, or schema migration.
