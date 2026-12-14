# Timer, the `d` arm's phase check — arm only on a proven pre-exchange `D` (plan, 2026-12-14)

**Status: approved 2026-12-14 (operator); implemented on branch `feat/timer-d-phase-check`
(cut from `document` @ `3f3ee877`) and the host + device gates passed** — see §6. Scope: the
**killable** trigger's `d` arm. The **core_state** trigger is out of scope: it keeps today's
arming until its own slice (which needs this check plus the helper-lifecycle cleanup on the
exec-succeeded path, the 1 ms crash-release guard and the 200 ms arm wait).

## 1. The problem

The ordered release's `d` arm is supposed to mean: *the old main thread is blocked on the first
hold* — its `exit_mm` read is queued behind the gate's first hold, before `de_thread()`'s pid
exchange. The second hold's request then queues behind that read and is granted when the first
hold releases.

The implementation arms on the first sample whose state letter is `D` in `/proc/<T>/stat`
(`leader_observer`, `src/timer/timer.c:2794-2816`). `D` is any uninterruptible wait; the observer
already classifies the phase from the takeover's `yexec` comm (`task_comm_yexec`,
`timer.c:2640`) and stores `d_phase`, but the arm condition never consults it:

```c
int y = task_comm_yexec(T);
atomic_store(&g_stage_page->d_phase,
             y == 0 ? TIMER_D_PHASE_PRE : TIMER_D_PHASE_POST);
if (g_arm_mode == TIMER_ARM_D)
    atomic_store(&g_stage_page->h2_go, 1);
```

On the killable rigs the first `D` is pre-exchange, so the arm lands; a post-exchange `D` also
occurs (the dying process's `exit_mm` read queued behind the second hold, `wchan=do_exit` on the
13T). On the 15T-type failure the first observed `D` was after the exchange (82/82 plants) and
the existing code armed the second hold *after* the first hold returned — the late order the
ordered release exists to prevent. On the killable trigger a late arm does not corrupt a landed
plant (the group `SIGKILL` is not an mm writer), but it produces a missed plant, and the retry
classification (`timer_arm_next`: no pre-exchange `D` → `h1`) only reacts after one failed plant.

**wchan is not the discriminator.** On the 13T both the pre-exchange `D` and the post-exchange
`D` report `wchan=do_exit` (`exit_mm` is inlined into `do_exit`); the QEMU `de_thread` probe shows
the same for the leader's `exit_mm` read (`do_exit`) and the takeover's exec read (`exec_mmap`).
A wchan whitelist would be a per-kernel symbol guess. The pid-exchange phase is the fact the
observer already has, and the only one that separates the two waits.

The killable default is `h1`, which never reads `D`; the `d` arm is the A/B mode (`TIMER_ARM=d`
or the `timer.arm_d` marker) and the conditional retry of a failed `h1` plant. This slice fixes
the `d` arm's arming decision and the phase witness so the same observer code is sound when the
core_state slice reuses it.

## 2. The change

1. **Pure helpers in `src/timer/arm_mode.h`.**
   - `timer_d_phase_probe(int exchange_latched, int comm_yexec)` returns `PRE` only when the
     observer's exchange latch (`seen_gone`) is clear **and** the fresh comm read succeeded and
     is not `yexec` (`comm_yexec == 0`); otherwise `POST` (a failed read, `-1`, is `POST` —
     fail-closed).
   - `timer_d_arm_ok(int arm_mode, int d_phase)` returns `1` only for
     `arm_mode == TIMER_ARM_D && d_phase == TIMER_D_PHASE_PRE`.
2. **`leader_observer`** stores `d_phase` from `timer_d_phase_probe(seen_gone,
   task_comm_yexec(T))` and sets `h2_go` only when `TRIGGER != TRIGGER_CORE_STATE &&
   timer_d_arm_ok(g_arm_mode, phase)`. The `seen_gone` latch is consulted so a comm that changed
   away from `yexec` after a successful exec cannot turn a post-exchange `D` into `pre`.
   Core_state keeps its current arming in this slice.
3. **The refusal path already exists and is unchanged.** A post-exchange (or unreadable-comm)
   first `D` leaves `h2_go` clear: the killable killer's arm wait (50 ms, `timer.c:2058-2087`)
   times out, records `kill_reason=no-arm`, sets `g_stop` (stopping the helpers), and sends no
   kill. The exec succeeds → `outcome=arm-not-stamped`, `d_phase=post`, and
   `timer_arm_next(d, arm-not-stamped, post)` returns `h1` for the next plant. So the first `d`
   plant on a post-`D` device fails closed and escalates; no blind kill.
4. **Diagnostic for the refusal path.** `TIMER_OBS_POST=1` / the `timer.obs_post` marker (never
   app-set; same shape as `timer.obs_no_d`) forces the probe to `POST` so the refusal can be
   exercised on a rig whose real first `D` is pre-exchange. Expected: `arm=d dph=post
   krsn=no-arm`, outcome `arm-not-stamped`, `-> h1`, then the `h1` retry lands.
5. No new log fields: `[stage] arm= dph= krsn=` and the retry `arm: outcome=...` line already
   carry the facts.
6. **Verdict-log fix found during the device gate:** `res->arm = g_arm_mode` was captured
   before `plant_env_init()` parsed `TIMER_ARM`/the marker, so the first plant's burst-miss
   retry logged the compile default `arm=h1` on a `timer.arm_d` run. The capture now follows
   `plant_env_init()`; the arm decision itself was already using the parsed `g_arm_mode`.

## 3. Non-goals

- No change to the core_state trigger's arming, helper lifecycle or crash gate (its own plan).
- No wchan gate.
- No profile/document/wire change; no change to the `h1` arm, the killer, the holds or their
  constants.

## 4. Tests

**Host** (`src/core/tests/timer_arm_test.cpp`):
- `timer_d_phase_probe`: no latch + non-`yexec` (0) → `PRE`; no latch + `yexec` (1) → `POST`;
  no latch + read failure (-1) → `POST`; latch set + non-`yexec` → `POST`.
- `timer_d_arm_ok`: `d` + `PRE` → 1; `d` + `POST`/`NONE` → 0; `h1` + any → 0.
- Existing `timer_arm_next` truth table unchanged.

**Device** (13T 6.6.66 and POCO 6.1.138, one fresh boot per run, canonical driver):
- `timer.arm_d` (d arm): plants complete; every armed plant logs `arm=d dph=pre krsn=killed`
  (non-regression on a rig with a real pre-exchange `D`).
- default `h1`: completed (non-regression).
- `timer.obs_post` (forced post): first `d` plant `arm=d dph=post krsn=no-arm`, outcome
  `arm-not-stamped`, `-> h1`, no kill; the `h1` retry completes.
- `timer.obs_no_d` (forced no-`D`): unchanged (`arm-not-stamped`, `dphase=none`, `-> h1`).

**Gates:** `make -C src ghostlock` zero warnings, `make -C src lint-tidy`,
`make -C src native-host-tests`; `tools/cmp_disasm.py` on the final shape before any PR; the
device runs archived under `external/port/` with the `[stage]` lines.

## 5. Work order

1. Approve this plan (L-level gate). **Done 2026-12-14.**
2. Implement the helpers, the observer change, the marker and the host tests; build gates.
   **Done:** zero-warning `make -C src timer` / `ghostlock`, `lint-tidy`, `native-host-tests`
   (new phase-probe and arm-gate checks in `timer_arm_test`).
3. Device runs on the 13T and the POCO; archive the record. **Done** (2026-12-14, APK build
   1108 md5 `6ae8dcddf07f079fa3bbef0acf86143e`; see §6).
4. Merge into `document`; the core_state slice follows as its own plan. **Open.**

## 6. Device results (2026-12-14)

One fresh boot per run; `timer.arm_d` on every run (the debug build adds `TIMER_OBS_HIST=1`).
Archive: `external/port/timer-d-phase-check-2026-12-14/` (private repo) — per-run `meta`,
`device.txt`, `stage-obs.txt`.

| run | rig | markers | result |
|---|---|---|---|
| d arm | 13T 6.6.66 | `arm_d` | completed; all armed plants `arm=d dph=pre krsn=killed`; `h2a` 1–11 µs after `d`, `h1 − d` 19–58 ms; one burst-miss retry `arm=d -> d` |
| d arm | POCO 6.1.138 | `arm_d` | completed; all armed plants `arm=d dph=pre krsn=killed`; `h2a` 6–783 µs after `d`, `h1 − d` 97–230 ms; one burst-miss retry `arm=d -> d` |
| forced post | 13T 6.6.66 | `arm_d obs_post` | first plant `arm=d dph=post`, `h2a=-1 kill=-1`, retry `outcome=arm-not-stamped dphase=post kill=no-arm arm=d -> h1`; `h1` plants `h2a = h1 + 4–5 µs`, completed |
| forced post | POCO 6.1.138 | `arm_d obs_post` | same refusal (`dph=post kill=no-arm -> h1`), `h1` retry completed |
| forced no-D | 13T 6.6.66 | `arm_d obs_no_d` | first plant `arm=d dph=none`, `arm-not-stamped none kill=no-arm -> h1`; `h1` retry completed |
| forced no-D | POCO 6.1.138 | `arm_d obs_no_d` | same refusal (`dph=none -> h1`); `h1` retry completed |

The `[obs]` lines on the forced runs still show the real pre-exchange `D` (`pre … D` with
`wpre=do_exit`), while the arm probe reports `dph=post` / `dph=none`: the refusal comes from the
phase witness. Across the runs the post-exchange `D` showed `wpost=do_exit`, `begin_new_exec`,
`__flush_work` and `folio_wait_bit_common` — wchan cannot identify the read; `do_exit` occurs in
both phases.
