# Timer preflight A/B: diting 5.15.41 (core_state, fake) — PASS

Corresponding commit `bf588e59` (`feat(timer): preflight margins, stage timing and internal tuning`)

## Device and entry

- diting (SM8475), self-built 5.15.41 (fuxi + cape), SukiSU; RAM boot via
  `fastboot boot work/boot-android-ksu.img` — no partition write, slot a untouched.
- entry: the static timer tool as the shell user, `--profile diting-5.15.41.json`, mode `fake`.
- tracefs `chmod -R a+rwX` as root before each run; 8 CPUs.
- Two runs, one fresh RAM boot each (the first boot ended when the parked tool took the rig
  down, as its own final line says).

## Results

Arm A — preflight on (default):

- preflight: two rehearsals, store→fault gap **104 ns** both, gate hold **7819 / 8826 µs** at
  **50000 VMAs**, margin = the **200 µs floor**.
- plants: all **stage 4**; gate holds 7.6 / 16.3 / 16.8 / 11.0 / 14.4 ms; one
  `exec succeeded (status=0); retryable` (the gate-miss class).
- chain: `[ksu] selinux enforce=0`, child `uid=0 euid=-120`, worker
  `uid=0 euid=0 ctx=u:r:kernel:s0`; `HANDOFF-SUMMARY handoff=manager-not-ready` (no ksud target
  supplied, as in the baseline); tail `enforce=1`.

Arm B — preflight off via the internal tuning document `{"preflight":{"on":false}}`:

- `[+] tuning ./tuning-off.json: … preflight=0 …`; no preflight phase; **margin=0 ns** (the
  iteration spin).
- plants: all **stage 4**; gate holds 5.5 / 13.5 / 14.7 / 5.8 ms.
- chain: `[ksu] selinux enforce=0`, child `uid=0 euid=-121`, worker
  `uid=0 euid=0 ctx=u:r:kernel:s0`; tail `enforce=1`.
- the run was ended by the 90 s timeout after it parked (rc=124); the data above is complete.

Static gates: build clean; `lint-tidy` exit 0; the window functions' `svc` counts unchanged
(`exec_thread` 1, `gate_fn` 1, `crasher_fn` 0); instruction counts `exec_thread` 221→284,
`gate_fn` 77→83, `crasher_fn` 68→99.

diting 5.10.236 (stock, root) — the preflight moved after the base calibration and the
credential leak: the preflight ran (gap 312/417 ns, hold 89.8/98.1 ms at 50000 VMAs, margin
200 µs) and the route completed (`ROOT_SHELL_OK`). Plant holds reached 109–122 ms; the rig's
known CPU-pause class (a refused pin to cpu6, WALT core_ctl) distorts these timings and is
not attributable to this change.

## Logs

Host captures: `/tmp/probe/ab-on.log`, `/tmp/probe/ab-off.log`,
`/tmp/probe/run-510-nopf3.log`, `/tmp/probe/run-510-on2.log`. The lines quoted above are the
evidence excerpts.

## Final build (post-A/B)

The A/B showed the measured margin is floor-bound, so the wiring was cut and the off switch
removed (`54593875`, `71fb94d2`): the preflight is an always-on diagnostic and the exec thread
keeps the iteration spin. The final build was gated on the diting 5.10.236 stock (root):

- `[preflight] gap=104ns hold=82204/82318us vmas=50000`; `[+] preflight: … margin=200000ns`
  (diagnostic, never read in the window);
- `[stage] plant1 zombie stage=4 … hold=106346us vmas=50000 margin=200000ns`;
- the route completed: `uid=0(root) … ROOT_SHELL_OK`.

## Change

In-run stage timing (vDSO clock, shared page), the always-on preflight diagnostic (gap/margin
logged, never wired into the window), the internal tuning document (not the profile schema),
and the gate VMA count 50000 with a shrink fallback.

Acceptance: the preflight's gap/margin is logged on every run; the gate hold and chosen count
are logged; the window's behavior is the pre-change iteration spin; the stage-4 store class
does not regress (all arms carried the chain). The intended plant still dies with
`status=0xb` — the `stage=4`, `t5=-1` plants.
