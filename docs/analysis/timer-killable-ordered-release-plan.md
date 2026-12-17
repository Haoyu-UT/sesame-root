# Timer, killable trigger — the release order and a staged hold schedule (plan, 2026-12-11)

**Status: implemented and QEMU-gated 2026-12-12; the device series is running.** The
instrumentation landed 2026-12-11 (`t_tid_gone`, the per-locker holds, the `[holds]` line); the
2026-12-12 QEMU rwsem measurement (§1) then showed the read-level mechanism and one correction
the implementation had to absorb: **a merely queued writer does not block the exec read's fast
path** — a new reader can join the current readers and barge past it (measured: one plant's read
returned `-EINTR`, another acquired while the second hold was queued). The implemented shape
therefore also runs the **exit-work lever** on killable: it delays the leader's exit after
`exit_mm`'s read release, so the second hold is *granted* (holding) before the exec's read
arrives. QEMU acceptance (exact Image, the reporter's profile, `timer.rwsem=1`): ordered on,
every plant's exec read entered the slowpath and returned `-EINTR` (3/3); `TIMER_ORDER=0` (the
old shape), one of two acquired. The first 13T series then exposed one more requirement: the
exec thread must reach `execve` inside the first hold — with the leader sharing the victim CPU
it was 44 ms late (`t4 > h1`), the leader was never seen `D`, and the kill failed closed to a
retry. The killable ordered path now sets `leader_away=1` (the leader on a locker CPU, as
core_state does); QEMU re-acceptance is 3/3. The 13T `head-ordered-away` series then passed:
**3/3 completed, zero `exec succeeded` retries**, every plant `d → h2a → h1 → run → gone →
kill` with `files=6000 un=1`, and every store landed (`selinux enforce=0`, fake-cred
`uid=0 euid=0`, worker `uid=0`, `handoff=ok`). The 15T Pro's HEAD run remains the
failing-device gate. The POCO 6.1.138 streamed series (3/3, all stores) shows the safety net
working: two fail-closed retries in 10 plants. The raw `t4` is 0.24–1.05 s cumulative, but the
post-arm execve path is normally 0–7 ms against the 113–250 ms first hold; the one staged loss
is a **116 ms scheduling outlier** (the exec preempted; `t4` 3.1 ms after `h1`, its arm 42.5 ms
after it). The kill was refused (no blind kill) and the retry landed. The margin A/B then ran on
the same rig (streamed, layout unchanged): **60k gate / 6k → 0 retries in 6 plants; 60k gate /
13k → 0 in 7** (baseline 50k/6k: 2 in 10), with `h1 − t4` 108–343 ms, `h1 − h2a` 104–342 ms,
the lever 21–46 → 50–95 ms and the kill→second-hold cover 0.37–1.18 s. Both pads are
one-sided; n is small, so they are the recommended constants rather than a proven elimination.
They are now the **shipped killable defaults**: 60,000 gate VMAs and 13,000 exit descriptors
(core_state keeps 50,000 / 6,000; a tuning document's `gate.vmas` and the `TIMER_*` env still
override). The QEMU acceptance with the defaults shows the plant reads `-EINTR`, but TCG's 60k
VMA preparation exceeds the parent's 2 s `prep_done` wait, so the lever is skipped there
(`files=0 un=0`) — a TCG artifact: the POCO's 60k runs completed the lever every time. The
13T confirmation (2 boots) was 2/2 completed with all stores and the margins wide, but run-1
still had two fail-closed retries; the outlier class is stochastic, so the constants widen the
margins and the refuse-and-retry remains the floor. The takeover-D signal (`ed`) is implemented
and device-checked: on the 13T every planted plant reports `ed` 1.4–3.3 ms after `gone` (the
read queued), 2/2 runs completed with all stores.
If the 15T Pro still loses the races, the remaining lever is the killer's placement (off the
victim); on the 13T the chain is tight (t4 < h1 by 8–85 ms, zero retries). This is an L-level change (the
killable timer attack path); it mirrors the proven core_state schedule in
[`timer-core-state-ordered-release-plan.md`](timer-core-state-ordered-release-plan.md), and it
does not change the profile, the profile store or the wire format. The killable stamps and
lifecycle fixes it builds on are in
[`timer-killable-timing-plan.md`](timer-killable-timing-plan.md).

The plan is written in plain words on purpose; a short glossary at the end maps the words to
the usual names.

**6.18 addendum (2026-12-18):** on a 6.18 kernel built with `CONFIG_SCHED_PROXY_EXEC=y` the
killable trigger additionally requires boot cmdline `sched_proxy_exec=0`; with proxy execution
on, the killed rwsem waiter's `blocked_on` keeps it from running its signal check and the exec
succeeds. See [`timer-6.18-proxy-exec.md`](timer-6.18-proxy-exec.md).

## 1. The problem, and what the evidence says

On the Xiaomi 15T Pro (`6.6.118`, killable) the payload HITs and the timer's page is captured,
but the `rb_erase` store rarely lands: SELinux-state **1 of 6** verified, fake-cred **0 of 2**
(`#11`, 2026-12-09/11). No run crashes. The QEMU run on the exact Image proves the machinery
(profile symbols/struct sizes, 4096 timers, page free, slide), so the profile is not the
suspect; the store's effect could not be verified there (the guest boots policy-less
permissive).

The 1033 stamps already give `kd = t4 → t_tid_gone` (execve entry → the old exec tid's
vanish). The one verified landing had `kd = 3 ms`; the misses in the same run were 20–33 ms.
But `kd` is the *old leader's exit wait*, not the killer's dispatch; the killer's own delay is
now `kg = t_kill − t_tid_gone` (QEMU: 1–12 µs), and the per-slot `held=`/`gap=` at the kill
says whether a locker held the mmap write lock when the group SIGKILL went out.

**The 2026-12-12 QEMU rwsem measurement** (exact Image, current shape, `timer.rwsem=1`;
`external/port/timer-killable-order-2026-12-12/qemu-rwsem-2000/`, `qemu-rwsem-256/`) probed
`down_read_killable` and `rwsem_down_read_slowpath`. The exec's read takes both outcomes within
one run: one plant's read entered the slowpath, waited 133 µs and returned `-EINTR`; another
waited 13 µs and **acquired** — the exec passed. With the locker range cut to 256 VMAs every
read acquired (20–170 µs waits) and none aborted. A pending kill is therefore not sufficient:
`mmap_read_lock_killable` first tries a lockless `__down_read_trylock` with no signal check,
and the slowpath optimistically steals a just-freed reader slot (an Android vendor hook can
gate the steal) before it queues and checks the signal. The abort requires the read to *queue*
until the signal check; a short contention can win first.

The same day, the working killable rig (OnePlus 13T 6.6.66, HEAD stamps) ran three fresh boots
(`external/port/timer-killable-order-2026-12-12/head-stamps/`): **3/3 completed**, but each run
contains exactly one `exec succeeded` plant (`[stage]` with `kill=-1`) — the read granted, the
exec passed — which the stage retry then rescued; the killed plants show every locker slot
`held=1` at the kill and `kg=0` (same-tick dispatch). The failure class is therefore not
Xiaomi-specific; the Xiaomi's 5/6 is the same class where the retries did not recover.

## 2. The correct order

Actors and the locks they take on the target's old address space (read from the 6.6 source,
`ack-6.6.66`: `fs/exec.c:993/1003`, `kernel/exit.c:547`):

| actor | what it does | the lock |
|---|---|---|
| lockers | spin `mprotect` over a fragmented range | **write** (`mmap_write_lock`) |
| leader | the target's main thread, killed by `de_thread`; exits through `exit_mm` | **read**, not killable (`mmap_read_lock`) |
| exec thread ("takeover") | after `de_thread`: `exec_update_lock`, then `mmap_read_lock_killable(old_mm)` | **read**, killable |
| killer | polls `tgkill(tgid, old_tid, 0)` until `ESRCH`, then group `SIGKILL` | none |

The turnstile picture: the lockers hold the turnstile (a writer). The leader (a reader) queues
behind them. The takeover (a reader) will queue behind whoever is in front when it arrives.

The order that lands the store:

1. The lockers hold the write lock; the leader's `exit_mm` read queues behind them.
2. A locker release grants the leader's read; the leader exits; the pid exchange gives the
   exec thread's old tid to the dying leader, so the old tid vanishes only now (`t_tid_gone`).
3. The killer sees `ESRCH` and sends the group `SIGKILL` (`t_kill`, `kg` later).
4. The exec thread leaves `de_thread`, takes `exec_update_lock` (uncontended), then asks for
   the **read** lock on the old mm.
5. For the store, that read must **not be granted**. It must return `-EINTR` because the
   group `SIGKILL` is pending: `exec_mmap` aborts, the timer cleanup runs on the abort path,
   and the planted stale node's erase writes the target.
6. If the read **is** granted — the turnstile is free at that instant and the kill is not yet
   pending — `exec_mmap` switches the mm, the exec proceeds, and the group `SIGKILL` later
   kills an already-exec'd process; the timer is cleaned on the success path and the store
   misses. That is the HIT-with-no-store.

The one hinge: a queued **writer** blocks the read's trylock; a free lock does not. The read
aborts only if it must **queue** until the signal check, with the kill pending by then. An
*early* kill is safe only in that case — a read that can still take or steal the lock wins
regardless of the pending signal.

## 3. What is wrong with the current schedule

The current shape has no hold of its own: it relies on the three lockers' 2,000-VMA `mprotect`
loop to have a writer holding or queued at the instant the exec thread attempts its read. The
exposure is the short interval between the leader's read release (`t_tid_gone`) and the exec's
read attempt (a few µs later, after `de_thread` returns), against two clocks:

- the lockers' turnaround — after an `mprotect` returns, the next request is a userspace
  loop-around; if all three slots are between holds when the exec's read arrives, no writer is
  queued and the read's `__down_read_trylock` succeeds;
- the slowpath's steal — even when a writer just released, the slowpath can take the read
  before queueing (the steal is refused only while a writer holds or the handoff flag is set);
- the killer's dispatch `kg` — the killer is gated on `t_tid_gone`, so it is always *behind*
  the exec's release; a late `kg` gives a briefly-contended read time to acquire before the
  signal check.

A writer only helps while it is **granted** at the read's trylock — a queued one can be
barged past by the reader's fast path. So the order that "goes wrong" is not a single bad step
but a lost race at one instant: **the exec's read must find a granted writer in front of it, so
it has to queue, with the kill pending by the check; on the device it often does not.**

What decides the plant is the read's own instant, not the kill: the `[holds]` line's
`held=`/`gap=` is measured at `t_kill` and is only a proxy. In the QEMU 2000-VMA arm one plant
with every slot `held=1` still acquired the read in 13 µs, and another with every slot
`held=1` aborted it after 133 µs — the difference was whether the read had to queue. At 256
VMAs every read acquired and none aborted. So a device `held=1` at the kill does not by itself
reject the ordering class; the read's queue/steal at its own instant does.

What amplifies it: the device runs at loadavg ~17–18 under Shizuku (the tool in the system
cgroup, uid 2000), the lockers can be preempted between holds (a gap), the vendor's
core_ctl/ppm are unreadable so a pause cannot be seen by the allocator, and the later stages
run after more helpers/zombies exist (fake-cred 0/2 vs SELinux 1/6). QEMU's TCG timing does
not reproduce the device's mprotect costs, so it cannot translate the rate — but it settles
the mechanism and exhibits both outcomes at the default setting.

Also: the abort ordering is necessary, not sufficient. Even a perfect `-EINTR` needs the
free-event/spray armed at the erase (the QEMU later stages missed their free event for 300 s).
The device's HITs say that gate usually passes; if the new line shows `held=1` and the store
still misses, the spray timing is the next gate, not the lock.

## 4. The fix to discuss

### 4.1 Primary candidate — the core_state ordered-release port

Give the killable trigger the same two-hold structure that the core_state trigger now uses,
with the roles mapped as follows:

| core_state | killable |
|---|---|
| gate's first hold | the same gate: a long first `mprotect` on an S0 CPU |
| parent sees the old main thread `D` | the same observation (the leader blocked on its read behind the gate) |
| second gate requests the second hold | the same (locker slot 0), queued while the first hold holds |
| crash's write queued behind the second hold | **the exec's read** queued behind the second hold (writer preference) |
| crash sent after the second hold is armed | the **group SIGKILL**, already gated on the old tid's vanish (`ESRCH`), additionally fail-closed on the second hold's arm stamp |

| stage | what happens | triggered by |
|---|---|---|
| P0 | the exec enters the handover without waiting | immediately |
| P1 | the gate takes the first long hold; wait until the leader is visibly **blocked** (`D`) | the process table |
| P2 | the second gate requests the second hold **while the first hold still owns the lock**, so it queues behind the first hold and the leader's read | the parent's `D` observation |
| P3 | the first hold returns; the leader's read is granted and the leader exits; the second hold (a writer) is next | the gate's `mprotect` |
| P4 | the exec's read (after `de_thread`) queues behind the second hold | the kernel |
| P5 | the killer's `ESRCH` fires (the old tid vanishes at the leader's exit), then the group `SIGKILL` | the killer's existing gate |
| P6 | the exec's read returns `-EINTR`; the existing spray and write | unchanged |

Why this order works, in plain words:

1. The second hold is requested while the first hold still owns the lock, so it is queued
   **before** the leader's exit and therefore before the exec's read exists.
2. At the first hold's release, the leader's read is granted first (it queued first); the
   second hold is woken next. **A merely *queued* writer does not block a new reader** — the
   read's fast path can join the current readers and barge past it (measured 2026-12-12: one
   plant's read acquired while the second hold was queued). The second hold must be
   **granted** before the exec's read.
3. The exec's read follows `de_thread`, i.e. the leader's exit. The leader releases its
   `exit_mm` read before the rest of its exit path; the **exit-work lever** widens that
   interval (the leader's unshared file table plus N opens, closed between `exit_mm` and
   `exit_notify`), giving the second hold's wake/grant time to complete before the read
   arrives. Once granted, the second hold holds (milliseconds against `kg` microseconds); the
   read's trylock fails, it queues, and the pending `SIGKILL` wakes the queued killable read,
   which returns `-EINTR`: `exec_mmap` aborts and the store path is taken. (Length matters
   only up to the kill's delivery: the queued read aborts on the signal, not on the hold's
   expiry.)
4. The lockers idle in this path, as in the core_state ordered release; the existing killer is
   reused (its `ESRCH` gate is already the right release event).

What this needs:

- A **gate role for the killable trigger** — implemented 2026-12-12: the `cpu_alloc`
  killable table gains the gate ahead of the lockers, class floor S1 (rigs with an active
  core_ctl on every CPU have no S0; `PIN_STABLE` still prefers S0 where it exists).
- The parent's **`D` observation** and the second-gate handshake — reused from core_state
  (the `/proc` poll, `h2_go`, the arm stamp); the crash release is skipped when there is no
  crasher.
- **The killer's fail-closed gate** — implemented: the group `SIGKILL` is sent only when the
  second hold's arm stamp exists (a bounded spin after `ESRCH`); a missed `D` retries the
  plant without the kill.
- **The exit-work lever on killable** — implemented: the leader's `unshare(CLONE_FILES)` +
  the N opens (killable default **13000**; core_state keeps 6000), the parent's `prep_done` wait; it closes the queued-vs-granted
  window (point 3 above). QEMU needed `/dev/null` recreated by hand (this kernel has no
  devtmpfs), otherwise every open fails and the lever is silently empty (`files=0`).
- **The existing hold stamps**: the second hold reports through the core_state fields
  (`t_h1_end`, `t_h2_arm`, `t_h2_end`, `h2_hold_us`); the per-locker `held`/`gap` stays the
  old shape's input and the control.
- **One-sided constants**: the first hold must outlast the `D` observation + the second
  request; the second hold must outlast `kg` plus the lever's exit delay. Both are measured.

Open questions:

- **The reader barge window** (answered by the measurement): a queued writer does not block
  the read; the exit lever closes it. What remains is the wake latency vs the lever's delay —
  if the slot-0 wake is delayed past the lever, the read can still barge. The device series'
  `[stage]` lines (`d`, `h2a`, `h1`, `run`, `gone`, `kill`) and the store rate measure the
  residual.
- **The exit lever's cost and bound on killable**: the core_state measurements (0.7–1.2
  µs/fd on a little) are the starting point; the killable leader may sit elsewhere, and the
  lever's delay adds to the run. `TIMER_EXIT_FILES` stays the bounded knob.
- **Does the exec's read ever arrive before the second hold is requested?** By construction
  no (the request is at `D`, the read after `de_thread`), but the `D` observation must happen
  inside the first hold — the core_state measurement says it does; the device series
  confirms.

### 4.2 Cheap alternatives, to compare in the discussion

- **(a) Tune the existing lockers.** More or longer holds (VMA count), more lockers, RT
  priority. Probabilistic: it only shifts the race; the 2026-11-29 VMA sweep and the
  core_state lever test both showed a longer/fatter locker range does not buy ordering. Worth
  one device A/B for the `held=0`/`gap` class, not as the fix.
- **(b) Killer-armed hold.** On `ESRCH`, the killer signals one locker to take a fresh hold,
  waits for its `in` stamp, then sends the `SIGKILL`. Simpler than 4.1 (reuses the stamps),
  but the exec's read may be attempted before the fresh hold is queued — the same race, just
  narrower. The `D`-armed second hold (4.1) is the stronger shape.
- **(c) Placement.** Keep the gate/exec/lockers on distinct, stable CPUs (already in the
  allocator spec) and add the mid-run CPU check (killable-timing plan's item 6). Necessary
  hygiene, not sufficient.

## 5. What the app records; the checker

In the **current shape** the `[holds]` line is the decision input; in the **ordered path**
(4.1) the input is the second hold's arm stamp and duration (`h2a`/`h2h`), the `D`/`gone`
observations, and **`ed`** — the takeover's first `D` after the pid exchange (a userspace-readable
signal for its `mmap_read_lock_killable`: `D` means the read queued on the old mm; absent within
the 200 ms window means it was granted and the exec passed). The same table applies:

| what the record shows | what it means | adjustment |
|---|---|---|
| `held=0` with `gap>0` at the kill | the exec's read had a free turnstile; the lockers missed the instant | the ordering class — the case 4.1 fixes |
| `held=1`, small `kg`, store still missed | a writer was held; either the read was granted through the handoff window or the free-event/spray missed | probe the rwsem handoff; then the spray gate |
| the target's exec succeeded (the plant retried) | the read was granted before the kill | the ordering failed; check `D`/arm |
| `ed >= 0` (the takeover seen `D`) | the read queued behind the second hold: the ordering did its job | if the store still misses, the spray/erase gate is the suspect, not the lock |
| `ed = -1` with the exec-succeeded/retry | the read was granted; the exec passed | the ordering lost: the first-hold/arm race or the second hold's grant |
| `held=1`, store landed | the schedule worked | keep the constants |
| page not captured / credentials | not a timing failure | leave the constants alone |

The checker's one-sided rules follow the core_state plan: the first attempt uses the shipped
constants; adjustments stay inside fixed bounds; a sweep that never lands reports
`model-failed` in the export rather than searching forever.

## 6. What stays the same

- The profile, the profile store and the wire format — no field changes; the offsets do not
  move.
- The core_state trigger and its ordered release — untouched; the killable trigger gets its
  own schedule.
- The no-extra-syscall rule: inside the window the helpers only spin and store atomics (the
  new hold stamps are vDSO reads + atomics); the parent's `/proc` reads are in another
  process.
- The existing spray and write machinery.

## 7. Safety rules

- **Fail closed.** No `D` → no second hold; the killer sends no `SIGKILL` without the second
  hold's arm stamp; a failed plant retries and parks as today.
- **Never kill blind.** The kill is gated on the arm stamp, not on a timer.
- **Bounded constants.** The holds and `kg` are fixed, one-sided values verified by the
  checker.
- **Parked attempts.** The search stops before the parked budget forces a reboot mid-run;
  page/credential failures do not consume search steps.

## 8. How we will know

| gate | what it shows |
|---|---|
| host unit tests | the checker's decision table on made-up timelines |
| the 15T Pro (`#11`, HEAD) | the `[holds]` picture and whether the store rate rises; the reporter's export is the evidence |
| the OnePlus 13T 6.6.66 (killable, working) | the schedule does not regress the rig that already lands 3/3 |
| QEMU (`timer.rwsem=1`) | the read's own outcome: `down_read_killable` and `rwsem_down_read_slowpath` show granted vs `-EINTR`, and with the VMA count varied it separates the steal/queue classes (already used 2026-12-12, §1) |
| the diting 5.10 (core_state) | the two triggers' schedules do not interfere |

## 9. Risks and open questions

- The exec's read instant is inside `execve`; on the device only the pre-root kprobe can see
  it (the killable rigs have no boot-root), so the device's evidence is the `[holds]` proxy
  plus the store rate. The QEMU probe is the model's direct measurement.
- The rwsem steal/handoff: the slowpath can steal a just-freed reader slot, and the Android
  vendor hook `rwsem_direct_rsteal` can gate that steal on this kernel. The second hold relies
  on the queued writer (and the handoff flag) refusing the steal; the device series must show
  the read actually queues.
- Boot-to-boot variation and the device's load: the constants are generous rather than exact.
- The gate role's placement/rank on the killable roster; the rank-relief work on core_state
  must not leak into the killable table accidentally.
- The second hold's length vs the device's mprotect cost is device-specific; the first
  device series measures it.

## 10. Work order

1. **Instrumentation** — done 2026-12-11 (`t_tid_gone`, the per-locker holds, the `[holds]`
   line); host build clean.
2. **The measurement** — QEMU rwsem probe done 2026-12-12 (§1: both outcomes at 2,000 VMAs,
   none aborted at 256); the working killable rig's HEAD-stamp series (13T, 2026-12-12).
3. **The schedule** — implemented 2026-12-12: the killable gate role (S1 floor), the exec's
   first-hold arm, the parent's `D`-armed second hold, the fail-closed kill, and the exit-work
   lever on killable. QEMU acceptance passed: ordered on, all plant reads `-EINTR` (3/3);
   `TIMER_ORDER=0`, a mix. The 13T device series (`head-ordered`) is the remaining gate; the
   15T Pro's HEAD run is the failing-device data.
4. **The checker and export** — the decision table of §5, the bounds, `model-failed`. The
   ordered path's inputs are `d`/`h2a`/`h1`/`h2e`/`run`/`gone`/`ed`/`kill` plus `files`/`un`.

## Glossary (for the technical pass; not needed to review the plan)

| plain word | usual name |
|---|---|
| turnstile / door | the lock that guards the address space (`mmap_lock`) |
| leader | the target's original thread-group leader (the main thread) |
| takeover | the thread that execs, and its identity handover (`de_thread()`/pid exchange) |
| gate / holds | helpers that hold the lock with `mprotect()` over a large range |
| blocked / gone | process-table states `D` / the pid exchange seen |
| tg | the old exec tid's vanish (`tgkill(tgid, old_tid, 0)` returns `ESRCH`) |
| kg | the killer's dispatch delay, `t_kill − t_tid_gone` |
| held / gap | whether a locker's write held the lock at `t_kill`, and the distance from the last hold's end |
