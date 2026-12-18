# AArch32 compat carrier — runtime capability gate (plan)

Level: **L** — the compat carrier is on the attack-critical path, the helper protocol and
the native↔app verdict contract change, and the route picker's default is in scope. Plan
first, then code (`AGENTS.md`); this document is the operator-approval artifact.

Status: **proposed, nothing implemented.** Motivated by issue #43 (SM-F956B, build `F956BXXS4DZF1`, kernel
`6.1.145-android14-11-33418572-abF956BXXS4DZF1`), where the app derived a valid Image profile
and then died at W1 because the chosen `multicast_waiter` route is **compat-only** and the
phone cannot execute an AArch32 ELF at all.

## 1. The issue #43 failure in one paragraph

The Fold6 report (filed in `external/github_error_reports/6.1.145-android14-11-33418572-abF956BXXS4DZF1/`)
derives all four routes feasible from the exact Image, but `multicast_waiter` only through the
AArch32 compat carrier (the 64-bit copy misses the waiter strip by 0x48). The app's route
picker sorts viable routes alphabetically and defaults to the first (`multicast_waiter`), so
the compat-only route is what runs by default. At W1 the native fork/execs
`libghostlock32.so` (a static ELF32 ARM binary); the child exits 127 after `execl()` returns,
because the SM8650's Cortex-X4 / A720 / A520 are Armv9.2 64-bit-only cores with no AArch32
EL0: `compat_elf_check_arch()` (`arch/arm64/kernel/process.c`) returns false when
`!system_supports_32bit_el0()`, and `execve` fails with `ENOEXEC` even though the Image was
built with `CONFIG_COMPAT=y` and `CONFIG_COMPAT_BINFMT_ELF=y`. The native's
`run_helper()` then reports the dead child as `compat helper: no result within 30000 ms`
(`errno=110`), because `read_all()` returns false on immediate EOF and the caller sets
`ETIMEDOUT` unconditionally — no crash, nothing planted.

The facts are runtime facts: the Image-level compat verdict is correct as far as the Image
goes (the compat branch is compiled in); whether any CPU can execute it, whether the app's
seccomp/SELinux domain admits the exec, and whether a translator would interpose are all
properties of the running device. The extractor cannot decide them.

## 2. Scope

**In scope**

- A native runtime probe for "can this device run the genuine AArch32 compat carrier",
  run once per run before any W1/heap/page/route work.
- Correct failure reporting: the helper's `execve` errno, waitpid status, and a specific
  reason line; no synthetic 30 s timeout on EOF.
- A helper-side genuine-compat check so a userspace ARM32→AArch64 translator is refused
  (the route needs the kernel's compat syscall path and AArch32 waiter stack, not merely an
  ELF32 that runs).
- An app-visible precondition: run verdict classification, a picker hint, and a decision on
  the default route choice.
- Helper protocol bump for the new smoke slot (`CarrierResult`), if the genuine-compat check
  travels in the result.

**Out of scope / explicitly unchanged**

- **The extractor's verdicts and the option superset stay as they are.** Image-derived
  compat feasibility remains a pure Image question; the runtime gate is authoritative at
  run time. No new profile key, no superset schema change, no golden/digest churn.
- **Viability stays a pure function of the profile** (`route-superset-plan.md` §2/§3): the
  compat carrier is not removed from the route list. Like the timer's Shizuku precondition,
  it is a runtime precondition, shown and gated, not a viability removal.
- No automatic route fall-through after a failed run (still the route-superset decision),
  no translator support, no new route or carrier, no change to compat geometry or the race.
- No syscall probe inside the exploit's critical window (CLAUDE.md hard rule): the probe runs
  once at setup, before the waiter is ever stamped; `run_helper()`'s existing per-attempt exec
  path gains only diagnostic plumbing after `waitpid`.

## 3. Design

### 3.1 Probe module and stages

New unit `src/core/support/aarch32_probe.{h,cpp}` (pure classification, host-testable) with
one result struct:

```c
enum aarch32_probe_reason {
    AARCH32_OK = 0,              /* genuine compat task ran the smoke */
    AARCH32_NO_EL0,              /* personality(PER_LINUX32) EINVAL, or execve ENOEXEC */
    AARCH32_EXEC_DENIED,         /* execve EACCES/EPERM (LSM/seccomp) */
    AARCH32_HELPER_MISSING,      /* execve ENOENT (not extracted / wrong path) */
    AARCH32_SEccomp_REFUSED,     /* helper died SIGSYS or smoke slot refused */
    AARCH32_TRANSLATED,          /* ELF32 ran but not as a genuine kernel compat task */
    AARCH32_OTHER                /* spawn/pipe/wait failure; errno carried */
};
struct aarch32_probe_result {
    enum aarch32_probe_reason reason;
    int32_t errno;               /* execve / spawn errno when applicable */
    int32_t helper_exit;         /* WIFEXITED(status) */
    int32_t helper_signal;       /* WTERMSIG(status) */
    int32_t smoke[12];           /* the helper smoke slots incl. compat identity */
};
```

**Stage A — cheap kernel/CPU capability (no exec).** In a forked child (so the caller's
personality is untouched), call `personality(PER_LINUX32)` (value `0x0008`). Arm64's
`arm64_personality` returns `-EINVAL` when `system_supports_32bit_el0()` is false
(`arch/arm64/kernel/sys.c` in 6.1: `if (personality(arg) == PER_LINUX32 &&
!system_supports_32bit_el0()) return -EINVAL;`). Map:

- `EINVAL` → `AARCH32_NO_EL0` — definitive, no exec needed, and the message can say
  "kernel/CPU has no AArch32 EL0 (64-bit-only SoC)".
- `0` or another success → EL0 may be present; proceed to Stage B.
- `EPERM`/`ENOSYS` (seccomp blocks `personality`) → **inconclusive**, proceed to Stage B.
  Never treat an inconclusive Stage A as "supported".

This stage is a shortcut and a clearer message, not the gate: `CONFIG_COMPAT=n` kernels
also refuse the ELF but may not hit the `personality` path the same way, and a translator
is invisible to it.

**Stage B — exec + smoke in the real domain.** Fork+exec the actual
`dirname(/proc/self/exe)/libghostlock32.so` in `CarrierMode::Smoke`, **from the same process
and context that will spawn the real helper** (inherited seccomp filter, SELinux domain,
cpuset). Add a close-on-exec **exec-error pipe**:

```c
int exec_err[2]; pipe2(exec_err, O_CLOEXEC);
child: close(exec_err[0]);
       execl(path, path, cmd_arg, res_arg, NULL);
       int e = errno; write(exec_err[1], &e, sizeof e); _exit(127);
parent: close(exec_err[1]);
       /* read: 4 bytes => execve returned that errno; EOF => exec succeeded
          (the CLOEXEC fd closed at exec). */
```

Classify the outcome from the exec-error pipe and `waitpid` together:

| observation | reason |
|---|---|
| exec-error pipe returns `ENOEXEC` | `AARCH32_NO_EL0` (kernel refused the ELF32: no 32-bit EL0 or no COMPAT loader) |
| exec-error pipe returns `EACCES` / `EPERM` | `AARCH32_EXEC_DENIED` (LSM — SELinux/DEFEX — or seccomp on exec) |
| exec-error pipe returns `ENOENT` | `AARCH32_HELPER_MISSING` |
| any other errno | `AARCH32_OTHER` with the errno |
| pipe EOF (exec succeeded), child `WIFSIGNALED` SIGSYS | `seccomp_refused` (the inherited filter killed a compat syscall) |
| pipe EOF, smoke result received, `magic/version` ok, `status == 0` and all slots zero | `AARCH32_OK` |
| pipe EOF, smoke result received, a slot nonzero | `seccomp_refused` (or slot-specific refusal); log slots |
| pipe EOF, no result, child exit/signal | helper died before reporting; carry status |
| read timeout **after** the child is confirmed alive | real timeout; still bounded and logged as such |

`run_helper()` is split so the timeout only applies after the exec-error pipe reports
success: an immediate EOF from a dead child is never labelled "no result within N ms", and
`errno=ETIMEDOUT` is not fabricated. The per-attempt route path keeps the same exec+result
protocol; only the failure reporting changes.

**Stage C — genuine compat task, not a translator.** The compat route requires the kernel
to see a genuine 32-bit task: `TIF_32BIT` / `in_compat_syscall()` selects the compat
`group_source_req` copy in `do_ip_setsockopt` and the 32-bit `futex_time64` waiter stack
geometry. A userspace translator that runs ARM code in a 64-bit task and forwards syscalls
as arm64 syscalls would never take that branch (its strip lands with the 64-bit geometry,
which is infeasible on these images) and must be rejected rather than "succeed".

In the helper's `run_smoke()`, add one identity slot: `getauxval(AT_PLATFORM)` must equal
`"v8l"` (the kernel compat ELF loader's `ELF_PLATFORM`; a 64-bit task sees `"aarch64"`).
Record it in the result (`compat_identity = 0` when it matches, a negative errno/code
otherwise). The native maps a mismatch to `AARCH32_TRANSLATED`. Also report the slot
contents for diagnosis. This is a practical discriminator, not a security boundary: a
translator that fabricates its auxv is out of scope (no Android arm64 translator is known
to interpose on a raw app `execve`; the check exists so a device vendor solution cannot
silently enter the 64-bit geometry path).

Make the helper check a bootstrap requirement before the syscall smoke; both run in the
same helper invocation (Smoke mode), so Stage B is still one fork+exec.

### 3.2 Native preflight, log line, and exit contract

Call the probe **once** in `Cve2026_43499Policy::run_setup()` (`cve_2026_43499_backend.cpp`)
immediately after `attack::install_profile(decoded)` and **before** `page_free` logging,
`cpu_facts_gather` / the main pin, `log_environment("start")`, `timer_mark("exploit start")`,
and any heap/page/route setup. The precondition is selected by the same
`compat::carrier_requested()` predicate the middleware uses (either the `select_stack` or
`multicast_waiter` layout carries `compat_carrier != 0`). Non-compat profiles pay nothing.

- **Success** (only for compat profiles): one info line
  `aarch32 probe: ok platform=v8l smoke=0x00000000` and continue. Cache the result in the
  process; the later `smoke_once()` in `run_compat_carrier()` becomes a no-op guard that
  reuses the preflight verdict (a mismatch between the cached result and a fresh failure is
  impossible in one process; if probe did not run, run it then as a fallback, still fail
  closed).
- **Failure**: print one stable, ANSI-prefixed error line before returning
  `StageResult::Failed`:

  ```
  [!] aarch32 probe: reason=no-el0 (compat carrier unavailable: this device cannot run AArch32)
  [!] aarch32 probe: reason=exec-enoexec errno=8 ...
  [!] aarch32 probe: reason=exec-denied errno=13 ...
  [!] aarch32 probe: reason=helper-missing errno=2 ...
  [!] aarch32 probe: reason=translated platform=aarch64 ...
  [!] aarch32 probe: reason=smoke-refused slot=...
  ```

  The reason tokens are fixed strings (`ok`, `no-el0`, `exec-enoexec`, `exec-denied`,
  `helper-missing`, `translated`, `smoke-refused`, `other`) and are the app's contract.
- **Exit code**: add `RunCode::CarrierUnavailable` → native exit **6**, distinct from
  `LayoutLost` (5, "retry same boot") and generic failure (1/255). Nothing has been planted;
  the app must not offer the layout-lost retry. `main.cpp` prints the reason line (or the
  policy already did) and maps the code. The legacy/root-child mapping (which can collapse
  to 255) still records the line; the app's `RunVerdict` matches the line as it already does
  for `[!] carrier layout:`.

### 3.3 Helper protocol (v4)

`src/core/compat/carrier_protocol.h`: bump `kProtocolVersion` 3 → 4; rename/use the
currently reserved trailing word in `CarrierResult` as `compat_identity` (struct size and
offsets unchanged; the `static_assert`s hold), and keep the 11 smoke slots. The helper fills
`compat_identity` in Smoke mode from the `AT_PLATFORM` check. A stale v3 helper refuses on
version as today. No carrier geometry, command layout, or command field changes.

### 3.4 App surface

1. **Run verdict** (`app/src/main/kotlin/.../shizuku/RunVerdict.kt`): add
   `CarrierUnavailable = 6`, the `Aarch32ProbeError = "[!] aarch32 probe:"` line classifier,
   and an `effective()` path so a probe line with a generic exit still maps to 6 (mirroring
   the layout-loss handling). On 6 the home/log shows: "this route needs the 32-bit compat
   carrier, which this device cannot run — pick a native route" (no retry notice, no
   reboot). The log line's fixed tokens supply the detail.
2. **Picker precondition** (same policy as the timer/Shizuku precondition in
   `route-superset-plan.md` §6 — shown, not removed):
   - Add a native one-shot CLI mode `--probe-aarch32` to `libghostlock.so`: runs only the
     probe (no profile, no wire, no exploit setup), prints the same `aarch32 probe:` line
     and exits 0/6. This is the one probe implementation, shared with the preflight.
   - On route-matrix open (or when the resolved carrier is `compat`, the existing
     `RouteMatrixDialog` call path), the app runs it asynchronously and caches the result
     for the boot (`boot_id`) in preferences; the compat carrier row shows the hint
     ("not supported on this device: no AArch32") and the run is refused at the picker
     with the same message rather than burning a run. Viability is unchanged.
3. **Default route choice — operator decision (§5).** Today `viableRoutes()` sorts
   alphabetically and `resolveRouteChoice()` defaults to the first name, so on this device
   `multicast_waiter` (compat-only) is selected without the user ever opening the picker.
   Recommended: keep the candidate list and the alphabetical display, but when the default
   is resolved, skip a route whose **only** carrier is a compat carrier when the runtime
   probe says compat is unavailable (and another viable route exists); a remembered
   explicit choice is kept and fails at the picker with the hint. This is a precondition
   default, not route fall-through after a run.

### 3.5 Extractor

Unchanged. Its compat verdicts answer "does the Image carry the compat path and does the
geometry fit"; they cannot answer "can this CPU execute AArch32". The plan adds a sentence
to the compat plan/docs saying compat feasibility is runtime-gated by the probe, and
`PROFILE_SCHEMA.md`/user docs note that a compat carrier on a 64-bit-only SoC refuses at
preflight with `aarch32 probe: reason=no-el0` (choose a native route if one is offered).

## 4. Failure taxonomy and messages

| reason token | trigger | diagnostic | user action |
|---|---|---|---|
| `no-el0` | `personality(PER_LINUX32)` → EINVAL | no AArch32 EL0 on this kernel/CPU | choose a native route |
| `exec-enoexec` | execve → ENOEXEC | kernel refused the ELF32 (no compat loader / no EL0) | same; the errno is the confirmation |
| `exec-denied` | execve → EACCES/EPERM | SELinux/DEFEX or seccomp refused exec from the app domain | report; not fixable in userspace |
| `helper-missing` | execve → ENOENT | `libghostlock32.so` absent beside the native | packaging defect |
| `translated` | `AT_PLATFORM != "v8l"` | ELF32 ran but not as a kernel compat task | compat route unsupported on this device |
| `smoke-refused` | helper SIGSYS or a smoke slot nonzero | inherited seccomp policy blocks the compat ABI | report; route unsupported here |
| `other` | pipe/fork/wait errno | carry the errno | report |

## 5. Operator decisions wanted

1. **Default route when the alphabetical first has only a runtime-unavailable carrier.**
   Recommend skipping it in the default (still listed, with the picker hint); alternative is
   to leave the default untouched and fail only at the picker/run. `multicast_waiter` sorts
   first among the four routes, so this affects every 64-bit-only image whose multicast is
   compat-only.
2. **App-side `--probe-aarch32` before a run** (picker hint + cache) — worth one extra
   process launch per boot when a compat route is selected? Recommend yes (a few ms once per
   boot, avoids a wasted run and the boot's `exploit start` path entirely); the preflight in
   the native remains the fail-closed authority even if the UI cache is stale.
3. **New native exit code 6 (`CarrierUnavailable`)** and the `[!] aarch32 probe:` line as
   the app contract — recommend yes; keeps it separate from `LayoutLost` (5), whose UI
   action is "retry same boot".
4. **Keep the extractor/protocol-compatible scope** (no superset field, no profile key) —
   recommend yes; the runtime gate is per-device, not per-Image.

## 6. Work items (slices)

1. **Probe unit + tests** (`src/core/support/aarch32_probe.{h,cpp}`): Stage A/B/C
   classification with injectable fork/exec outcomes for host tests; errno-pipe helper;
   waitpid mapping; no `ETIMEDOUT` on EOF.
2. **Helper**: `compat_identity` (AT_PLATFORM) in Smoke mode, protocol v4, helper build;
   `run_smoke` slot reported through the existing result.
3. **Native preflight**: call in `run_setup` after `install_profile`, before CPU census and
   `exploit start`; log contract; cache; `run_compat_carrier`/`smoke_once` reuse; new
   `RunCode::CarrierUnavailable` → exit 6; `run_helper` diagnostic split.
4. **App**: `RunVerdict.CarrierUnavailable` + line classifier + the "pick a native route"
   presentation; `--probe-aarch32` launch + per-boot cache + picker hint; default-route
   precondition (§5.1); the existing run-store line records the reason.
5. **Docs**: this plan's status; one note in `compat-select-carrier-plan.md`,
   `compat-multicast-carrier-plan.md` and `PROFILE_SCHEMA.md` (runtime-gated compat verdict).

## 7. Tests and gates

- **Host tests**: probe classification for each table row from synthetic outcomes; errno
  pipe semantics (CLOEXEC EOF on success vs 4-byte errno on failure); protocol v4
  round-trip and stale-v3 rejection; `RunVerdict` mapping both with a probe line and with
  exit 6; picker default skip logic (native route exists vs compat-only profile).
- **qemu / diting regression (compat still works)**: the diting 5.10.236 and POCO
  6.1.138 compat select/multicast smoke must still print `AARCH32_OK` / existing smoke slot
  lines and run the compat route unchanged; the probe adds one line at setup only.
- **64-bit-only device gate (issue #43's Fold6, or any SM8650/8 Gen 3):** selecting the
  compat route fails at preflight with `[!] aarch32 probe: reason=no-el0` (or `exec-enoexec`)
  **before W1**, exit 6, no `exploit start`, no crash; selecting a native route bypasses
  the probe and proceeds to W1. The reporter's profile is not changed by this slice; a
  native route (`sigreturn`, `select_stack`) still needs its own device gate.
- **Translator check gate**: a helper run under a non-compat environment (host test stub
  with `AT_PLATFORM=aarch64` or a 64-bit fake) reports `translated`, not OK.

## 8. Risks and limits

- **Translator detection is a heuristic**, not a proof: `AT_PLATFORM` and the smoke slots
  catch a translator that does not fabricate its auxv; a fully faking translator could
  still pass, but the kernel compat copy/waiter geometry would then fail in the route and
  report the ordinary route failure rather than a false success. No new false-positive:
  genuine compat tasks always see `"v8l"` from the arm64 compat loader.
- **`personality` can be seccomp-blocked** in the app domain; that is why Stage A is only a
  shortcut and Stage B is the gate. A probe failure from `EPERM` must fall through, not
  refuse.
- **Probe side effects**: Stage A runs in a forked child; Stage B is a short-lived helper
  smoke and exits before the exploit starts. No fd is opened in the route range, nothing is
  pinned or stamped, and no syscall is added inside the critical window.
- **Per-boot caching** is a UI convenience only; the in-run preflight always re-evaluates
  the current profile in the current domain.
- **No automatic route fall-through**: a failed compat run is a preflight refusal, not a
  run; picking a native route is the user's step (matching the route-superset policy).
