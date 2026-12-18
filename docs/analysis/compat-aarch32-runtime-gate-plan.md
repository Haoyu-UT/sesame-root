# AArch32 compat carrier — generation and preflight capability gate (plan)

Level: **L** — the compat carrier is on the attack-critical path; the extractor gains a
device-capability input and a separate runtime-probe phase, the helper protocol and the
native↔app verdict contract change, and the route picker's default is in scope. Plan first,
then code (`AGENTS.md`); this document is the operator-approval artifact.

Status: **proposed, nothing implemented.** Motivated by issue #43 (SM-F956B, build
`F956BXXS4DZF1`, kernel `6.1.145-android14-11-33418572-abF956BXXS4DZF1`), where the app
derived a valid Image profile and then died at W1 because the chosen `multicast_waiter` route
is **compat-only** and the phone cannot execute an AArch32 ELF at all.

Operator direction (2026-12-18): **both the extractor and the preflight are fixed; static
image-based truths and runtime probes are cleanly separated, so a host run skips the runtime
probes.**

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
built with `CONFIG_COMPAT=y` and `CONFIG_COMPAT_BINFMT_ELF=y`. The native's `run_helper()`
then reports the dead child as `compat helper: no result within 30000 ms` (`errno=110`),
because `read_all()` returns false on immediate EOF and the caller sets `ETIMEDOUT`
unconditionally — no crash, nothing planted.

The **Image** carries the compat code (the compat branch is compiled in), so the static
derivation is right as far as the Image goes. Whether any CPU can execute AArch32, whether
the app's seccomp/SELinux domain admits the exec, and whether a translator interposes are
**device** facts. The two kinds of truth must not be mixed: a host image run cannot know the
target CPU, and the host itself (x86_64, or an arm64 host whose CPU differs from the phone)
would give a wrong answer if it probed.

## 2. Fact layers and the host/device boundary

Three layers, with a one-way data flow:

| layer | owner | source | host behaviour |
|---|---|---|---|
| **Image facts** | extractor (Rust static analysis) | the Image and its sidecars only | always runs; deterministic; byte-identical output to today when no device facts are supplied |
| **Device facts** | runtime probe (Android only) | the running phone: kernel/CPU capability, helper exec/smoke, compat identity | **skipped** on host; never compiled into the host path; the extractor never calls it implicitly |
| **Capability policy** | extractor pure function (Rust) | `Image facts + optional Device facts JSON` | runs on host with test fixtures; the only consumer of device facts on the extractor side |

- **Device facts are versioned data, not code paths inside derivation.** The probe writes a
  small `device_caps` JSON (`schema`, per-probe `state`, `reason`, diagnostic fields, probe
  context). The static derivation does not read it; a separate combine step applies it.
- **No device facts ⇒ no change.** When no capabilities file is supplied (host extraction,
  golden/store generation, QEMU image work), the extractor's document, `feasible-out` and
  `options-out` are exactly today's output. This keeps `cmp_disasm`-style golden comparisons,
  the store corpus and the QEMU witnesses valid.
- **Device facts never come from the host.** On non-Android targets the runtime probe phase
  is a stub: a `probe-device` invocation prints/writes `skipped: host` and exits without
  probing; static extraction never invokes it unless a caps file is given explicitly.
- **Device-level facts vs domain-level facts.** Only device-level facts enter the generated
  profile: `aarch32 = ok | no_el0 | exec_enoexec | translated | unknown | skipped`. Reasons
  that depend on the entry domain or packaging (`exec_denied` LSM/seccomp, `seccomp_refused`,
  `helper_missing`) are recorded in the probe output but map to `unknown` for generation:
  a profile generated in the app domain must not be marked unrunnable for a Shizuku-entry
  run (and vice versa). Those stay preflight-only, fail-closed at run time.

## 3. Design

### 3.1 Probe implementation and stages (native C++)

One canonical probe implementation, `src/core/support/aarch32_probe.{h,cpp}` (pure
classification, host-testable), used by:

- the native preflight (`run_setup`),
- the native one-shot CLI `libghostlock.so --probe-aarch32` (prints the structured
  `aarch32 probe:` line; exits 0/6), which the extractor's Android runtime-probe phase and
  the app's picker call. The helper protocol (`CarrierCommand`/`CarrierResult`) is defined
  once in C++ — Rust does not re-implement it.

Result struct:

```c
enum aarch32_probe_reason {
    AARCH32_OK = 0,              /* genuine compat task ran the smoke */
    AARCH32_NO_EL0,              /* personality(PER_LINUX32) EINVAL, or execve ENOEXEC */
    AARCH32_EXEC_DENIED,         /* execve EACCES/EPERM (LSM/seccomp) */
    AARCH32_HELPER_MISSING,      /* execve ENOENT (not extracted / wrong path) */
    AARCH32_SECCOMP_REFUSED,     /* helper died SIGSYS or smoke slot refused */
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

### 3.2 Extractor: static derivation + separate runtime-probe phase + pure caps application

The Rust crate keeps its static derivation untouched and adds two clean pieces:

**(a) Runtime-probe phase — Android only.** A separate module (`src/device_probe.rs`, compiled
for `cfg(target_os = "android")` only; the non-Android target provides stubs) driven by an
explicit subcommand:

```
ghostlock-extract probe-device --out device_caps.json
```

On Android it resolves the sibling `libghostlock.so` (`dirname(/proc/self/exe)/libghostlock.so`)
and invokes `--probe-aarch32`, capturing its structured result into the versioned JSON:

```json
{
  "schema": 1,
  "source": "probe",
  "probed_release": "6.1.145-android14-11-33418572-abF956BXXS4DZF1",
  "boot_id": "...",
  "aarch32": {
    "state": "unavailable",          /* ok | unavailable | unknown | skipped */
    "reason": "no-el0",             /* fixed token from the native probe line */
    "errno": 0,
    "platform": ""
  }
}
```

States: `ok`, `unavailable` (`no-el0` / `exec-enoexec` / `translated`), `unknown`
(domain/packaging reasons or probe error), `skipped` (host build — the only value a host can
produce). **On a host target the subcommand performs no syscalls and no exec:** it writes
`{"schema":1,"source":"host","aarch32":{"state":"skipped","reason":"host"}}` and exits 0.
The extractor's ordinary image extraction never runs this phase implicitly and never reads
the device.

**(b) Pure capability application — host-testable.** A module (`src/device_caps.rs`) that
parses the JSON and applies it to the static results, invoked only when the caller passes
`--device-caps <file>`:

```
ghostlock-extract <image> ... --device-caps device_caps.json
```

No syscalls, no platform conditionals; deterministic and unit-tested on host with fixtures.
Policy for `aarch32.state == "unavailable"`:

- Remove the `compat` carrier from every route branch that offers one (`select_stack`,
  `multicast_waiter`): in the conf document's `ghostlock.syscalls.*` blocks, in the
  `feasible-out` report, and in the `options-out` superset (`carrier`, `alternatives`,
  `geometry`, carrying reason `runtime:no-el0` etc.).
- Drop a route whose **only** carrier was compat (on the Fold6: `multicast_waiter` native is
  null, so the whole route disappears; `select_stack` keeps native; `sigreturn` and
  `tcp_zerocopy` are native-only and untouched).
- If no GhostLock route remains after masking, the generated profile carries no GhostLock
  engine (the image-derived `ghostlock` block is omitted, as for an image with no feasible
  route) and the generation report says `no route runnable on this device` (a device-level
  result, distinct from "no feasible pipeline").
- Record provenance in the options/generation metadata:
  `runtime_caps: { aarch32: { state, reason } }`, plus per-route `removed_by_runtime` notes
  for anything dropped. `state` `ok`/`unknown`/`skipped` changes nothing (image-derived
  routes stay; `unknown` is the preflight's job).
- On the `state == "ok"` path, do **not** re-add routes the image derivation refused.

**(c) Host guarantee.** With no `--device-caps` (all host runs, the store/golden pipeline,
QEMU image work), the extractor's outputs are byte-identical to today: no probe code runs,
no branches change, no superset/schema/digest churn. On-device generation runs the probe
phase first (or reuses the cached probe result), then passes the caps file into the same
static extraction. QEMU compat gates pass no caps file (the guest CPU is not the target
device; the static derivation stays authoritative for geometry).

### 3.3 Native preflight, log line, and exit contract

Call the probe **once** in `Cve2026_43499Policy::run_setup()` (`cve_2026_43499_backend.cpp`)
immediately after `attack::install_profile(decoded)` and **before** `page_free` logging,
`cpu_facts_gather` / the main pin, `log_environment("start")`, `timer_mark("exploit start")`,
and any heap/page/route setup. The precondition is selected by the same
`compat::carrier_requested()` predicate the middleware uses (either the `select_stack` or
`multicast_waiter` layout carries `compat_carrier != 0`). Non-compat profiles pay nothing.

- **Success** (only for compat profiles): one info line
  `aarch32 probe: ok platform=v8l smoke=0x00000000` and continue. Cache the result in the
  process; the later `smoke_once()` in `run_compat_carrier()` becomes a no-op guard that
  reuses the preflight verdict (if probe did not run, run it then as a fallback, still fail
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
  `helper-missing`, `translated`, `smoke-refused`, `other`) and are the app's and the
  extractor's schema contract.
- **Exit code**: add `RunCode::CarrierUnavailable` → native exit **6**, distinct from
  `LayoutLost` (5, "retry same boot") and generic failure (1/255). Nothing has been planted;
  the app must not offer the layout-lost retry. `main.cpp` prints the reason line (or the
  policy already did) and maps the code. The legacy/root-child mapping (which can collapse
  to 255) still records the line; the app's `RunVerdict` matches the line as it already does
  for `[!] carrier layout:`.

### 3.4 Helper protocol (v4)

`src/core/compat/carrier_protocol.h`: bump `kProtocolVersion` 3 → 4; rename/use the
currently reserved trailing word in `CarrierResult` as `compat_identity` (struct size and
offsets unchanged; the `static_assert`s hold), and keep the 11 smoke slots. The helper fills
`compat_identity` in Smoke mode from the `AT_PLATFORM` check. A stale v3 helper refuses on
version as today. No carrier geometry, command layout, or command field changes.

### 3.5 App surface

1. **Generation flow (device-side catch).** When the app runs profile generation, it first
   obtains device capabilities (the cached probe result if fresh for this boot, else
   `--probe-aarch32` / the extractor's `probe-device` phase) and passes them to the static
   extractor with `--device-caps`. On the Fold6 the generated document/options then contain
   only native routes (`select_stack`, `sigreturn`, `tcp_zerocopy`); `multicast_waiter` is
   gone, the route picker's default is a native route, and the generation log shows
   `device caps: aarch32=unavailable reason=no-el0`. If no route remains, generation reports
   the device-level "no runnable route on this device" instead of showing the device as
   supported. The generated conf stays the device-tailored profile the app stores/exports.
2. **Shipped/imported profiles.** Bundled golden profiles are host-derived and cannot be
   pruned per device; imported profiles may come from another device. For these the app
   uses the cached device caps in the route matrix: the compat carrier row shows the hint
   ("not supported on this device: no AArch32") and the run is refused at the picker with
   the same reason. Viability stays a pure function of the profile
   (`route-superset-plan.md` §2/§6) — the precondition is shown and gates the run, it does
   not delete a route from the purity-checked candidate list.
3. **Default route choice — operator decision (§5).** Today `viableRoutes()` sorts
   alphabetically and `resolveRouteChoice()` defaults to the first name, so on a host-derived
   profile `multicast_waiter` (compat-only) is selected without the user opening the picker.
   Recommended: keep the candidate list and alphabetical display, but when the default is
   resolved, skip a route whose **only** carrier is a compat carrier when the device caps say
   compat is unavailable (and another viable route exists); a remembered explicit choice is
   kept and fails at the picker with the hint. This is a precondition default, not
   route fall-through after a run.
4. **Run verdict** (`app/src/main/kotlin/.../shizuku/RunVerdict.kt`): add
   `CarrierUnavailable = 6`, the `Aarch32ProbeError = "[!] aarch32 probe:"` line classifier,
   and an `effective()` path so a probe line with a generic exit still maps to 6 (mirroring
   the layout-loss handling). On 6 the home/log shows: "this route needs the 32-bit compat
   carrier, which this device cannot run — pick a native route" (no retry notice, no
   reboot). The log line's fixed tokens supply the detail.
5. **Probe result cache**: keyed by boot id (capability is boot-stable for the boot; the
   app re-probes after a reboot), in preferences, shared by generation, picker and run
   verdict. The native preflight never trusts the cache: it re-probes in the run's own
   domain (Shizuku vs direct).

## 4. Failure taxonomy and messages

| reason token | trigger | diagnostic | device-level? | generation policy | run action |
|---|---|---|---|---|---|
| `no-el0` | `personality(PER_LINUX32)` → EINVAL | no AArch32 EL0 on this kernel/CPU | yes | mask compat | refuse (exit 6) |
| `exec-enoexec` | execve → ENOEXEC | kernel refused the ELF32 (no compat loader / no EL0) | yes | mask compat | refuse (exit 6) |
| `translated` | `AT_PLATFORM != "v8l"` | ELF32 ran but not as a kernel compat task | yes | mask compat | refuse (exit 6) |
| `exec-denied` | execve → EACCES/EPERM | SELinux/DEFEX or seccomp refused exec from the domain | no | `unknown` (no mask) | refuse (exit 6) |
| `helper-missing` | execve → ENOENT | `libghostlock32.so` absent beside the native | no (packaging) | `unknown` | refuse (exit 6) |
| `smoke-refused` | helper SIGSYS or a smoke slot nonzero | inherited seccomp policy blocks the compat ABI | no | `unknown` | refuse (exit 6) |
| `other` | pipe/fork/wait errno | carry the errno | no | `unknown` | refuse (exit 6) |

## 5. Operator decisions wanted

1. **Masking result shape for on-device generation.** Recommend removing the compat carrier
   (and any compat-only route) from the generated document, `feasible-out` and
   `options-out`, with the runtime reason recorded in metadata; alternative: keep the
   image-derived document intact and only annotate it (the app masks choices). Recommend
   removal, since the generated profile is device-tailored and the Fold6's `multicast_waiter`
   should not exist in its own profile; host/golden profiles still keep all image-derived
   branches.
2. **Default route when the alphabetical first has only a runtime-unavailable carrier.**
   Recommend skipping it in the default for shipped/imported profiles (still listed, with
   the picker hint); alternative is to leave the default untouched and fail only at the
   picker/run. `multicast_waiter` sorts first among the four routes, so this affects every
   64-bit-only image whose multicast is compat-only.
3. **New native exit code 6 (`CarrierUnavailable`)** and the `[!] aarch32 probe:` line as
   the app/extractor contract — recommend yes; keeps it separate from `LayoutLost` (5),
   whose UI action is "retry same boot".
4. **Probe implementation ownership.** Recommend the single C++ probe in
   `libghostlock.so` (`--probe-aarch32`), called by the native preflight, the extractor's
   Android `probe-device` phase and the app picker; alternative is a duplicate Rust probe in
   the extractor's Android build (more code, protocol drift risk) — not recommended.

## 6. Work items (slices)

1. **Probe unit + tests** (`src/core/support/aarch32_probe.{h,cpp}`): Stage A/B/C
   classification with injectable fork/exec outcomes for host tests; errno-pipe helper;
   waitpid mapping; no `ETIMEDOUT` on EOF. CLI `--probe-aarch32`.
2. **Helper**: `compat_identity` (AT_PLATFORM) in Smoke mode, protocol v4, helper build;
   `run_smoke` slot reported through the existing result.
3. **Native preflight**: call in `run_setup` after `install_profile`, before CPU census and
   `exploit start`; log contract; cache; `run_compat_carrier`/`smoke_once` reuse; new
   `RunCode::CarrierUnavailable` → exit 6; `run_helper` diagnostic split.
4. **Extractor static + capability policy** (Rust): `device_caps` schema (serde) + pure
   `apply` over the conf document/feasible-out/options-out; `--device-caps <file>` CLI;
   provenance fields; unit tests with fixtures for `unavailable:no-el0`,
   `ok`, `unknown`, `skipped`; host byte-identical output assertion without the flag.
5. **Extractor runtime-probe phase**: `probe-device` subcommand, Android-only module
   invoking sibling `libghostlock.so --probe-aarch32`; host stub writes `skipped` and never
   probes; tests that a host build calls no exec/personality path.
6. **App**: generation runs probe (cached per boot) and passes `--device-caps` to extraction;
   generation log/report surfaces the caps and the no-runnable-route case; route matrix
   hint for shipped/imported profiles; default-route precondition; `RunVerdict` exit 6 +
   line; run store records caps/reason.
7. **Docs**: this plan's status; notes in `compat-select-carrier-plan.md`,
   `compat-multicast-carrier-plan.md`, `PROFILE_SCHEMA.md` and the extractor README
   (Image facts vs Device facts; host skips probes; `--device-caps`).

## 7. Tests and gates

- **Host determinism**: extraction with no `--device-caps` is byte-identical to the current
  build on a store Image (document + feasible-out + options-out); `probe-device` on host
  emits `skipped` and performs no probe (tested with a stub/no-syscall guard); golden/store
  and QEMU pipelines run unchanged.
- **Extractor capability tests (host, fixtures)**: `--device-caps` with
  `aarch32.state=unavailable reason=no-el0` removes the compat carriers and the compat-only
  `multicast_waiter` route from all three outputs and leaves `select_stack` native / `sigreturn`
  / `tcp_zerocopy` intact; `state=ok|unknown|skipped` leaves all outputs unchanged; an
  image with compat-only routes + unavailable caps reports no runnable route.
- **Native probe tests (host)**: classification table rows from synthetic outcomes; errno
  pipe semantics; protocol v4 round-trip and stale-v3 rejection; `RunVerdict` mapping with
  a probe line and exit 6; picker default skip logic (native route exists vs compat-only
  profile).
- **qemu / diting regression (compat still works)**: diting 5.10.236 and POCO 6.1.138
  compat select/multicast smoke still report `AARCH32_OK` / the existing smoke slots and run
  the compat route unchanged; the probe adds one line at setup only.
- **64-bit-only device gate (issue #43's Fold6, or any SM8650/8 Gen 3)**: on-device
  generation with `--device-caps` produces a profile with only native routes (no
  `multicast_waiter`, no compat carrier) and logs `aarch32=unavailable reason=no-el0`; a
  golden/imported profile forced to the compat route refuses at preflight with
  `[!] aarch32 probe: reason=no-el0` before W1, exit 6, no crash; selecting a native route
  proceeds to W1. The native route itself still needs its own device gate.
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
- **Device facts are only as good as the probe's domain**: the extractor's Android probe
  phase runs from the app's own context (`libextract.so` as the app uid); a profile run via
  Shizuku is re-probed by the native preflight in that domain. Only device-level reasons
  mask in generation; domain reasons map to `unknown`.
- **Generated profile is device-tailored when caps are applied** (compat branches removed).
  The image-derived profile remains available from a host run without `--device-caps`; the
  bundled golden profiles are host-derived and are masked at the app picker instead.
- **Per-boot caching** is a UI convenience only; the in-run preflight always re-evaluates
  the current profile in the current domain.
- **No automatic route fall-through**: a failed compat run is a preflight refusal, not a
  run; picking a native route is the user's step (matching the route-superset policy).
