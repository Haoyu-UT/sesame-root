# Run cut, shared handoff resolution, and the backend run contract — plan

**Status:** implemented 2026-12-28 (batches 1–6; host gates green; device gates pending).
**Level:** L — run-envelope format (transport document), cross Native↔Kotlin contract, extractor
CLI, handoff resolution ownership.

**Related:**
[`extractor-merge-plan.md`](extractor-merge-plan.md) (one extractor, one pass, one document),
[`profile-pipeline-selection-plan.md`](profile-pipeline-selection-plan.md) (the ordered ladder),
[`handoff-resolution-plan.md`](handoff-resolution-plan.md) (one detector, one rule set),
[`rust-profile-transport-probe-plan.md`](rust-profile-transport-probe-plan.md) (the Rust cut and
transport renderer), [`profile-schema-cleanup-plan.md`](profile-schema-cleanup-plan.md) (v4).

## 1. Problem

Validation is already one owner: the 2026-12-20 delegation put every v4 rule in the extractor's
`--verify-profile` (`validate.rs::verify_document`) and deleted the Kotlin/Python mirrors. The
runtime path was left behind. Three things a run needs are still duplicated or missing:

1. **The cut is duplicated and the CLI's copy is GhostLock-direct only.** `execute.sh` calls
   `libextract --resolve-profile`, whose `cut.rs::resolve_profile_node` refuses any document
   without a `ghostlock` block ("timer-only or facts-only"), any module profile and any KDP profile
   — so the CLI cannot run the timer-only goldens (e.g. issue #81's
   `5.15.194-…-ab15936612`) at all. The GUI has a second cut in Kotlin:
   `AndroidProfileConfigController.renderTimerDocument` (verify → rewrite `release` →
   `ProfileTransport.render`) and `ProfileTransport.document`/`nativeDocumentWithOverlay` for
   GhostLock.
2. **The ladder is still mirrored.** `validate.rs::pipeline_order`/`requires_w1` return
   `pipeline_order`, `requires_w1` and `timer_supported` in the verify report, but the app ignores
   `pipeline_order`/`requires_w1` and calls the Kotlin copy `ProfileResolver.pipelineOrder`
   (`AndroidProfileConfigController`, `ProfileExporter`), whose comments already say it "mirrors"
   the extractor.
3. **Handoff resolution has two implementations.** The app runs `ManagerScanner.scan()` +
   `HandoffResolver.resolve()` + `HandoffWire` (KSU token scan, KMI assets and KMI derivation,
   Magisk detection, ordered feasible list). `execute.sh` has `detect_ksud()`: a fixed seven-package
   list, `unzip lib/arm64-v8a/libksud.so`, a `sed` KMI parse, KSU only, no suitability/token scan,
   no Magisk, one target, a path prompt.
4. **The backends have no common CLI.** A run is invoked with two different vocabularies:

| | `libghostlock.so` | `libtimer.so` (copied as `timer`) |
|---|---|---|
| entry | `--ghostlock-app-call` (profile frame on stdin) / `--load-prebuilt-profile <json>` | `--profile <json>` + positional mode |
| pipeline | JSON `mode` string → 1/2 (`json_profile.cpp::map_mode`, `check_pipeline.h`; other values refused, `"module"` ignored) + `--w1-only`, `--dirtyfrag <plan> [--dirtyfrag-mode]` | positional `fake\|zero\|kdp` (plus lab `probe\|leak\|ids\|wait\|…`) |
| endgame | env `GHOSTLOCK_ROOT_SHELL=1` (r13-rc6 only) | positional `shell` (exists since the timer merge; the app whitelist `runTimerBlocking` allows only `probe\|fake\|zero\|kdp`) |
| handoff | env `GHOSTLOCK_HANDOFF_TARGETS` → sidecar; `HandoffWire` lines | `--handoff-targets <file>` (the Shizuku service stages the file) |
| context | `GHOSTLOCK_HOME/TMPDIR/HOME/RUN_DIR/KSU_LOG`, `GHOSTLOCK_VRKO_*`, `--dump-kernel-log`, `--enable-status-record` | `--vr-tag-clear`, `--guard-neutralise*`, `--guard-helper-dir`, `--tuning`, `--verdict-stderr` |
| result | `HANDOFF-SUMMARY handoff=ok`, exit codes (layout lost = 5) | stderr record `GLKVERDICT 1 <code>` (0 success, 2 parked failure, 4 layout lost, 5 timing miss), exit codes |

   The dispatcher is therefore if-chains in `GhostlockViewModel.onRun()` (timer vs `runExploit`),
   `AndroidGhostlockRepository` (`--ghostlock-app-call`, `--w1-only`, `--dirtyfrag <plan>`),
   `GhostlockUserService.runTimerBlocking` (argv construction + mode whitelist) and `execute.sh`
   (hardcoded `libghostlock.so`).

### Operational consequences seen today

- `execute.sh --shell <timer-only profile>` fails at the cut; the timer's `shell` mode is
  unreachable from both the CLI and the GUI.
- On a timer-only kernel the CLI has no runnable path, while the GUI runs the same document.
- The CLI's handoff choice cannot see Magisk targets, a manager without `late-load`, or a KMI
  mismatch, all of which the GUI resolves before the exploit starts.

### Measured facts used by this plan (2026-12-28)

- Measured facts (`files/measured_profiles.conf`, `MeasuredProfileStore`) are app-private. On
  today's debug-variant APKs they are readable from an adb shell via
  `run-as com.sesame.app cat files/measured_profiles.conf`, but that is a debug-build accident of
  the app sandbox, not a contract. **Out of CLI scope** (operator decision): no `--measured`
  option, no external measured file. The only overlay path is `kernel.heap.stride` (W1 /
  GhostLock); timer profiles do not use it.
- DirtyFrag's primitive needs an app-owned `IpSecManager` transport-mode transform, a UDP
  encapsulation socket and an SPI, and its stage plan (`DirtyfragPlan.build`) is built in Kotlin
  from app APIs (`AndroidGhostlockRepository.runDirtyfragStage`). A shell CLI cannot build one.
  The module pipeline is bundled-only (`BundledModule.stage`, `config.layers.bundledAuthoritative`)
  and uses the same stage with a module plan. **Both stay app-only**; the CLI refuses them with a
  reason.
- The extractor already owns a canonical JSON renderer (`transport::render_run_transport`,
  `render_canonical_json`), device reduction (`transport::reduce_devices`), execution tuning
  (`transport::fill_execution`, kept in parity with the app assets by a test), and the prompt
  protocol (`--interactive-protocol json` for generation, `TerminalPrompter`).

## 2. Scope, decisions, terminology

Decisions aligned with the operator (2026-12-28):

- **The CLI cut is smaller than the GUI cut**: it prompts every time for choices; it keeps no
  preference store. Remembered preferences are a GUI answer source, not cut logic.
- **Measured facts stay out of the CLI** (see above). No profile layers merge in the extractor:
  the app merges builtin/imported/tuning and applies the measured overlay, then hands the
  resulting document to the cut; the CLI hands its file.
- **Handoff resolution is part of the run flow for both GUI and CLI**, from one rule set. The CLI
  prompts when more than one feasible target exists; `--shell` skips detection and the prompt
  entirely.
- **All backend CLIs get one contract** so any backend is called the same way. Callers never build
  engine-specific argv/env.
- **Vendor-guard neutralisation is not a user option** (2026-12-28): `hooks_defend` neutralisation,
  SecureGuard `sgpatch` and the per-KMI helper modules are automatic, runner-staged behaviour —
  no CLI flag and no UI control for them.
- **vr.ko is not a user option either** (2026-12-28): the GUI's vr.ko anti-root countermeasures
  screen and its two stored preferences (`vr_ko_tag_clear`, `vrko_selinux_block`) are removed in
  this change; the run contract carries no vr.ko field and both backends keep their built-in
  Auto resolution.
- **Same shape as the two earlier refactors** (one extractor/one document; one verifier): one
  owner, thin callers, no mirrors; one document for every engine.

Terminology:

- **pipeline** — a ladder entry: `ghostlock`, `dirtyfrag`, `module`, `timer`.
- **operation** — one backend invocation, carried by `mode` in the run document:
  `ghostlock` (full chain), `dirtyfrag` (W1-only step), `dirtyfrag_stage` (the page-cache stage),
  `timer`, `timer_kdp`.
- **endgame** — `handoff` (default: load the root manager from `handoff.targets`) or `shell`
  (interactive uid-0 shell on the backend's stdio, no manager, no handoff; SELinux stays
  permissive with the repaired policy until reboot, on both engines).
- **handoff target** — the existing `HandoffTarget` (kind `ksu`|`magisk`, package, staged
  payload path, optional KMI).

CLI-runnable pipelines in this change: `ghostlock`, `timer` (normal and KDP). App-only:
`dirtyfrag`, `module`.

## 3. Design

Target flow — one validator, one cut, one handoff resolver, one dispatcher:

```mermaid
flowchart TD
    DOC["profile document v4<br/>(CLI: file; GUI: ProfileMerger layers + measured overlay)"] --> VAL
    VAL["1. validate<br/>ghostlock-extract --verify-profile<br/>verify_document → errors, pipeline_order,<br/>requires_w1, timer_supported"] --> CUT
    CUT["2. cut<br/>ghostlock-extract --cut-run<br/>entry/device/release selection · pipeline choice ·<br/>route/carrier/lock (ghostlock) · endgame<br/>→ run.json (with backend)"] --> EG
    EG{"endgame"} -- handoff --> HO
    EG -- shell --> RUN
    HO["3. resolve handoff<br/>ghostlock-extract --resolve-handoff<br/>KSU scan + KMI rule + Magisk · prompt on >1<br/>→ stage targets"] --> RUN
    RUN["run.json<br/>mode · endgame · handoff.targets · work ·<br/>resolved profile blocks · backend"] --> DIS
    DIS["4. dispatch<br/>exec the run.json backend"] -- libghostlock.so --> G["--run run.json<br/>mode: ghostlock | dirtyfrag | dirtyfrag_stage"]
    DIS -- libtimer.so --> T["--run run.json<br/>mode: timer | timer_kdp"]
    G --> RES["GLKVERDICT 1 code (stderr)<br/>human log (stdout)"]
    T --> RES
```

### 3.1 One ladder — consume the verifier

- `VerifyResult` (already returned by `ProfileVerification.verify`) is the only ladder source:
  `pipelineOrder`, `requiresW1`, `timerSupported`. `AndroidProfileConfigController` and
  `ProfileExporter` read them from the verify report; `ProfileResolver.pipelineOrder`,
  `ProfileResolver.requiresW1` and `ProfileResolver.kdpTimerSupported` are deleted.
- The `ProfileMerger` effective-shape rule that nulls `timer` on a KDP document whose pipe+UMH
  facts are incomplete is replaced by the verifier's facts: confirm during this batch whether
  `validate.rs` accepts a KDP document with an ineffective `timer` block as-is; if it refuses, the
  cut normalizes the effective document (it already nulls timer for KDP in `resolve_profile_node`)
  and the validator's verdict is reported as `timer_supported = false`. No new ladder rule is added
  to Kotlin.
- Runtime viability that is not document-derived stays where it is: `PipelineResolver`'s DirtyFrag
  ROM preflight/probe/DB callback and the module bundle check (app-side, over the static ladder).

### 3.2 One cut — `ghostlock-extract --cut-run`

One command produces the run document for every engine. It replaces `--resolve-profile` (only
caller is `execute.sh`; the branch-bound contract needs no alias). `--verify-profile` stays the
validator.

**Inputs**

- profile path (HOCON or JSON; `include` resolved through `--include-dir`/the assets directory);
- `--release <uname-r>` (default: the running kernel — the host/QEMU override) and the existing
  `--device`/`--device-alias`/`--soc-family` (defaults detected as today);
- answers: `--mode <operation|pipeline>`, `--route`, `--carrier`, `--lock-source`,
  `--endgame handoff|shell`, `--safe-mode`, `--allow-pipeline <name>` (repeatable; the CLI passes
  `ghostlock,timer`); no flags for the vendor-guard or runtime fields of §3.4 — those are
  runner-filled, never user options;
- unanswered questions go to the prompter: terminal stdin/stderr by default, or
  `--interactive-protocol json` (the existing line protocol generation uses; extended to the cut)
  when the GUI drives it. `--out <run.json>` (or stdout when there are no prompts).

**Steps**

1. Parse the document; select the entry for the release (`select_entry`, identity check —
   `wrong_image` refusal, unchanged).
2. Reduce `devices` to the running device identity (`transport::reduce_devices`, device aliases in
   order), as the verifier's options do.
3. `verify_document` → `errors`, `pipeline_order`, `requires_w1`, `timer_supported`.
   Refuse on any error (same report as `--verify-profile`).
4. Choose the pipeline: filter `pipeline_order` to the allowed set (`--allow-pipeline`; the CLI
   passes `ghostlock,timer`, the GUI passes the full ladder and applies its own runtime filter).
   None left → refuse naming the skipped entries and the reason (app-only). One → use it. More
   than one → prompt (default: first in profile order); `--mode` forces one and must be in the list.
5. Fill execution defaults for a GhostLock-carrying document (`transport::fill_execution`: bundled
   tuning + device defaults + route presets — already in parity with the app assets by a test).
6. Choices for the selected pipeline:
   - `ghostlock`: route over the declared syscall branches (prompt when >1); carrier (prompt when
     >1); lock source from the anchor/scratch presence for anchor-capable routes (prompt when >1),
     applying the scratch/anchor nulling to the document copy — the existing cut code;
   - `timer` / `timer_kdp`: no profile choices; `timer_kdp` when the document is KDP with the KDP
     facts complete (the app's `timerMode` rule becomes the cut's operation mapping);
   - `dirtyfrag` / `module`: the GUI cut emits the first step (`dirtyfrag`) and the app builds the
     stage plan and cuts the second step (`dirtyfrag_stage`) with the plan path; no profile choice
     in the cut.
7. Endgame: `handoff` (default) or `shell`. With `shell` the run document carries no `handoff`
   block and the caller skips handoff resolution; on both engines the backend leaves SELinux
   permissive with the repaired policy until reboot (§3.4).
8. Render the canonical JSON (existing renderer) with the run envelope (§3.4).

**What the GUI keeps and what it delegates**

- Keeps: layer merge (`ProfileMerger.resolveMerged`), measured overlay (`MeasuredOverlay.apply`),
  preferences (remembered pipeline/route/carrier/lock choice → passed as answers), the route-matrix
  UI, and the DirtyFrag/module orchestration.
- Delegates: device/release selection, execution defaults, pipeline/route/carrier/lock selection,
  validation, and rendering — by sending the merged (overlaid) document to `--cut-run` with the
  preference answers through the JSON prompter. `renderTimerDocument`,
  `ProfileTransport.document`/`render` on the run path are removed; the Kotlin renderer may remain
  only for export tests, with a parity test against the extractor.

### 3.3 One handoff resolver — `ghostlock-extract --resolve-handoff`

The rules move from Kotlin into the extractor (`ManagerScanner` + `HandoffResolver` + `HandoffWire`
become one Rust module); the platform access stays in each front end.

**Rule core (ported verbatim):**

- KSU candidates: executable-shaped aarch64 ELF filter (ET_DYN+PT_INTERP or ET_EXEC; 4 KiB
  prefilter), token scan (`late-load`, `allow_shell`, capsule/bootstrap, `kernelsu.ko`),
  `<kmi>_kernelsu.ko` asset names, suitability gate;
- KMI derivation: KSU's `parse_kmi` regex on the release, else the first `*.ko` (name-sorted) under
  `/vendor/lib/modules` and its `vermagic=` run through the same parser;
- Magisk: the two package names (`com.topjohnwu.magisk`, `io.github.vvb2060.magisk`), required
  libs `magisk`/`magiskinit`/`magiskpolicy` present in the native dir or the APK's `lib/arm64-v8a`;
- `HandoffResolver`: per-manager verdict + reason (KMI membership or release fallback, kernel line
  ≥ 5.10, Magisk libs), feasible order = stored choice first then detector order;
- `HandoffWire` encode/decode (`kind|package|origin|kmi`, newline-joined).

**Front-end manifest.** The platform differs (app: `PackageManager` with the probe-first list and
the OEM app-list gate; CLI: `pm list packages -f`/`pm path`, where shell sees all packages and can
read the APK paths). The front end supplies a plain JSON manifest — release, the package records
(`name`, `apk_path`, `source_dir`, `native_lib_dir`, split APKs), the vendor-modules directory and
the optional stored choice — and the rule core reads the ELFs/APKs and computes everything. The
same rule code answers for both.

**Staging** stays with the calling process (paths are process-local): the app already stages into
its `filesDir`/Shizuku work dir (`stageHandoffTargets`); the CLI copies into its work dir. The
rule core returns the payload spec (file path or APK member, as `KsudPayload.readable/copyTo` does)
so both stage the same payload.

**CLI behaviour:**

- `endgame=handoff`: resolve; 0 feasible → refuse listing the verdicts; 1 → use it; >1 → prompt to
  choose the preferred target (the chosen target goes first; the rest stay in detector order as
  fallback, the same reordering semantics as the GUI's stored choice);
- `endgame=shell`: skip resolution entirely — no scan, no prompt, no staging, no `handoff` block;
- the GUI passes its stored choice and keeps its picker over the same output.

### 3.4 Backend run contract

**Invocation.** Every backend is called as `<backend> --run <run.json>`; `run.json` names the
backend it needs. No engine flags on argv, no handoff/work env. stdin is free for the
existing ghostlock carrier-pick protocol; stdout is the line-buffered human log (and the carrier
protocol); stderr carries the verdict record.

**Run document** — the canonical transport JSON extended at top level (profile `.conf` files never
carry these keys; the validator keeps refusing them in profile documents; both parsers' top-level
key allowlists — `json_profile.cpp::kTopKeys`, `timer/profile_fields.c::top_keys` — are extended
with the new keys):

| key | value | replaces |
|---|---|---|
| `mode` (existing) | operation: `ghostlock` \| `dirtyfrag` \| `dirtyfrag_stage` \| `timer` \| `timer_kdp` | JSON mode→1/2 + timer positional mode; `--w1-only` |
| `endgame` | `handoff` (default when absent) \| `shell` | `GHOSTLOCK_ROOT_SHELL`, positional `shell` |
| `handoff` | `{ "targets": [ { "kind": "ksu"\|"magisk", "package": "...", "source": "<staged path>", "kmi": "<kmi>"\|null } ] }` | `GHOSTLOCK_HANDOFF_TARGETS`/sidecar, `--handoff-targets <file>` |
| `work` | `{ "dir", "debug", "ksu_log", "run_dir", "tuning", "guard_assets" }` (nullable leaves; `guard_assets` is the runner-staged vendor-guard helper dir) | `GHOSTLOCK_HOME/TMPDIR/HOME/RUN_DIR/KSU_LOG`, `--dump-kernel-log`, `--tuning`, `GHOSTLOCK_GUARD_HELPER_DIR`, `GHOSTLOCK_SGPATCH_DIR` |
| `stage` | `{ "plan": "<path>", "variant": "full"\|"noshell"\|"noscript"\|"aux-install"\|"laterestore" }` | `--dirtyfrag <plan> --dirtyfrag-mode` (mode `dirtyfrag_stage`; `aux-install` is the app-only module pipeline first step, `laterestore` the debug diagnostic) |
| `status_record` | bool (runner-filled) | `--enable-status-record` |
| `backend` | `libghostlock.so` \| `libtimer.so` — written by the cut from its one operation table | the dispatcher's if-chains |

**Vendor-guard neutralisation is internal, not an option.** The behaviour is automatic and the
same for every user: the `hooks_defend` neutraliser runs on its `auto` gate (the shell-domain
parent reads `/proc/modules` and `/sys/module/hooks_defend`; an armed guard requires the
guard-capable endgame and fails closed), `sgpatch_load` gates itself on the guard's
presence/armed state and the per-KMI asset, and the tracepoint target is included when the vr.ko
suite is present. The run preparer stages the bundled per-KMI helper assets
(`vgo-helper-<kmi>.ko`, `sgpatch-<kmi>.ko`) from the app assets (GUI) or the unpacked APK assets
(CLI) into `work.guard_assets`; an absent asset selects the backend's fallback (primitive writes
or skip), never a user choice. Bench-only overrides (`GHOSTLOCK_SGPATCH_FORCE`, forced off, the
tracepoint toggle) leave the contract — guard development invokes the raw lab flags in its own
tests.

Existing keys (`schema_version`, `release`, `devices`, `kernel`, `ghostlock`, `timer`, `safe_mode`)
are unchanged. `mode` keeps its name and string-typed value; `json_profile.cpp::map_mode` and
`pipeline_check.h` extend to the full operation set (and the timer parser stops ignoring the
operation/endgame fields).

**Per-backend translation** is a thin front end mapping the document onto each backend's existing
internal config; no attack code changes. `mode` → timer internal endgame: `timer` + `handoff` =
the current `fake` mode, `timer_kdp` + `handoff` = `kdp`, and `timer` + `shell` = the
fake endgame with a shell arm in the stage script: after the fake path's pointer SELinux write
and the stage script's policy repair it runs `exec /system/bin/sh -i` instead of `handoff_run`,
never restores enforcing, and the parent stays parked as the fake-cred holder (reporting its
verdict record when the shell exits). `timer_kdp` + `shell` is refused: the KDP endgame runs
through the detached UMH helper and has no interactive terminal. The non-fake real-cred `shell`
positional mode is retired:
it leaves SELinux enforcing in the `u:r:shell:s0` domain, so uid 0 alone does not make it a
usable shell. GhostLock: `ghostlock` = full chain, `dirtyfrag` = W1-only, `dirtyfrag_stage` =
the `--dirtyfrag <plan>` stage; `shell` is the existing root-shell relay (policy repaired,
permissive). The app's stdin profile frame (`--ghostlock-app-call`) is replaced by
`--run <file>` — stdin now carries only the carrier pick.

**Result contract.**

- Human log lines on stdout (unchanged content, including `HANDOFF-SUMMARY handoff=ok` for reading).
- One machine record on stderr, both backends, the timer's existing format:
  `GLKVERDICT 1 <code>` — 0 success, 1 clean failure (process exits, nothing parked), 2 parked
  failure (holder/zombies left; reboot required), 4 layout lost (nothing planted), 5 timing
  miss/retryable. The ghostlock layout-lost exit code (5) maps to code 4 here. The record is
  written before parking, as `timer.c::report_verdict` does; the app and the CLI parse only this
  record (falling back to the exit code when a backend dies without one). `HANDOFF-SUMMARY` is no
  longer parsed as a verdict.

**Dispatcher.** The operation table has one owner: the cut writes `backend` into `run.json`; the
app reads it for the `ProcessBuilder`/Shizuku launch, `execute.sh` execs it. A host test asserts
the table is the one mapping used by both binaries' `--run` dispatch.

### 3.5 The CLI flow after this change

```
sh execute.sh [--shell] [--endgame handoff|shell] <profile.conf>

1. libextract --cut-run <profile.conf> --allow-pipeline ghostlock,timer \
       [--endgame handoff|shell] --out <work>/run.json
   prompts: pipeline (when the CLI-runnable ladder has >1 entry),
            route / carrier / lock source (ghostlock only, when >1 option);
            answers also accepted as flags.
2. unless endgame=shell:
   libextract --resolve-handoff --run <work>/run.json
   → prompts only when more than one feasible target exists; stages the targets
     into the work dir and writes handoff.targets into run.json.
3. ghostlock + missing anchor state: keep today's trust question (the anchor slot
   state is a GhostLock property, not a profile cut choice).
4. exec <run.json backend> --run <work>/run.json
```

`execute.sh --shell` is `--endgame shell`; it skips steps 2 and 3's handoff, and the timer-only
5.15.194 golden becomes runnable with no prompt (single pipeline, no route choices).

### 3.6 What stays app-only

- `dirtyfrag` and `module` pipelines (IpSecManager transform/encap socket/SPI, `DirtyfragPlan.build`,
  `BundledModule.stage`, ROM preflight/probe/DB);
- `MeasuredProfileStore`, profile layers merge, preferences;
- Shizuku service, screen/cpuset/anchor preflight, preflight probes (kptr/tracefs), the
  status-record log protocol and CarrierSelectionProtocol handling;
- diagnostic operations (`probe`, `leak`, `ids`, `--probe-stride`) — still invoked by their current
  entry points; they are not part of the `--run` contract in this change.

## 4. Migration and compatibility

- Branch-bound, no format-version bump: the run keys extend the existing v4 transport document;
  profile documents stay v4 and never carry them. The contract is replaced in place — no dual
  argv/env paths in product code after the switch batch.
- Batches 1–4 add the new paths beside the old ones; batch 5 switches the app and `execute.sh` and
  deletes the old paths (the old flags remain only until the last caller moves, in the same release
  cut).

## 5. Tests and gates

### 5.1 Host

- **Extractor:** `--cut-run` tests for every ladder shape (ghostlock, ghostlock+dirtyfrag, timer-only,
  kdp timer, module-only refusal, disallowed-pipeline refusal), scripted terminal and JSON-protocol
  answers, the route/carrier/lock prompts, endgame `shell` (no handoff block), run-envelope golden
  files. `--resolve-handoff` fixtures ported from the Kotlin `ManagerScanner`/`HandoffResolver`
  tests (KSU token scan, KMI assets/fallback, Magisk missing-libs, ordering, empty refusal, wire
  codec). Cut parity over the whole store corpus: for every bundled and test-kernel profile, the
  cut output (minus the new envelope keys) equals the app's current render for the same answers;
  extend `resolves_the_shipped_diting_profile_with_defaults`.
- **Kotlin/profile-core:** ladder mirror deleted (compile-time); `ProfileConfigController` consumes
  `VerifyResult`; `renderTimerDocument`/`ProfileTransport` run path replaced; handoff front-end
  manifest tests; `UnifiedVerifierCallerTest` extended; `:profile-core:test`,
  `:app:testDebugUnitTest`.
- **Native:** `make -C src ghostlock`, `make -C src timer` (zero warnings), `make -C src lint-tidy`,
  `make -C src native-host-tests`; new host tests for `--run` parsing (both binaries), operation
  table agreement, `GLKVERDICT` emission for each outcome family. `tools/cmp_disasm.py` — changes
  are entry/front-end only; attack functions must stay instruction-identical (per-target counts
  checked, per the hard rule).
- **CLI:** host scripted tests of `execute.sh` with stub binaries: prompt answers, zero/one/many
  handoff targets, `--shell` skipping the resolver, refusal reasons for dirtyfrag-only profiles.

### 5.2 Device

Fresh boot per run on the diting (`5.10.236`, has both a GhostLock and a timer route):

- CLI ghostlock handoff with a prompt when >1 targets, and `--shell`;
- CLI timer handoff and `--shell` (also the first device use of the timer shell endgame through
  the contract);
- GUI ghostlock and timer runs (non-regression: same plant/write/handoff outcome, same run log);
- a timer-only golden (the 5.15.194 document) cut + `timer --run` in QEMU as the timer-only path's
  gate (no timer-only device in hand; the reporter retest on r13-rc6 remains the existing gate for
  that kernel).

## 6. Implementation order

1. **Ladder delegation.** Consume `pipeline_order`/`requires_w1`/`timer_supported` from
   `--verify-profile` in `AndroidProfileConfigController` and `ProfileExporter`; delete the Kotlin
   mirror. No behaviour change; parity tests.
2. **Extractor cut.** `--cut-run` for every pipeline and endgame, run envelope, prompts + JSON
   protocol, `backend` field; corpus parity tests. (`--resolve-profile` still serves the old CLI
   until batch 5.)
3. **Backend `--run`.** `--run` front ends in `libghostlock.so` and `libtimer.so`, the envelope
   fields, `GLKVERDICT` on both; host tests. Old flags still accepted until batch 5.
4. **Shared handoff resolver.** `--resolve-handoff` + rule core in the extractor; app and CLI
   front-end manifests; port the Kotlin tests; CLI prompt rules.
5. **Switch callers, delete old paths.** App: `ProcessBuilder` → `backend --run run.json`
   (`--ghostlock-app-call` stdin frame, `--w1-only`, `--dirtyfrag` flags, env handoff,
   `GHOSTLOCK_ROOT_SHELL`, `renderTimerDocument`, `runTimerBlocking` whitelist removed); the GUI
   vr.ko options screen and its preferences are removed (done ahead of this batch, 2026-12-28),
   and the old `GHOSTLOCK_VRKO_*`/`--vr-tag-clear` inputs go with the old flags (Auto default).
   CLI:
   `execute.sh` → cut → resolver → `backend --run` (`detect_ksud`, `--resolve-profile` removed).
   `ProfileTransport` remains only where export still needs it, with a parity test.
6. **Docs.** `execute.sh` usage, `AGENTS.md` entrypoint section, README/CLI notes.

## 7. Risks

- **Attack-path regression.** The contract touches only entry/front-end code; `cmp_disasm` and the
  device gates above are the guard. No waiter/race/route/write code changes.
- **Handoff rule drift while porting.** Port the Kotlin tests as Rust fixtures before deleting the
  Kotlin rules; run both against captured manifests in batch 4.
- **Timer `shell` is a new branch on the fake path.** Both engines define `endgame=shell` as
  uid 0 with SELinux permissive and the repaired policy until reboot, no manager, no handoff.
  The timer arm is a shell branch in the stage script after the existing repair block (no
  waiter/race/route code changes) and needs its own QEMU + device gate. A timer profile without
  the fake group fails closed for `shell` (and for `handoff`).
- **KDP effective-timer normalization** (`ProfileMerger` vs the validator) — settle in batch 1
  before the cut owns effective-shape decisions.
- **Parser strictness.** Both native parsers allowlist top-level keys; the corpus tests over the
  whole store catch a missed key.

## 8. Open decisions (recommendations)

1. Cut command name: `--cut-run` replacing `--resolve-profile` (recommended; the branch has no
   external caller).
2. Envelope placement: top-level keys on the canonical transport document (recommended; matches
   the existing `mode`/`safe_mode` pattern) vs a nested `run` object.
3. `backend` field emitted by the cut (recommended; one operation table) vs a dispatcher table
   duplicated in the app and `execute.sh`.
4. **Decided (2026-12-28):** timer `shell` runs through the fake endgame with a shell arm in the
   stage script, so both engines leave SELinux permissive with the repaired policy until reboot;
   `timer_kdp` + `shell` is refused (the KDP endgame runs through the detached UMH helper); the
   non-fake real-cred `shell` positional mode is retired.
5. `module` in the CLI: refuse (recommended, bundled-only + app staging); add only if a CLI module
   flow is ever needed.
6. Diagnostics (`probe`/`leak`/`ids`/`--probe-stride`) stay outside `--run` in this change
   (recommended) and can be added as `endgame=probe` later.
7. Delete `--ghostlock-app-call` (stdin profile frame) in the switch batch (recommended; replaced
   by `--run <file>`).
8. Vendor-guard options are not exposed (operator decision, 2026-12-28): no CLI flags or UI for
   `hooks_defend`/`sgpatch`; the contract carries only the runner-filled defaults and asset dirs.
   vr.ko follows the same rule: its GUI options screen and preferences are removed in this
   change, the contract carries no vr.ko field, and both backends use their Auto default.

## 9. Non-goals

- No profile schema change; the v4 document stays one tree with per-engine blocks.
- No measured-facts input or preference store in the CLI; no external measured file.
- No CLI support for `dirtyfrag`/`module`.
- No changes to attack internals, root-script contents (each backend keeps its own script writer)
  or the handoff scripts' behaviour — only the inputs come from the run document.
- No unification of the timer and GhostLock engines; the contract sits at the boundary.

## 10. Implementation notes (2026-12-28)

- `stage.variant` gains `aux-install` (the module pipeline's app-only first step) and
  `laterestore` (the debug-only DirtyFrag diagnostic) so the module pipeline runs under the
  run contract instead of the deleted `--dirtyfrag` flags.
- The app-only module pipeline keeps `GHOSTLOCK_MODULE_KO` in the child environment: it is the
  staged switch module whose `.modinfo` the root script reads for the end-of-run unload, and the
  module pipeline is outside the CLI contract.
- Raw lab inputs retained for the QEMU harness only: `GHOSTLOCK_VRKO_TAG_CLEAR` /
  `GHOSTLOCK_VRKO_SELINUX_BLOCK` (ghostlock) and `--vr-tag-clear` (timer). No app, service or CLI
  caller sets them; both backends use Auto by default, and the run document carries no vr.ko
  field.
- `--load-prebuilt-profile <json>` remains for the QEMU harness (`scripts/qemu-ghostlock-full*`);
  no product caller uses it. The stride-probe diagnostic now writes a minimal run envelope and
  invokes `--run <run.json> --probe-stride`.
- Host gate record: extractor tests (322 lib + CLI integration) green; `:profile-core:test` and
  `:app:testDebugUnitTest` green (337 tests); `tools/test_execute_cli.py` (stub-backend scripted
  tests of `execute.sh`: timer/goldlock shell endgames, no-manager refusal, one manager, prompt
  pass-through) all pass; `:app:assembleDebug` builds; `make -C src ghostlock`,
  `timer`, `lint-tidy`, `native-host-tests` green; `cmp_disasm.py` against pre-change `9cf807ec`:
  instruction counts unchanged for all five present targets (owner 181, waiter 446, consumer 495,
  do_kernel5 386, do_one_write 211); the verdict FAIL is the known missing-symbol control
  (`run_main_route_threads`, `multicast_*_worker` absent in both binaries). `ship_golden_profiles.py
  --check` clean.
- Device gates (diting, build 1223 = `840c0ec8`, fresh boot per run): CLI GhostLock handoff
  (exit 0, handoff ok `com.resukisu.resukisu`) and `--shell` (interactive uid 0,
  `u:r:kernel:s0`, SELinux stays permissive); CLI timer handoff (`timer verdict=0`, handoff ok
  `com.resukisu.resukisu`) and `--shell` (interactive uid 0, `u:r:kernel:s0`, `enforce=0` after
  exit, verdict 0); GUI GhostLock and GUI timer (`entry=timer`) runs both `state=completed` with
  the expected handoff/verdict and `enforce=1`. Two defects were found and fixed during the
  gates: the timer fake path's re-exec wait child lost the run document's stage script path (it
  executed the legacy `/data/local/tmp/ksu_stage.sh` and a stale sidecar; fixed by forwarding
  `--stage-script`, `4f5674d4`) and the CLI timer shell tried `mkfifo` (denied to the Android
  shell domain; fixed by tailing the log, `840c0ec8`). The timer-only 5.15.194 cut +
  `timer --run` QEMU gate remains open: the QEMU timer harness still drives the legacy `--profile`
  argv and needs a run-document invocation first.
