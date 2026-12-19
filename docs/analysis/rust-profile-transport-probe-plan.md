# Rust profile transport document + CLI KernelSnitch stride probe

Level: **L** (profile wire format, cross Native/Kotlin contract, CLI device step).

**Status (2026-12-20):** approved in direction by the operator ("I take your
suggestion"); implementation in progress. The Kotlin resolver stays until the
app is switched over and verified; removing it is a later, separate step.

## Problem

The interactive CLI's stride question asks for a manual `kernel.heap.stride`
value because the KernelSnitch stride probe lives in `libghostlock.so`
(`--ghostlock-app-call --enable-status-record --probe-stride`), and the probe
reads the **canonical transport JSON document** — today rendered by Kotlin's
`profile-core` (`ProfileDocumentParser` + `PerDevicePhys` + `ProfileMerger` +
`ProfileTransport.render` + `ProfileDocument.renderJson`). The extractor
(Rust) builds the v4 `document::Node` but cannot render that transport frame,
and the CLI does not invoke the probe binary.

The native side already has the transport parser (`src/core/profile/
json_profile.cpp`, `read_profile_frame_stdin`). The missing half is the
producer: resolve the extractor's generated document into the exact canonical
JSON the native parser expects, then run the probe and present candidates.

## Scope (this change)

1. **Rust transport renderer** (`tools/extract_rs/src/transport.rs`)
   - Input: the extractor's in-memory `document::Node` for the generated
     profile, the device codename, and (for probe) no run overrides.
   - Resolution mirroring `AndroidProfileConfigController.merge` +
     `ProfileTransport.render(merged, route = routeNameOf(merged))`:
     - `devices`: reduce to the running device entry (case-insensitive key
       match); `devices = null` stays null; a map that does not name the device
       is refused (the app's `PerDevicePhys.resolveFor` refusal).
     - `ghostlock.execution`: fill from the bundled tuning + device defaults +
       route presets exactly like `ProfileMerger.fillExecutionDefaults`
       (`app/assets/kernel_profiles/execution-tuning.conf`,
       `device_defaults.conf`, `execution-select-stack.conf`,
       `execution-tcp-zerocopy.conf`, `execution-sigreturn.conf`), then write
       the normalized shape (`recommended_cpus`, `heap`, `race`, `stages`,
       `handoff`, `consumer`, `routes`) exactly like
       `ProfileTransport.execution`.
     - Top-level run keys: `mode = null`, `safe_mode = false` (the probe
       render passes no pipeline override); `ghostlock.syscall` stays the
       document's selected syscall; `timer = null` when `kernel.kdp` is true.
   - Canonical JSON writer matching `ProfileDocument.renderJson`: sorted object
     keys, two-space indent, Kotlin escaping, integers with magnitude >
     2^53 emitted as `"0x..."` strings, trailing newline.
   - The execution defaults exist once in Rust as typed constants; a unit test
     parses the app assets and fails when they drift. Golden fixtures
     (`tests/fixtures/transport/`) pin Rust output byte-for-byte against
     `AndroidProfileConfigController.nativeDocumentFor` output for generated
     profiles from several families/devices.

2. **CLI stride probe** (interactive session)
   - Probe binary: `--probe-binary <path>`, else `libghostlock.so` /
     `ghostlock` next to the running extractor binary (APK `nativeLibraryDir`:
     `libextract.so` and `libghostlock.so` are siblings).
   - Applicability: only when the generated profile's release string equals
     the running kernel release (`/proc/sys/kernel/osrelease`).
   - Invocation: `--ghostlock-app-call --enable-status-record --probe-stride`,
     stdin = 4-byte big-endian length + transport JSON, stdout/stderr streamed
     to the CLI log, same 900 s timeout as the app. The probe's `[stride]`
     lines are parsed with the app's regexes.
   - Recommendation: port `StrideRecommendation` (`recommendStride` +
     `StrideReason`) to Rust; no root-confirmed value in the CLI v1.
   - Fallback: binary absent, release mismatch, spawn/probe failure, or no
     candidate table → log the reason and keep the existing manual
     value/skip question. The probe never fails generation by itself.
   - Terminal menu: candidates with votes/samples/objects, the recommended
     value and the localized reason; numbered selection, custom value, or
     blank skip.
   - JSON protocol: `Question::Stride` gains optional `candidates` (value,
     votes, samples, objects_per_slab), `recommended`, and `reason` fields,
     omitted when the probe did not run. Answer stays `value` / `skip`, so an
     app frontend that probes itself still works when the backend could not.

3. **Not in this change**
   - Removing the Kotlin resolver: the app keeps it until the Rust renderer
     has run against the same profiles and the app is switched deliberately.
   - Host-side probing over adb for an off-device image.

## Risks / invariants

- Byte parity with Kotlin's transport JSON is the gate; a semantic-only match
  hides drift in escaping/number formatting/execution defaults.
- Execution tuning values affect the probe itself (`prepare_max_attempts`,
  `prepare_timeout_ms`, `kernelsnitch_timeout_ms`), so zeros are not an
  acceptable substitute.
- The probe runs unprivileged in the app sandbox today; `adb shell` execution
  must be verified on diting/POCO before the CLI path is documented as usable.
- The probe's frame must include the chosen anchor/lock-source document; a
  page source strips `ghostlock.anchor` and must still parse for the probe.

## Progress

- [x] `transport.rs` renderer + execution defaults + canonical JSON writer
- [x] execution-defaults asset drift test (`execution_tuning_matches_the_app_assets`)
- [x] Kotlin golden fixtures + Rust byte-parity test (`tests/transport_golden.rs`,
      four cases: diting 5.10.236, aristotle 6.12.38 generic tuning, diting
      sigreturn route, device-less document; generated once with the Kotlin
      Robolectric `nativeDocumentFor` and frozen under
      `tools/extract_rs/tests/fixtures/transport/`)
- [x] probe invocation, parsing, recommendation, terminal menu, protocol
      `stride.probe` field; `--probe-binary` / sibling `libghostlock.so`
      discovery; `/proc/sys/kernel/osrelease` with `uname -r` fallback
- [x] unit tests + on-device diting probe run: adb shell interactive session
      ran the real `libghostlock.so --probe-stride` unprivileged (2 rounds,
      2/2 votes for 960, `objects=34`), showed the candidate with the
      recommendation reason, and wrote `kernel.heap.stride = 960`. Note the
      probe's own logs are verbose (~1500 lines for two rounds) and are streamed
      to stderr as-is.
- [x] host `options_ondevice`/`golden_generation_ondevice` pass (non-interactive
      paths unchanged: both passed 2026-12-20)

## Follow-up (2026-12-20): parity gaps 1–3 closed

- **Root-confirmed stride without the app** (`probe::read_root_measured_stride`):
  reads `/proc/slabinfo` directly, else `su -c 'cat /proc/slabinfo'` with a
  5 s timeout (a su prompt cannot hang the session), and only when the image
  release equals the running kernel (a host's slabinfo is never a source).
  The confirmed value feeds `recommend_stride` and the `STRIDE` question's
  `root_measured` / `probe.confirmed`; the chosen stride is persisted in the
  generated profile itself — no app files, preferences or measured DB are read
  or written. Verified on diting: `/proc/slabinfo mm_struct … 960` →
  `✓ root 实测：960 字节` and the recommendation became
  `已由本内核的 root 实测确认；2 次泄漏测量结果一致。`
- **Region-safety grades and the conditioned premise**:
  `interactive::RegionGrade` / `region_grade` ports Kotlin `RegionSafety`
  (`safe` / `review` / `unsafe`; only `s3c24xx_serial_ports` is conditional,
  unsafe on Samsung, review on non-Samsung). Every `PlanChoice` now carries
  `grade`; `lock_source` carries `anchor_grade`; the terminal prints the
  localized grade next to every option plus the Samsung serial-array premise
  note, and the JSON protocol exposes the same fields for an app frontend.
  Manufacturer comes from `getprop ro.product.manufacturer`; absent = non-Samsung.
- **Validation gate** (`src/validate.rs`): Rust port of
  `ProfileResolver.validateMerged` plus the non-Qualcomm physical-pair rule
  (`physPairErrors`). The interactive CLI builds the final document (anchor
  edit + stride) and validates it with `require_stride = true` before writing;
  any error aborts with exit 2 / JSON `result` error and no profile file.
  Skipping the stride on a W1 document now fails validation with the explicit
  `kernel.heap.stride` error. One-shot candidate output remains unchanged.
  Tests cover the four golden documents (pass without stride), a stride-less
  W1 document (refused), a hollow W1 document (refused), and the non-Qualcomm
  pair requirement; verified through host runs and the diting on-device session.
