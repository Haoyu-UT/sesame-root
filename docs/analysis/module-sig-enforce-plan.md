# Module-signature gate neutralisation (W1s) plan (2026-12-17)

Level: **L** — attack-critical write stage, required profile symbol key and
schema-4 bump (Kotlin ↔ native contract), and extractor output. Baseline branch
`document` at `8427ee44` (worktree `feat/module-sig-enforce`). Status:
**implemented and host-verified 2026-12-17**; the HONOR 6.1.157 real-device
gate is pending hardware, and the diting 5.10.236 regression run is pending
(its profile states `sig_enforce = null`, so W1s is a no-op).

## Current state and baseline

On kernels built with `CONFIG_MODULE_SIG_FORCE=y` (HONOR 6.1.157, e.g.
`6.1.157-android14-11-g2646292297b1`), the kernel rejects every unsigned
kernel module with `-EKEYREJECTED` before the module is laid out:

```
Loading of unsigned module is rejected
```

The GhostLock chain still reaches `uid=0`, but the root script's KernelSU
`late-load` fails silently (`ksud` daemonises, so the wrapper sees exit 0) and
the handoff ends `no root manager became ready`. The kernel exposes the state
as a bool kernel parameter under sysfs:

```
/sys/module/module/parameters/sig_enforce    (0644; "Y" or "N")
```

On the exact 6.1.157 Image, a QEMU run showed the knob is readable as an
unprivileged uid and shows `Y`; writing 8 zero bytes to the `sig_enforce` bool
(byte + 7 padding bytes) after W1 makes an unsigned module load (`flags=0`) and
initialise, including the official KernelSU `android14-6.1` LKM after its
symbols and vermagic are patched exactly as `ksud late-load` does. The
`mod-sign` audit still fires; suppressing it is out of scope here.

The profile at the baseline has a fixed set of fifteen `kernel.symbols` keys,
all offsets relative to `image_base`; `kdp` is the only pipeline verdict that
gates a path. No module-signing state is carried.

**Why the profile needs a target at all.** The runtime sysfs knob decides
*whether* to act, but the exploit's direct-map write needs the byte's
image-relative offset, which an unprivileged native cannot read from the kernel.
The profile therefore carries the offset as `kernel.symbols.sig_enforce`. It is
not a verdict: the verdict stays the live sysfs read. The key is **required**
and the profile schema moves from 3 to 4 so every document states the complete
key set explicitly: the value is an image offset when the symbol exists and is
safe for the 8-byte leaf write, or `null` when the symbol is compiled out
(`CONFIG_MODULE_SIG_PROTECT`) or unsafe (next symbol closer than 8 bytes).

## Goals and constraints

- Decide at runtime whether the countermeasure is needed by reading
  `/sys/module/module/parameters/sig_enforce` after W1 (SELinux permissive).
  Do not add a KDP-style profile verdict.
- Carry only the write target as the required `kernel.symbols.sig_enforce`
  image-relative offset; state `null` when there is no safe target. Bump the
  profile schema to 4 and migrate the store documents, bundled assets, hand-fill
  templates and test fixtures; v1–v3 documents are refused, not upgraded.
- Issue one 8-byte zero leaf write (`WriteMode::Zero`, leaf layout) to the
  direct-map alias of `image_base + sig_enforce`, after W1 and before the
  `w1_only`/`umh`/credential stages, so every handoff shape benefits.
- Best-effort with a clear log: if enforcement is on and the write cannot be
  placed or verified, warn and continue; the normal handoff still owns the
  failure and the SELinux-restore path.
- Extract the symbol only when the 8-byte write cannot clobber a following
  symbol (next kallsyms symbol at least 8 bytes after it). If the symbol is
  absent or unsafe, emit `null` and skip.
- Explicit non-goals: suppressing the `mod-sign`/HISEC audit, FCP built-in
  `saudit_log` handling, signature bypass in general, changing `ksud`.

## Change list

- `tools/extract_rs/src/symbols.rs` — add `off_sig_enforce` → `sig_enforce` to
  `SYMBOLS`; resolve with the 8-byte gap guard in `resolve_symbols`; emit
  `null` when absent/unsafe (not `0x0`).
- `tools/extract_rs/src/report.rs`, `document.rs`, `fact.rs` — emit the required
  `kernel.symbols.sig_enforce` key into the document and facts table; emit
  `schema_version = 4`; bump the options envelope `SCHEMA_VERSION` to 4.
- `profile-core/.../ProfileResolver.kt` — `ProfileSchemaVersion = 4`; add
  `sig_enforce` to the required `SymbolKeys` (address or null).
- `src/core/profile/model.h`, `json_profile.cpp` — add `KernelOffsets.sig_enforce`
  (uint64 default 0), accept the JSON key, require `schema_version == 4`.
- Store and bundle migration: all 71 `external/test-kernels` options documents
  moved to schema 4 with `sig_enforce` (one derived offset; 70 `null`, since
  `CONFIG_MODULE_SIG_PROTECT` compiles the symbol out or the image lacks it);
  `ship_golden_profiles.py --refresh-all` re-rendered 68 store-derived assets;
  the 11 hand-finished assets, the 3 app templates, the 4 doc templates and the
  extractor fixture got `schema_version = 4` and explicit `sig_enforce = null`.
  The timer/native schema checks (`timer/profile_fields.c`, `json_profile.cpp`)
  and the frozen native-document golden digest were updated to schema 4.
- `src/core/profile/accessors.hpp` — add `sig_enforce_image()` (0 when absent).
- `src/core/session/victim_process.hpp/.cpp` — add
  `read_sig_enforce_state()` (1 `Y`, 0 `N`/absent, -1 read error) and
  `verify_sig_enforce_stage()` (success when the knob reads 0).
- `src/core/tests/host/victim_stub.cpp`, `host_attack_script.hpp` — scriptable
  stub state/verify for the host dataflow test.
- `src/core/session/backend/cve_2026_43499_backend.cpp` — add
  `module_sig_stage<M>()`: skip when profile has no symbol or sysfs says 0;
  otherwise one `retry_write_stage<M>(..., "W1s: sig_enforce", alias,
  WriteMode::Zero, attempts 3, ..., leaf=1)` with the sysfs verify. Call it from
  `run<M>()` after `w1<M>()` and before the `w1_only`/`umh` branches.
- Host data-flow harness refresh (the harness was stale at the baseline and did
  not link): shadow `attack/ops.hpp` gains the existing `PerfProbe` surface,
  `attack_stub` provides `perf_probe`, the pipeline call drops the stale extra
  argument, `support_stub` no-ops the carrier/page-route switches, and
  `HOST_ATTACK_DATAFLOW_SOURCES` links `cpu_alloc.c`/`cpu_facts.c`.
- `src/core/tests/json_test.cpp`, `backend_dataflow_test.cpp`,
  `tools/extract_rs` tests — cover the required key, null/absent value, gap
  guard and the stage's skip/write/verify paths.
- Docs: `docs/kernel_profiles/PROFILE_SCHEMA.md` (+`_ZH.md`), `DESIGN.md`
  (+`_ZH.md`), kernel profile templates.

## Data/control-flow difference

```mermaid
flowchart LR
  W1["W1: SELinux permissive"] --> CHK{"sig_enforce non-null?"}
  CHK -- "no / null" --> SKIP["W1s skipped"]
  CHK -- "yes" --> SYS["read /sys/module/module/parameters/sig_enforce"]
  SYS -- "N, ENOENT, read error" --> SKIP
  SYS -- "Y" --> WR["leaf zero write at alias(image+sig_enforce)<br/>3 attempts, verify by sysfs"]
  WR --> VER{"sysfs reads N?"}
  VER -- "no" --> WR
  VER -- "yes" --> DONE["W1s complete"]
  SKIP --> NEXT["w1_only / umh / cred_pin / W2"]
  DONE --> NEXT
```

Invariant: the stage runs only after W1 has made SELinux permissive; it never
aborts the backend, so the existing handoff and enforcing-restore paths stay
unchanged. The write shape is the same childless leaf layout used by the W1p
`init_cred` uid repair (`pc = target - 8`, `right = left = 0`), storing NULL at
`target` (8 bytes).

## Compatibility and rollback

- Schema 4 is the only accepted format, matching the project's no-upgrade
  policy: v1/v2/v3 documents are refused with the schema error. All bundled
  assets are migrated, so the shipped bundle loads; an external v3 copy must be
  re-imported.
- The key is always required; `null` is the explicit "no target" value, and the
  native treats both `null` and `0` as absent (no compiled fallback offset).
- Rollback is reverting the schema-4 migration, the key and the stage call.
  The schema bump is intentional and not backward compatible by design.

## Verification matrix

| batch | check | expected |
|---|---|---|
| extractor | `cargo test --release` in `tools/extract_rs` | all pass; new `sig_enforce` gap-guard and rendering tests pass |
| Kotlin | `./gradlew :profile-core:test` and `:app:testDebugUnitTest` | schema 4 + required key accepted; missing/invalid key refused; golden digests re-frozen |
| native unit | `make -C src native-host-tests` | json_test accepts the key/null and rejects malformed value and schema 3 |
| host dataflow | `make -C src host-attack-dataflow-test` | stage skipped without symbol; write + verify with symbol and `Y`; retry on miss; warning-only failure |
| native build/lint | `make -C src ghostlock`, `make -C src lint-tidy` | zero warnings, 0 findings |
| disassembly | `tools/cmp_disasm.py <baseline> build/native/ghostlock` | attack functions unchanged or reviewed annotations only |
| device | diting 5.10.236 regression (profile lacks `sig_enforce` → skip) | unchanged run; HONOR 6.1.157 device gate deferred until hardware |
| QEMU evidence (root repo) | existing `honor-amg-sigforce-qemu-2026-12-17` run | unsigned/KernelSU LKM load after 8-byte zero at `sig_enforce` |

## Explicitly retained

- `kernelsnitch/`, `LegacyProfileConverter.kt` v1 conversion, and all route /
  waiter implementation files are untouched.
- Existing required keys values, GLK1/wire transport version, and execution
  tuning keys stay unchanged; the profile schema version moves 3 → 4 as a
  deliberate required-key change.
- The `mod-sign` audit event, `kernel_stp` hook, and signature verification
  itself are not modified.

## Verification results (2026-12-17)

- Extractor: `cargo test --release` — all green; the new
  `symbols::tests::sig_enforce_requires_an_eight_byte_gap_to_the_next_symbol`
  passes. Running the extractor on the AMG 6.1.157 Image + its kallsyms emits
  `sig_enforce = "0x245dc60"`.
- Kotlin: `./gradlew --offline :profile-core:test` and
  `./gradlew --offline :app:testDebugUnitTest` — BUILD SUCCESSFUL after
  re-freezing `native-doc-golden.sha256` for schema 4 and updating the
  schema-refusal/asset fixtures.
- Native unit: `make -C src native-host-tests` — all green (json profile test
  covers value/null, malformed value; schema 4 required).
- Golden bundle: `ship_golden_profiles.py --refresh-all` refreshed 68 assets;
  `--check` reports 0 mismatched (one pre-existing unshipped store entry from
  another session remains missing).
- Host data flow: `make -C src host-attack-dataflow-test` —
  `backend_dataflow_test: ok` (skip without symbol, off/absent skip, write +
  retry + verify ordering, best-effort miss).
- Build/lint: `make -C src ghostlock` — zero warnings in changed files;
  `make -C src lint-tidy` — exit 0.
- Disassembly (`tools/cmp_disasm.py` baseline built from `8427ee44` vs worktree):
  `owner_thread` and `waiter_thread` IDENTICAL (strict); `consumer_thread`
  (495), `do_kernel5_fake_lock_route` (386), `do_one_write` (210) LAYOUT-SHIFT
  with equal instruction counts (annotated address operands only);
  `run_main_route_threads` and both multicast workers MISSING in **both**
  binaries — the known missing-symbol control, so the tool prints `RESULT: FAIL`
  on that control alone.
- Device gate: not yet run (no HONOR 6.1.157 unit; the diting profile states
  `sig_enforce = null`, so W1s skips).

## Progress

- [x] Design doc
- [x] Extractor symbol + gap guard + document emission
- [x] Kotlin required symbol validation
- [x] Native profile parser/model + accessor
- [x] Native W1s stage + sysfs probe/verify + host stub/test
- [x] Schema 4 bump: store + bundled assets + templates + fixtures + golden digest
- [x] Docs (schema, DESIGN bilingual, templates)
- [x] Verification matrix commands (device gate deferred)

## Timer-route follow-up (2026-12-18)

The timer route (CVE-2026-98260) now carries the same W1s:

- `src/timer/profile_fields.{c,h}` parse `kernel.symbols.sig_enforce` into
  `timer_profile.sig_enforce` (image_base + offset; null/absent = 0, skipped); the schema-4
  profile already accepted the key.
- `src/timer/timer.c` adds `read_sig_enforce_quiet()` and, in the fake endgame after the SELinux
  pointer write and before the fake-UID repair/handoff, a `stage_write(SIG_ENFORCE_STATIC +
  g_slide, 0, "sig_enforce", ...)` zero plant gated on the sysfs readback (`Y`), with up to
  three readback rounds and a best-effort warning on a miss (matching the native stage).
- Host: `timer profile test` covers null and `0x245dc60` resolution; `make -C src
  native-host-tests` all green; `make -C src timer` zero warnings; `make -C src lint-tidy` exit 0.
- QEMU on the exact AMG 6.1.157 Image with KASLR on: the plant lands the 8-byte zero at
  `image_base + 0x245dc60 + slide`, reaps, and the sysfs readback flips to `N` (`sig_enforce
  cleared`), with the next fake-UID plant and fake-cred child completing without a fault from
  the write. The timer-route device gate remains open.
