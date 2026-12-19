# Unknown SoC physical layout fails closed — plan (2026-12-19)

**Status: implemented (2026-12-19), operator-approved; verification recorded below.** Branch
`document` @ `4be6bc9f`; port repo `main` @ `8ecc9b7`. Motivation and evidence: issue #50 (Motorola Moto G04, Unisoc T606,
`5.15.178-android13-8-00006-g0c6055fd2d8b-ab13363910`), memo in the port repository
`external/github_error_reports/5.15.178-android13-8-00006-g0c6055fd2d8b-ab13363910/README.md`.

## Current baseline

`ResolvedAddresses::init_for_soc` (`src/core/memory/address_space.cpp`) applies a compiled
physical pair to every family that does not supply one:

| family | load when the profile is null | offset when the profile is null |
|---|---|---|
| MediaTek | refused (`EINVAL` at `init_for_soc`) | `P0_PHYS_OFFSET` (the app requires it; the native does not) |
| Google/Tensor | `KIMAGE_TEXT_BASE - MTK_VADDR_BASE` | `P0_PHYS_OFFSET` |
| Xring | `XRING_KERNEL_PHYS_LOAD` | `P0_PHYS_OFFSET` |
| Qualcomm (`6.12.*` uname) | `QC_GKI_6_12_PHYS_LOAD` | `P0_PHYS_OFFSET` |
| Qualcomm (other) | `P0_KERNEL_PHYS_LOAD` | `P0_PHYS_OFFSET` |
| **unrecognised SoC** | **`P0_KERNEL_PHYS_LOAD`** | **`P0_PHYS_OFFSET`** |

`detect_target_soc` returns `SocFamily::Qcom` as its fall-through. On the issue #50 Unisoc T606
(`ro.soc.manufacturer=Unisoc`, `ro.soc.model=T606`, `ro.board.platform=ums9230`) it logged
`soc: qcom/other` and placed every `data_alias()` `0x27f80000` too high. QEMU on the exact Image
reproduced both sides: with the LK load `0x80080000` the multicast route writes
`selinux_state`; with the fallback `0xa8000000` the route is clean and the write misses.

The app mirrors the native rule in `app/.../domain/model/PhysicalLayout.kt` (`physRule`): only
MediaTek required a pair; every other string — including an unrecognised SoC — was `Defaulted`,
so generation and import accepted the profile the native then mis-resolved.

## Goals and constraints

- Only an **explicitly detected Qualcomm** keeps a compiled physical default
  (`P0_KERNEL_PHYS_LOAD` / `QC_GKI_6_12_PHYS_LOAD` and `P0_PHYS_OFFSET`).
- Every other family — MediaTek, Google/Tensor, Xring, and an unrecognised SoC — must carry
  **both** `phys.load` and `phys.offset` in the profile; otherwise `init_for_soc` returns `-1`
  (`EINVAL`) and the app rejects the document (or stops generation).
- `detect_target_soc` recognises Qualcomm from explicit markers only
  (`qualcomm`, `qcom`, `qti`, `snapdragon`; or model/board-platform prefix
  `sm`/`sdm`/`msm`/`qcs`). Anything else is `SocFamily::Unknown`.
- The app's `physRule` and generation/import verdicts match the native for every family.
- Update the issue #50 candidate profile to state its derived offset `0x80000000` explicitly
  (the DTB `/memory@80000000` in `meta.txt`; no longer left null).

Non-goals:

- No change to routes, waiters, stack arithmetic, race windows, GLK1/HOCON format, profile
  schema, extractor CLI, or timer tool.
- No change to the golden-profile set membership.
- No new Unisoc extractor source (`--phys` remains the operator input); only a docs note on how
  to fill the pair.

## Changes

| file | change | reason |
|---|---|---|
| `src/core/memory/address_space.h` | add `SocFamily::Unknown` (last enum value); declare a pure `classify_soc_properties(manufacturer, model, board_platform)` helper | make the detector host-testable and give the fall-through a name |
| `src/core/memory/address_space.cpp` | detector: explicit Google/MTK/Xring (unchanged) → explicit Qualcomm → `Unknown`; host (non-Android) branch returns `Unknown` (tests call `init_for_soc` explicitly); `init_for_soc`: non-Qualcomm without `phys.load` **or** without `phys.offset` → `EINVAL`; drop the Google/Xring default branches (now unreachable); `soc_name`: `Unknown` → `"unknown"`; update `QC_GKI_6_12` selection to the explicit-Qcom branch | fail closed; one default owner: Qualcomm |
| `src/core/tests/address_space_test.cpp` | add Unknown vectors: no pair `EINVAL`, load-only `EINVAL`, offset-only `EINVAL`, lion pair resolves (alias `(off + 0x80000) | P0_PAGE_OFFSET`); MediaTek load-only now `EINVAL`; Google/Xring null now `EINVAL`; `classify_soc_properties` vectors for QTI/SM8475/taro→Qcom, Mediatek/MT6897→Mtk, Google/Tensor G4→Google, Xring/O1→Xring, Unisoc/T606/ums9230→Unknown, blank→Unknown | pin the contract |
| `app/.../domain/model/PhysicalLayout.kt` | `isQualcommSoc` adds `qcom` and model prefixes `sm`/`sdm`/`msm`/`qcs`; add `isGoogleSoc` / `isXringSoc` mirroring the native detector; `physRule`: `isQualcommSoc` → both `Defaulted`, everything else → both `Required`; update the doc comments | keep app verdict == native verdict |
| `app/src/test/.../PhysicalLayoutTest.kt` | Qualcomm (`QTI SM8475`, `Qualcomm SM8650`, `SM8475`) defaulted; MediaTek, Tensor, Xring, Unisoc T606, Exynos 2400, blank required both; keep generation/import parity and timer-only exemption over all families | pin the mirrored contract |
| `app/.../ui/GhostlockViewModel.kt` + `strings.xml` / `values-zh/strings.xml` | when generation stops on an incomplete pair, keep the MediaTek notice for MediaTek and use a platform-neutral required-pair notice otherwise (plain message, no vendor_boot/dtbo hint) | the current MediaTek text is wrong on an unrecognised SoC |
| `app/.../docs/kernel_profiles/PROFILE_SCHEMA.md` + `_ZH.md` | state the pair rule: compiled defaults exist only for Qualcomm; other families require both halves | reference stays truthful |
| port repo `external/test-kernels/5.15.178-.../profile.conf` | `offset = "0x80000000"`; header `fact_sources` updated; `meta.txt` `profile` sha256 and note updated | the issue #50 candidate must pass the new import rule |
| port repo issue #50 memo | record the product-side fix landed and the candidate profile now carries both halves | evidence trail |

## Data flow difference

```mermaid
flowchart LR
  A[profile devices.phys] --> B{detect_target_soc}
  B -->|explicit Qualcomm| Q[init_for_soc: profile value or Qualcomm default]
  B -->|MTK / Google / Xring / Unknown| R[init_for_soc: both halves required]
  R -->|missing either| E[EINVAL: run refused before any route]
  R -->|both present| U[use profile load/offset]
  A -. same rule .-> C[app physRule / generationPhysComplete / physPairErrors]
```

Before: an unrecognised SoC passed through `Q` with `P0_KERNEL_PHYS_LOAD = 0xa8000000`; the
run proceeded and W1 failed with `route returned clean but the write did not verify`.
After: it passes through `R`; a profile without both halves is refused at import/generation and
at the native's address-resolution step, and a profile with both resolves using its own values.

No invariant inside a route changes: `data_alias_checked` arithmetic and its callers are
untouched; only the inputs `kernel_phys_load` / `phys_offset` are now either profile-supplied or
Qualcomm-defaulted.

## Compatibility and rollback

- Bundled golden profiles on Qualcomm devices (diting `QTI SM8475`, OnePlus `QTI SM8750`,
  houji/myron/pandora etc.) keep their compiled defaults; `LOADNULL` profiles remain valid.
- Bundled MediaTek and Google profiles already carry both halves (`LOADOFF`); they continue to
  import. Any external MediaTek profile with only `load` was already rejected by the app's rule
  and is now also rejected by the native.
- An unrecognised-SoC external profile with null/partial pair stops working; this is the
  intended fail-closed change (issue #50's profile is updated to carry both).
- Rollback: revert the two commits (native, app/profile). No persisted state or wire format
  changes.

## Verification matrix

| check | command | expected |
|---|---|---|
| native host tests | `source env.sh && make -C src native-host-tests` | all pass, including the new vectors |
| NDK build | `source env.sh && make -C src ghostlock` | zero warnings |
| lint | `make -C src lint-tidy` | 0 findings |
| attack-path instruction counts | `python3 tools/cmp_disasm.py <baseline> build/native/ghostlock` | per-target counts unchanged (known missing-symbol control only) |
| app unit tests | `cd external/ghostlock-app && JAVA_HOME=~/Android/jdk-25 ./gradlew --offline :app:testDebugUnitTest` | all pass |
| issue #50 profile | `python3 tools/ship_golden_profiles.py --check` (port repo) | unchanged 70 bundled / 14 exempt; candidate not bundled |
| QEMU exact-image gate | issue #50 Image + lion profile (both halves) vs null-pair variant, with the native host/guest harness | with pair: `selinux_state` write lands; null pair: refused before the route (previously clean-and-missed) |
| device smoke | native `--load-prebuilt-profile ... --probe-stride` on diting (QTI SM8475), OnePlus 13T (QTI SM8750) and POCO X6 Pro (Mediatek MT6897); record in the port repo `external/port/unknown-soc-fail-closed-2026-12-19/` | Qualcomm offset-null: `soc: qcom/other`, probe exit 0 (both devices); MTK offset-null: `EINVAL` rejection before the probe (`rc=255`); MTK pair present: `soc: mtk`, probe exit 0 |

## Explicitly kept

- `data_alias_checked`, `P0_PAGE_OFFSET`, and every route/waiter/race/payload/exec file.
- `profile/model.h` `KernelMisc` optional fields and JSON/HOCON wire format.
- `kernelsnitch/`, `LegacyProfileConverter.kt`, extractor `--phys` semantics.
- Google/Xring constants in `kernel::` remain for `target_constants_test`; they are no longer
  applied as runtime fallbacks.

## Progress

- [x] plan approved
- [x] native change + host tests (`address_space_test: ok`, `native-host-tests` all pass)
- [x] app rule + tests + strings + docs (`:app:testDebugUnitTest` pass)
- [x] issue #50 profile + memo (candidate profile carries `offset = "0x80000000"`)
- [x] verification matrix (NDK 0 warnings, lint-tidy exit 0, `cmp_disasm` same per-target
      instruction counts with LAYOUT-SHIFT address operands and the known MISSING control,
      device gate recorded in `external/port/unknown-soc-fail-closed-2026-12-19/`)

## Extractor layer added (2026-12-19)

The same rule now also lives at extraction time (approved follow-up, no separate plan):
`ghostlock-extract --soc-family` makes a non-Qualcomm GhostLock document with an incomplete
physical pair fail closed — it emits the loadable timer-only document when a timer block was
derived, or exits 8 and writes no profile when none was. MediaTek additionally emits
`info: sidecar_required=vendor_boot,dtbo` (the app's required prompt offers attach/skip with the
outcome stated, and the existing phys-prompt skip labels were made explicit). `--phys-offset`
supplies the DRAM base explicitly when no image does. The app passes the device's family on
every parse. Host corpus verification: all test-kernels supersets still match
(`options_ondevice`), golden shipping `--check` unchanged (70 bundled / 14 exempt). On-device
UI-driven derivation on diting (Qualcomm) and POCO X6 Pro (MediaTek), with and without the
extra images, is recorded in `external/port/extractor-phys-fail-closed-2026-12-19/`.
