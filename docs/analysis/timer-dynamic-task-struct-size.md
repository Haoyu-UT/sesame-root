# Timer route — the dynamic `task_struct` size (`android_arch_task_struct_size`) and the boot command line

**Status: extractor fix, timer-tool fail-closed fallback removal and app prompts implemented
2026-12-19; QEMU harness defaults updated.**
Found on the OPPO A5 Pro 5G (`CPH2695`, `6.18.21-android17-5-o-g4db87b1471c8-4k`, issue #21).

## Problem

A `CONFIG_GKI_DYNAMIC_TASK_STRUCT_SIZE=y` Image does not create its `task_struct`
slab cache with `sizeof(struct task_struct)`. The kernel:

1. `start_kernel()` → `setup_arch_task_struct_size()` sets
   `arch_task_struct_size = sizeof(struct task_struct)` (= 4736 on CPH2695);
2. `parse_early_param()` runs the early parameter
   `android_arch_task_struct_size=<bytes>` (`task_struct_vendor_size_setup()`,
   `init/main.c` 910–931, compiled only under that config): `memparse()` the
   value, reject it when `> CONFIG_GKI_TASK_STRUCT_VENDOR_SIZE_MAX` (1280
   here), and set `arch_task_struct_size = sizeof(struct task_struct) + size`;
   last valid token wins, invalid tokens leave the previous value, a bare
   token has no value and is ignored;
3. `fork_init()` creates `task_struct` with `kmem_cache_create_usercopy(...,
   arch_task_struct_size, ...)`.

So the cache object size is a **per-boot constant selected by the kernel
command line** (`bytes_req = s->object_size = 4736 + delta`; `bytes_alloc =
s->size`, SLUB-rounded). The extra vendor bytes are appended after the struct;
no `task_struct` field offset changes.

The extractor previously emitted `timer.task_alloc_size = sizeof(struct
task_struct)` (BTF fallback, labelled heuristic) because the Image has no
create-site immediate. On CPH2695 the vendor_boot DTB `/chosen/bootargs`
carries `android_arch_task_struct_size=512`, so the device's cache is
**5248** (0x1480). At the time `timer.c`'s `scan_task_allocs` accepted
`TASK_ALLOC_BYTES` (profile value) or `TASK_ALLOC_ALT` (0x1640 = 5696, an
inherited fallback), so 5248 matched neither: `task_recs=0` ×4 and the fake
stage's `R && task && hello_ok` gate failed as `cred leak failed` even when
the cred leak worked. The QEMU gate missed it because the harness passed only
`sched_proxy_exec=0`, not `android_arch_task_struct_size=512`.
`TASK_ALLOC_ALT` has since been removed (below): the profile's
`task_alloc_size` is now the only accepted size and a mismatch fails closed.

The same mechanism is in every 6.x Image with that config in the store
(6.6.118/6.6.127, 6.12.x, 6.18.21); the profiles derived before this fix
carry the `sizeof` fallback and should be re-derived with their `vendor_boot`
before being trusted.

## Tool side — `TASK_ALLOC_ALT` removed (fail-closed, 2026-12-19)

`src/timer/timer.c` carried an inherited hard-coded fallback:

```c
#define TASK_ALLOC_ALT 0x1640ULL
```

Its comment called it "0x1440 rounded up" (0x1440 = BTF `sizeof` 5184 on
6.12; 0x1640 = 5696 = 5184 + 512). That is exactly the runtime size produced
by `android_arch_task_struct_size=512`, so the fallback silently masked a
stale profile on the 6.12.23/30/38 (5696) kernels: the old profile (5184)
still found the task through `TASK_ALLOC_ALT` (confirmed in QEMU and on the
myron 6.12.23 device). It never covered 6.12.69 (6208 = 5184 + 1024) or
6.18.21 (5248 = 4736 + 512), where the wrong profile already failed.

The macro and every use are removed. `scan_task_allocs()` (both the older
`req`/`alloc` and the 6.18 `req2`/`alloc2` layouts) and `diag_task_scan()`'s
`size-match` label now match only `TASK_ALLOC_BYTES` — the profile's
`task_alloc_size`. A profile whose value disagrees with the runtime
allocation finds no task (`task_recs=0`) and the fake stage fails closed with
`cred leak failed`; there is no second accepted size.

Gates and QEMU checks (2026-12-19, current `src/timer` build):

- `make -C src timer`: zero warnings; `make -C src native-host-tests`: all
  pass; `make -C src lint-tidy`: exit 0.
- `build/native/ghostlock` unchanged (md5 `da91fb8e…`); `cmp_disasm.py` shows
  the five present functions IDENTICAL (strict) and the three known
  missing-symbol controls (base=False cur=False).
- QEMU (`scripts/qemu-timer-run.sh`, exact Images, `fake` mode; the guest
  `task_struct` objsize follows `android_arch_task_struct_size=`):

| Image | bootarg | guest objsize | profile `task_alloc_size` | result |
|---|---|---|---|---|
| 6.12.23 myron g5a0 | 512 | 5696 | 5184 (old) | `task_recs=0` ×4 → `cred leak failed` (previously passed via ALT) |
| 6.12.23 myron g5a0 | 512 | 5696 | 5696 (new) | `task_recs=1` → leak passes |
| 6.12.69 myron g43b | 1024 | 6208 | 6208 (new) | `task_recs=1` → leak passes (old 5184 fails) |
| 6.18.21 CPH2695 | 512 | 5248 | 5248 (new) | `task_recs=1` → leak passes (old 4736 fails) |

The myron 6.12.23 device run before the removal showed the old profile
passing via ALT (`task_recs=1`); the QEMU rows above reproduce both sides of
the device behavior. After the removal, the same device A/B with the APK's
`libtimer.so` (md5 `f8d91b5c510e3fb25e4671e6210beacf`, build 1148) failed the
old 5184 profile (`task_recs=0` ×4 → `[-] cred leak failed`, exit 1, SELinux
still Enforcing) and completed the new 5696 profile (`task_recs=1`,
`[+] child verify round=1 uid=0 euid=0`, `HANDOFF-SUMMARY handoff=ok
target=ksu`, `[+] done; fake cred page held by this process until reboot`).

## Which cmdline facts matter (and how the Image tells us)

The extractor evaluates a predicate per cmdline-dependent field from Image
facts (IKCONFIG + disassembly), and only then requires the command line:

| fact | predicate (Image facts) | consumer |
|---|---|---|
| `timer.task_alloc_size` | `CONFIG_GKI_DYNAMIC_TASK_STRUCT_SIZE=y`, or `fork_init` loads the `arch_task_struct_size` variable (`cache_sizes::derive`) | a timer block is emitted (`Verdict::Vulnerable`) |
| `sched_proxy_exec` | `CONFIG_SCHED_PROXY_EXEC=y` (or the `__sched_proxy_exec` static-key symbol when IKCONFIG is absent) **and** `timer.trigger == killable` | a timer block is emitted |

If IKCONFIG is absent the predicates are treated as unknown, not false, and a
`killable`/dynamic Image fails closed: without IKCONFIG the built-in
`CONFIG_CMDLINE` (FORCE/EXTEND) and `CONFIG_GKI_TASK_STRUCT_VENDOR_SIZE_MAX`
cannot be read. A runtime `/proc/slabinfo` measurement
(`--timer-runtime-facts`, `slab.task_struct.objsize`) settles the dynamic
size when the command line is not available and is validated against
`[sizeof, sizeof + CONFIG_GKI_TASK_STRUCT_VENDOR_SIZE_MAX]` (SLUB rounding to
the 64-byte cache line allowed).

## Command-line carriers and completeness

Android boot header v3/v4 splits the kernel command line across:

- the boot image header `cmdline` (empty on CPH2695),
- the `vendor_boot` header `cmdline` (CPH2695: `bootopt=… buildvariant=user`),
- the bootloader-provided DTB `/chosen/bootargs` (vendor_boot's embedded DTBO;
  on CPH2695 this is where `sched_proxy_exec=0 android_arch_task_struct_size=512`
  live; `dtbo.img` overlays can also carry `/chosen/bootargs`, and when
  vendor_boot has `dtb_size=0` the DTB must come from `dtbo`),
- the Image's built-in `CONFIG_CMDLINE`, composed as in
  `drivers/of/fdt.c` `early_init_dt_scan_chosen()`: `FORCE` uses the built-in
  alone; `EXTEND` prepends it to the bootloader line; otherwise the bootloader
  line replaces it, and the built-in applies only when the bootloader line is
  empty.

The bootloader concatenates them; the kernel early-param handlers parse the
merged line with the last valid token winning. Tokens after `--` are init args.
A carrier that was not supplied could carry a token that overrides the one
seen, so the extractor treats the carriers as **complete** only when:

- `CONFIG_CMDLINE_FORCE=y` (built-in known and authoritative), or
- the input is a v3/v4 boot image (`boot.header_version`) **and** `vendor_boot`
  was supplied and parsed, with a parsed DTB bootargs section (when
  `dtb_size=0`, a parsed `dtbo` is required instead), and every supplied
  dtbo/vendor_boot parse succeeded.

A raw kernel Image input has no boot header and therefore cannot settle the
command line; it is refused for cmdline-dependent facts with a message asking
for `boot.img` and `--vendor-boot`.

## Implementation

- **`cmdline.rs`** (new): `BuiltinCmdline::from_config` (IKCONFIG
  `CONFIG_CMDLINE`, `CONFIG_CMDLINE_FORCE`, `CONFIG_CMDLINE_EXTEND`),
  `CmdlineEvidence::effective()` (kernel composition) and
  `require_complete_reason()`, kernel-faithful `memparse()`,
  `android_arch_task_struct_size_decision()` (last valid wins, bound
  `CONFIG_GKI_TASK_STRUCT_VENDOR_SIZE_MAX`, `--` stops), `vendor_size_max()`,
  `resolve_task_struct_bootarg()`. Unit tests cover the radix/suffix parsing,
  invalid/duplicate/bare tokens, `--`, cross-fragment order, the FORCE/EXTEND/
  default composition, and the resolve gate.
- **`boot.rs`**: `BootImage.header_version: Option<u32>` (3/4 for a boot image,
  `None` for a raw Image/gzip).
- **`vendor_boot.rs`**: `VendorBootCmdline.has_dtb` (`dtb_size > 0`) so the
  extractor knows when the base DTB must come from `dtbo`.
- **`main.rs`**: `collect_cmdline_evidence()` replaces
  `collect_cmdline_sources()`; the proxy guard and the new
  `task_size_guard` both require complete carriers when their predicate is
  true; the dynamic task size is passed into the timer analysis as
  `Options.task_struct_bootarg`; the facts-only exit 6 path reports either
  guard.
- **`timer/derive.rs`**: `Options.task_struct_bootarg`,
  `Analysis.task_struct_dynamic`/`task_struct_base`; when the Image is dynamic
  and the bootarg resolved, `task_alloc_size = sizeof + delta` with
  `Source::Bootarg` (`bootarg`; fact table source `bootloader`) and an
  `info:` line; when not resolved the existing BTF-fallback warning stays and
  the main guard omits the timer block. `verify_runtime()` reconciles a
  runtime slab line with the dynamic size through
  `reconcile_dynamic_task_slab()`: with a bootarg it must agree (a
  disagreement fails the analysis); without one it adopts the measured slab
  within the configured range. Unit tests cover the reconciliation cases.
- **`timer/facts.rs` / `timer/report.rs`**: `Source::Bootarg`.

## Verification (2026-12-19)

- CPH2695 `boot.img` + `vendor_boot.img` (+ `dtbo.img`) derives
  `[task_alloc_size = 5248]` and logs
  `info: timer: task_alloc_size: dynamic task_struct: sizeof 4736 + android_arch_task_struct_size=512 -> 5248 (boot command line)`;
  the conf is byte-identical to the hand-corrected
  `cph2695-17.0.0.101-timer-5248.conf` (both the `.100` and `.101` images).
- `boot.img` alone (no `vendor_boot`) and a raw Image + `vendor_boot` +
  `dtbo` both omit the timer block and exit 6 with the guard message naming
  the missing carrier.
- `--timer-runtime-facts` with `slab.task_struct.objsize = 5248` corroborates
  the bootarg; with `4736` it fails the analysis (`disagrees with the boot
  command line's dynamic size 5248`).
- A 5.10.236 diting `boot.img` (static task size, no proxy-exec config, no
  `vendor_boot`) still derives its timer block unchanged.
- `cargo test --release --offline`: 238 lib tests + integration tests pass.

## Store and harness (2026-12-19)

The fail-closed carrier rule changes how the test-kernel store is regenerated:
the harness (`tests/common/mod.rs`) now prefers a stored `<entry>/boot.img` as
the extractor input (falling back to the raw `Image-*`), because only the boot
container carries `header_version` and the boot header cmdline. The 18
cmdline-dependent store entries (all 6.12.x, 6.6.118, 6.6.127, 6.18.21) now
carry `boot.img`; the entries that lacked a `vendor_boot` sidecar (the myron
and pandora 6.12.x builds) got one (`vendor_boot.img` + `dtbo.img`, fetched
from the same OTA as the boot image), and their supersets were regenerated:
`task_alloc_size` became 5696 for the 6.12.23/6.12.30/6.12.38 builds that
carry `android_arch_task_struct_size=512`, 6208 for the 6.12.69 myron
(`=1024`), 5248 for CPH2695 (`=512`), and stayed 4800 for 6.6.118/6.6.127
(`=0`) with source `bootarg`. The bundled golden assets missing the new value
were refreshed with `ship_golden_profiles.py --refresh-all --only …`.

## Open

- **QEMU harness (image-derived mode implemented 2026-12-19):** `scripts/qemu-timer-run.sh
  --entry <store-entry>` (or `--boot <boot.img> --vendor-boot <vendor_boot.img> --dtbo
  <dtbo.img> --device <codename>`) runs `ghostlock-extract` with `--kernel-out`,
  `--document-out` and `--qemu-info-out`, passes the image's own bootloader command
  line (`sched_proxy_exec=0`, `android_arch_task_struct_size=512`, …) while the
  kernel applies its built-in `CONFIG_CMDLINE` itself, and chooses `-cpu max` from
  `CONFIG_ARM64_BTI_KERNEL=y` (else `cortex-a57`). Verified on the CPH2695 6.18.21
  entry with no manual `EXTRA`/`CPU`: guest `task_struct` 5248, leak `task_recs=1`
  and fake mode starts; the full `/proc/cmdline` is printed in the guest markers.
  The legacy explicit `<Image> <document.json>` mode and its `sched_proxy_exec=0`
  default are unchanged. Re-gating the `.101` Image is still open.
- **App (prompt done 2026-12-19)**: when a cmdline-dependent timer guard
  (`CONFIG_GKI_DYNAMIC_TASK_STRUCT_SIZE=y` or `CONFIG_SCHED_PROXY_EXEC=y` +
  killable) is blocked on the carriers, the extractor emits
  `info: sidecar_required=vendor_boot` (then `dtbo` if vendor_boot has no
  DTB; `boot` for a raw Image), and the app raises a required-image prompt on
  any SoC — before the timer-only decision on a patched-native image (where
  the pass otherwise exits 6 as "kernel already fixed the vulnerability") and
  before the phys prompt on a vulnerable one. Skipping proceeds with the
  extractor's verdict.
- **OTA path unified (2026-12-19)**: the app's outdated pure-Kotlin OTA
  extractor (boot + xbl_config only) is no longer used for OTA URLs; the URL
  goes straight to `ghostlock-extract` (the Android build enables the
  `payload-extract/http-rustls` `http` feature), the same code path as local
  `payload.bin` / OTA ZIP inputs. `payload::analysis_partition_names` now
  pulls `vendor_boot` and `dtbo` alongside `xbl_config`/`uefi` when the
  payload carries them, and the extractor removes its `--work-dir` temp tree
  when the pass ends. On the issue #49 OTA URL, one pass now extracts
  `boot`, `vendor_boot`, `dtbo`, derives the 4800-byte dynamic task_struct
  size from the vendor_boot cmdline, and emits the timer-only profile with
  no prompt. The old Kotlin `data/ota` package is unreferenced (left in
  place pending removal).
