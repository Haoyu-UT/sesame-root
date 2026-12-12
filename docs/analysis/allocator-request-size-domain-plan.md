# Allocator request sizes are their own domain

Level: **M** (extractor derivation policy; profile values can change, no wire-format change).
Written and implemented 2026-12-11.

## Why

The timer scan matches `kmem_cache_alloc` trace records on `bytes_req` and `bytes_alloc`
(`include/trace/events/kmem.h` sets them from `s->object_size` and `s->size`). For a cache created
by `kmem_cache_create*(name, object_size, …)`, `create_cache()` copies the argument verbatim into
`s->object_size`; that argument is therefore a per-image **allocator** fact, not `sizeof(T)`.

Until now the extractor tagged `timer_object_size`, `task_alloc_size` and `cred_request_size` as
`Domain::SizeOf` and reconciled them against BTF as if the two answered the same question. When
they disagreed the field went `suspect` and the whole timer block was withheld.

iQOO 12 (`6.1.145-android14-11-maybe-dirty`, GitHub issue #13) is the counterexample: the Image's
`cred_init` calls `kmem_cache_create("cred_jar", 184, …)` — `movz w1, #0xb8` — while its BTF says
`sizeof(struct cred) = 176`, and `prepare_creds` indeed copies 176 bytes. Both facts are true:
176 is the struct layout, 184 is the cache's creation size and what the trace reports. The
cross-domain comparison was the bug. The live guest agrees with the create site
(`/sys/kernel/slab/cred_jar/object_size` = 184, `aliases` = 0); QEMU then runs the timer route
end-to-end with `cred_request_size = 184`, and vr.ko fully armed does not catch it (port record
`external/port/iqoo12-timer-vrko-2026-12-09/`).

A corpus audit of the 77 stored Images (76 before the iQOO entry) found BTF and the create site agree everywhere BTF exists
(5.15/6.1 `cred` = 176; 6.6/6.12 = 184), so this is a new vendor-build class rather than a
corpus-wide rotation. The corpus already carried the other shape of the same class: the vivo
PD2354 `5.10.246-gki` Image creates `cred_jar` with 176 while the 5.10 template says 168 (and
`task_struct` 5056 vs 4736) — there the fallback was a template, and the old code already let the
image win; the iQOO's fallback is BTF, where the old code did not. The fix is still structural:
the earlier a wrong comparison is refused by the type, the less it costs.

## Decision

1. Add `Domain::AllocRequest` (`alloc-request`) to the fact model. It is the size argument of the
   image's `kmem_cache_create*` call — what the trace reports as `bytes_req`/`object_size`.
   `Domain::SizeOf` keeps meaning the layout fact (`sizeof(T)`).
2. Tag `timer.object_size`, `timer.task_alloc_size` and `timer.cred.request_size` as
   `AllocRequest` in `--explain` and in the suspect table.
3. Reconciliation for those three fields, for every kernel family:
   - the image create site is **primary** whenever it derives;
   - a same-value BTF/template fallback is recorded as corroboration (`verified`);
   - a differing BTF fallback is a **warning plus the image value** — never `suspect`, and never a
     reason to drop `sizes`/the timer block. The warning names both domains so the log does not
     read as a contradiction;
   - when the image cannot derive the value, the fallback is emitted and labelled: BTF as a new
     `Source::BtfFallback` (heuristic confidence — it assumes `create_size == sizeof`), the
     release template as `Source::Template`. The one genuine disassembly gap is the 6.4+
     `arch_task_struct_size` shape: the variable's Image bytes are zero (BSS) on every corpus
     image that takes it, so no static site can answer and the label is the honest state.
   `cred_alloc_size` stays a `SlabStride`: it is the create size rounded by the create flags, and
   it was already image-primary.
4. `cache_sizes::read_create` scans **every** create call in the init function and takes the one
   whose first argument materialises the expected rodata name, instead of only the first call.
   Families that create several caches in one init function (`fork_init`) can no longer hide the
   cache behind call order.
5. The QEMU witness reads what the guest says about the same domain:
   `/sys/kernel/slab/<cache>/object_size` and `aliases`, in addition to `/proc/slabinfo`
   (`s->size`). `objects_size != profile request` fails the witness; `aliases != 0` means a
   merged cache, so the trace value is the merged `object_size` and the profile must carry the
   measured value, not the create constant.
6. The corpus test gains per-image oracles: BTF `sizeof` for `cred`, `k_itimer` and
   `task_struct` (the latter only where the size is an immediate) unless the entry's `meta.txt`
   carries an explicit `expect.*` line; and the entry's QEMU `runtime-*.txt` slab lines where
   present (`cred_alloc_size` and the posix request must equal the slab object size, the task
   request must not exceed it) — the only independent oracle for entries without BTF. A new store
   kernel with a vendor quirk fails loudly and must be recorded with its own expectation instead
   of being averaged away.

## Affected files

- `tools/extract_rs/src/fact.rs` — the new domain.
- `tools/extract_rs/src/timer/report.rs` — domain tags.
- `tools/extract_rs/src/timer/facts.rs` — `Source::BtfFallback`.
- `tools/extract_rs/src/timer/derive.rs` — reconciliation, fallback labelling.
- `tools/extract_rs/src/cache_sizes.rs` — scan all create calls; doc update.
- `tools/extract_rs/tests/cache_sizes_ondevice.rs` — BTF oracle and quirk case.
- `scripts/qemu-dump-init.c`, `scripts/qemu-crosscheck-timer.py` — object_size/aliases witness.
- `external/port/iqoo12-timer-vrko-2026-12-09/` — regenerate the extractor verdict for the record.

## Behaviour difference

- iQOO 6.1.145: `cred_request_size` 184 is emitted (was `suspect`, block withheld); `--explain`
  says `alloc-request` / `image` / `derived`.
- Corpus kernels: unchanged values; fields where BTF agreed stay `btf` + `verified`.
- Kernels where the create site is missing but BTF exists: the value is unchanged but its
  confidence drops from `derived` to `heuristic` and its source reads `btf-fallback`.

## Verification

- `cargo test --release` (unit tests) and
  `GHOSTLOCK_IMAGE_DIR=/path/to/external/test-kernels cargo test --release --test cache_sizes_ondevice`.
- The quirk test on the iQOO Image: image create 184, BTF 176, timer block emitted with 184.
  **Result 2026-12-11:** 207 unit tests pass; the corpus test covers every `Image-*` in the store
  (77 images) with the BTF oracle and the entries' QEMU slab text, and the quirk test passes
  against the exact iQOO Image (`cred = 184/192`, `alloc-request` rows as designed). The fixed
  binary emits the iQOO timer block with `request_size = 184` and no `--timer-layout`. The new
  QEMU witness (`OBJECT` lines) passes all three `object:` checks on the diting 5.10.236 store
  entry.
- Re-run the iQOO QEMU timer lab with the regenerated profile if the image is present; the
  witness must report `object_size = 184`, `aliases = 0`.
- No native or profile-format change, so `cmp_disasm` and a device gate do not apply.
