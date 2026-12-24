# Pipe R/W carrier — a node-free kernel R/W backend shared by GhostLock and the timer route

Level: **L** (attack-critical path: a new kernel R/W carrier, a profile-schema addition, extractor
and app changes, and a new endgame mode for the timer route). Operator approval is required before
any code; this document is the design.

**Status (2026-12-25): implemented (S1–S3 core) and gated end-to-end on QEMU and three
devices for both routes (see *Gate record* below). Still open: the real SM-X920
(`X920XXUBEZJ5`) device run before that profile is marked supported; S4 (goldens / legacy
carrier removal).**

Implementation record (2026-12-25):
- `src/core/support/pipe_rw.{c,h}` + `umh_core.{c,h}` are linked into both
  `libghostlock.so` and `libtimer.so`; `kernel.pipe` is derived (BTF or the 5.10 template)
  and validated; all four profile parsers/validators read it.
- GhostLock: `umh_stage_pipe` runs before the legacy `umh_stage` and returns to it on any
  pre-install failure. The marker page is verified through the existing `umh.delivery`
  sysctl oracle (one field the plan text expected to drop; both carriers share it), then
  installed by one page-free Value write and used for the UMH host patch through
  `umh_core`. The legacy carrier stays as the fallback.
- QEMU gate on the SM-X920 Image (`/tmp/x920-qemu/out-pipe3`, `nokaslr`, Samsung boot
  patches): pipe located (`cands=2`), candidate 0 verified through the poolsize probe,
  install write landed in a parked child, pipe R/W patched the binder host, the helper ran
  as uid 0 in kernel context and the handoff core ran to `HANDOFF-SUMMARY
  handoff=manager-not-ready targets=0` (no ksud staged in the gate; same rung state as the
  prior carrier run). No pipe/sysctl/host-restore warnings.
- Timer: `kdp` mode implemented (early trace-slide capture, pipe verify/install plants,
  scratch argv/envp, selinux byte, `umh_core`, KDP handoff script, verdict). The extractor
  emits the timer block on KDP when pipe+umh+slide_leak derive (verified on the SM-X920
  Image: `valid=true timer_supported=true`); the app selects mode `kdp` on a KDP document.
  Its device run (and a timer QEMU gate) is the remaining gate.

Gate record (2026-12-25 evening; evidence and excerpts in
`external/port/pipe-umh-gates-2026-12-25/README.md`):
- **QEMU SM-X920 `6.1.162`** (+ `--vendor samsung` boot patches, KernelSU-Next v3.4.2 ksud
  staged): GhostLock select_stack/native and multicast/compat both `CHAIN-VERDICT ok`
  (`out-pipe6` final binary, `out-pipe4`); timer `kdp` mode `CHAIN-VERDICT ok`
  (`timer-kdp9` final binary).
- **Devices** (GhostLock pipe stage / timer `kdp` mode): diting `5.10.236` both PASS;
  POCO `6.1.138` both PASS (late-loaded KernelSU); OnePlus 13T `6.6.66` both PASS
  (GhostLock late-loaded ReSukiSU; timer run on a same-boot root with `core_ctl
  min_cpus=6` — the 13T pauses cores to 2–4 by default and the plant layout planner fails
  closed without enough active cores).
- **Fixes found by the gates** (all code, tests pass):
  1. `pipe_rw.c` locate matches `bytes_req == info_size` and `alloc >= bytes_req`; arm64
     5.10 has no kmalloc-96/192 buckets (176 B → kmalloc-256). `pipe.rs` uses
     `kmalloc_bucket_5_10` for 5.10.
  2. arm64 5.10 `VMEMMAP_START` = `-VMEMMAP_SIZE - SZ_2M` (`0xfffffffeffe00000`), 6.1+ is
     `0xfffffffe00000000`; `pipe.rs::vmemmap_start_for` + test. The wrong page pointer was
     the diting `__arch_copy_to_user` oops.
  3. Perf slide cross-check residual window 64 KiB → 4 KiB (other 2 MiB text regions voted
     for their own base on diting).
  4. `scripts/qemu-timer-full.{sh,init.c}`: `--mode kdp`, kdp rungs/terminal marker,
     binderfs, tracefs mounted after policy load with `mode=0755,gid=3012` (Samsung-shell
     policy denies event `id` files under enforcing).
  5. Timer KDP: `pipe_rw_prepare_hinted()` (pairing-derived `mm_page_alloc` id when the id
     file is unreadable), retain the last good helper-log read across the enforcing
     restore, `kernelsu` first-line match, KDP branch runs before `leak_cred` and after
     `ensure_pool()/ensure_raw()`.
  6. `calibrate_base` histogram 64 → 32 768 buckets (a rooted OnePlus boot dropped the true
     base and accepted a 31-vote wrong one, breaking `phys_offset`).
  7. Lab docs for non-KDP rigs are `--umh` documents with `umh.slide_leak` injected from
     `timer.sites.timer.offset`; the 13T needs `core_ctl min_cpus=6` (root) for the timer
     plant layout.

Related reading: `kdp-umh-root-stage-plan.md` (the current carrier + UMH stage),
`kdp-delivery-oracle-plan.md` (the delivery probe), `phys-slide-oracle-plan.md` (the KDP runtime
slide leak), `timer-w3-app-delivery-plan.md` (timer tool delivery), and the SM-X920 memo in the
private root repo (`external/github_error_reports/6.1.162-android14-11-abX920XXUBEZJ5/README.md`).

## 1. Problem

Both working kernel writes on our targets need the same second-stage primitive: **arbitrary
kernel read/write after the first controlled write**.

- **GhostLock** (CVE-2026-43499). On KDP images the credential endgames are blocked, so the
  endgame is the **KDP-safe UMH stage**: patch a static kernel work item (`key_gc_work` or
  `binder`) into a `subprocess_info` whose `work.func` is `call_usermodehelper_exec_work`, queue
  and trigger it, and let the kernel's own helper run the root script as uid 0 in kernel context.
  The I/O that patches the host item is currently the **carrier engine**: one page-free route
  write puts two forged miscdevices C and D at the head of `misc_list` (carrying the minors of two
  real selected `/dev` nodes), and `simple_attr` reads/writes on the carrier fds give arbitrary
  8-byte R/W. On SM-X920 (issue #15: `6.1.162-android14-11-abX920XXUBEZJ5`, KDP + RKP + DEFEX,
  `PANIC_ON_OOPS=y`) that pipeline failed on device:

  | stage | SM-X920 device result (11 fresh boots) |
  |---|---|
  | W1 (SELinux pointer write) | 11/11 OK |
  | delivery probe write | 11/11 OK |
  | delivery probe redirect | **8/11 reset** |
  | UMH carrier insert (page-free write) | **3/3 reset** (every run that reached it) |

  No oops text exists (`pstore` empty); the second-stage routes fail under `PANIC_ON_OOPS=1`.
  The page-payload route (`commit`/strip-clobber class) is probabilistic on every rig; on this
  device it is fatal and it is not the only weak point.

  Independently, the carrier's **node selection is unsafe**. `carrier_nodes::select_runtime`
  picks the alphabetically first two app-openable major-10 character nodes (hiding only exact
  names `ashmem`, `metis`, `ssc_screenshot_info`); there is no idleness or ownership check. On
  `gts10u` it deterministically chooses `/dev/ashmem_ignore_unset_prot_exec` (minor 121) and
  `/dev/ashmem_ignore_unset_prot_read` (minor 122) — vendor C-ashmem nodes. The forged C/D adopt
  those minors at the head of `misc_list`, so **any** open of those real nodes while the carrier
  is live matches the forged fops first. A QEMU run with a 500 µs ambient opener and `-smp 8`
  reproduced this deterministically: `T119 Comm: amb-open` faulted in `simple_attr_read`
  (`x8 = C.minor`), `Kernel panic - not syncing: Oops`, plus a concurrent `list_add corruption`.

- **Timer route** (CVE-2026-98260). The timer plant already works on this kernel (the timer
  analysis on the SM-X920 Image is `Vulnerable`; the trigger is `killable`; the extractor
  derived its block on 2026-12-17). Its two existing endgames in `src/timer/timer.c` are
  credential writes (`real`: one zero write to the child's real cred; `fake`: a fake full-cap
  cred in the reclaimed page), and both are blocked on KDP (`CONFIG_KDP=y`/`KDP_CRED=y`): the
  fake cred panics in `security_integrity_current`, and the real cred jar is read-only. That is
  why `extract_rs` suppresses the timer block whenever `kdp_source.is_some()`
  (`main.rs` ~1106; the gates in `validate.rs` and `profile-core` mirror it).

- **The reference.** `MocLG/Time-My-Galaxy` (GPL-2.0-only) implements CVE-2026-98260 on Samsung
  One UI 8.5/9 kernels, with a `payloads/X920XXUBEZJ5/profile.json` derived from the **same**
  Image we hold (`source.kernel_sha256 = b8c217db…`), and its sibling build `X920XXSBEZK3` on
  the same SM-X920 (plus `X926BXXUBEZK4`) is hardware-verified. Its KDP-safe endgame is the same
  UMH workqueue splice we use. Its R/W is **not** a miscdevice: its default path creates a pipe
  it owns, points `pipe_inode_info->bufs` at a page it controls, and uses `read()`/`write()` on
  its own pipe fds as arbitrary kernel R/W. No minor matching, no shared `/dev` node, no ambient
  open window. (Its older `krw` fallback hijacks `/dev/uhid`'s static `miscdevice.fops` in place
  and needs C-ashmem symbols; that path is not what this plan takes.)

**Goal.** Replace the miscdevice carrier with one **own-pipe R/W carrier** used by both routes:
one controlled 8-byte write installs it; after that the route's UMH endgame drives the same host
patch and root-script handoff through the pipe. The mechanism is re-authored in our code; no
GPL-2.0 source is copied (ghostlock-app is Apache-2.0).

## 2. Mechanism

### 2.1 Carrier objects and invariants

We create one pipe `P = pipe(prw_pfds)` in the exploit process and establish a ring state with one
live buffer in slot 1: `write(P[1], "x", 1); read(P[0], &c, 1); write(P[1], "p", 1);` leaves
`head = 2, tail = 1`. Both `read(P[0])` and `write(P[1])` then operate on `bufs[1]`, i.e. at
`bufs + sizeof(struct pipe_buffer)` (`0x28` on the families here).

Two objects are involved, both ours:

1. **Marker page** — one 4 KiB anonymous page, mapped in userspace, faulted once, pinned with
   `mlock` (fail closed if refused, 4 KiB against the default 64 KiB `RLIMIT_MEMLOCK`) and marked
   `MADV_DONTFORK`. Its kernel direct-map VA `marker_va` is computed from its PFN (§2.3). It is
   the persistent `bufs` array: userspace rewrites `bufs[1]` in place before every pipe syscall.
2. **Install page** — not a new object: the first install write points `pipe->bufs` at
   `marker_va`; before it, `bufs[1]` is only ever touched through the marker page.

`struct pipe_buffer` fields used (offsets per family; 6.1 values): `page` +0x00 (a `struct page
*`), `offset` +0x08, `len` +0x0c, `ops` +0x10 (`&anon_pipe_buf_ops + slide`), `flags` +0x18,
`private` +0x20. For every operation userspace writes the whole entry before the syscall:

- **Read** `n` bytes at `target`: `{page = page_of(target), offset = target & 0xfff,
  ops = anon_pipe_buf_ops, flags = 0, len = L}` with **`L > n`** (see below).
- **Write** `n` bytes at `target`: `{page = page_of(target), offset = target & 0xfff,
  ops = anon_pipe_buf_ops, flags = PIPE_BUF_FLAG_CAN_MERGE (0x10), len = 0}` with
  `(target & 0xfff) + n <= PAGE_SIZE`. The kernel's merge path copies into
  `page + offset + len = target`, updates `buf->len` in our page, and leaves `head`/`tail` alone.

**Invariants (host-tested arithmetic):**

- A read must never leave `buf->len == 0`: `pipe_read()` calls `pipe_buf_release()` on a fully
  consumed buffer, i.e. `anon_pipe_buf_release()` → `put_page()` on the target page, which would
  decrement an arbitrary kernel page's refcount. So every read arms `len = min(0x1000 - off,
  requested + 1)`; when the requested range ends exactly at a page boundary, split it into
  `requested - 1` bytes here and 1 byte at the next page. Partial consumption only updates
  `offset`/`len` in our page, never `tail`.
- A write must merge (`!pipe_empty`, `flags & CAN_MERGE`, `offset + len + n <= PAGE_SIZE`).
  Otherwise `pipe_write()` allocates a buffer at `bufs[head & mask]` (`marker_va + 0x50`, our
  data) and writes through it. Writes are therefore small (8/4/1 bytes, never > a page
  remainder), with `len = 0` and `flags = CAN_MERGE`.
- The first setup `"p"` buffer in the original ring is never released: `bufs` is redirected
  before anything consumes slot 1, and the original ring still holds that buffer when `bufs` is
  restored.
- No other thread inside the exploit process may use `P`; the fds are `O_CLOEXEC` and are not
  handed to the parked route child (`MADV_DONTFORK` on the marker page; the child only needs
  `marker_va` as a value).

### 2.2 Address translation (`page_of`)

All targets are kernel image data or direct-map objects (kmalloc heap). No vmalloc.

- Direct-map VA: `page = vmemmap_start + ((va - page_offset_base) >> 12) * struct_page_size`.
  (`arm64`: `vmemmap = VMEMMAP_START - (memstart_addr >> PAGE_SHIFT)`; `PAGE_OFFSET` is
  `page_offset_base`; Linux 6.1 `arch/arm64/include/asm/pgtable.h`.)
- Image VA `v` in `[image_base, image_base + window)`: translate first to the direct-map alias
  of the kernel image (`image_phys_load + phys_slide + (v - image_base) - phys_offset`, OR'd with
  `page_offset_base`), then the formula above. GhostLock uses `ResolvedAddresses::data_alias()`;
  the timer uses its `wr_image_lin` alias. Both must agree.

Profile facts needed: `page_offset_base`, `vmemmap_start`, `struct_page_size`,
`anon_pipe_buf_ops` (image offset), `pipe_inode_info` layout (§4). The physical pair
(`devices.<id>.phys`) and `kernel.image_base` already exist.

### 2.3 Locating the pipe and the marker page (tracefs)

The pipe object and its original ring are not exposed to userspace; both are found from the raw
tracefs kmem/page records, using the same tracefs access path the KDP pipeline already uses
(`trace_slide_enable_event` via the `kmem:rss_stat` trigger; event ids discovered from the raw
`page_alloc`/`page_free` records as `timer.c::discover_page_types` does).

1. Enable `kmem:kmalloc`, `kmem:mm_page_alloc` (and `mm_page_free` for the event-id calibration).
2. Trace window: call `pipe(P)`, then the write/read/write setup. Read the per-CPU raw buffers
   (`/sys/kernel/tracing/per_cpu/cpuN/trace_pipe_raw`, non-blocking). Scan for same-pid kmalloc
   records: `bytes_req == info_size && bytes_alloc == info_alloc` gives `pipe_inode_info`; the
   matching ring record `bytes_req == ring_bytes` (16 × `sizeof(struct pipe_buffer)`) gives the
   original `bufs` pointer `orig_bufs`. Requiring the pair in allocation order, on our pid, with
   those exact sizes, and no ambiguity (more than one candidate → fail closed, retry) is the
   locator. Log both records (site + ptr) as evidence.
3. Marker page: enable `mm_page_alloc`, fault the marker page (`madvise(MADV_DONTNEED)` then a
   store), scan same-pid order-0 `mm_page_alloc` records for the PFN, then
   `marker_va = ((pfn << 12) - phys_offset) | page_offset_base` (equivalently the calibration
   base `g_base + (pfn << 12)` that `timer.c::calibrate_base` already computes).
4. Disable the events and drain.

All of this is pure userspace/tracefs work and happens **before** the route/plant critical
window. No pipe syscall or trace write may be issued between a waiter stamp and its PI walk.

### 2.4 The install: one page-pointer write per route

The install is one 8-byte kernel write, `*(pipe_info + bufs_off) = marker_va`, with the marker
page zeroed beforehand so it is a valid, mapped, harmless rb-parent page (the same shape as the
proven W1 scratch value `alias(scratch) + 0x100`). The route supplies the write:

- **GhostLock** — one page-free `WriteMode::Value` + `preserve_child` request:
  `WriteRequest::make_value(pipe_info + bufs_off, marker_va)`. `payload_write_layout()` already
  turns this into the stamp `{pc = marker_va, right = 0, left = target}`; the erase stores
  `marker_va` at `target` and its collateral write lands inside the marker page (`value + 8`),
  which userspace reinitializes afterwards. `prepare_good_kernel_page()`/`carrier_page`/
  `delivery_probe` are **not** used. The write runs in the existing forked parked child shape
  (`parked_write`) so the stamped waiter's stack stays alive; the parent owns the pipe and the
  marker page.
- **Timer** — one plant in a new `pipe` write mode: the payload's stale timerqueue node is built
  as `build_payload(payload, off, marker_va, target)` (parent = `marker_va`, left = `target`),
  and the marker page is shaped as the timer route's mode-3 fake next node before the reap:
  `*(marker_va + 0x00) = 0`, `*(marker_va + 0x08) = node`, `*(marker_va + 0x10) = 0` (node is
  `V + node_off`, known inside `run_plant` before the reap). Then `rb_next(node)` climbs
  `node → marker_va` and stops at parent 0, the erase writes `marker_va` into
  `pipe_info->bufs`, and the collateral writes `target` into `marker_va + 8` (our page; reset
  after). The existing plant machinery supplies `V`, the slide and the linear-map base; the
  marker page must be prepared **before** `run_plant` starts (its trace windows are separate).

Both routes keep their own write vector untouched; no instruction in a route changes (the
attack-path `cmp_disasm` gate is expected to stay identical).

### 2.5 Verification and use

Immediately after the route returns, probe through the pipe:
`read64(pipe_info + bufs_off)` must equal `marker_va`. If `bufs` did not change (read returns the
1-byte setup buffer), the install missed; the pipe is still coherent, so fail closed without
restoring. A mismatch after a landed write means wrong locator/translation: fail, do not write
further.

Then all stage I/O uses the pipe: `read32/read64/write32/write64/read/write`, chunked per page,
with every write followed by a readback comparison (the current `cw()` discipline). The marker
page stays mapped and pinned for the process lifetime. The reclaimed payload page (skb page for
GhostLock, timer slab page for the timer) stays held exactly as today.

### 2.6 Restore and parking

Before parking or exiting, write `orig_bufs` back into `pipe_info + bufs_off` through the pipe
(same armed entry, CAN_MERGE) and verify the readback. After that the pipe is a valid ordinary
pipe again (`free_pipe_info()` works if the process is killed), and the marker page is no longer
referenced by the kernel. A failed restore is fatal: park without exiting rather than let the
kernel free a user page as `bufs`. The one-plant-per-boot / parked-holder contract is unchanged.

### 2.7 Failure model

| event | result |
|---|---|
| trace locator ambiguous / absent | fail closed before any write; no state changed; retryable |
| mlocks/marker setup fails | fail closed before any write |
| install write misses (`bufs` unchanged) | safe fail-closed; pipe still coherent; stage aborts |
| probe mismatch after a write / readback mismatch | abort stage; attempt restore; park on restore failure |
| pipe read at a page boundary | split-read rule (§2.1) guarantees no `pipe_buf_release` |
| wrong `pipe_info` candidate (residual) | strict same-pid + exact-size + ordered-pair filter; ambiguity refused. No pre-write read oracle exists; logged for the gate |

Not exercised: KDP/RKP/DEFEX credential paths (no credential is touched), CFI (only the real
`anon_pipe_buf_ops` table is used), KASAN-HW-TAGS/MTE (the verified SM-X920 sibling runs the same
combination with a pipe carrier).

## 3. Shared implementation

All carrier code is C11 so both binaries link the same unit:

- **`src/core/support/pipe_rw.{c,h}`** — new. Compiled into `C_SRCS` (libghostlock.so) and
  `TIMER_SRC` (libtimer.so) in `src/Makefile`. Contains:
  - `struct pipe_rw_facts` (filled per binary from the parsed profile): `anon_pipe_buf_ops`,
    `bufs_off`, `head_off`, `tail_off`, `info_size`, `info_alloc`, `buffer_size`, `ring_bytes`,
    `struct_page_size`, `page_offset_base`, `vmemmap_start`, `image_base`, `image_phys_load`,
    `phys_offset`, `window`.
  - `prw_prepare(prw, facts, image_to_direct_cb)` — create pipe, setup ring state, marker page
    (mmap/mlock/DONTFORK/fault), trace-locate `pipe_info`, `orig_bufs`, marker PFN → `marker_va`.
  - `prw_install_target(prw, *target, *value)` — returns `pipe_info + bufs_off`, `marker_va`
    (the route request is built by the caller in its own shape).
  - `prw_probe(prw)` — the post-install read check.
  - `prw_read64/write64/read32/write32/read/write` — armed-entry I/O with the invariants of
    §2.1 and readback helpers.
  - `prw_restore(prw)` — write `orig_bufs` back and verify.
  - exported pure helpers for host tests: `prw_page_of(facts, va, image_to_direct_cb, *page)`,
    `prw_arm_read/prw_arm_write` (compute entry + chunk plan and assert the invariants),
    `prw_scan_kmalloc`, `prw_scan_page_alloc` (trace record scanners).
- **Trace helpers** — extend `src/core/support/trace_slide.{c,h}` (already linked into both
  binaries) with the raw event-id discovery and the `kmalloc` / `mm_page_alloc` record scanners,
  or split into `trace_kmem.{c,h}`. `timer.c`'s `discover_page_types`/`scan_page_free` become
  callers of the shared scanner where the shapes match.
- **`src/core/support/umh_core.{c,h}`** — new shared UMH endgame core, driven by an
  `rw_ops { read32, read64, write32, write64 }` (implemented by `pipe_rw`) and a facts struct
  filled from `ghostlock.umh` + `kernel.pipe` + scratch + slide:
  - forge the host `subprocess_info` (argv/envp strings and arrays and the completion live in the
    profile's scratch page, written through the pipe, or keep the existing pty/comm strings for
    GhostLock; §8),
  - patch the host fields zero-first/func-last with readback after each write, trigger the host
    (`binder` open/close or `key_gc`), wait for the helper entry marker, restore the host
    fields.
  - GhostLock's `umh_stage` becomes a thin C++ wrapper keeping its pty/slide/handoff-probe steps;
    the timer tool calls the same core.
- **Profile parsing** — the C++ model (`src/core/profile/model.h`, `json_profile.cpp`), Kotlin
  `profile-core`, and the timer's `src/timer/profile_fields.c`/`timer.c` gain the `kernel.pipe`
  block and the `ghostlock.umh` host facts the timer needs.

## 4. Profile facts — new `kernel.pipe` block

All facts are image-derived; nothing is a version gate.

| key | meaning | source |
|---|---|---|
| `anon_pipe_buf_ops` | image offset of `anon_pipe_buf_ops` | kallsyms |
| `info_size`, `info_alloc` | `sizeof(struct pipe_inode_info)` and its kmalloc bucket | BTF (`kbuilds` template for 5.10) |
| `bufs`, `head`, `tail` | `pipe_inode_info` field offsets | BTF / template |
| `buffer_size` | `sizeof(struct pipe_buffer)` | BTF / template |
| `ring_bytes` | `PIPE_DEF_BUFFERS (16) * buffer_size` | derived (verify at runtime from the trace) |
| `struct_page_size` | `sizeof(struct page)` | BTF (`symbols.rs` already computes it) |
| `page_offset_base` | arm64 `PAGE_OFFSET` | VA layout from the image (39-bit: `0xffffff8000000000`) |
| `vmemmap_start` | arm64 `VMEMMAP_START` | VA layout from the image (39-bit: `0xfffffffe00000000`) |

- Emitted in `document.rs`/`report.rs` (`--format conf`), validated in `validate.rs` (new
  `kernel.pipe` key set and member checks), readable by the app/Kotlin and timer C parsers.
- Fail closed: missing or zero any field → no KDP-safe endgame offered (as with `umh` today).
- Compatibility: `ghostlock.umh.carrier` and `umh.delivery` remain accepted for old/imported
  profiles during the transition; the extractor emits `kernel.pipe` for every image. The KDP
  stage prefers the pipe when `kernel.pipe` is complete and falls back to the carrier only for a
  profile without it. Bundled golden profiles are regenerated and `ship_golden_profiles.py
  --check` is run (hard rule). A follow-up removes the carrier path and its node selection once
  no shipped profile lacks `kernel.pipe`.

## 5. GhostLock integration (`umh_stage`)

Replaced inside `src/core/session/backend/cve_2026_43499_backend.cpp` (`umh_stage<M>`):

- `carrier_nodes::select_runtime`, `CarrierPagePlan`, `arm_carrier_page`,
  `prepare_good_kernel_page`, the delivery probe + redirect, the parked insert request,
  `open(carrier_path)` / promote D / `open(carrier_path2)` / get-enable / oracle, the residue
  cut (`zero_word`), and `restore_list` / `clear_carrier_release`.
- With: `prw_prepare()` (before the fork/route); one page-free `WriteRequest::make_value(
  pipe_info + bufs_off, marker_va)` in the existing forked parked child; `prw_probe()`; the
  existing host selection, field patch (through `umh_core` with `rw_ops` = pipe), trigger,
  host restore, handoff probe, enforce check.
- Kept for slice 2: the W1 route (it is 11/11 on SM-X920 and keeps slice 1 minimal),
  `trace_slide_stage`, the pty wrapper / comm-task / slide vote and root-script path. Removing
  W1 on KDP (and setting `selinux_state.enforcing = 0` with one R/W byte after install, as the
  reference does, without the clobber/repair) is a separate decision (§8).
- `umhStageComplete` in the validator and `has_umh()`/`umh_stage_complete` in the app accept a
  document with complete `kernel.pipe` (plus the UMH host/subprocess facts and `slide_leak`).
  The carrier-node pair no longer exists on this path, so `carrier_nodes` is unused by it.

## 6. Timer route integration

- **New tool mode** (working name `kdp`, user-facing "KDP-safe / UMH"): `src/timer/timer.c`
  - `prw_prepare()` before `run_plant` (trace locate the pipe + marker, §2.3);
  - one plant in the new `pipe` write mode (§2.4), target `pipe_info + bufs_off`, parent
    `marker_va`, marker page shaped with `P->rb_right = node` and reset after the reap;
  - `prw_probe()`;
  - UMH endgame through `umh_core`: choose host from `ghostlock.umh.host`, write
    `subprocess_info`/argv/envp into the scratch region (`ghostlock.anchor.scratch` alias) or
    reuse the pty wrapper, patch the host through the pipe with readback, trigger, wait for the
    helper marker, restore host, `prw_restore()`;
  - helper runs `/system/bin/sh /data/local/tmp/ksu_stage.sh` (the tool already generates that
    script and its `$0.conf` sidecar via `handoff_script.h`; the KDP mode drops the W1
    selinux-repair block since the enforcing byte is set without clobbering policy state, and
    the handoff core restores enforcing at the end);
  - report the outcome through the existing verdict/log protocol (`report_verdict`,
    `TimerVerdict` markers); a missed plant parks (existing contract).
  - Existing `real`/`fake`/`verify`/`probe` modes are unchanged (non-KDP behaviour untouched).
- **Extractor** (`tools/extract_rs/src/main.rs`, `validate.rs`):
  - stop suppressing `timer_analysis`/the timer block on KDP; emit the block when the KDP-safe
    endgame facts derive (`kernel.pipe` + `ghostlock.umh` + `slide_leak`); move the `umh_facts`
    derivation ahead of the timer fragment render;
  - `validate.rs`: `pipeline_order`/`validate_profile`/`timer_fake_supported` gain the KDP-safe
    timer rule (timer block valid on KDP when `kernel.pipe` + KDP UMH stage complete; the
    fake-cred group is not what runs there); the "no engine can run" message no longer claims
    the timer cannot bypass KDP when the endgame facts are present;
  - `pipeline::verdicts_with_primitive` gains a timer option for the KDP ladder (or the app
    offers it as the timer entry gated by the new viability rule).
- **App / profile-core**: `ProfileResolver.pipelineOrder` (allow timer on KDP when viable),
  `Timer98260.fakeSupported`/`renderTimerDocument` (accept the KDP-safe rule), `TimerOnlyDocument`
  (must not strip the `ghostlock.umh` facts the mode needs — KDP timer uses the full document),
  `GhostlockUserService.runTimer` accepts the new mode, route picker/pipeline ordering, UI
  wording; profile JSON parsing of `kernel.pipe` and `ghostlock.umh`.

## 7. Work slices and gates

| slice | content | gate |
|---|---|---|
| **S1 facts + unit** | `kernel.pipe` derivation in `extract_rs` (BTF + templates, `symbols.rs` reuse), document/report/validate; model + Kotlin + `profile_fields.c` parsing; `pipe_rw.{c,h}` + trace scanners; host tests (page math, arm invariants, trace scanner fixtures); `make -C src native-host-tests`, `make -C src ghostlock`, `lint-tidy`, zero warnings | extractor on the SM-X920, diting, POCO, OnePlus Images emits the block with expected values; host unit tests pass |
| **S2 GhostLock pipe stage** | `umh_core` C core; `umh_stage` carrier → pipe swap; validator/app `umhStageComplete`; regenerate golden profiles | QEMU gate on the SM-X920 Image with the RKP/KDP/DEFEX boot patches (pipe install via the harness route write, pipe R/W host patch, helper handoff); device gate on the KDP rigs (POCO 6.1.138, OnePlus 6.6.66) and the diting 5.10 `--umh` lab; `cmp_disasm` unchanged |
| **S3 timer KDP mode** | timer `pipe` write mode + `kdp` run mode; shared `umh_core` call; extractor/validator/app timer-on-KDP enablement; `TimerOnlyDocument`/mode plumbing | host tests for the timer profile fields and mode selection; QEMU timer-plant gate on the patched SM-X920 image; device gate on a KDP rig (POCO/OnePlus), then the SM-X920 reporter build (`X920XXUBEZJ5`) before the profile is marked supported |
| **S4 cleanup** | remove or gate the legacy carrier/node selection once goldens carry `kernel.pipe`; decide W1 removal on KDP; regenerate and ship golden profiles | `ship_golden_profiles.py --check`; full device suite; APK build gate |

Global rules: no extra syscall between a waiter stamp and its PI walk (CLAUDE.md); every park
restores `pipe->bufs` or refuses to exit; evidence under `external/port/` per the evidence rules;
the profile is not marked supported for SM-X920 until an SM-X920 device run completes.

## 8. Open questions / decisions needed

1. **Legacy carrier disposition.** Replace outright, or keep the carrier fallback for profiles
   lacking `kernel.pipe` until the next golden refresh? Recommendation: emit `kernel.pipe` for
   every image, accept both in the validator, prefer pipe in the stage, remove the carrier in S4.
2. **W1 on the GhostLock KDP path.** Keep W1 in S2 (11/11 on the SM-X920, minimal change) or
   drop it and set `selinux_state.enforcing = 0` with one R/W byte (the reference's shape) which
   also removes the checkreqprot/policycap repair? Recommendation: keep W1 in S2; evaluate the
   drop in S4 with a device A/B.
3. **UMH argv strings.** Keep the existing pty/comm-task wrapper for GhostLock in S2; for the
   shared/timer path write `/system/bin/sh` and the root-script path string into the scratch page
   through the pipe (no perf/comm probe). If that validates, unify GhostLock on it in S4.
4. **Locator residual risk.** Accept the same-pid/exact-size/ordered-pair trace filter with
   ambiguity fail-closed; record the candidates in the log. Confirm on the QEMU/device gates
   whether any extra filter (`kmalloc` call-site) is needed.
5. **Timer handoff specifics.** The timer's `ksu_stage.sh` currently includes the W1 repair
   block; the KDP mode should omit it (nothing clobbered) and ensure `$0` resolves the sidecar
   when launched by the kernel helper.
6. **App/document shape.** `TimerOnlyDocument` nulls `ghostlock`; a KDP-safe timer needs
   `ghostlock.umh` + `kernel.pipe`, so either the KDP timer runs from the full resolved document
   or the timer-only projection keeps the UMH facts (and `devices.phys`).
7. **Device gates.** Which KDP rig gets S2/S3 first (POCO 6.1.138 / OnePlus 13T 6.6.66), and the
   SM-X920 `X920XXUBEZJ5` run via issue #15 once S2/S3 pass host/QEMU gates.

## 9. Evidence and references

- SM-X920 issue #15 device runs (11 boots; W1 11/11, probe 11/11, redirect 8/11 dead, insert 3/3
  dead; no oops text): `external/github_error_reports/6.1.162-android14-11-abX920XXUBEZJ5/README.md`.
- Ambient-opener QEMU run (fake-C `simple_attr_read` NULL deref + `list_add corruption`):
  `/tmp/x920-qemu/out-smp8-amb/console.log` (session record; not filed as evidence).
- Derived SM-X920 profile with the timer block and the `umh` block (2026-12-17):
  `external/port/x920-kdp-umh-qemu-2026-12-17/x920-gts10u.conf`.
- Timer analysis on the SM-X920 Image: `Vulnerable`; `begin_new_exec` cleanup after
  `unshare_files`/`set_mm_exe_file`/`exec_mmap`; `posix_cpu_timer_del` leaves the node queued
  (session check, 2026-12-25).
- Reference implementation: `github.com/MocLG/Time-My-Galaxy` HEAD `407ea33` (2026-12-24),
  `payloads/X920XXUBEZJ5/profile.json` `source.kernel_sha256 = b8c217db…` (matches our Image),
  `wr_pipe_bootstrap`/`wr_back_rd`/`wr_back_wr` (own-pipe R/W) and `wr_stage` (UMH splice);
  issue #56 (`X920XXUBEZJ5` rev 201 failed, `X920XXSBEZK3` verified after the MEMSTART_PAGE fix);
  GPL-2.0-only — mechanism re-authored, no source copied.
