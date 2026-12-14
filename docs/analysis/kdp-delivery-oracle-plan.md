# KDP delivery probe — a fail-safe delivery oracle before the carrier insert

Level: **L** (attack-critical path, profile/wire addition, stage protocol change). Approval is
required before any code; this document is the design.

**Status (2026-12-12):** design approved and implemented; the read channel was corrected the same
day after the E1/E2 run exposed the live-entry copy (§3.1); E1–E3 passed on the diting,
E1b/E4–E6 pending. Closes the
product-blocking *miss safety* item of `kdp-umh-root-stage-plan.md` §5.4 if the lab gates below
pass. The mechanism reuses only write shapes already proven on devices; the one new mechanic is a
page-free write whose 64-bit value is a leaked page address.

**Implementation (2026-12-12).** Extractor: `umh::delivery_facts()` walks `random_table` (BTF
layout, 5.10 fallback) and validates the entry before emitting `umh.delivery`; the `ghostlock`
pipeline verdict on `kdp = 1` is feasible-via-UMH only when the umh facts derive (E0's extractor
half passes on the four sampled images). Native: `UmhDeliveryFacts` + the `has_umh()`
requirement, `CarrierPagePlan.probe_off/probe_sentinel`, the sentinel fill, and the in-attempt
probe with the page-free guard, the `heap.current` snapshot/restore and the W1-scratch end
state. Profile-core: `umhStageComplete()` mirrors `has_umh()` and `pipelineOrder` offers both
deliveries on a KDP image whose stage is complete. Host tests grow the delivery decode and the
hollow-block refusal, the extractor's entry validation, and the two ladder cases.

## 1. Problem

A delivery miss is currently fatal. After `prepare_good_kernel_page()` returns `base`, the stage
frees and re-sends the block, then the parked insert writes `misc_list.next = &C.list` into `.data`.
The store does **not** depend on the page being ours (measured on the POCO 2026-12-11: the insert
linked the planned C on a page the send never filled). The engine's own head-gate read of
`/proc/misc` then walks to C and dereferences `C.name` from a foreign page: data abort in
`string+0xc8` ← `vsnprintf` ← `seq_printf` ← `misc_seq_show` ← `seq_read_iter` ← `vfs_read`.
Three independent miss classes feed it: a wrong leak identity, the SLUB order-0 fallback, and an
allocator-receipt miss. The leak-identity hardening (collisions, geometry filter, fail-closed gate,
two groups) lowers the rate but cannot make the residual safe — a plausible-but-wrong leak passes
every structural check.

What is needed is a *delivery oracle*: a userspace-observable test of "does the page at `base`
contain the payload we sent?", executed **before** anything links or dereferences C, and safe on any
page content. Such a test cannot use the carrier (opening it dereferences `fops`), cannot use
`/proc/misc` (dereferences `name`), and cannot read kernel memory (no unprivileged AAR exists on
KDP images — the premise of the whole design).

## 2. Alternatives examined and rejected

- **`/proc/misc` head gate.** The read itself is the ride: `misc_seq_show` prints `p->name`, a
  pointer taken from the page. Safe only on a page already known to be ours. Keep it as the
  post-insert sanity check it is today; it is not an oracle.
- **`/proc/devices` list oracle (fake `blk_major_name` / `char_device_struct`).** The show functions
  print an inline `name[]`, so a fake node gives a safe 64-byte page read **provided** the node's
  `next` field is zero and its `major` matches the queried offset. Both require exact 8-byte zero
  stores into the page before the walk. The page-free zero write is the leaf shape
  (`{pc = target - 8, right = 0, left = 0}`), whose *landing cannot be verified* from userspace. A
  missed zero write on a foreign page leaves a garbage `next`, which the walk then follows into a
  garbage address — the same panic, later. Rejected: it moves the unverified write into the
  safety-critical path.
- **Hardware watchpoint on the payload word.** `hw_breakpoint_parse()` returns `EPERM` for kernel
  addresses without `CAP_SYS_ADMIN`; arm64 refuses per-task kernel breakpoints. Root-only lab
  instrument (measured 2026-12-02).
- **Deterministic delivery (fix the allocator receipt).** Worth doing separately (§9 of the main
  plan), but it cannot make a residual miss safe, and the receipt variance is not yet understood
  well enough to be the product's only defence.
- **A syscall that compares a kernel pointer's inline field and fails closed.** No suitable single
  pointer consumer was found (see §3.1 for the one that works, reached through a table entry).

## 3. Mechanism

One sentence: **temporarily point a read-only sysctl's `data` pointer at the candidate page, read
the sysctl, and compare a 32-bit sentinel we wrote into the payload.** The sysctl handler then
performs exactly one inline 4-byte load from the page and formats it to userspace; no kernel
pointer is taken from the page.

### 3.1 The read channel: a sysctl entry's `data` pointer

`/proc/sys/kernel/random/poolsize` is the first `ctl_table` entry of `random_table[]` with
`{ .data = &sysctl_poolsize, .maxlen = 4, .mode = 0444, .proc_handler = proc_dointvec }`. The proc
inode stores the *entry pointer* (`PROC_I(inode)->sysctl_entry`, set in `proc_sys_make_inode`);
`proc_sys_call_handler()` calls `table->proc_handler(table, ...)` with that live entry, and
`proc_dointvec` reads `*(int *)table->data` at call time
(`fs/proc/proc_sysctl.c:550`, `:568` on 5.10; the same shape on 6.1/6.6/6.12). `random_table[]` is
a non-const `static struct ctl_table` array — writable `.data`.

**Why not a `kern_table` entry (measured 2026-12-12).** The design originally used
`/proc/sys/kernel/ngroups_max`. On the diting the write to the static `kern_table` entry did land
(the entry's `data` became the scratch value, `maxlen`/`mode` intact), yet the file kept reading
`65536`. A kprobe on `__do_proc_dointvec` showed the live entry at a heap address
(`0xffffff800644ebc0`, an identical `ctl_table` with `data = &ngroups_max`) — the static entry is
dead. `register_sysctl_table(sysctl_base_table)` goes through `register_sysctl_paths` →
`register_leaf_sysctl_tables()`, which `kcalloc`s a new table and copies the file entries of any
table that mixes files and child directories (`fs/proc/proc_sysctl.c:1470-1500` on 5.10, same on
6.1; 6.6 dropped the leaf-copy path). `kern_table` is mixed (its `random`, `usermodehelper`,
`firmware_config`, `keys`, `inotify` and `epoll` children), so every `kern_table` file entry —
`ngroups_max` and `cap_last_cap` included — is a boot-time copy. `random_table` is a pure-file
leaf table (a child of `kern_table` on 5.10; registered by
`register_sysctl_init("kernel/random", random_table)` on 6.1/6.6), so it is registered in place.
Confirmed live on the diting: the handler's table pointer equals the `random_table` symbol
(`0xffffffd78cea7ca0`) and the entry reads its real value (256). The A16 6.12 registration was
re-checked against the upstream v6.12 source (2026-12-13): `register_sysctl_init("kernel/random",
random_table)` expands to `__register_sysctl_init` → `register_sysctl_sz` →
`__register_sysctl_table`, which allocates only the header and its `ctl_node` array and calls
`init_header(header, …, table=random_table, 6)`; `head->ctl_table = table` stores the caller's
pointer and lookup reads through `&head->ctl_table[ctl_node - head->node]`. There is no
`register_leaf_sysctl_tables` copy step and no `kmemdup`/`kcalloc` of the entries anywhere in the
6.12 registration path (the only copies are `new_dir`'s synthesized directory name and
`new_links`, skipped for the default set `register_sysctl_init` uses). The local ACK 6.6.66 tree
shows the identical path. So the poolsize entry is expected in place on 6.12 too; a device-side
read-back on an A16 unit remains part of E6, and the extractor validates the image entry and
fails closed.

So writing one 8-byte value at `&entry.data` changes where the next read of that file reads from:

- **Reading** `/proc/sys/kernel/random/poolsize` then returns the 4 bytes at the pointer, as a
  signed decimal string. The read path takes no pointer from the page and has no loop: one aligned
  load, `sprintf`, `copy_to_user`. Safe on any mapped direct-map page, whatever its content.
- **Mode 0444** means there is no write path at all: nobody can make the kernel write through the
  redirected pointer. The only residual use of the field is the read.
- `sysctl_perm()` checks `table->mode` (unchanged 0444), so the read is permitted to any uid.
  Measured on all three rigs (2026-12-12): `/proc/sys/kernel/random/poolsize` = `256`, mode
  `-r--r--r--`. On the 6.1/6.6 Androids `ngroups_max` is not even readable from the shell; the
  poolsize file is.
- The file is not on any hot path; concurrent readers see a transient value and nothing more.

`poolsize` is chosen because it is an `int`-valued, read-only entry in an in-place leaf table
present on every sampled family and locatable by the extractor (§4). `entropy_avail` (also 0444,
`proc_dointvec`, same table) is the drop-in second channel if a second independent word is wanted.

### 3.2 The write: a page-free value write carrying a page address

The entry's `data` field is written with the existing route write, in the **page-free pointer
shape** — the exact shape W1 has used on devices since 2026-12-11, with one difference: the value
is a runtime page address instead of the profile's W1 scratch alias.

- `WriteRequest::make_value(target, value)` selects `preserve_child = true`,
  `WriteMode::Value` (`src/core/memory/payload_builder.h:38-42`).
- With `page_free_run()` true (profile route is page-free capable, `select_stack` lock anchor and
  W1 scratch stated), `attack_write()` takes the page-free branch and calls
  `prepare_page_free_context()` (`src/core/session/backend/cve_2026_43499_backend.cpp:2016-2038`),
  which derives the layout with no page: `right = request.value`, `left = target`,
  `parent = target - 8` (`src/core/memory/payload_builder.cpp:92-113`).
- The stamp is `waiter_tree_stamp()` → `{pc = value, right = 0, left = target}`
  (`src/core/memory/payload_builder.h:104-110`). The route's `[7]` erase of the stack waiter's tree
  entry takes the one-child arm: `tmp->__rb_parent_color = pc` stores `value` at `target`, then
  `__rb_change_child(node, tmp, __rb_parent(pc), root)` writes `target` at `(value & ~3) + 8` and
  reads `(value & ~3) + 0x10`. `rebalance` is NULL for this arm, so no colour fix-up runs.
- Every address that arm touches is supplied by us and mapped: `target` is the direct-map alias of
  the sysctl entry's `data` field (`.data`, writable); `value = base + kDeliveryProbeOff` is inside
  the candidate slab (direct map, writable — the same property W1 relies on for
  `scratch_alias + 0x100`). The collateral write lands at `value + 8`, i.e. inside the candidate
  page; the collateral read at `value + 0x10`, also inside the page. Nothing is taken from the
  page.

The carrier insert already needs a page-derived value; the stage forces the *page route* for it.
The probe needs the same kind of value but **must not** use the page route: the probe runs before
delivery is known, so it must not read the page's fake lock. The page-free shape is the one that
does not.

### 3.3 Sequence (inside one carrier attempt, after `prepare_good_kernel_page`)

1. Snapshot the prepared page's `heap.current` fields (`base`, `last_mm_struct`, `fake_lock`,
   `fake_w0`, `fake_task`, `fake_parent`, `fake_right`, `fake_left`, `fake_fops`, `state`);
   the reclaim fds are not touched.
2. For `k = 1..K` (K = 3 proposed):
   a. `attack_write(make_value(alias(entry_data), base + kDeliveryProbeOff), "delivery probe")`
      — page-free; the request carries the *sentinel offset* as `value`.
   b. Read `/proc/sys/kernel/random/poolsize` (open/read/close). Parse the signed decimal and
      compare its bits with this attempt's random 32-bit sentinel.
   c. On a match: **delivered** → break.
   d. The entry changed but is not the sentinel: the write **landed on a foreign page** (wrong
      leak, receipt miss, or the order-0 fallback). Retrying cannot change that page's content or
      the verdict — end the probe loop and discard the attempt.
   e. The entry is unchanged after the bounded wait: the write **missed** — retry, up to K.
   (Only (e) uses the K budget; on a foreign page the loop issued K redundant routes before this
   rule, which is the 6.1 route-exposure cut measured in E1b.)
3. Restore the `heap.current` snapshot.
4. If delivered: proceed exactly as today (the parked page-route insert, the head gate, the fds,
   the oracle).
5. After the probe loop, on every path (delivered or not), point the entry at the W1 scratch:
   one page-free value write with `value = scratch_alias + 0x100` — the *identical* write W1
   performs, whose collateral lands in the reserved W1 scratch window. The file then reads 0 for
   the rest of the boot. This is the end state; no exact-pointer restore is attempted (operator
   decision 2026-12-12).
6. If not delivered after K: discard the prepared page and continue to the next attempt. When
   attempts are exhausted the stage fails closed — with no insert and no dereference of C.

The sentinel is generated per attempt (32 random bits, refused if it equals the value the file
prints before the probe) and written into the delivered-page payload at `kDeliveryProbeOff` by
`prepare_skb_payload()` through a new `CarrierPagePlan` field, next to the carrier objects.

### 3.4 Why this is fail-safe

| event | kernel touch of the page | outcome |
|---|---|---|
| write misses (route race lost) | none | the file prints its real value; verdict "not delivered"; safe false negative |
| page is foreign | one 4-byte load at `base+0x980` (mapped direct map) | verdict "not delivered" unless the 4 bytes equal the sentinel (2^-32) |
| page is delivered | same 4-byte load | sentinel; verdict "delivered" |
| concurrent sysctl reader | same 4-byte load | reads the same value; no write path exists (0444) |
| page freed after the probe | none | the entry has already been redirected to the W1 scratch, so nothing reads the page again |

The only nonzero false-positive term is a foreign page whose 4 bytes at that exact offset equal a
random 32-bit constant generated for that attempt: ~2^-32, and lower in practice because a stale
payload from a previous attempt carries a different sentinel. The page offset and the per-attempt
random value are both required to match.

False *negatives* are the common case when the write misses; they cost one attempt, and K retries
convert the write's landing rate `p` into `1 - (1-p)^K` per attempt. The two writes the probe uses
are the W1-proven shape, whose landing behaviour is already characterised for W1 on all rigs; E1
measures it directly for the page value.

## 4. Family facts and measured entry addresses

`struct ctl_table` layouts: `data` is at +8 on every family; `proc_handler` at +0x20 on 5.10/6.1/6.6
and +0x18 on 6.12; `sizeof` 0x40 except 6.12 (0x38). 6.1/6.6/6.12 sizes and offsets were read from
the image's own BTF; 5.10 has no BTF and uses the compiled 5.10 layout (validated by the entry
match below).

The extractor recovers `random_table`, `sysctl_poolsize`, and `proc_dointvec` for these images
(`random_table` is non-static on 5.10 and static but kallsyms-visible on 6.1/6.6/6.12). The entry
is located by walking `random_table[]` at the family stride and requiring all of:
`data == &sysctl_poolsize`, `procname == "poolsize"`, `maxlen == 4`, `mode == 0444`,
`handler == proc_dointvec` (or `proc_dointvec.cfi_jt` on 5.10). Measured with the corrected
derivation (2026-12-12; entry # is 0 in every table):

| image | `random_table` | stride | `&entry.data` | `sysctl_poolsize` | handler |
|---|---|---|---|---|---|
| 5.10.236 diting | +0x28a7ca0 | 0x40 | +0x28a7ca8 | +0x28a7e60 | `proc_dointvec.cfi_jt` +0x1829068 |
| 6.1.138 duchamp (g44bda9e8f6e9) | +0x21072c0 | 0x40 | +0x21072c8 | +0x2107480 | `proc_dointvec` +0xbb1f0 |
| 6.6.66 OnePlus 13T | +0x21e8a58 | 0x40 | +0x21e8a60 | +0x21e8c18 | `proc_dointvec` +0xbae90 |
| 6.12.23 A16 (abA165MUBS6CYL1) | +0x261b838 | 0x38 | +0x261b840 | +0x261b828 | `proc_dointvec` +0xe2024 |

Device-side confirmation (2026-12-12, all three rigs): `/proc/sys/kernel/random/poolsize` = `256`,
`-r--r--r--`. The diting's live entry was also read back: the handler's `ctl_table` pointer is
`random_table` itself, and its `data` is `&sysctl_poolsize` (image offset +0x28a7e60, the
`value` field emitted above). On the 6.1/6.6 Androids `ngroups_max` is not readable from the
shell; the poolsize file is. `bootloader_type` and the other arch-gated 0444 int entries do not
exist on arm64.

## 5. Profile and wire

### 5.1 Keys

Add an optional `delivery` block inside the existing `umh` block (document schema 3, additive):

```hocon
ghostlock {
  umh {
    delivery {
      entry_data = 0x...   # image offset of &kern_table[i].data (the write target)
      value      = 0x...   # image offset of sysctl_poolsize (the validated original)
    }
  }
}
```

Wire JSON: `ghostlock.umh.delivery = { "entry_data": <int>, "value": <int> }`.

### 5.2 Extractor derivation (fail closed)

`tools/extract_rs/src/umh.rs` gains the derivation described in §4, using the image's BTF for the
struct size/handler offset and falling back to the 5.10 layout when BTF is absent. Any failed
validation (symbol missing, no entry matches all five predicates, a handler mismatch, a table
stride inconsistency) omits `delivery` — it never guesses.

### 5.3 Native loading and policy

`profile/model.h`: add `UmhDeliveryFacts { std::optional<uint64_t> entry_data, value; }` to
`UmhFacts`, decode it in `profile/json_profile.cpp` (and the HOCON reader), and extend
`has_umh()`/`has_carrier()` to require the block. **A document that declares the umh stage must
carry the delivery block; a document without `umh` is unchanged.** The mandatory rule is scoped to
the umh block, not to the profile: `umh` is an optional key inside `ghostlock` in both validators
(`ProfileResolver.OptionalGhostlockKeys` in `profile-core`, `kGhostlockKeys` in
`json_profile.cpp`; 2026-12-13, moved from the document's top level), so a DirtyFrag-only,
timer-only, module or preview document stays valid and the timer parser never descends into it. This invalidates the existing
rig test documents until they are regenerated with the new extractor; the bundled assets carry no
`umh` block today, so no shipped profile is affected.

### 5.4 The two deliveries, the app's ladder, and the superset rule

The 2026-12-12 decision is that the probe is mandatory *for the umh stage*, while DirtyFrag
remains a coexisting delivery; when an image supports both, a profile should carry both.

What the schema allows today (checked 2026-12-12):

- One document can carry the top-level `umh` block **and** the `kernel.kdp` / `kernel.dirtyfrag`
  facts; `mode` (written by the app before the run) selects the shape the native runs
  (`ghostlock` = full chain, `dirtyfrag` = W1-only followed by the DirtyFrag process).
- The app's ladder (`ProfileResolver.pipelineOrder`, `profile-core`) currently hardcodes
  `kdp == true -> ["dirtyfrag"]`, i.e. a KDP document can never select the umh stage, even when
  its `umh` block is complete. The `umh` block itself travels to the native and is accepted.
- The store's superset model already carries an ordered list of feasible pipelines
  (`pipelines` / `pipeline_order`, `PIPELINES = ghostlock, dirtyfrag, timer`) and
  `ship_golden_profiles.py` bundles an entry with a curated or derived order.

Required companion changes (product path, staged with the probe):

1. `pipelineOrder`: when `kdp == true`, return `["dirtyfrag", "ghostlock"]` if the document's
   `umh` block is complete **including `delivery`** (a predicate mirroring the native's
   `has_umh()`, host-tested against it), else `["dirtyfrag"]` as today. A KDP document with a
   hollow umh block keeps the current refusal; the probe block is what unlocks the KDP run.
2. Extractor pipeline verdict: on `kdp == true`, `ghostlock` becomes feasible with the reason
   "KDP-safe UMH stage" only when the umh facts and the delivery entry derive and a route is
   feasible; otherwise it stays infeasible as today. This is what makes the store emit both
   pipelines for a KDP image and what the superset rule requires.
3. Shipping: an entry where both are feasible is bundled with both; the ladder order is the
   existing curation rule (the derived default prefers `dirtyfrag`), so the remembered DirtyFrag
   toggle still chooses. An image where the delivery entry does not derive (A16 until E6, any
   future image) is dirtyfrag-only, exactly as the A16 profile is today.
4. No bundled A16 profile may advertise the umh stage before the device gate (the standing rule:
   a profile may not be marked supported without real-device verification). The extractor may
   emit the block for local/derived documents; the bundled A16 profile stays dirtyfrag-only until
   the stage has a device run.

## 6. Stage integration

- Placement: in `run_carrier`'s attempt loop, immediately after
  `prepare_good_kernel_page()` succeeds and before `arm_page_route()`/the parked insert
  (`cve_2026_43499_backend.cpp:1021-1080`).
- The probe's writes must be page-free: the stage must not have `arm_page_route()` armed, and
  `prepare_page_free_context()` must be allowed to run even though a prepared page exists. Hence
  the `heap.current` snapshot/restore (§3.3 step 1/3); the reclaim fds and the kernel-held page are
  untouched by the probe.
- A new helper reads and parses the sysctl file; the sentinel is written into the payload by
  `prepare_skb_payload()` via two new `CarrierPagePlan` fields (`probe_off` = 0x980,
  `probe_sentinel`). The carrier fill's zeroed region is extended to +0xA00 so the sentinel's
  neighbourhood is zeroed (the collateral writes `target` at `base+0x988`; harmless either way).
- Logging (all outside the route window): one line per probe write with the sentinel, the value
  read, and the verdict; one line on the interim redirect and one on the exact restore.
- Lab levers (env-gated, never product): `GHOSTLOCK_LAB_SKIP_DELIVERY_PROBE` (restore the previous
  behaviour for A/B runs) and `GHOSTLOCK_LAB_FORCE_PROBE_MISS` (exercise the safe abort path).

## 7. Failure modes

| mode | detected? | result |
|---|---|---|
| wrong leak identity | the entry changed but the read ≠ sentinel (another slab's page) | end the probe loop, discard the attempt |
| order-0 slab fallback | the payload lands at a 4 KiB base; the sentinel at +0x980 is still inside the page, but the order-3 vehicle cannot have delivered it — probe reads ≠ sentinel | retry attempt |
| allocator receipt miss | probe reads ≠ sentinel | retry attempt |
| probe write misses (route race) | file prints the previous value | re-probe up to K, then retry attempt |
| sentinel collision on a foreign page | 2^-32 per probe; per-attempt random value and a fixed offset required | proceed (residual, documented) |
| sysctl file unavailable (ENOENT/EACCES) | read fails | stage fails closed, no insert |
| entry redirect misses | the redirect to the W1 scratch is one page-free write; a miss leaves the entry at the page (0444, read-only) until the next probe or redirect | harmless wrong readout; logged |

## 8. Lab gates (in order)

- **E0 — host, extractor.** Entry derivation reproduces the §4 table on all four images; a
  deliberately corrupted table yields a missing `delivery` block. Wire round-trip tests for the new
  keys; `native-host-tests` extended with the sentinel compare, the sysctl parse, and the page
  offset mapping.
- **E1 — diting, lab, root.** Landing rate of the page-free value write, measured through E2's
  run: with the kprobe confirming a delivered page, each probe read shows either the sentinel
  (write landed) or not (write missed), so E2's per-probe log yields `p` directly. (The earlier
  scratch/original alternation is dropped: restoring the entry to the original symbol with a value
  write clobbers the neighbour at +8, which is `const` and lives in ``.rodata`` on 6.1+ — a
  kernel write fault, so that shape is unsafe by construction and not in the product.) N ≥ 20
  probe writes per rig; report `p`. Repeat on the POCO's compat route (E1b). Acceptance:
  `p ≥ 0.8` (K = 3 then gives ≥ 99.2 % per attempt); below that, K or the write shape must be
  revisited.

  **Run record (2026-12-12, diting).** 20 fresh boots with `ghostlock12`,
  `GHOSTLOCK_LAB_PROBE_STOP=1` and one carrier attempt each: the page watch read `hits=2` and the
  probe reported `delivered` on the first write in **all 20** (`sentinel == seen`, `waited 2 ms`
  every time). `p = 20/20 = 1.0`; the rule-of-three one-sided 95 % lower bound is ~0.85, above
  the 0.8 acceptance. Each boot also made the scratch-redirect value write (the second page-free
  write of the same shape); all 20 runs parked cleanly after the probe with no reset or failed
  boot.

  **Run record — E1b (POCO duchamp 6.1.138, 2026-12-12/13).** 20 fresh boots; each boot was
  rebooted, rooted with the timer exploit (`timer-exp … fake`), then ran one probe attempt on the
  **compat multicast route** (`PROBE_STOP=1`). The first probe write changed the live entry on
  **all 20** boots (`waited 2 ms` each), so `p = 20/20 = 1.0`. 6/20 pages were delivered (page
  watch `hits=2`, `sentinel == seen`); 14/20 wrote the entry but the read showed a foreign page's
  word (0x10, 0x0, 0xeb68, …) — the allocator-receipt variance, not a write miss. Note the log's
  verdict: after the 2026-12-13 rule change it prints `delivered`, `landed/foreign` (the entry
  changed, but the value is not the sentinel — the page is not ours) or `write-miss` (unchanged
  after the full 2000 ms). Only `write-miss` uses the K retries; a foreign page ends the probe
  loop, so that attempt issues 1 probe + 1 redirect instead of the 3 + 1 the series measured.

  **Capture boot with the rule (2026-12-13, light env).** `ghostlock13` with `panic_on_oops=0`
  and the kmsg drain: the native's startup read `panic_on_oops=0`; the page watch read 0
  (undelivered page); the probe printed `1/3 … seen=0x10 landed/foreign` and ended the loop after
  one write, then the redirect and the probe-stop park. No oops that boot. So the landed-foreign
  rule works end to end (2 routes on a foreign attempt instead of 4) and the capture path is
  armed and validated; one boot cannot characterize the rare panic itself.
- **E2 — diting/POCO, lab, root.** Oracle vs ground truth on real deliveries: probe a prepared page
  and, on the same run, read the page at `base+kDeliveryProbeOff` with an absolute kprobe fetch.
  Require: oracle "delivered" ⇔ the kprobe reads the sentinel; every "miss" leaves the device
  alive. 4–6 attempts per boot.

  **Run record (2026-12-12).** The first attempt read `/proc/sys/kernel/ngroups_max` and logged
  0/3 delivered on the diting; a kprobe on the live handler then showed the static `kern_table`
  entry was a dead copy (§3.1). Those readings measure the channel bug, not the write. After the
  channel correction, a fresh-boot run with `ghostlock12` (22:40) passed:
  - page watch `hits=2` — the leaked page received the reclaim send;
  - probe 1/3: `sentinel=0xf7d64cab seen=0xf7d64cab delivered`, `waited 2ms` — the write and the
    read are synchronous through the live entry;
  - the scratch redirect landed: `/proc/sys/kernel/random/poolsize` then reads 0;
  - an absolute kprobe read of the parked page shows `base+0x980 = 0xf7d64cab` (the sentinel) and
    `base+0x988 = 0xffffff802a8a7ca8` (the entry target, the erase's collateral) — the oracle
    verdict and the page agree;
  - the stage then inserted (`postroute inserted=1`, head gate 223), opened C/D, promoted D,
    get-enabled, and read the oracle marker `0x9e3779b97f4a7c15`; no oops in the drained kmsg.
  So the value-write landing observed on this boot is 2/2 (the probe write and the redirect), and
  the oracle-vs-ground-truth implication holds on a real delivery. E1's N ≥ 20 rate series
  followed and passed (20/20; see the E1 record below).
- **E3 — forced-miss safety.** Run the stage with the probe forced to "miss" (lab lever) and with a
  deliberately foreign base; require a clean abort (no insert, no panic) and the expected log line.

  **Run record (2026-12-12, diting).** `GHOSTLOCK_LAB_FORCE_PROBE_MISS=1`, one attempt:
  `delivery probe forced miss (lab)` → the scratch redirect → `page not delivered (attempt 1/1)`
  → `carrier did not come up`, exit 1. No insert line, no oops (drained kmsg), and the file ends
  at 0 (the scratch redirect landed). The foreign-base variant still needs a lab lever for a
  fabricated base; the forced-miss half covers the abort path.
- **E4 — POCO full engine with the gate.** The product-blocking demonstration: wrong-leak and
  receipt-miss attempts abort safely; a delivered attempt proceeds through the insert, fds, and the
  carrier oracle marker. (Today this run panics on a miss.)

  **Run record (2026-12-13, POCO, 5 boots).** Boot 1: attempt 1 delivered → insert
  (`postroute inserted=1`, head gate 223), C/D opened (fds 60/61), D promoted, get-enable, oracle
  marker `0x9e3779b97f4a7c15`; parked at the oracle. Boot 2: three miss attempts → clean
  fail-closed (`carrier did not come up`, no insert). Boot 3: one miss then a delivered attempt →
  the full engine and oracle marker again — the miss→discard→retry→delivered path works. Boot 4:
  the harness ended early (log truncation race); no panic record. Boot 5: **panic** during the
  probe write of a miss attempt (page watch `hits=0`, log ends at `page-free write ready`):
  `Unable to handle kernel NULL pointer dereference at 0000000000000000`, oops in
  `_raw_spin_trylock+0x1c` ← `rt_mutex_adjust_prio_chain+0x130` ← `rt_mutex_adjust_pi` ←
  `__sched_setscheduler` ← `sched_setattr` (compat), comm `ghostlock32`;
  `ro.boot.bootreason=kernel_panic`. The walk met a waiter whose `lock` was NULL — the
  strip-clobber class, in the write's route, before the probe's read. The gate is not the
  trigger, but each probe write is an added route and thus added exposure; the compat page-free
  write had ~1 panic in ~80 routes today (E1b ~68 + E4 ~12), against 0 in the diting's 40 select
  routes. The crash was the attempt's **first** probe write, so the landed-foreign rule above
  cuts the per-boot exposure on the foreign path but does not remove that first write's risk.
  Open: characterize the rate/class. The POCO carries pstore/ramoops —
  `/sys/fs/pstore/console-ramoops-0` (root) held this trace.
- **E5 — regressions.** The diting 5.10 (select route, `.cfi_jt`) and OnePlus 6.6 (its profiles
  carry `select_stack.compat = null`, so the probe path is the native select route; the compat
  carrier is covered by the POCO series) with the probe enabled, one series each.

  **Run record — diting (2026-12-13).** 5 fresh boots, select route with `.cfi_jt`,
  `ghostlock13`: all 5 delivered on the first probe write (page watch `hits=2`,
  `sentinel == seen`), then the redirect and the probe-stop park; no reset.

  **Run record — OnePlus 13T 6.6.66 (2026-12-13).** 5 fresh boots, root via `timer-run.sh`,
  `ghostlock13`. The lab profile and the store golden both set `select_stack.compat = null`, so
  `carrier_requested()` is false and this probe path is the **native select route**; the compat
  carrier is covered by the POCO series instead. The first probe write landed on all 5 boots:
  2 delivered (watch `hits=2`, `sentinel == seen`) and 3 `landed/foreign` (one write, then the
  redirect and the park). Prepares were slow (1–3 attempts; 221 s worst) and the reclaim missed
  the page on the foreign boots; no reset.
- **E6 — A16.** Extraction on the 6.12.23 image (done for the entry, §4); the live-entry question is
  settled by the absence of `sysctl_dup_table`; the device gate stays open (unmeasured, as the
  stage itself is).

## 9. Risks and limits

- **Sentinel width.** 4 bytes, 2^-32 per probe. Accepted for now; `entropy_avail` at a second page
  offset is available if E2 suggests otherwise (2^-64, one extra write per probe).
- **Write landing rate.** The W1 shape's rate is the probe's rate; E1 quantifies it. K retries are
  the lever; each costs one anchor slot.
- **Anchor budget.** 128 slots per boot on the sampled profiles. W1 (≤ its attempt count) + 3
  attempts × (K writes + 1 insert) ≈ 30 slots for a normal run; the allocator already refuses past
  the budget rather than reusing a slot.
- **Kernel-state side effect.** The sysctl's reported value is wrong until the carrier restores it;
  the degraded end state points it at a zeroed reserved `.bss` word. 0444 means no write path
  exists, so the redirection cannot turn into a stray write.
- **Per-run constant.** The probe needs the page-free profile (anchor + scratch + capable route),
  which the KDP stage already requires for W1.
- **The build's `.cfi_jt` form** (5.10) is a validation detail only; the handler is never called
  through the entry by us.

## 10. Decisions (accepted 2026-12-12)

1. The probe is mandatory: a document that declares the umh stage without `umh.delivery` refuses
   the stage (fail closed), and the rig test documents are regenerated. The rule is scoped to the
   umh block; DirtyFrag remains a coexisting delivery, and both are carried when the image
   supports both (§5.4).
2. Channel: `random/poolsize` (0444, 4 bytes) in the in-place leaf table `random_table`, with
   `random/entropy_avail` held as the second-word option. (Originally `kern_table`'s
   `ngroups_max`; corrected 2026-12-12 after the live-entry copy was measured — §3.1.)
3. Probe retry budget K = 3 per carrier attempt, carrier attempts unchanged at 3.
4. The entry ends at the W1 scratch on every path (reports 0 for the rest of the boot); no
   exact-pointer restore is attempted.
