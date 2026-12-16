# KDP-era root stage — hijack a static work item, run the payload through the kernel's helper

Level: **L** (attack-critical path: a new root stage, a new kernel-object hijack, profile/wire
contract, new handoff).

**Status (2026-12-13):** the page-delivery mechanism is proven on 5.10.236 (diting), 6.6.66
(OnePlus 13T, including the CN ROM) and 6.1.138 (POCO), and the carrier engine works on 5.10, 6.6
and — on a delivered page behind the new gate — 6.1 (first gated run reached the carrier oracle,
2026-12-13). Family differences are carried as profile facts, not version gates. The product is
gated by **miss safety** (the delivery probe now refuses a mistaken page before the insert:
E1–E4 on the diting/POCO; remaining gates in `docs/analysis/kdp-delivery-oracle-plan.md`), a
**verifiable leak
identity** (the scan can pick a false mm; the scan now filters structurally impossible candidates,
fails closed on an implausible leak, and requires two independent collision groups —
`collisions=10` measured 6/6 on the POCO, and the two-group find is validated on 5.10/6.1/6.6) and
the
**SLUB order-0 fallback** (a leaked order-0 slab cannot be delivered by the order-3 vehicle).
§0 carries the current shape and the ordered next experiments; §5.4 keeps the per-item detail. The
page-free host write remains refuted (its collateral lands in read-only text); the carrier is the
only vehicle for the text `func` pointer — §5. DirtyFrag is the second way.

This document replaces the chronological 2026-11-07 → 2026-12-12 log. Wrong or superseded
observations are gone; §11 keeps a short list of refuted ideas so they are not re-derived. The
phone-settled facts are stated as conclusions; every QEMU gate is marked. Evidence records are in
the private root repo (`external/port/…`); the A16 image facts are from
`external/github_error_reports/6.12.23-android16-5-abA165MUBS6CYL1-4k/` (`Image.raw`, A165MUBS6CYL1).

## 0. Status, product shape, and next experiments (2026-12-12)

**Validated.**
- Delivery is proven on 5.10.236, 6.1.138 and 6.6.66 (including the OnePlus CN ROM): pools →
  anchors → order-3 drain → leak close → discard → reclaim send.
- The anchor shape is model-agnostic: reserve 12 spray slabs and free 11 anchors (16 freezes with
  the non-reserved first-frees) flushes under both the 5.10 object-count model (`cpu_partial` 13,
  one pobject per full-slab freeze) and the 6.1/6.6 slab-count model (`cpu_partial_slabs` 2).
  Measured `nr_partial` at the leak close: 16 (6.6), 19 (6.1); 5.10 passes with 6/5.
- The carrier engine works on 5.10 and 6.6 (insert → open C → promote D → open D → get-enable →
  oracle). POCO delivery is byte-verified: the reclaimed page holds the carrier (`%llx\n` at
  +0x800, the selected `.cfi_jt` fops entries, C.minor 223, C.fops = page+0x820).
- The leak identity is as strong as a no-kernel-read design allows: an object-geometry filter, a
  fail-closed gate, `collisions=10`, and two independent collision groups; validated at each rig's
  own count (5.10 5/3 + 15/3, 6.1 9–15/9 + 6–15/3, 6.6 6/3 + 10/3).
- Family differences are profile facts: order/objects/`min_partial`, the partial-list model, the
  carrier/fops offsets, the route, the waiter layout, the slide offsets, the cold nodes.

**Progress tracker (2026-12-12).**

| workstream | state | evidence |
|---|---|---|
| Delivery groom/drain/reclaim | done on 5.10/6.1/6.6; POCO byte-verified | §5.2.3 |
| Model-agnostic anchors (12/11) | done (both partial models; `nrp` 16/19) | §5.2.3 |
| Carrier engine (insert → promotion → oracle) | done on 5.10/6.6; 6.1 passed once on a delivered page (2026-12-13) | §5.2.3 |
| Leak identity (collisions + filter + gate + two groups) | done as far as statically possible; validated 5.10/6.1/6.6; not a formal proof | §5.2.3 |
| Miss safety (fail-safe on a wrong leak) | implementation + channel correction 2026-12-12; E1 passed on the diting (20/20, `p̂=1.0`, 2 ms); E1b passed on the POCO compat route (first-write changed 20/20, 2 ms; 6/20 delivered); E2 verified (oracle = the on-page sentinel, carrier oracle reached); E3 forced-miss abort clean; E4: delivered runs + safe fail-closed pass on the POCO, but one compat page-free write panicked (NULL waiter lock, strip-clobber class) — accepted by the operator 2026-12-13, rate low; E5 passed (diting 5/5 delivered; OnePlus 5/5 landed, 2 delivered, native select route); E6 needs an A16 unit | §5.4, `kdp-delivery-oracle-plan.md` |
| Slab order-0 fallback | open (boot-state dependent) | §5.2.3 |
| Allocator receipt / delivery variance | open (6.6 3/4; POCO 6/20 at 10 delivered pages, first-write landing 20/20) | §5.2.3 |
| POCO full engine on a matched run | passed once behind the gate (delivered attempt → insert/fds/promotion/oracle, 2026-12-13); repeat + miss-retry series running | §5.2.3 |
| 5.10 regression with the 12/11 anchors | passed 2026-12-12/13: 25/25 first-probe deliveries across the E1 (20) and E5 (5) series on the 12/11 lab anchors | §5.4 |
| A16 `6.12.23` | unmeasured (image-derived only) | §7 |
| Product path (UMH trigger/restore/cold nodes/app-uid) | the pair reaches a delivered insert + oracle on all three rigs (2026-12-13); **2026-12-16:** selection moved to exploit time (post-W1) and the pre-W1 picker removed — `carrier_nodes::select_runtime`; an app-uid UMH run needs a KDP document, i.e. E6 | §5.4, `umh-carrier-node-selection-plan.md` §8 |
| Ship gates (profiles, assets, APK, tests, device gate) | native build 0 warnings, lint-tidy 0, host tests and app/profile-core unit tests pass on the merged tree; APK shipped to the NAS; the non-KDP assets correctly carry no `umh.delivery`, so no UMH order ships for them | §8 |

**Product shape.** One profile per image (symbols, struct facts, heap stride + scan collisions,
route, carrier facts, slide offsets, phys load/offset, KDP flags) and one runtime pipeline:
W1 (if KDP) → slide vote → kernelsnitch leak (identity) → pools → anchors → drain → leak close →
reclaim send → parked insert → open C → promote D → open D → get-enable → oracle → UMH write →
trigger → restore/disarm.

**Per-run gates.**

| gate | current evidence | product need |
|---|---|---|
| leak identity | ~half wrong at 4; 4/4 at 6, **6/6 at 10**; two-group find validated on 5.10/6.1/6.6 | `collisions=10` + two-group predicate + geometry filter + fail-closed gate (all in the build) |
| slab order | SLUB order-0 fallback recurs on some boots | avoid/seed order-3, or an order-agnostic vehicle |
| allocator receipt | the freed block is not always the block the send receives | drain/retry tuning; a delivery oracle |
| miss safety | a miss + the `/proc/misc` gate read panics (foreign-page ride) | fail-safe gate before the insert |
| app-uid path | all measurements ran as root | an app-uid (post-W1) delivery run |

**Next experiments, in order.** (1) Miss safety — product-blocking: a safe failure for a
plausible-but-wrong leak. **Design ready (2026-12-12, pending approval):**
`docs/analysis/kdp-delivery-oracle-plan.md` — a `proc_dointvec` sysctl entry's `data` pointer is
redirected with a page-free value write at the candidate page, and the read returns one inline
32-bit sentinel word; every failure mode is a safe false negative. The probe is mandatory inside
a document that declares the umh stage; the rule is scoped to the umh block, because DirtyFrag is
a coexisting delivery and a profile should carry both when the image supports both (schema notes
in that plan, §5.4). (2) Order-0 fallback rate and handling. (3) Delivery rate/variance per rig. (4) POCO full engine on a matched run. (5) 5.10 regression with the 12/11
anchors. (6) A16 `6.12.23` profile and device gates. (7) Product path: UMH trigger/helper marker,
restore values, cold app-openable nodes, app-uid, ship gates. (Leak identity: the two-group find
is validated on 5.10/6.1/6.6 at each rig's own collision count.)

## 1. Goal and chain shape

Deliver root on a KDP device without a credential write:

1. **W1** — SELinux permissive via the page-free select route (device-proven).
2. **Slide** — kernel text base from `PERF_SAMPLE_IP` samples (`exclude_user=1`), in the app uid
   once SELinux is permissive.
3. **Strings** — three worker threads carry the helper's `path`/`argv` strings in `task->comm`
   (15 chars each); a fourth argument is zero. The script body travels through a pty.
4. **Trigger** — a static kernel `work_struct` in `.data`/`.bss` is rewritten into a forged
   `subprocess_info` whose `func` is the image's own `call_usermodehelper_exec_work` pointer form;
   the kernel's own `queue_work()` then spawns the helper with `init_cred`.
5. **Script** — the helper execs `/system/bin/sh -c '. /dev/pts/N'`; the app writes the root script
   to `/dev/ptmx` and holds the slave open.

Nothing in the chain forges a credential. The helper's `call_usermodehelper_exec_async` creates
its credential with the kernel's own `prepare_kernel_cred(current)`/`commit_creds`, which is the
KDP-blessed path.

## 2. Detection model (verified against the A16 6.12.23 image)

### 2.1 KDP cannot be bypassed by any credential write

`security_integrity_current` runs at the top of every LSM dispatch (sample: `security_bprm_check`
@ `0x806ebba4`, `bl 0xe3b4c4` before the hook loop). A full audit (image kallsyms + BTF +
disassembly; file offset = VA − `0xffffffc000000000`) gives one correction to the older model:
**the check is `int (void)` — it takes no cred argument** and reads `current->cred`.

```c
cur  = current;  cred = cur->cred;                 // SP_EL0; [cur+0x900]
if (kdp_enable != 1) return 0;                     // 0x818ea3b0
if (!(cred == &init_cred_kdp && cred->security == &init_sec))
    if (is_kdp_invalid_cred_sp(cred, cred->security)) panic();
if (cred->bp_task != cur) panic();                 // [cred+0xc0]
if (cur->mm) {
    if (cred->bp_pgd != swapper_pg_dir && cred->bp_pgd != cur->mm->pgd) printk(...);
    if (cred->bp_task != cur) panic();
    if (!(cur->preempt_count & 0x00ffff00)) {      // softirq/hardirq/NMI skip
        if (cred->bp_pgd != swapper_pg_dir && cred->bp_pgd != cur->mm->pgd) panic();
    }
}
return 0;
```

`is_kdp_invalid_cred_sp` requires each of `cred`, `cred+0xd8` (one past), `cred->security`,
`security+0x20` (one past the 0x20-byte tsec) to lie in a page whose `struct page->slab_cache`
equals `cred_jar_ro` (`0x28b2fd8`) or `tsec_jar` (`0x28b2fe0`), plus `tsec->bp_cred == cred`. The
check returns only 0 or panics; every caller's fail-closed `cbnz` path is dead.

Struct offsets confirmed: `cred` 0xb8 (security 0x80); `cred_kdp` 0xd8 (use_cnt 0xb8, bp_task
0xc0, bp_pgd 0xc8, type 0xd0); `task_security_struct` 0x20 (bp_cred 0x18); `task_struct`
(preempt_count 0x10, mm 0x688, real_cred 0x8f8, cred 0x900, comm 0x910).

Bootstrap state is EL2-only: `bp_task`/`bp_pgd` are written through `_uh_call` (hint #0x22,
`hvc #0`) by `kdp_init` (0x83000200), `kdp_cred_init` (0x83000202, creates the jar caches via
`rkp_ro_alloc`), `copy_creds`/`commit_creds`/`override_creds` → `prepare_ro_creds` (0x83000205,
fresh RO copy bound to `current`), and `kdp_assign_pgd`/`exec_mmap` (0x83000206). Samsung
disabled upstream cred sharing: every clone, threads included, gets a private RO cred.

`init_cred_kdp`, `init_sec`, `kdp_enable` and DEFEX's features word (`0x818a187c`) sit inside
`__start_rodata..__end_rodata` (`0x81220000..0x8206d000`) — read-only after `mark_rodata_ro()`
and inside the range handed to RKP; nothing in the KDP state is writable. (`init_cred`,
`0x82512b08`, is `.data`, but credential forging is closed on this build: the check binds every
cred to the task and the jar pages.)

The only structural gap is **outside** the checked object: `security_capable` checks
`current->cred` and then hands the caller's cred argument to the hooks; `has_capability` passes
`t->real_cred` (+0x8f8), `file_ns_capable` passes `file->f_cred`, and neither is checked. A
pointer write to `task+0x8f8` is expressible by our write class and KDP-silent, but it buys only
capability substitution (`__set_oom_adj`, binder priority, `%pK`/kallsyms CAP_SYSLOG) — **not uid
0**, because every identity path reads `current_cred()` (`task->cred`). The one full bypass the
write class could express is H2A (forgeable page predicate: write the jar values and a fake
page's `slab_cache` word), open on whether the jar globals are EL1-writable; its fake cred needs
arbitrary bytes — a page we control. So KDP is not the blocker; the page is.

### 2.2 KCFI

Every indirect call is a type-hash-checked call. A hijacked pointer must be the value the image's
own code stores: `.cfi_jt` jump-table stubs on the sampled 5.10 builds, plain symbols on 6.1/6.12.
The carrier's `file_operations` functions, `simple_attr_write`/`read`, `debugfs_u64_set`/`get`,
`default_llseek` and the host `func` all follow this rule. Storing a raw `simple_attr_write`
address panics (`CFI failure (target: simple_attr_write)`).

### 2.3 DEFEX and the static usermodehelper path

DEFEX's features word is `.ro_after_init` — not writable. The helper path remains usable:
`task_defex_user_exec` is called *from* `call_usermodehelper_exec`, and a work item running
`call_usermodehelper_exec_work` skips that function. The exec target still has to be a system
binary, which is what the helper executes.

`CONFIG_STATIC_USERMODEHELPER_PATH=""` (the A16 config) disables every
`call_usermodehelper_setup()` caller — `modprobe_path`, `core_pattern`, `uevent_helper`,
`poweroff_cmd` are dead. The forged-`subprocess_info` route is the only UMH route, because the
empty-path substitution lives in `setup`.

### 2.4 No userspace agent can flip SELinux

The DirtyFrag init hook runs as `u:r:init:s0` and the UMH helper with `init_cred`; neither can
set enforcing. AOSP `private/domain.te` has `neverallow * kernel:security setenforce;`, and
`private/kernel.te` only carries `dontaudit kernel self:security setenforce;` (deliberately, to
stop a kernel-spawned userspace process turning SELinux off). `su.te` is permissive only on
`userdebug_or_eng`. W1 is strictly a kernel data write; no shortcut exists.

## 3. The write class, and why the page-free route cannot build the stage

The page-free `WriteMode::Value` shape is `{pc = value, right = 0, left = target}`. The rb-erase
stores `value` at `target` **and** calls `__rb_change_child(node, child = target,
parent = value & ~3)`, which writes the target pointer at `(value & ~3) + 16` (or `+8`, if the
parent's left word matches). Every pointer-valued write therefore also writes the target address
into the object the value points at.

- `func` must be a text pointer. Its `+16` slot is read-only text → the route faults/hangs.
  **Measured on the diting (2026-11-08):** the stage made its 12 data writes (argv, completion,
  zero fields, `complete`, `path`, `argv`) and the `func` write never returned. This is the
  blocker that refuted the page-free design; a clean route return is not the issue, the store
  itself cannot be expressed.
- `argv`/`complete`/`comm` collateral is repairable by write order and scratch padding, but that
  does not help the text pointer.
- No static work item already holds `func = call_usermodehelper_exec_work`:
  `call_usermodehelper_setup` is its only initializer, and with the empty static path every call
  frees its object without queueing the work.
- The page-free route remains correct for **zero or mapped-pointer values into writable data**
  (W1's `selinux_state` write, anchors, scratch). It cannot store arbitrary bytes.

Consequence: the stage needs an arbitrary-byte write, and the only one in hand is the page-based
miscdevice/`simple_attr` carrier. The page came back by necessity, not by preference.

### 3.1 What is page-dependent and what is not (measured 2026-12-02)

The page-free route's own store (W1) is the `[7]` erase of the **stack** waiter's tree entry. The
lock's page supplies only a known, writable address; its contents matter only for the walk's
safety (`[6]`'s `BUG_ON` reads `lock->waiters.rb_leftmost`, `[9]` reads `lock->owner`) and for the
page waiter's pi node, which **only the carrier insert uses** (`[11]`).

- W1's SELinux verify proves the *write*, not page delivery: a page that was never reclaimed can
  verify as long as its foreign `leftmost` is benign.
- With an anchor (a zeroed `.bss` lock), W1 needs no page at all. Without one, the spray is still
  needed, but only for the leaked address/value source; the payload need not be delivered.
- The carrier insert is the only consumer of the page's **contents**. Its delivery (SLUB
  discarding the freed mm slab) is the prerequisite for anything downstream.

This is recorded in the code at `src/core/route/select_stack_route.cpp:468-481` and
`src/core/support/util.cpp:1040-1056`.

## 4. The carrier: a persistent arbitrary 8-byte kernel R/W engine

One delivered page and one page-coupled route write (the insert) buy two file descriptors that
are an arbitrary 8-byte kernel read/write engine. After the insert the route is never used again:
every host write, every readback, the self-test and the list restore are 2–3 file syscalls. This
is the design's leverage — pay the page lottery once, not once per field.

### 4.1 Page layout and protocol

The skb frag carries the whole order-3 block (32 KiB, user bytes from `0xE80`); the carrier
itself lives in the page's first 4 KiB, at `0x800..0x960` (`support/decls.hpp`:
`kCarrierPageOff/Fops/COff/DOff = 0x800/0x820/0x860/0x8e0`), clear of the route's fake lock
(page+0), page waiter (page+0x300) and fake task (page+0x400).

Two forged objects overlay `struct miscdevice` and `struct simple_attr`:
`minor` +0, `set` +8, `fops` +0x10, `list` +0x18, `data` +0x40, `fmt` +0x48 (`"%llx\n"`),
`mutex` +0x50. C is the controller, D the data controller. The fake fops table is at 0x820:
`{owner 0, llseek default_llseek, read simple_attr_read, write simple_attr_write}` (the `write`
offset is 0x18 on 5.10 and 0x20 on 6.12, where `fop_flags` shifts the table). On 5.10 all five
function pointers must be the `.cfi_jt` forms.

Initial fills: `C.data = &C.minor` (a write to C zeroes C's get/minor), `D.data = &C.data`
(a write to D retargets C.data), `C.list.next = &D.list`, `D.list.next = uinput_misc.list`.

Sequence:

1. Insert C at the head of `misc_list` with one route write: `misc_list.next = &C.list`.
2. Open the primary node → `fdC` binds C; `write(fdC, "0")` zeroes C.minor.
3. Open the **second** node → `fdD` binds D; the pair zeroes D.minor, so the real device owning
   each minor is not shadowed. Both nodes must be **cold** (nothing ambient opens their minors —
   §4.2); on the diting the measured pair is `/dev/uinput` (223) + `/dev/fuse` (229), and
   `/dev/ashmem` (127) is unusable because ambient ashmem gets are constant there.
4. `misc_list.next = &D.list` (C leaves the list) and `C.get = debugfs_u64_get`.
5. Write: `fdD write <target>` sets `C.data`; `fdC write <value>` calls
   `debugfs_u64_set(target, value)`.
6. Read: `fdD write <address>`; `lseek(fdC, 0)`; `read(fdC)` returns `*(u64 *)address`
   (`simple_attr_read` + `debugfs_u64_get`, formatted by the page's `%llx\n`). A read of an
   unmapped address faults — reads are for known-mapped targets.

### 4.2 The two-fd protocol requires distinct minors (fixed)

`misc_open` returns the first minor match. Two opens of the same node both bind C: the D
indirection never happens, the write lands on C.get, and the read calls the marker (`CFI failure
(target: 0x1122…)`). The stage requires two major-10 nodes with distinct minors
(`probe_carrier_nodes()`, `CarrierPagePlan.second_minor`) and opens `fd_d` on the second path; it
fails closed when only one node exists. The isolated QEMU protocol test with C=127/D=223 passed:
get-enable ok, arbitrary write, read-back `got=0x1122334455667788 ORACLE-OK`.

**Both nodes must also be cold (2026-12-03).** The overlay's offsets put `simple_attr.get` and
`miscdevice.minor` on the same word (both +0 in the diting's carrier facts; a property of this
overlay, not of a kernel family), so a fake node placed on a minor that ambient code opens is
bound by that open, and an ambient `read()` calls the minor value as a function pointer — an
instant panic with `panic_on_oops=1`. Measured on the diting ROM: C.minor=127 (`/dev/ashmem`, opened constantly)
panics within 1–3 s of a landed insert; C.minor=300 leaves the box running for the whole parked
window. D's `get` is never fixed either, so its minor must be cold too (a FUSE daemon opening
`/dev/fuse` reads a D-bound fd). The QEMU protocol test's 127/223 pair was `mknod`-ed in a guest
with no ambient misc traffic, so it stands as a protocol test only, not as a node choice. The
cold pair is per ROM: the diting's uinput 223 + fuse 229 work (lab lever
`GHOSTLOCK_LAB_CARRIER_NODES=/dev/uinput:/dev/fuse`); ashmem 127, tun 200, loop-control 237,
hw_random 183 and rfkill 242 are the other nodes present. A product path also needs the two cold
nodes to be openable by the app uid — an open product constraint on the diting (only ashmem is
0666) and the A16 (no ashmem, fuse 0600 root).

### 4.3 The insert vehicle: parking shape + the page waiter's pi erase

The route's compact branch can stamp either the **stack** waiter's tree entry (the W1 shape) or a
childless **parking** tree entry with the payload moved to the page waiter's pi node. For the
carrier insert the parking shape is the vehicle (`GHOSTLOCK_LAB_TREE_PARK`, gated to the
page-forced route so W1 keeps its stamp):

- The stack tree entry is all-zero; `[7]`'s erase takes case 1 with no children, `parent = 0`,
  and writes `lock->waiters.rb_node = NULL` — it clears the lock's tree instead of leaving a
  stale root pointing at the erased node.
- The re-enqueue installs the stack waiter at the root; `[9]` reads `lock->owner =
  fake_task|1`; `[11]` takes the top-waiter branch and runs
  `rt_mutex_dequeue_pi(fake_task, page_waiter)`, whose pi-node erase stores `&C.list` at
  `misc_list.next`.

**Proven with an injected page (QEMU, 2026-12-02).** The payload page was written at the leaked
base through the gdbstub (bypassing only the delivery), then the parking route ran. The store
landed, and the parent's `open("/dev/ashmem")` walked into the fake miscdevice and bound the fake
fops — the first run ever to reach the carrier's `write(2)` path. This is the reference driver's
shape; the earlier "Build N" pi-payload shape that wrote nothing is not it.

The page-content dependency is exact: the `[11]` erase needs the page's `owner` word to equal
`fake_task|1` and its pi node to carry the stamp. On the measured foreign page `owner` was zero,
so `[9]` returned early and the insert stored nothing — a miss. (A foreign page whose `owner`
word is a stray non-NULL pointer can still stray at `[10]`'s `get_task_struct()`; that is another
reason to make delivery reliable rather than rely on miss luck.) A page that is ours at the walk
is enough for the insert; the open re-reads the same page, so it must stay ours (the reclaim
socket holds it).

Carrier pages arm the page waiter at prio 0. With the parking shape the `[7]` erase leaves the
tree empty, so `rt_mutex_enqueue` caches the requeued stack waiter as `rb_leftmost`, `waiter ==
rt_mutex_top_waiter(lock)` holds at `[11]`, and branch 1 runs
`rt_mutex_dequeue_pi(fake_task, prerequeue_top_waiter)` — `prerequeue_top_waiter` is the page
waiter captured before `[7]`, so this is the pi-node erase that stores `&C.list`. The prio-0
arming is what kept the older tree-payload stamp from re-hanging the walk: there, `rb_next()` of
the stamped node is the stored value, so `rb_leftmost` would become `&C.list` and branch 1 would
enqueue the carrier page as an `rt_mutex_waiter`. Every other route keeps `FAKE_WAITER_PRIO`.

### 4.4 Insert hygiene

- **Skip both post-route PI disarms for the insert child** (`GHOSTLOCK_LAB_SKIP_DISARM`,
  armed only around the insert's `parked_write`; W1 keeps its own). A second walk over the stale
  stamped waiter is a hazard after the store; field runs showed it can zero the head before the
  open. The insert runs in a forked child that parks forever, never joined or killed, so the
  waiter's kernel stack stays valid.
- **One insert per boot after a landed insert.** The head points into the carrier page; any later
  misc open on that boot walks it. Reboot between device runs.
- **Keep the reclaim fd open** until both carrier fds are closed; closing it frees the page under
  them.

### 4.5 Oracles

- **Pre-open delivery oracle: `/proc/misc`.** After a clean insert the head must be C's minor
  before any carrier fd is opened (`carrier_head_minor()`). With the parking shape a miss stores
  nothing, so the read is safe and a miss is retryable. `/proc/misc` is readable once W1 has made
  SELinux permissive (verified on the diting: the `proc_misc` AVC logs `permissive=1` and the read
  succeeds). If the file is unreadable (enforcing lab boots) or its head already equals C's minor,
  the gate is skipped and the get-enable discriminator remains.
- **Engine self-test after the fds:** write a unique marker to the anchor scratch and read it back,
  or read `selinux_state` and check the expected bytes. A real-device miss cannot return the
  marker or the expected static bytes. Do not flip `selinux_state` as the test: the value must be
  the crafted word (`0x100` on 6.6+, `0x200` below), and the pipeline's W1 has already zeroed
  enforcing, so the readback has no signal by then.
- **A pass forbids any further insert.** A failed test is a stop, not a retry: the test cannot
  distinguish "insert missed" from "insert landed, object malformed", and a second insert on a
  landed one double-links the list.

### 4.6 The UMH host (written through the engine)

A static `work_struct` in `.data`/`.bss` is the `subprocess_info` host: the workqueue passes the
work item itself to its `func`, and `_exec_work` takes `sub_info = work` (work at offset 0). The
carrier lifts the page-free route's pointer-or-zero limit: every field, integer included, can be
written and restored exactly, and the originals are recorded so the restore is exact. Offsets are
per image (BTF; fail closed):

| field | A16 6.12 (0x60 shape) | required |
|---|---|---|
| `work.func` | 0x18 | image's `_exec_work` pointer form |
| `complete` | 0x20 | forged completion in the anchor (non-NULL; else `kfree()` of a static) |
| `path` | 0x28 | thread A's `comm` |
| `argv` | 0x30 | argv array in the anchor |
| `envp` | 0x38 | 0 |
| `wait` | 0x40 | 0 (`UMH_NO_WAIT`) |
| `init` | 0x48 | 0 (called with a CFI check otherwise) |
| `cleanup` | 0x50 | 0 |
| `data` | 0x58 | untouched |

The 6.1/5.10 shape is 0x70 with `complete` at 0x30. The forged completion (`done`/`lock` zero,
`task_list.next = task_list.prev = &completion + 0x10`) makes `complete()` a no-op on an empty,
self-pointing swait list. Write `func` **last**, so an already-queued work cannot run a
half-built `subprocess_info`.

Host candidates (A16 offsets; device verdicts from kprobes on the diting, app uid, 2026-11-08):

| host | trigger | device verdict |
|---|---|---|
| `key_gc_work` 0x825f9f30 | `add_key` + `keyctl(REVOKE)` → `key_schedule_gc` → `schedule_work` | **verified**, the exact work ran 3×; key syscalls may be seccomp-filtered |
| `binder_deferred_work` 0x826631b8 | open+close `/dev/binderfs/binder` → `binder_release` → `binder_defer_work` | **verified**, plain syscalls; only unrestorable-tail host |
| `netstamp_work` 0x82668610 | `setsockopt(SO_TIMESTAMP)` 0→1 | enable path hit, work did not run — do not rely on it |
| `bio_dirty_work` 0x826023f8 | async/`O_DIRECT` reads | did not fire on f2fs |

Order: `key_gc_work` if the app's seccomp allows key syscalls (a device diagnostic decides),
`binder` otherwise. The app watches the script's first marker and falls back. A per-image
predicate gates the choice: every overwritten field's original must be zero or an image pointer
for the page-free restore; through the engine the restore is exact and this is a wiring check,
not a hard limit.

## 5. Page delivery — mechanism (validated on 5.10/6.1/6.6; updated 2026-12-12)

**Scope.** The mechanism — an empty slab's discard, buddy coalescing and the order-3 frag
allocation — is core mm shared by the sampled GKI kernels, and it is measured on the diting
5.10.236, the POCO duchamp 6.1.138 and the OnePlus 13T 6.6.66 (CN). The *depths and sizes* below
are per-image and per-boot state, not kernel constants. The A16 `6.12.23` remains **unmeasured**
for delivery: KDP panics under QEMU before userspace and its carrier facts are image-derived only.

### 5.1 What delivery requires

- The route leaks an `mm_struct` address and the payload must be written into the page at that
  address. The skb frag (or pipe page) allocates from the buddy, so the freed `mm_cachep` slab
  must first be **discarded** to the buddy; `mm_struct` has no shrinker.
- The discard is `__slab_free`'s direct arm: slab empty, `frozen=0`, on the node partial list and
  `n->nr_partial >= s->min_partial` at the last free. Measured working in the QEMU guest once
  every memfd was valid (the earlier "frozen, never discards" observations were a lab artifact:
  the guest's `RLIMIT_NOFILE` is 1024, so runs with >1,021 children had invalid memfds and the
  later closes were no-ops; `setrlimit` fixes it).
- The frag allocation must return the block whose head is the leaked slab base. The page it
  returns is the block head; a page inside a larger block is not reached by an order-3 request.

### 5.2 What stands — the two failures and the recipe

**(a) The discarded block merged upward in every measured run.** After the discard, the target's
physical order-3 buddy was free, so the pair merged and the target page (the lower half) became
the head of an **order-4** free block: `page_type = 0xffffff7f` (PageBuddy) and `private = 4`
(`private` is at +0x28; the +0x20 word is the slab `freelist`; `PG_buddy` is a `page_type` bit at
+0x30, not a `flags` bit on 5.10). `/proc/buddyinfo` across the close reads −1 at order 3 and +1
at order 4. The order-3 free lists are deep — ~1,400 blocks in the fresh guest, ~700–1,300 on the
diting depending on the boot — so an order-3 frag request never walks up to the merged order-4
block. Even a block that stays order 3 can be inserted at the list *tail* (`buddy_merge_likely()`),
so a partial drain does not help.

**(b) The frag shift was double-applied, and that alone sank every landed page.** The AF_UNIX
send puts the first 0xE80 bytes in the skb linear data and the frag gets `user[0xE80..]`
(`hl=0xE80 dl=0x8000 mpo=3`). The payload layout already encodes that shift
(`payload_base = base - 0xE80`, `LOCK_OFF = 0xE80`, and the pipe vehicle reads
`skb_buf() + 0xE80`), so `chunk_bias` must stay **0**. Setting `SKB_FRAG_BIAS = 0xE80` shifted the
delivered page a second time: the fake lock landed at page+0xE80, page 0 stayed zero, `[9]` read
`owner = 0` and stored nothing. `SKB_FRAG_BIAS` is 0; the tcp layout keeps its own 0xE80 at the
call site.

**The recipe.** Drain the order-3 free lists with K 64 KiB AF_UNIX messages immediately before the
leak close, holding the frags in the sockets; then the leak close, then the payload send. The
drain pins the target's buddy (no merge) and empties the list, so the close's block is among the
first frags the payload send allocates. Measured with the lab's `pin` pattern (QEMU, same
geometry): K=0/300/700 miss (at 300/700 the target stays order 3 but sits at the tail of the
remaining list), K=1,400/1,500/1,600/2,000 deliver **5/5**, with the payload bytes visible at the
leaked slab VA. On the diting, K=1,024–2,048 gives page-watch hits and the insert head equal to
the carrier minor. **K is the order-3 free count at that moment, measured per boot (700–1,400
here); it is not a kernel constant** — the lab reads `/proc/buddyinfo` and the product must
overshoot. The lab instrument is `/tmp/qn2/vlab.c` (probes `discard_slab`,
`__alloc_pages_nodemask` entry/return, `alloc_skb_with_frags`, `__mmdrop`, `put_cpu_partial`,
`unfreeze_partials`); the device run needs `/dev/kmsg` for logging (the `/data` log does not
survive a panic reset).

**(c) The carrier engine works on the device (2026-12-03).** With the drain, the real slide and a
cold node pair, the stage's trace shows `postroute inserted=1`, `/proc/misc` head = the fake C
minor, both fds open, the get-enable writes land, and the oracle write/read returns
`0x9e3779b97f4a7c15`. The full stage then writes the binder UMH work item through the engine and
fires the trigger (`umh stage: binder trigger`); the helper marker did not appear within the
~100 ms wait and the profile has no `original` binder values, so the restore logged "original
unknown; not restored". The carrier is no longer the blocker; helper delivery and the restore
data are.

**(d) A landed insert exposes a hot-minor hazard.** The overlay puts `simple_attr.get` on the
same word as `miscdevice.minor` (both +0 in the diting's carrier facts), so while the fake C is
at the head of `misc_list`, an ambient open of that same minor binds the fake fops and an ambient
`read()` calls the minor value (e.g. `0x7f`) as a function pointer.
On this ROM `panic_on_oops=1`, so that is an immediate panic. Measured: C.minor=127 (`/dev/ashmem`,
opened constantly here) panics within 1–3 s of the insert; C.minor=300 leaves the box running for
the whole parked window and `misc_list` stays walkable. D's `get` is never fixed, so a D-bound
ambient read (a FUSE daemon opening `/dev/fuse`) is fatal too. The fake nodes must therefore sit on
minors that no ambient code opens, and both must be chosen per ROM — on this diting the measured
cold pair is `/dev/uinput` (223) and `/dev/fuse` (229) (ashmem 127 is hot; tun 200, loop-control
237, hw_random 183, rfkill 242 also exist). This is a per-ROM/ambient-traffic property, not a
kernel-family one.

### 5.2.1 Cross-kernel probe (2026-12-03), and what is per-phone

Measured with the rigs' own timer tool to gain a temporary root, then `/proc/slabinfo` +
`/proc/pagetypeinfo` (the latters are 0440 root:log; an app cannot read them even with SELinux
permissive, because the DAC group is `log`, not the app's — only `/proc/buddyinfo`, 0444, is
SELinux-gated and therefore readable by the app after W1):

| device | kernel | `mm_struct` obj | objs/slab | order | `cpu_partial` | `min_partial` | unmovable order-3 free (sample) |
|---|---|---|---|---|---|---|---|
| diting | 5.10.236 | 960 | 34 | 3 | 13 | 5 | 30–67 at one sample; 700–1,400 earlier on the same device |
| POCO duchamp | 6.1.138 | 1024 | 32 | 3 | 24 | 5 | 92 |
| OnePlus 13T (PKX110) | 6.6.66 | 1280 | 25 | 3 | 24 | 5 | 254 |

- **Order 3 on all three sampled GKI kernels** (5.10, 6.1, 6.6); no order-4 observed. The order
  is derived per boot; the code's order-3 shape covers these three. If the derived order is not 3,
  the current reclaim is not valid (one order-3 frag covers half a larger slab, and the object's
  half must be built for and reached by a split) — do not run the order-3 layout on it.
- **The drain depth is per-boot state, not per-phone.** The 5.10 rig alone swung between ~1,400
  and ~30 within a day; 6.1/6.6 sampled at 92/254. A fixed K must overshoot the observed range;
  the app's only readable gauge is `buddyinfo`'s per-order total (movable-dominated), a coarse
  over-approximation.
- **`cpu_partial` is per-image too** (13 on 5.10, 24 on 6.1/6.6), but the two families do not
  spend it the same way: 5.10 limits the per-CPU chain by **objects** (`pobjects`, threshold 13,
  one pobject per full-slab freeze), while 6.1/6.6 limit it by **slabs**
  (`cpu_partial_slabs = DIV_ROUND_UP(24*2, objects)` = 2). The model-agnostic recipe (16 freezes)
  covers both — §5.2.3 — so the groom no longer needs to size from `cpu_partial` alone. The
  A16 `6.12.23` remains unmeasured (QEMU cannot boot it past KDP); the SLUB rule keeps an
  `mm_struct` of these sizes at order 3, but nothing on that image has been measured.

**Diting and POCO re-run with the new shared code (2026-12-04).** The same binary (layout C at
fops+0x80, promotion protocol, vote gate) was run on both rigs with anchors 6/5 and the cold
uinput/fuse pair. **Diting 5.10.236: full pass** — slide OK (no lab lever), anchors reserved 204
(6×34) freed 5, drain 4,096 sends free3 1,139→362, page-watch hits=2, head 223, open c, promote,
open d, get-enable, oracle `0x9e3779b97f4a7c15`. The layout move and promotion do not regress 5.10.
**POCO 6.1.138: the gate transfers; the miss is an order-0 SLUB fallback (measured 2026-12-11).**
The vote gate derived the kallsyms-true base (`0xffffffd33d000000`) but delivery still missed. The
earlier note blamed 6.1's per-CPU partial accounting (the "older object-based `cpu_partial`"), but
**the source contradicts that**: `ack-6.1.138/mm/slub.c` already uses 6.6's slab-count model
(`slub_set_cpu_partial` → `s->cpu_partial_slabs`; `put_cpu_partial` flushes on
`oldslab->slabs >= s->cpu_partial_slabs`; 32 objects/slab → 2 slabs). The same 12/11 anchor run
with the 6.1 offsets (BTF: counters +0x28, `kmem_cache.node[0]` +0xF8, `nr_partial` +8;
`discard_slab`) confirms the gate: `nr_partial` **19** at the leak close (vs 4 un-anchored), the
discard fires (nrp 19→18). **But the leaked mm's slab was an order-0 fallback slab**: its counters
read `0x40001` (inuse=1, **objects=4**), its four objects sit 0x400 apart at `…d5000…d5c00`, and
the run's trace has **25 distinct 4-object slabs** (83 frees) against 23 order-3 slabs (45 frees).
`allocate_slab()` (`ack-6.1.138/mm/slub.c:1954-1974`) first tries `s->oo` with
`__GFP_NORETRY|__GFP_NOMEMALLOC` and no reclaim "so we fall-back to the minimum order
allocation", then uses `s->min` = `get_order(1024)` = **order 0** (4 objects). An order-0 slab's
discard frees a 4 KiB page, which the order-3 skb frag cannot take: no order-3 `mm_page_free`
follows the discard, the page is later taken by an unrelated accounted allocation, and the page
watch stays 0 (`prepare` still returns ok — the acceptance is address-only). So the delivery's
"order 3" assumption is **per-slab**, not per-cache, and it is violated under pressure or
fragmentation. The product needs an order-robust plan: prevent the fallback for the leak's slab
(seed the cache with order-3 slabs before the pressure), detect it (no app-readable per-slab order;
sysfs `order` is the configured value), or deliver through a vehicle that takes the actual page —
the order-0 pipe page with the carrier offsets at +0x800… inside the first 4 KiB is the candidate,
and a dual skb+pipe vehicle is the model-agnostic shape (the payload base differs: `mm &
~0x7FFF` vs `mm & ~0xFFF`). The earlier full run on a POCO delivery miss confirms the risk: the
insert route ran on the foreign page and panicked the box (foreign-page ride), so POCO runs stay on
the prepare-only gate until its delivery is fixed.

**Fresh-boot POCO re-runs (2026-12-11): the order-0 fallback is boot-state dependent; the remaining
miss is the no-reclaim order-3 allocation.** After a reboot and a timer-chain root, the same 12/11
prepare-only run was repeated. **Boot A (drain cap 8,192):** the leaked slab was **order-3** this
time (counters `0x200001`, objects 32) and the run contains **zero** 4-object slabs (against 25
on the 20-hour boot), so the order fallback is a state effect. The gate fired (`nr_partial` 16 at
the leak close), the discard ran, and the block was freed as an order-3 block (pfn `0x1c3f80`).
The reclaim then **failed at the allocator**: its order-3 frag allocations
(`__GFP_NORETRY|__GFP_NOMEMALLOC`, the send path's deliberate no-reclaim/no-reserve gfp) returned
`page=NULL` on 11 of 12 attempts, the sends fell back to smaller orders, the block was never
reallocated (only its drain-time alloc at 76.130475 and the close's free at 77.513085 exist), and
the page watch stayed 0. **Boot B (drain cap 4,096):** the same order-3 allocation failures appear
*during the drain itself* — in 0.1 s buckets e.g. 431 failed against 17 succeeded at 68.7 s — so
the drain's sends largely fall back to smaller frags (`sent=4096`, free3 1,982→17) and pin order-3
blocks poorly. The leak close did not reach `__slab_free` this run (the leaked VA appears in no
event); the `__mmdrop` probe was accidentally left disabled in the POCO script, so "fast-path free"
and "not freed" are not yet distinguished. Page watch 0 again. **Reading:** the 6.1 gate and the
anchor shape are correct; delivery now fails in the page allocator, where the order-3 no-reclaim
allocation that both the drain and the reclaim depend on degrades to lower orders on this device.
Next: sample `/proc/zoneinfo` (watermarks) and `/proc/pagetypeinfo` (per-migratetype order-3) at
the failure instant, enable the `md` probe, and evaluate an order-3 vehicle whose allocation is
allowed to reclaim (or a bounded retry) instead of the send path's `__GFP_NORETRY|__GFP_NOMEMALLOC`
frag.

**POCO diagnostic snapshot (2026-12-11, fresh boot C; `md` enabled and `zoneinfo`/`pagetypeinfo`
captured before/after).** The run was clean at the gate: the leaked mm was dropped (`md`) and freed
through `__slab_free` on time (slow path), `nr_partial` 16, discard fired, block freed as an
order-3 block (pfn `0x1afad0`) — and the block was then **never** reallocated. The snapshots give
the mechanism: the Normal zone was healthy (`free` 124,136 pages vs `low` 12,081, `min` 2,712), so
this was **not** watermark pressure; and the **Unmovable order-3 free count was only 318 before
the run and 0 after** (the buddyinfo total of 1,826 is movable-dominated). The drain exhausts the
tiny unmovable supply, then its no-reclaim sends either steal/fall back; at the leak close the
unmovable order-3 list is empty, so the freed block is the only unmovable order-3 page — yet the
reclaim's post-close allocations took *other* order-3 blocks (2 no-reclaim frag successes plus
several accounted allocations; our pfn never appears). So the POCO miss is **allocator competition
and list position/migratetype**, not the SLUB gate, the anchors, or the watermarks. The next lever
is to make the freed block the allocation the vehicle actually receives: the reclaim's gfp is
fixed by the send path, so candidates are a pre-freed block ordering (drain less so the block lands
at the head), a bounded retry after the ambient competition settles, or a reclaim-allowed vehicle.
The earlier "order-3 alloc failures under pressure" reading is corrected: the zone is healthy; the
failures are the empty unmovable list and its fallback/steal behaviour.

**Retry lever and the wrong-leak variance (2026-12-11, POCO).** Lab lever
`GHOSTLOCK_LAB_RECLAIM_ROUNDS` repeats the payload send in fresh, 1 ms-spaced socketpairs and
keeps every pair open (so a later round's frag can still hold the block if it wins). Gates:
`make -C src ghostlock` clean (0 warnings), `lint-tidy` 0, `native-host-tests` all pass;
`cmp_disasm` shows `owner_thread` strict-identical, the other targets layout-shifted, plus the
known missing-symbol control. Two fresh-boot runs:
1. **Wrong leak target.** The scan logged `leaked=0xffffff881b82b400`, but the memfd close actually
   freed `0xffffff80d1701400` (md + sf head), in an order-0 fallback slab. Nothing targeted the
   logged slab, so the run says nothing about the retry. This is a delivery-critical variance: of
   six POCO runs this session, **two** had a logged leak that does not match the mm the close
   freed. Every delivery measurement must first verify the identity (`md`/`sf` head == the logged
   leak); the earlier POCO "delivery miss" conclusions need this check re-applied.
2. **Valid run (identity matched, order-3 slab, `nrp` 14, discard, block freed as order-3 pfn
   `0xe20d8`).** All 8 rounds × 16 sends ran; the block's only events are still its slab
   allocation and its free — **none of the 128 frag sends took it** and the page watch stayed 0.
   A bounded retry therefore does not fix the selection: the freed block is not on the list the
   vehicle's allocations draw from (pageblock migratetype/list). Next: identify the block's
   pageblock migratetype/list at the free (fetch `zone->pageblock_flags` for the pfn, or try a
   movable order-3 allocation), and add the leak-identity check to the lab gate.

**POCO delivery verified end to end (2026-12-11, fresh boot, matched leak + order-3).** A later run
(no retry rounds) met both gates: `md`/`sf` head == the logged leak, order-3 slab (`cntr=0x200001`),
`nrp` 17 at the close, discard, block freed as order-3 pfn `0xe6e48`. **29 µs later an order-3
`GFP_NOWAIT|__GFP_HARDWALL|__GFP_ACCOUNT` allocation from the send took the block**, and the page
watch fired (`hits=2`). The page content was then verified by absolute kprobe fetches into the
still-held block (`@0xffffff80a6e48800…`): page+0x800 holds the format string `"%llx\n"`
(`0xa786c6c25`), the fops entries are image addresses (`base 0xffffffeca5a00000` +
`0x39600c`/`0x3d6dfc`/`0x3d6f50` = the selected `llseek`/`read`/`write`), `C.minor` = 223
(uinput), `C.fops` = page+0x820. So the delivered page is the carrier, with its fops table and
minors exactly as built. The retry rounds are **not** the fix (the valid cycle-2 run with 8×16
sends missed; this run without rounds delivered); the per-run gates are the leak identity and the
slab order. The discard's `__free_one_page` migratetype was not captured (the probe fires on the
out-of-line symbol; this path's copy appears inlined), so the list identity remains unmeasured but
no longer blocks delivery. Next: the full engine (insert + oracle) on the POCO, gated on a matched
leak.

**POCO full-engine attempt (2026-12-11): the miss ride is the `/proc/misc` read itself.** With the
prepare-only stop removed (`STOP_AT=oracle`), a fresh-boot run reached the compat route cleanly
(`compat multicast … clean=1/1 slot=0`) but was a delivery miss (`page watch hits=0`, and the
logged leak had **0** `md` hits — another wrong-leak run). The insert still linked the *planned*
C into `misc_list` (the parked-write store does not depend on the page being ours), and the
engine's own head-gate read of `/proc/misc` then walked to C and panicked: `kernel_panic`, data
abort in `string+0xc8` ← `vsnprintf` ← `seq_printf` ← `misc_seq_show` ← `seq_read_iter` ←
`vfs_read` ← `read`. On a delivered page the carrier region is zeroed, so `name` is NULL (safe);
on a foreign page it is garbage. **Implication:** a miss + the stage's `/proc/misc` gate is
itself the foreign-page ride, so a POCO full run is only safe on a matched/delivered run. The
leak-identity variance is now the dominant failure (wrong leak ≈ half the POCO runs this session,
and the scan's votes do not catch it); until the scan is verified or the stage gets a delivery
oracle that does not dereference the fake node, full runs on this rig remain a panic per miss.

**Wrong-leak root cause and the collision threshold (2026-12-12).** The scan's match is a pure
hash predicate: `__mm_candidate_matches()` requires the observed user futex addresses to collide in
the *candidate* mm's futex hash (`ks->collisions − 1` equalities), and the workers mark the **first**
candidate that satisfies it while sweeping the direct map in parallel. There is no second check, so
a false candidate wins wherever the predicate happens to hold. The strength knob is the profile's
`kernel.heap.collisions` (4 → 3 equalities). Controlled fresh-boot runs with the same prepare-only
script and the `md` identity check: **collisions=6 → 4/4 MATCH** (screens 6/5, 7/5, 9/5, 10/5);
**collisions=4 → one MISMATCH and one MATCH** (screens 6/3 and 3/3), and the session-wide rate at 4
was roughly half wrong; **collisions=8 → 3/3 MATCH** (screens 8/7); **collisions=10 → 6/6 MATCH**
(screens 12/9, 14/9, and no finder failures). Scan cost stayed ~2–13 s and the finder was never
starved at 8/10. Delivery is independent of the threshold (at 6, 1/4 delivered; at 4, the matched
run delivered). Two code changes landed with the sweep: a **scan-side geometry filter** (a candidate
must be stride-aligned inside at least one supported slab order, so a structurally impossible false
match cannot stop the sweep) and a **fail-closed leak gate** (after the vote, an implausible leak
aborts the prepare and is retried — it can never become the insert target). Built clean, lint 0,
host tests pass, `cmp_disasm` identical on the strict targets; 3/3 MATCH with the new code at 10.
Proposal: carry `kernel.heap.collisions = 10` in the POCO profile and validate it on the
diting/OnePlus; the geometry filter and gate are product-path-safe (no lab lever).
**Second independent group (2026-12-12):** the finder now proves a second collision set in a
different futex bucket (`&inc_futex[192]` vs `[128]`; `KERNELSNITCH_SECOND_COLLISIONS = 4`, i.e.,
3 equalities) and `__mm_candidate_matches()` requires the candidate to satisfy both groups; a short
second group fails the leak (fail closed, no silent weakening). Three fresh-boot runs at 10:
group A screens 9–15/9, group B 6–15/3, identity 3/3, find ~4–9 s. Gates clean (`cmp_disasm`
counts unchanged; only layout shifts). This is the closest thing to a proof available without a
kernel read — still statistical, but a false candidate must now satisfy two independent
predicates. **Cross-rig validation (2026-12-12):** at each rig's own `collisions` (4), the OnePlus
6.6.66 CN (stride 1280) matched with group screens 6/3 + 10/3, and the diting 5.10.236 (stride 960,
order 3/34) matched with 5/3 + 15/3 and the delivery landed (page watch hits=2); the POCO 6.1 at 10
was 3/3. The geometry filter accepted the 960-stride object. The diting test profile was generated
with the worktree extractor (`--umh --format conf`, no BTF so the 5.10 layout fallback) and
converted to the wire JSON: the `umh` block parsed from the conf, `mode = "ghostlock"`,
`safe_mode = false`, `kernel.heap = {stride 960, collisions 4}`, and the execution tuning copied
from an existing profile (`ghostlock.execution` is required by the loader and the store document
carries it null).

**Cross-family stage runs (2026-12-03, same route attempted on the 6.1/6.6 rigs).** umh test
profiles were generated with the extractor `--umh` from each store image and merged into that
release's bundled document (asset + `umh` + `mode`/`safe_mode` + execution tuning + the single
target device entry). The native loads them and runs the stage on both rigs:

- The armv7 compat helper (`libghostlock32.so`, built by `make -C src compat-helper`) must be
  staged beside the native; without it the POCO's insert child aborts with `exit=127` before the
  route.
- **POCO 6.1.138:** the profile's route is the compat/multicast one, not pselect. The route
  completes (`compat multicast … clean=1/1`, `inserted=1`) but the store does not plant
  `misc_list` (`head=0`), and delivery was 1/2 (page watch hits=2 once, 0 once). This is a
  route/vehicle mismatch, separate from the drain. 6.1.138's SLUB carries the same
  `nr_partial >= min_partial` discard gate as 6.6 (§5.2.3), so the 6.6 anchor recipe is the
  expected fix there too — but nothing about the gate has been measured on 6.1 itself.
- **OnePlus 13T 6.6.66:** the route is pselect, the same as the diting (`route done clean=1/1`,
  `inserted=1`). Delivery missed in both runs (page-watch 0) with 16 and with 32 kept-partial
  slabs; the second run then panicked in the ride on the foreign (un-delivered) page. The drain
  itself works there (it reaches the cap; the total order-3 count is movable-dominated), so the
  miss is on the groom side — **root-caused 2026-12-03 in §5.2.3**: the leak slab reaches the node
  partial list with one object left, but `n->nr_partial` is 4, one below `min_partial`, so
  `__slab_free` skips the discard arm and the block never returns to the buddy. It is not
  `cpu_partial` and not the buddy drain.
- The drain now runs to the cap rather than stopping on a plateau (the plateau rule mis-fired on
  movable-dominated totals); the cap bounds the ~150–250 MiB of frags.

### 5.2.2 Sizing the drain without a per-type oracle

There is no static safe K: the requirement is the unmovable order-3 free-list depth (and, for a
partial drain, the target buddy's LIFO position), which is per-boot state. But the app can still
bound it after W1: the unmovable count is ≤ the **total** order-3 count, and `/proc/buddyinfo`
(0444; SELinux blocks it while enforcing, and W1 makes SELinux permissive) is readable by the app
— verified on the diting as uid 2000 with `setenforce 0`. So the drain can run as an
upper-bound loop, not a guess:

1. Read the order-3 total (sum over zone lines of `/proc/buddyinfo`).
2. Send a batch (256 × 64 KiB; ~64–80 KiB of charged socket memory per send). The drain consumes the
   unmovable entries first (GFP_KERNEL) and then falls back to movable/reclaimable entries and to
   higher-order splits; driving the *total* down therefore also consumes non-unmovable entries —
   the price of the coarse oracle.
3. Re-read; repeat until the order-3 total ≤ M (a small margin, e.g. 8–16, chosen ≤ the payload
   send's frag count). At that point the unmovable list is ≤ M, so the target's buddy is pinned and
   the residual list at the close is ≤ M frags. Cap the loop (e.g. 4,096 sends ≈ 16 sockets,
   ~260–300 MiB charged) so the memory spike is bounded.
4. Then the leak close, then the payload send — no syscalls in that window; the final read is
   before the close, which is allowed. The close itself frees no order-3 pages (the exploit's own
   frees precede the drain), so the margin covers the residual.

**Implemented 2026-12-03** in `prepare_kernel_page()`: batch 256, margin 8 (env
`GHOSTLOCK_LAB_DRAIN_MARGIN`), cap 4,096 (env `_CAP`), a stop when a batch no longer lowers the
total (the split/fallback regime), a 1,024-send fixed fallback when `/proc/buddyinfo` is
unreadable, and `GHOSTLOCK_LAB_DRAIN_SENDS` kept as the exact-count lab override. The reclaim
budget is raised to 16 sends, which must cover the residual margin before the reclaimed block is
reached.

**One skb, one frag per message.** A 2*slab_size send is split into a first skb (linear 0xE80 +
frag) and a trailing skb whose frag holds the page shifted by 0x180. With the drain leaving the
target at position 1 *or 2* after the close, a delivery on that trailing frag read `owner=0` at
`[9]`: measured as a parity miss (drain `free3=985->1`, `/proc/misc` head unchanged) while other
boots landed. The send is now exactly `0xE80 + slab_size` — one skb, one frag, the chunk-0
payload on every allocation, and one order-3 block per send for the drain's accounting.

**Device series (2026-12-03, diting, fresh boot each):** adaptive drain + one-frag sends,
`/proc/misc` head = the fake minor and the oracle marker on **3/3** runs. Drains: 1,024 / 1,024 /
1,280 sends, `free3` 1,043→3, 1,160→8, 1,162→0 (margin 8); `postroute inserted=1`; oracle
`0x9e3779b97f4a7c15`. This is the delivery gate the earlier 0/222 sweeps lacked.

What this does not cover: the target's buddy being in a different migratetype (same pageblock, so
it should not, but that edge is unmeasured), and a kernel refill between the last read and the
close (the margin absorbs it). Without any readable counter (pre-W1, or a ROM denying buddyinfo),
only a probabilistic cap remains: a retry ladder K=1024→2048→4096 across attempts, releasing the
previous drain after a miss (a miss is safe; only a *landed* insert poisons the boot). Measured
maxima were ~1,400 (fresh 5.10 guest/diting) and 92/254 (POCO/OnePlus), so a 4,096 cap covers ~3×
the worst measured but is a probability, not a bound. Any K here is in **order-3 free blocks**
(32 KiB = 8 pages each), ~one per 64 KiB send; if the derived slab order is not 3 this sizing does
not apply (one frag covers half a larger slab).

### 5.2.3 The discard gate and delivery, measured (6.6 2026-12-03; 6.1/6.6 2026-12-11/12)

OnePlus runs were instrumented with the timer tool's temporary root: kprobes on `__mmdrop`,
`__slab_free` (filtered to `mm_cachep`; fetching the slab counters at +0x28 and `n->nr_partial`
through `s->node[0]` at +0xF0), `free_slab`/`__free_slab`, and the `kmem:mm_page_alloc` /
`mm_page_free` tracepoints filtered to the exploit's comm. Slab pointer → pfn conversion:
`pfn = (slab - 0xFFFFFFFE00000000)/64 + (memstart_addr>>12)` (BTF: `slab` counters at +0x28,
`kmem_cache.node[1]` at +0xF0, `kmem_cache_node.nr_partial` at +8; `memstart_addr` 0x80000000 on
this boot). The page bases, pfns and slab pointers all reconcile with the exploit's logged
`leaked=` VA, so the mapping is calibrated, not assumed.

**What the miss actually is.** With the 16/32 kept-partial recipes and no anchors, the leak close
does everything the groom promises: the leaked mm is freed through `__slab_free` on the leaked
slab with pre-free counters `inuse=1, objects=25, frozen=0` — the slab is on the **node partial
list** with only the leaked object left. But `n->nr_partial` at that instant is **4**, one below
`s->min_partial` (5). 6.6.66's `__slab_free` takes `slab_empty` only when
`!new.inuse && n->nr_partial >= s->min_partial` (`mm/slub.c:3718` in `ack-6.6.66`), so at 4 it
falls through and leaves the now-empty slab on the node partial list. Measured consequence: no
`mm_page_free` for that slab's order-3 block in any of the three un-anchored runs; the block never
returns to the buddy; the reclaim sends allocate other order-3 blocks. **This is the OnePlus
delivery miss** — not `cpu_partial`, not the drain, not the buddy merge.

**Why it sits at 4.** Emptied slabs discard down to the `min_partial` floor (each discard costs one
`nr_partial`), and the partial slabs the killed pre/post/spray children leave behind stay frozen
on per-CPU chains (6.6 sizes the chain in *slabs*: `cpu_partial_slabs = DIV_ROUND_UP(24*2, 25) =
2`), so the node list hovers at 4–5 and the leak close lands on 4. Keeping *prepare-pool* slabs
partial cannot help: `clone_child()` pauses forever, so a prepare memfd close frees no mm object
at all. Only the killed pre/post/spray children's closes free mms — the measured 474 `__mmdrop`s
are exactly 24 pre + 25 post + 425 spray.

**Fix, measured (lab lever `GHOSTLOCK_LAB_SPRAY_ANCHORS`).** Reserve a tail of the killed spray
pool from the main free (its memfds pin those mms), then, after every other free has settled and
immediately before the drain, close ONE object in each of several **full** reserved slabs. Indices
`mm_objs_per_slab` apart always fall in distinct slabs, and an index one group into the reservation
is always in a slab wholly inside it. Each such free freezes its slab; once a per-CPU chain reaches
`cpu_partial_slabs`, the next freeze drains it, and the non-empty slabs are added to the node list.
Measured at the leak close in the traced runs: with the anchors, `nr_partial` is 9–10 (vs 4), the
discard arm fires, and `mm_page_free` is recorded for the leaked block (pfn 0x8c6dd8 in the
un-anchored-miss run; pfn 0x9c5220 in a delivered run, freed at 269.542707 and reallocated by the
reclaim send 20 µs later at 269.542727). Delivery after the anchors: page watch hits=2 on 3 of 4
runs (runs 4, 5, 7), against 0/3 before. The mechanism is closed end to end: anchors → `nr_partial`
above 5 → discard → the order-3 block is the one the reclaim frag takes → the payload lands.

**What still varies.** The one anchored miss freed the block correctly but the reclaim's 16 sends
did not reach it. 6.6 inserts a freed block at the head or tail of its order-3 list by
`buddy_merge_likely()` (the order-4 neighbour's state), which the drain does not control; when the
block lands at the tail the reclaim budget must exceed the residual list. That residual is
per-boot: 65 blocks after a 4,096-send cap on one boot, 9,994 after 8,192 on another (which still
delivered). Next tuning: reclaim budget vs drain residual, or the default 3 carrier attempts
(the measurements used 1).

**Model-agnostic anchor overshoot on 6.6, measured (2026-12-11, OnePlus 13T, CN ROM
`16.0.2.400(CN01)`).** The generalization question is whether one anchor shape can serve every
family without a version gate. The source facts: the per-CPU partial limit counts **slabs** on
6.1/6.6 (`cpu_partial_slabs = DIV_ROUND_UP(24*2, objects)` = 2 for mm_cachep) and **objects** on
5.10 (`cpu_partial = 13`; `put_cpu_partial` adds `page->objects - page->inuse`, i.e. 1 per
full-slab freeze). A recipe that freezes enough full slabs therefore flushes under both models:
the overshoot shape is reserve 12 spray slabs and free 11 anchors, which with the 5 first-frees in
the non-reserved slabs gives 16 freezes on one CPU. Measured with kprobes on the CN boot:
`[spray] spray anchors: reserved=300 freed=11 base=125`, `[drain] sent=8192
free3=1165->366`, `[lab] page watch hits=2` on **attempt 1**, and the trace staircase `nrp`
5→6→8→10→12→14 across the anchor freezes on CPU 6, then the leak close
`sf ... slab=0xfffffffe245dc400 cntr=0x190001 head=0xffffff8917712300` (inuse=1, objects=25),
`sfn ... nrp=0x10` (**16**, vs 4 un-anchored and 7 with the 6/5 shape), the discard
`fsl ... nrp=0xf` and `mm_page_free pfn=0x997710 order=3` 2 µs later — `0x997710` is exactly the
slab→pfn conversion of `0xfffffffe245dc400` (`0x245dc400/64 + 0x80000`). So the 12/11 overshoot
satisfies the gate with a wide margin on 6.6 and the block is delivered on the first attempt. The
5.10 side is already delivery-safe with the drain alone and must be regression-tested with the
12/11 shape; 6.1 needs the same kprobe measurement before this replaces the per-family numbers.
**CN ROM facts:** `kptr_restrict=2` hides `/proc/kallsyms` values even from root (the Global boot
showed them), so the lab's mm_cachep resolution must write 0 first and restore it after; otherwise
the kit is unchanged, and the run used the same cold uinput/fuse pair and the same slide vote
(`base`-relative offsets) as on the Global ROM.

**Product default fix — `MM_PARTIALS = 16` (2026-12-17).** The product page-prep default was
`MM_PARTIALS = 5` (the upstream baseline value), while the lab scripts that produced the delivery
results above all exported `GHOSTLOCK_LAB_MM_PARTIALS=16` (plus `PREPARE_SLABS=32` and the 12/11
anchors). On diting `mm_struct` is `cpu_partial=13`, `min_partial=5`, 34 objects/slab, order 3.
`prepare_ctxs()` makes `(1 + MM_PARTIALS)` spray slabs freeze (one object freed per slab); with
`MM_PARTIALS=5` only 6 full→partial freezes occur, the per-CPU chain never drains, the emptied
leak slab stays frozen on the CPU partial list and is not discarded to the buddy — the reclaim
send never gets the page (`page watch hits=0`, app-uid delivery probe `landed/foreign`). Controlled
fresh-boot A/B on diting with the current binary and `GHOSTLOCK_LAB_PAGE_WATCH=1`: product defaults
→ hits=0; `MM_PARTIALS=16` alone → hits=2 and probe `delivered`; `PREPARE_SLABS=32` alone or the
12/11 anchors alone → hits=0; `MM_PARTIALS=16` with W1, the exact app-resolved profile,
`collisions=8`, and the app uid (`run-as`) → delivered (app uid with product defaults →
`landed/foreign`). The default is raised to 16 (17 freezes > 13 on 5.10 and > 2 slabs on
6.1/6.6); the lab lever remains for measurements. The 12/11 anchors remain lab-only on diting;
the 6.1/6.6 side still needs its own regression with the new default.

**New downstream failure when delivery lands — root-caused 2026-12-04.** With the page delivered,
the insert *works* (`/proc/misc` head = the fake minor, e.g. 223), but opening the carrier node
panics with `CFI failure at misc_open+0x11c (target: <misc_target>; expected type: 0x8f07ca55)`.
Read from the running kernel: at `misc_open+0x114/0x11c` the code loads `x8 = file->f_op->open`
(offset 0x68), loads the callee type id `ldur w16,[x8,#-4]`, and compares it with 0x8f07ca55; the
check-site probe showed `x24 = f_op = <page>+0x820` (our carrier fops table) and
`x8 = 0xffffff802a1e8c58` = the insert's own write target (the direct-map alias of `misc_list`),
type id 0. A prepare-only run's page reads 0 at the open slot (`page+0x888`), so the insert's PI
erase is what writes the target there: the fake pi node's parent is the value `&C.list = C+0x18`,
and `__rb_change_child`'s collateral lands at `parent+0x10 = C+0x28 = page+0x888` — which is
exactly `fops+0x68`, the `file_operations.open` slot, because the carrier places `C = fops+0x40`.
So the insert's own collateral clobbers the fops table's (unused, zero) open slot with a kernel
data pointer; the first open of the carrier node then calls that address and KCFI rejects it. On
5.10 the same erase evidently does not take that store, which is why the diting engine worked.
**Fix #1 implemented and verified (2026-12-04):** the carrier now places C at `fops+0x80`
(0x8a0) and D at 0x900. The post-insert page (STOP_AT=head, read through kprobe absolute fetches)
shows `fops+0x68 = 0` intact, the erase's collateral at `C+0x28 = fops+0xa8` (unused), and the
first carrier open succeeds (`open c done errno=0`); the KCFI trap is gone.

**Fix #2 — the walk also clobbers the inserted node's `next` (solved by promotion, 2026-12-04).**
The post-insert page showed `C.list.next` (page 0x8b8) = `0xffffff802a1e8c50` = the write target − 8,
although the payload wrote `&D.list` there: on 6.6 the PI walk treats the inserted value
`&C.list` as an rb node and writes its parent colour into it. The list could be followed *to* C
(first open OK) but not *past* C, so the D open walked into `misc_list-8` and faulted (`iter=0` →
read at -0x18). Shaping the stamp would be a per-family tuning; instead the carrier no longer
depends on any link the walk could touch: the payload sets `C.data` to the write target
(`misc_list.next`), so **one plain `simple_attr_write` through fd_c promotes D to the list head**
(`misc_list.next = &D.list`) before D is opened, and C leaves the list. The D open then matches the
head. This is family-independent — `simple_attr_write` + `debugfs_u64_set`, no PI walk, no second
route. Measured on the OnePlus 6.6.66: delivery hits=2, head 223, open c, promote, open d,
get-enable ok, oracle `0x9e3779b97f4a7c15` (the full engine on 6.6 for the first time).

**6.6 slide vote — root-caused and fixed (2026-12-04).** On both sampled OnePlus boots the perf
vote returned one 2 MiB slot below `_text` (`0x…6200000` vs the kallsyms-true `0x…6400000`; the
second boot `0x…0c00000` vs `0x…0e00000`), so every profile text pointer was 2 MiB off and the
first fops call trapped KCFI (`vfs_write` → `f_op->write`). The six profile slide offsets are
exact against kallsyms; the bug was the voter: it tested every sampled IP against every offset
without requiring the IP to be inside that function. 6.6's syscall path has four anchors in one
2 MiB page (`syscall_trace_enter` 0x1b10c, `do_el0_svc` 0x2a97c, `el0_svc_common` 0x2a9a4,
`invoke_syscall` 0x2aaac), so a sample in a lower function minus a higher sibling's offset is a
small negative residual that masks to the page BELOW; those cross-votes outnumbered the self-votes.
The fix gates each vote on the residual being < 64 KiB (in-function: a few bytes; cross-pair:
2 MiB − gap ≈ 0x1fff00). Measured: the vote now reports `slide … (base 0xffffffdadb600000)`, the
kallsyms-true base, with 24 in-function votes instead of 548 cross-votes, and the full engine ran
without the lab lever (attempt 1 delivery miss, attempt 2: hits=2, head 223, promote, open d,
get-enable, oracle `0x9e3779b97f4a7c15`). The lab lever
`GHOSTLOCK_LAB_SLIDE_FROM_KALLSYMS=1` remains as a diagnostic only. The diting's slide was
measured exact before this change; it still needs a re-run with the gate.

**6.6/OnePlus handoff SIGKILL — root-caused and fixed (2026-12-17).** On the OnePlus 13T
(6.6.66) app UMH runs ended `state=failed`, `native exited code=137` 0.4–0.6 s after the root
script logged `HANDOFF-SUMMARY handoff=ok` and `enforcing restore`: **3/6 fresh boots** in the
baseline series (`umh-op13-series-b4`, runs 3–5). The device logcat names the killer:
`ksud late-load` finishes with `am force-stop` + `am start` on the manager package
(`com.resukisu.resukisu`); that foreground start backgrounds the Sesame activity, and
ActivityManager's phantom-process trimmer then logs `Killing PhantomProcessRecord
{pid:...:libghostlock.so/u0a374}: Trimming phantom processes` for the main native and all ~200
parked `prepare_ctx` children. The trim fires ~0.3 s after the manager start; successful runs happen
when the native's handoff probe exits first. Fix in `src/core/handoff/handoff.sh`: when
`late-load --help` advertises `--package-name`, the invocation passes
`--package-name gl.ghostlock.no-manager` so ksud's restart targets a non-existent package
(`ActivityTaskManager ... result code=-92`, no foreground switch), and the real manager process is
stopped directly with `kill -9` (the root script's domain cannot reach the activity service:
`am force-stop` answers `Can't find service: activity`, rc=20) so the next user launch is fresh.
When `--package-name` is absent the old invocation is kept; host `handoff_test.sh` case 10 covers
the new flag.

**Phantom count — the deeper cause and fix (2026-12-17).** The manager foreground switch was one
trigger of the trimmer; the trimmer is scheduled whenever ActivityManager discovers >32 phantom
processes, and the native's page preparation left **the `prepare_ctx` children alive** (200 on
the OnePlus, 272 on diting) after killing the spray/pre/post children. With the manager fix alone, `umh-op13-series-b5` was 5/6:
run 5 reached a slow KernelSnitch retry (scan passes at +35 s/+73 s) and the periodic trim killed
the native at +74.7 s before handoff (`Killing PhantomProcessRecord {pid:13038:...:libghostlock.so}`;
no manager launch in that run). `util.cpp` now kills each `prepare_ctx` child immediately after
its `/proc/<pid>/mem` fd is opened (same as pre/post/spray) and zeroes the pid; the memfd's
`mmgrab` pins the mm_struct, so the slab occupancy is unchanged while the app has only its main
native process as a phantom (<32). The log line is now `[spray] prepare mm fds held`.

Device gate: `umh-op13-series-b6` (both fixes) **5/6** completed and **zero** phantom-process
kills in logcat; diting and POCO smoke runs were 1/1 each. The one b6 failure (run 4) is the
pre-existing slow-leak class, not a trimmer kill: the first prepare's KernelSnitch scan took
250 s on an all-miss scan (`mm_struct leaked=0xffffffffffffffff`; the profile carries
`kernel.heap.collisions = 4`, and §5.4's "Carry collisions=10" is not applied), exceeded
`execution.heap.prepare_timeout_ms = 240000` (`prepare_kernel_page timeout after 1 attempts`);
the stage's retry prepared a page in 3.9 s but the delivery probe landed foreign and the app's
300 s `runProcess` timeout ended the run (`native exited code=-1`). This class was already
seen as slow successes (`attempt1` 160 s -> `attempt2` 4 s); the fix is the plan's existing
collisions=10 recommendation, not a phantom-process change.

### 5.3 Wrong or superseded — see §11

The delivery-specific refuted items are in §11: `SKB_FRAG_BIAS = 0xE80` (double shift), the 0/222
sweeps read as an allocator/vehicle verdict (they had no drain and the double bias), the
keep-the-buddy-live/gdbstub variants (superseded by the drain), the "A16 closed at app uid" claim
(unmeasured), and reading the free-list depths as kernel constants (per-boot state). Do not arm a
system-wide hot probe on the exploit run (known to reset the box).

### 5.4 Delivery/stage items — closed and open (updated 2026-12-12)

**Closed (do not re-open without new measurements).**
- The 6.6/6.1 direct-discard gate and the working anchor shape: reserve a killed-pool tail and
  free one object per full reserved slab just before the drain (§5.2.3).
- The landed-insert CFI trap on 6.6: C moved to `fops+0x80` (§5.2.3).
- The destroyed `C.list.next` on 6.6: the promotion protocol — `C.data = misc_list.next`, one
  plain `simple_attr_write` promotes D before D is opened (§5.2.3).
- The 6.6 slide vote bias: the in-function residual gate (<64 KiB) (§5.2.3).
- The adaptive drain (batch/margin/cap from `/proc/buddyinfo`, one skb/frag per message, §5.2.2);
  the diting series passed 3/3.
- POCO delivery on valid runs: with the identity passing and an order-3 slab, the block is freed,
  taken by the send 29 µs later, and the page content is the carrier — verified byte-for-byte by
  absolute kprobe fetches (§5.2.3).
- The 6.1 partial-list model question: the source uses the slab-count model, and the gate
  measurement confirmed it; the 6/5 vs 12/11 shape comparison is settled on 6.1.

**Open (current).**
- **Miss safety (product-blocking).** A delivery miss still links the planned C, and the stage's
  own `/proc/misc` head-gate read then walks the foreign page and panics (data abort in `string()`
  via `misc_seq_show`; measured on the POCO). Need a fail-safe gate before the insert — a delivery
  oracle that does not dereference the fake node. **Design ready (2026-12-12, pending approval):**
  `docs/analysis/kdp-delivery-oracle-plan.md` — point a read-only `proc_dointvec` sysctl entry's
  `data` at the candidate page (`random/poolsize`, 0444), read the file for a per-attempt 32-bit
  sentinel, and never insert on a miss. The read is one inline int load; the write is W1's proven
  page-free shape. Lab gates E0–E6 are in that document. **Implementation landed 2026-12-12:**
  the extractor derives the entry on all four sampled images (diting +0x28a7ca8, POCO +0x21072c8,
  OnePlus +0x21e8a60, A16 +0x261b840; E0's extractor half passes); the profile model/parser
  require `umh.delivery` (a hollow umh block refuses the stage); the native probes before the
  insert (K=3, heap.current snapshot/restore, W1-scratch end state, page-free-route guard); the
  app's ladder offers both deliveries on a KDP image whose stage is complete. **The read channel
  was corrected the same day:** `kern_table` file entries are boot-time copies (the live entry is
  a heap `kcalloc`, measured), so the first E1/E2 run could never see the write; the channel is
  now `random_table`'s `poolsize` entry, which is registered in place — detail in that plan §3.1/§4.
- **Leak identity.** The kernelsnitch scan accepts the first candidate on `collisions − 1` hash
  equalities with no second check: ~half the POCO runs at 4 were wrong; 4/4 at 6 and 6/6 at 10.
  The scan now (a) filters candidates that cannot be mm objects (stride-aligned inside a supported
  slab order) so a structurally impossible false match cannot stop the sweep, (b) requires a
  **second independent collision group** (a different futex bucket) before a candidate matches,
  and (c) fails the prepare closed when the final leak is implausible or either group is short.
  Validated: the two-group find matched at each rig's own count — 5.10 (5/3 + 15/3), 6.1
  (9–15/9 + 6–15/3), 6.6 (6/3 + 10/3). Carry `collisions=10`; it is a strong statistical check,
  still not a formal proof.
- **Order-0 slab fallback.** SLUB's `allocate_slab()` drops to `s->min` (order 0, 4 objects) under
  pressure/fragmentation, and an order-0 slab cannot be delivered by the order-3 vehicle
  (measured; boot-state dependent). Decide: avoid/seed order-3 slabs, detect the fallback, or an
  order-agnostic vehicle (order-0 pipe page + 4 KiB payload, dual with the skb). See §5.2.3.
- **Allocator receipt / delivery variance.** The unmovable order-3 supply is tiny (318 before the
  run, 0 after the drain on the POCO), ambient frees compete, and 6.6 can place a freed block at
  the list tail (`buddy_merge_likely`); the retry rounds did not help. Tune the drain/anchors and
  measure the per-rig delivery rate (6.6 measured 3/4; 6.1 measured 6/20 delivered pages on 20
  fresh boots at `collisions=10`, 2026-12-12/13 — the number to beat).
- **POCO full engine** on a matched/delivered run (6.1 insert/promotion/oracle); safe to repeat
  once miss safety has landed (it has: the 2026-12-13 runs inserted only behind the gate).
- **Compat page-free write stability (new, 2026-12-13).** The POCO's compat page-free value write
  — the probe's own route — panicked once in ~80 routes: `Unable to handle kernel NULL pointer
  dereference at 0`, `_raw_spin_trylock+0x1c` ← `rt_mutex_adjust_prio_chain+0x130` ←
  `rt_mutex_adjust_pi` ← `__sched_setscheduler` ← `sched_setattr` (compat), comm `ghostlock32`.
  The walk met a waiter whose `lock` was NULL: the strip-clobber class, in the write before the
  probe's read (page watch `hits=0`, log ends at `page-free write ready`). The gate cannot prevent
  a route crash; every probe write is added exposure. The POCO recovers the trace from pstore
  (`/sys/fs/pstore/console-ramoops-0`, root). Characterize the rate (panic_on_oops=0 + drain, or
  count against route totals) and decide whether K=1, a different probe route, or route hardening
  is the mitigation.
- **5.10 regression** with the 12/11 anchor shape (the diting passed with 6/5).
- **Binder UMH trigger/helper marker** within the stage's wait; the profile's `original` values
  for the restore; the restore/disarm path under the promotion protocol.
- **Cold, app-openable carrier nodes** per ROM: the diting has one 0666 misc node (hot); the A16
  has none of the two this stage expects (`/dev/fuse` is 0600 root there).

  **App-uid node audit (2026-12-13).** Run with the app's real credentials (uid 10301/10315/10374,
  supplementary groups [3003, 5xxxx] — `dumpsys package com.sesame.app` shows `gids=[3003]`; a
  `run-as` group listing is misleading because run-as inherits the shell's groups). A 30 s
  screen-on `misc_open` kprobe (`dev=+0x4c(%x0):x32`; the offset is the same 0x4c in 5.10/6.1/6.6)
  counted ambient opens:
  - diting: ashmem 127 (2), metis 124 (0), migt 122 (0), uhid 239 (0), vhost-vsock 241 (0);
    uinput/fuse EACCES.
  - POCO: ashmem 125 (~1), ashmem_ignore_unset_prot_exec 122 (0), ashmem_ignore_unset_prot_read
    123 (0), ashmem_unpinning_enable 124 (0), metis 92 (6 — hot), uhid 239 (0), apusys 101,
    mali0 99; uinput/fuse EACCES.
  - OnePlus: ashmem 125 (0 in the window), gunyah 124 (0), oplus_consumer_ir 114 (0),
    ssc_screenshot_info 111 (93 — hot), vhost-vsock 241 (0); uinput/fuse EACCES.

  The compiled candidate list (`/dev/ashmem`, `/dev/uinput`, `/dev/fuse`) therefore finds only
  **one** openable node as the app on every rig and cannot satisfy the two-node requirement
  (uinput and fuse are not app-openable). Design: an on-device, per-device, user-confirmed node
  selection with a profile overlay — `umh-carrier-node-selection-plan.md`; the store/test-kernels
  profiles stay capability-only (no UMH-only profile order). The
  seccomp dimension is not covered by this audit (the helper ran without the app's filter).

  **Corrected 2026-12-13 (diting, Enforcing):** the audit's opens were taken with SELinux
  permissive. Under `setenforce 1` `untrusted_app` is denied `read` on the `/dev` directory and
  `getattr` on the nodes (`permissive=0`), so the app can neither enumerate nor stat these
  candidates before W1; `Os.access` is checked by the same hook. The engine's opens (post-W1,
  permissive) are the only genuine app-uid access, which is when the stage runs. **Superseded
  2026-12-16:** the engine now selects the pair at exploit time (post-W1) and the pre-W1 picker is
  removed; see `umh-carrier-node-selection-plan.md` §8.
- **The A16 `6.12.23`** delivery and carrier facts remain image-derived and unmeasured.

## 6. Stage pipeline (as implemented)

1. **W1** — page-free select route (anchor; 15 attempts; device-proven). The carrier insert
   forces the page route, so W1 and the insert use different lock sources.
2. **Slide** — perf sample vote; one exact IP fixes the 2 MB-aligned base, the rest cross-check.
   (The 2 MB tie bug that voted a twin base is fixed; verified against `/proc/kallsyms` on the
   same boot.) Refusal while enforcing is SELinux, cleared by W1; if the kernel paranoid check
   still refuses, one zero write to `sysctl_perf_event_paranoid` lowers it.
3. **Strings** — three threads, `prctl(PR_SET_NAME)`, each learns its `task_struct` via
   `perf_find_task()` and publishes `task + task.comm`. A pty supplies the wrapper: the helper
   envp is empty, so the wrapper exports PATH/TMPDIR, writes the helper marker and
   `exec /system/bin/sh <root_script_path>` (the script path is `$0`, so its `$0.conf` sidecar
   resolves).
4. **Carrier bring-up** (bounded retry, `GHOSTLOCK_LAB_CARRIER_ATTEMPTS`, default 3): prepare the
   page (leak + fill C/D/fops/fmt/mutex + the insert stamp), **free the anchors and drain the
   order-3 free lists with the adaptive sizing of §5.2.2 immediately before the leak close**, then
   the 16 reclaim sends (one skb/frag each); run the parked insert (page-forced route, tree park,
   disarms skipped), read `/proc/misc`, open fdC/fdD on the two cold nodes, get-enable, marker
   self-test.
5. **Host writes** — zeros first (`envp`, `wait`, `init`, `cleanup`), the completion link,
   `path`/argv pointers, the argv array; read each back; `func` last; read it back.
6. **Trigger** — the chosen host's trigger; wait for the helper marker, restore the host tail and
   `misc_list`, then run `handoff_probe_run()` with the profile's handoff poll policy and the
   per-run `GHOSTLOCK_KSU_LOG`: require `ready()` and `enforce_ok`, log `KernelSU ready` / `root
   manager ready` and `enforce=1 (enforcing)`, and only then return `Done`; otherwise log the
   frontend's failure lines and return `Failed`. This is what lets `DiagnosticStop` mean the UMH
   objective was actually met instead of skipping the handoff.
7. **Script** — the real `.ghostlock_root.sh` written at setup (log redirect, payload staging, the
   DEFEX bind mount over a dormant whitelisted system binary, `ksud late-load`, `KernelSU ready`,
   SELinux restore); the helper runs it as root via the pty wrapper. QEMU gate (diting 5.10.236,
   2026-12-16): helper → `/system/bin/sh -c '. /dev/pts/N'` (empty envp) → wrapper → real-shell
   script with `$0.conf` sidecar → PATH/uid checks and `HANDOFF-SUMMARY handoff=ok`; the
   production `handoff_probe_run()` reported `ready=1 enforce_ok=1 handoff_ok=1` (evidence:
   `external/port/umh-handoff-wiring-qemu-2026-12-16/`).
8. **Restore** — `misc_list.next` back to the real node **through the engine** (not a second
   route write), restore the host tail and `func`, clear the carrier fops `release` slot
   (`C.get`/`C.minor` at fops+0x80 on 5.10, written by get-enable to `debugfs_u64_get`; leaving
   it non-NULL made `__fput` call it as `->release` and panic under kCFI on diting, 2026-12-16),
   close the carrier fds, keep the reclaim socket until then, leave the parked child.

The older `src/core/session/umh_stage.{h,cpp}` (page plan + workqueue walk) is superseded as a
design but kept as the encoder reference; do not delete it without the operator. The
`WriteMode::Value` addition in `src/core/memory/payload_builder.{h,cpp}` remains the W1/insert
write vehicle.

Lab levers (all env-gated, never product paths): `GHOSTLOCK_LAB_SKIP_W1`,
`GHOSTLOCK_LAB_UMH_INSERT_ONLY`, `GHOSTLOCK_LAB_SHM_VERDICT`, `GHOSTLOCK_LAB_SKIP_DISARM`,
`GHOSTLOCK_LAB_TREE_PARK`, `GHOSTLOCK_LAB_PARK_COMM`, `GHOSTLOCK_LAB_PI_PAYLOAD`,
`GHOSTLOCK_LAB_PAGE_PRIO_NORMAL`, `GHOSTLOCK_LAB_CARRIER_ATTEMPTS`,
`GHOSTLOCK_LAB_PREPARE_SLABS`, `GHOSTLOCK_LAB_MM_PARTIALS`, `GHOSTLOCK_LAB_LEAK_FIRST`,
`GHOSTLOCK_LAB_LEAK_EARLY`, `GHOSTLOCK_LAB_RECLAIM_SENDS`, `GHOSTLOCK_LAB_NO_SHAPING`,
`GHOSTLOCK_LAB_PIPE_PAGES`, `GHOSTLOCK_LAB_MM_REUSE`, `GHOSTLOCK_LAB_PAGE_WATCH`,
`GHOSTLOCK_LAB_WATCH_ONLY`, `GHOSTLOCK_LAB_DRAIN_SENDS`, `GHOSTLOCK_LAB_DRAIN_REPORT`,
`GHOSTLOCK_LAB_CARRIER_TRACE`, `GHOSTLOCK_LAB_ENGINE_TRACE`, `GHOSTLOCK_LAB_CARRIER_NODES`,
`GHOSTLOCK_LAB_FAKE_MINOR`, `GHOSTLOCK_LAB_FAKE_SECOND_MINOR`,
`GHOSTLOCK_LAB_SPRAY_ANCHORS`, `GHOSTLOCK_LAB_SPRAY_ANCHOR_COUNT`, `GHOSTLOCK_LAB_DRAIN_CAP`,
`GHOSTLOCK_LAB_DRAIN_MARGIN`, `GHOSTLOCK_LAB_TRACE_DUMP`, `GHOSTLOCK_LAB_STOP_AFTER_PREPARE`,
`GHOSTLOCK_LAB_RECLAIM_ROUNDS`,
`GHOSTLOCK_LAB_STOP_AT=head|open|get|oracle|postroute`, `GHOSTLOCK_LAB_INSERT_STOP`.

## 7. Extractor facts (per image, fail closed)

- `kdp = 1` (from `CONFIG_KDP` or `security_integrity_current`) — refuse the credential route and
  offer this stage only when KDP is present.
- `umh.text_base` — the real `_text` link base (`0xffffffc008000000` on 5.10/6.1,
  `0xffffffc080000000` on the A16), emitted as `umh.text_base_delta` (HOCON cannot carry a full
  arm64 VA on every reader); the native computes `KIMAGE_TEXT_BASE + delta`.
- `umh.exec_work` — the pointer form the image's own `call_usermodehelper_setup` stores (plain
  6.1/6.12; `.cfi_jt` 5.10), derived by disassembling the setup's `adrp` + split `add`.
- `umh.subprocess_info` — `work`/`complete`/`path`/`argv`/`envp`/`wait`/`init`/`cleanup`/`data`
  from BTF (0x60 on 6.12, 0x70 on 6.1/5.10) plus the `completion`/`swait_queue_head` offsets
  (`task_list` 0x10 on both sampled shapes). No BTF → disable the stage; the diting test gate may
  use the measured 0x70 template, labelled `5.10-template`.
- `umh.host.<trigger>` — the host symbol offset and the originals of the overwritten tail.
- Carrier: `misc_list`, `uinput_misc`, `simple_attr_write`, `simple_attr_read`,
  `debugfs_u64_get`, `debugfs_u64_set`, `default_llseek` (image offsets); the `miscdevice`,
  `simple_attr`, `file_operations` field offsets; the carrier page plan. The device minor is a
  **runtime** fact (the stage probes `/dev` for two major-10 nodes with distinct, **cold** minors
  — see §4.2), not a profile fact. App-openability of both nodes is an open product constraint on
  the diting (only `/dev/ashmem` is 0666, and it is hot) and on the A16 (no ashmem; fuse 0600).
- `task.comm`, `sysctl_perf_event_paranoid` (optional), the page-free scratch window.
- A missing symbol or layout disables the stage at profile load; no defaults. `--umh` forces the
  block on a non-KDP image for test-profile generation only; the default emission stays
  `kdp = 1`-gated so every existing profile is byte-identical.

## 8. Gates

0. **Host — done (2026-11-08).** Detector, `umh` emission, BTF layouts, the `.cfi_jt` and plain
   forms, profile keys, the app's refusal of `kdp = 1` before the native starts.
1. **QEMU mechanism — passed (2026-11-08).** The A16 image cannot boot under QEMU (KDP panics
   before userspace in `prepare_ro_creds`), so the gate ran on a 6.12.23 GKI image and the diting
   5.10.236. `key_gc_work` hijack → `key_schedule_gc` → `_exec_work` → `kernel_execve` with
   kernel-memory strings; the forged completion took `complete()`; the guests reached `DONE`.
   The host wrote with the gdbstub, not the route.
2. **QEMU carrier — passed (2026-11-08, `external/port/kdp-carrier-qemu/`).** Both images stored
   a text pointer through the carrier, read it back, walked `prev` from `uinput_misc.list` to the
   real head and restored `misc_list.next` bit-for-bit. Diting: minor 127, `.cfi_jt` stubs,
   `0xffffffc00983de38` = `call_usermodehelper_exec_work.cfi_jt`. Myron 6.12: minor 229, plain,
   `0xffffffc0800f6744`.
3. **QEMU insert vehicle — passed (2026-12-02).** With the payload page injected at the leaked
   base, the parking route's `[11]` pi erase stored `&C.list` at `misc_list.next`, and the
   parent's open bound the fake fops. This is the first carrier `write(2)` path ever reached.
   (The earlier QEMU shape-matrix conclusions were measured on a foreign page and are void; see
   §11.)
4. **Device carrier — passed (2026-12-03).** With the drain, the real slide and a cold node pair:
   the insert landed (`/proc/misc` head = the fake minor), both fds bound, and the engine oracle
   read back its marker. The full stage also wrote the binder UMH work item and fired the trigger.
   Remaining on this gate: the helper marker (not observed within the stage's wait) and the
   profile's `original` binder values for the restore.
5. **A16 (KDP)** — a supervised run with a test unit; the only place the Samsung detection stack
   is exercised. **Unmeasured, not closed:** delivery is core-mm and has not been run on the A16
   (QEMU cannot boot it past KDP), and its carrier-node availability is an open product-path
   question.

## 9. Standing risks (current status and gates are in §0; updated 2026-12-12)

- **Delivery probability.** The adaptive drain plus the anchors deliver on valid runs on all three
  sampled families (5.10 3/3; 6.6 3/4 on 2026-12-03; 6.1 1/4 in the 2026-12-12 threshold series,
  where the identity was fixed but the allocator receipt varied). The per-run probability is gated
  by the leak identity, the slab order and the allocator receipt (§0); the A16 has no delivery
  measurement.
- **The insert is one-shot per boot.** A landed insert leaves `misc_list` pointing into the
  carrier page; a second insert double-links, and any later misc open walks it. The parking shape
  makes a miss a no-op, and `/proc/misc` gates the open, but the landed state is terminal for the
  boot.
- **Ambient opens of the fake nodes' minors.** A landed insert binds ambient opens of the fake
  nodes' minors; the fake `get` word overlaps the minor, so an ambient read on a hot minor is a
  panic under `panic_on_oops=1` (measured on 127). Choose cold minors per ROM and restore the
  list promptly after the engine setup (§4.2, §5.2d).
- **The carrier page must stay ours through the open and the engine's lifetime.** The reclaim
  socket holds it; closing it before the fds/engine is done frees the page under them.
- **Host collateral.** The host tail is live static data (tracepoint fields, a static mutex, a
  `key_type` name). Restore immediately after the marker; the script is idempotent, and `func`
  is written last.
- **DEFEX variance.** The helper execs a system binary; the payload exec from `/data` still needs
  the bind mount over a whitelisted, dormant binary.
- **Preparation side effects.** The long-standing preparation failure classes remain: prepare
  rejection (the page-acceptance predicate), the post-spray wedge (at least largely the
  272-child reap loop — skipping the reap let preparation complete repeatedly), and a
  post-spray route freeze that `wake_on_pulse` (a timerfd the consumer arms after the pulse)
  closes. The delivery sweeps use one fresh boot per series and 8 attempts per boot to survive
  them; some device-lost cells in the sweeps are this class, not the insert.
- **Probe perturbation.** A probe inside `rt_mutex_adjust_prio_chain` or on the route's futex
  syscalls perturbs the walk; trace-armed runs are diagnostics, not rate measurements. Use the
  light `misc_open` kit or the `/proc/misc` gate.
- **No test unit.** The Samsung half stays blocked on hardware.

## 10. Alternatives examined and closed

- **Credential writes / KDP logic bypass.** Audit in §2.1: no logic bypass; cred jar pages are
  hypervisor-RO (an A17 port on the same generation reports EL1 cred writes dropped). The Mobile
  Hacking Lab A17 port (same generation, CVE-2026-43499) reached the same conclusion and also
  went the forged-workqueue/usermodehelper route.
- **`real_cred` confused deputy.** A KDP-silent pointer write (`task+0x8f8`), but only
  capability substitution, not uid 0; `copy_creds`/`prepare_creds` read `cred` (+0x900), so it
  cannot launder a forged cred into a blessed one.
- **Timer route (CVE-2026-98260).** Present on the A16 (6.12.23 < 6.12.112), and it *can* write
  `task+0x8f8`. Its `kmem` page/object tracking is tracefs, root-only → not an unprivileged leak.
  Its fake stage points `task->cred` at a socket page → the child's first hooked syscall
  dispatches KDP on the fake cred. W1 is already page-free, so the timer's zero write is
  redundant.
- **2026 CVE survey.** No turnkey app-reachable value+address write. AF_UNIX `oob_skb` UAF
  (CVE-2026-23394/-53361) is the same coupled-store class as the PI route (`V` must itself be a
  writable kernel address). Bad Epoll (CVE-2026-46242) ends in `f_op->poll`/stack pivot, blocked
  by CFI + PAC; its fdinfo AAR is a read. Mali Valhall UAFs + PhantomMap (CVE-2026-7476/-7477/
  -5729/-12285/-12387/-0001; DDK r54p1 is in range) is the only full primitive — arbitrary
  physical R/W via `kbase_mmu_insert_pages`, data-only, and would remove the carrier entirely,
  but it is research-scale with no public trigger for the 2026 CVEs. Dead by config:
  kTLS (no `tls.ko`), espintcp, PAGEMAP_SCAN, binderfs/binder-netlink, HID pidff,
  signal/exec/futex/perf, MTK display/PCIe (System privilege), SCTP, nf_tables/L2TP/Bluetooth
  (userns/CAP_NET_ADMIN), io_uring/keyring (seccomp). Details:
  `external/port/oracle-survey-2026-11-15/read-primitive-research.md` (updated for 2026).
- **DirtyFrag (CVE-2026-43284), the second way.** Adopted 2026-11-08; bypasses KDP and the write
  vehicle entirely (page cache → init's credentials → root daemon). Static gates pass on the A16
  `6.12.23` (`skb_splice_from_iter` present); end-to-end proven on the diting. Separate plan:
  `docs/analysis/dirtyfrag-samsung-second-route-plan.md`. It does not replace this stage — the
  KDP/UMH stage is the module-free first way and needs no page-cache hook — and it remains the
  held second way (page delivery is no longer the reason: it is proven on the diting; the KDP
  stage's own open items are listed in §5.4).
- **Watchpoint as a delivery oracle.** A kernel-space hardware breakpoint needs `CAP_SYS_ADMIN`
  (`hw_breakpoint_parse` returns `EPERM` before the paranoid check; arm64 also refuses per-task
  kernel breakpoints), so it is a root-only lab instrument. The unprivileged stage cannot use it;
  the `/proc/misc` gate is the usable oracle.

## 11. Refuted / do not re-derive

- **Page-free `func` write** — the `Value` collateral lands in RO text; measured hang on 12
  successful data writes (2026-11-08). The carrier is required.
- **Two opens of the same node** — both bind C; distinct minors are mandatory.
- **Raw fops symbols** — CFI failure; use `.cfi_jt` on 5.10.
- **The QEMU shape-matrix conclusions** ("parking removes the crash, the pi erase is never
  reached") — measured on a foreign page; void. With an injected page the `[11]` pi erase does
  store `&C.list`.
- **`misc_list` zeroing / `0x22` as a deterministic clobber** — a foreign page's contents, not a
  writer in the requeue/disarm window. The disarm is still skipped for the insert child, but it
  is not the operative blocker.
- **CPU pinning as the discard/delivery gap** — single-CPU and CPU-spread free tests gave the
  same discard behaviour; the gap was the order-4 merge and the page shift, not CPU affinity.
- **Small/medium sprays** — 204 killed and 2,210 killed both miss; only the 2,000-kill dominance
  test produced discards.
- **Nested fetchargs on a hot symbol** (`own=+0x18(+0x38(%x0))` on `rb_erase`) — the fetch runs on
  every hit in every context; reset the box in ~2 s. Hot-site fetchargs must be single-level and
  inside a valid object.
- **TCG for the full route** — the Kernelsnitch scan freezes/crashes the guest; `-icount` is too
  slow. The gdbstub remains the crafted-state instrument.
- **A kernel-space watchpoint as an app-uid oracle** — EPERM without `CAP_SYS_ADMIN`.
- **`SKB_FRAG_BIAS = 0xE80`** — double-shifts a layout that already encodes the frag offset
  (`payload_base = base - 0xE80`, `LOCK_OFF = 0xE80`); keep 0. It made every landed page miss
  `[9]` (owner read as 0), which is why the wall looked like a delivery problem.
- **"The 0/222 sweeps show the vehicle/allocator cannot deliver."** Those runs had no drain and
  the double bias; the wall was the order-4 merge plus the page shift. Do not re-derive from that
  table.
- **Keep-the-buddy-live variants** (anchor clone before the target close, biasing which slabs stay
  partial, a gdbstub buddy-list inspection). Superseded by the drain; none was ever observed to
  work on this image.
- **Leaving the fake nodes on any minor / reusing a previously written number.** A landed insert
  binds ambient opens of the fake nodes' minors; a hot minor panics the box (measured, 127). Both
  nodes must be cold for the ROM, not just distinct.
- **"The A16 is closed at app uid on this mechanism."** Unmeasured, not closed: delivery is
  core-mm and QEMU cannot boot the A16 past KDP; its node availability is a separate open item.
- **"6.1's per-CPU partial accounting is the object-based `cpu_partial`."** Refuted by the 6.1
  source (`slub_set_cpu_partial` → `cpu_partial_slabs`; `put_cpu_partial` flushes on
  `oldslab->slabs >= s->cpu_partial_slabs`) and by the measured `nr_partial` staircase on the
  POCO. The 6.6 anchor shape transfers; the POCO's miss had other causes (§5.2.3).
- **"A bounded reclaim retry fixes the allocator receipt."** The valid 6.1 run with 8×16 retry
  sends missed while the block stayed free; the runs that delivered did so in the first burst.
  The retry lever stays lab-only.
- **"Page-watch `hits > 0` proves delivery."** Under a wrong leak it fires on ambient writes into
  a *live* slab. The proof is the byte-level read of the block (`"%llx\n"`, the fops entries,
  C.minor, C.fops), as done for the verified POCO run.
- **Flipping SELinux from the init hook / UMH helper** — `neverallow * kernel:security setenforce`.

## 12. Evidence

Private-root-repo records (conclusions in this doc; the directories are the raw evidence):

- `external/port/kdp-carrier-qemu/` — 2026-11-08 two-object carrier gate, both images.
- `external/port/kdp-carrier-diting-2026-11-08/` — device phase, parked walk, spray/wedge work.
- `external/port/kdp-carrier-insert-2026-12-01/` — device inserts, the slide fix, the watchpoint
  probe (`watchpoint-probe/`), the SLUB/free-order experiments.
- `external/port/oracle-survey-2026-11-15/read-primitive-research.md` — read-primitive and 2026
  CVE survey.
- `external/github_error_reports/6.12.23-android16-5-abA165MUBS6CYL1-4k/` — the A16 image report
  the detection model was derived from.

The 2026-12-11/12 OnePlus-CN and POCO lab runs used the on-device kit at `/data/local/tmp/umh-run`
plus `/data/local/tmp/glk-log` kprobe traces (scratch; the conclusions cite the inline excerpts in
§5.2.3/§5.4). The POCO profile used for the collision-threshold series is backed up as
`profile.json.coll4` (the working copy carries `kernel.heap.collisions = 6`).

QEMU harness (scratch, `/tmp/qn2/`): `inject3.py` + `initramfs-inject.cpio.gz` (page injection)
and `ctest2.py` + `initramfs-ctest2.cpio.gz` (isolated two-minor protocol, ORACLE-OK). The guest
load is `0x40200000` (QEMU virt places the Image at text_offset 0); the earlier `0x40080000`
profile made every `data_alias()` 0x180000 off and voided those runs.
