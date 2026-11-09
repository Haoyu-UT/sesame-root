# KDP-era root stage — hijack a static work item, run the payload through the kernel's helper

Level: **L** (attack-critical path: a new root stage, a new kernel-object hijack, profile/wire
contract, new handoff). Status: **blocked on the write vehicle (2026-11-08 device test)** — the
page-free `Value` write cannot store the host's `func` (a text pointer), and its collateral
corrupts the argv/completion objects the stage builds. The KDP detection/refusal and the
extractor `umh.*` facts are implemented (uncommitted); the QEMU mechanism gate passed on the two
pointer forms, but it wrote memory with the gdbstub and did not exercise the route. The stage
itself does not run; see §9. Supersedes the 2026-11-07 draft (page + forged `miscdevice` carrier +
tracefs/Shizuku). Companion evidence:
`external/github_error_reports/6.12.23-android16-5-abA165MUBS6CYL1-4k/` (the checks below were
made against that report's `Image.raw`, A165MUBS6CYL1, with the extractor's
kallsyms/disassembler). The phone-settled parts (perf slide, cross-uid pty, trigger work items,
per-image layout and pointer-form facts; 2026-11-08) are stated as conclusions in §3–§5; the QEMU
mechanism gate (both pointer forms, both layouts) is in §6, and the device refutation is §9.

## 1. What was wrong with the 2026-11-07 draft, and what changed

The draft's chain was *page → forged `miscdevice` + `simple_attr` carrier → arbitrary R/W → walk
`system_unbound_wq` → forged `subprocess_info` → `call_usermodehelper_exec_work`*. Three costs
were structural, not incidental:

1. **It brought the payload page back.** The carrier's objects need *user-chosen bytes* (the device
   `minor`, the `simple_attr` mutex, the command strings), which the futex route's page-free write
   cannot deposit — it writes only mapped pointers or zero. The spray/leak was therefore
   reintroduced with its measured failure classes (prepare rejection, post-spray wedge).
2. **It required a shell context (Shizuku)** because the text slide came from a tracefs oracle the
   app's uid cannot read. This is obsolete: the app already owns a **perf-based** kernel-address
   leak (`attack::perf_find_task`), and the same samples carry the sampled **IP**, i.e. the text
   slide, with no capability and no tracefs.
3. **It needed an arbitrary *read* primitive** to walk the workqueue. That is what forced the
   carrier in the first place.

This revision removes all three. The stage now uses only the page-free futex write, the app's own
perf samples, the app's own threads' `comm` strings and a pty, and a **static work item the kernel
itself queues** — no page, no spray, no carrier, no workqueue walk.

## 2. Verified detection model (against the A16 image)

- **KDP cannot be bypassed by any credential write.** `security_integrity_current` is called at the
  top of every LSM dispatch (`security_bprm_check` @ `0x806ebba4` is the sample: `bl 0xe3b4c4`
  before the hook loop). Its checks, from the disassembly at `0x80e3b4c4`:
  - `kdp_enable` @ `0x818ea3b0` must be 1 (else return 0);
  - for `cred == &init_cred_kdp` (@ `0x818e9018`) the LSM blob must equal `init_sec` (@ `0x818ea3b8`);
  - every cred must then pass `[cred+0xc0] == current` (bp_task) and `[cred+0xc8]` == the task's
    `mm->pgd` or `swapper_pg_dir`.
  `init_cred_kdp`, `init_sec`, `kdp_enable` and `defex`'s features word (`0x818a187c`) are all inside
  `__start_rodata..__end_rodata` (`0x81220000..0x8206d000`) — read-only after `mark_rodata_ro()`
  and inside the range handed to RKP. `init_cred` (`0x82512b08`) is in `.data`, which is why W1p
  still works; nothing in the KDP state is writable. Credential forging is closed on this build.
- **KCFI is live.** Every indirect call is a type-hash-checked call (`ldur w16,[x8,#-4]; cmp
  w16,hash; brk #0x8228`). A hijacked pointer must be a function with the exact prototype of its
  call site. This is not an obstacle but a design constraint: `simple_attr_read/write` and
  `default_llseek` are `file_operations`-shaped, and `call_usermodehelper_exec_work` is
  `work_func_t`-shaped, which is why both are permissible; a cross-type call (e.g. pointing a
  notifier at `call_usermodehelper_exec`) is not. **The stored pointer form is per image**: on
  5.10 the kernel's own `call_usermodehelper_setup` stores `call_usermodehelper_exec_work.cfi_jt`
  (a jump-table stub), while the sampled 6.1/6.12 builds store the plain symbol and expose no
  `.cfi_jt` names. The stage must write exactly the value the image's setup stores — a plain
  function address would fail the workqueue's type check on 5.10.
- **DEFEX's features switch is not writable** (`defex_init_features` writes a `.ro_after_init`
  word). The helper path is still usable: `task_defex_user_exec` is called *from*
  `call_usermodehelper_exec` (`bl 0x737608`), and a work item that runs
  `call_usermodehelper_exec_work` skips that function entirely. The *exec target* still has to be a
  system binary; that is what the helper does.
- **`CONFIG_STATIC_USERMODEHELPER_PATH=""`** (config of the image) disables every
  `call_usermodehelper_setup()` caller — `modprobe_path`, `core_pattern`, `uevent_helper`,
  `poweroff_cmd` are all dead. The forged-`subprocess_info` route is the only UMH route, because
  the empty-path substitution lives in `setup`.
- **The helper is KDP-legal.** `call_usermodehelper_exec_async` (`0x80f7a20`) calls
  `prepare_kernel_cred(current)`/`commit_creds` and then `kernel_execve(path, argv, envp)`; the new
  cred is created by the kernel's own KDP path and bound to the helper task. No cred is forged.

## 3. The three requirements, and how each is now met

### 3.1 Text slide — perf, app-side

`PERF_SAMPLE_IP` with `exclude_user=1` returns sampled kernel IPs. Evidence:

- **The target already does this.** The A16 run log (report, `20261105-200244/log`, +8364 ms) shows
  `perf task: 0xffffff8031e3ac80 (234/256, 238/256 votes)` — `perf_event_open` with kernel sampling
  succeeded on the retail Samsung build, in the app's own process.
- **The IP is delivered** (diting, 5.10.236, `perf_event_paranoid = -1`): samples read
  `0xffffffd317c966d0` etc., a slid text address. The diting's runtime text base is
  `0xffffffd317c00000` = link base `0xffffffc008000000` + slide `0x130fc00000`
  (`0x987e × 2 MB`). With the extractor's symbol table, one IP identifies the base (the symbol
  whose offset matches `ip mod 2 MB`), and the rest cross-check it.
- If a device refuses kernel sampling, `sysctl_perf_event_paranoid` is a writable `.data` int
  (A16: `0x824eb75c`, next to `sysctl_unprivileged_bpf_disabled`); one page-free **zero write**
  lowers both. The stage tries perf first and only writes if refused. **SELinux, not perf, is the
  gate**: while enforcing, `perf_event_open` returns `EACCES` even with `paranoid = -1`; it works
  once W1 has made SELinux permissive — which is the stage's order anyway (the A16 log's
  `perf task` line is emitted after W1).
- **Validated end-to-end on the rig** (diting, app uid, permissive): sampled IPs resolve exactly
  onto link-time symbols with a single 2 MB-aligned slide — `0xffffffd317d659b4` is
  `__arm64_sys_getpid + 0`, `0xffffffd317c966d0` is `el0_svc_common + 0x50`,
  `0xffffffd317c819d8` is `syscall_trace_enter + 0x1cc`. The same slide (`0x130fc00000`) also
  falls out of two independent work-item pointers. One IP fixes the base; the rest cross-check.

No tracefs, no Shizuku, no shell context.

### 3.2 Kernel strings at a known address — the app's own `comm`, and a pty

`kernel_execve` copies `path/argv/envp` from **kernel** memory (`count_strings_kernel` /
`copy_strings_kernel`). The only kernel string a stock app can write is `task->comm`
(`TASK_COMM_LEN` = 16, so 15 characters). That is enough:

| argument | string | thread |
|---|---|---|
| `path` | `/system/bin/sh` (14) | thread A |
| `argv[0]` | `/system/bin/sh` | thread A |
| `argv[1]` | `-c` | thread B |
| `argv[2]` | `. /dev/pts/<N>` (≤15 for N ≤ 9999) | thread C |
| `argv[3]` | `0` | (anchor is zero) |

The **script body** travels through a pty: the app opens `/dev/ptmx`, writes the root script to the
master and holds it open; the helper's `sh` sources it with `. /dev/pts/<N>`. The script ends with
`exit 0`, so no EOF/close dance is needed. Verified on the rig (`ptytest4`):

- the command runs in a helper-shaped context (no fds, empty environment, argv as above);
- the sourced script ran and wrote its log and marker;
- `/dev/pts` is the **same devpts superblock** in init's, the app's and the shell's mount
  namespaces (`0:17`, `shared:3` / `master:3`; duchamp `0:18`), so the helper resolves the app's pty.
- **Cross-uid verified too** (`ptytest5`): the app created `/dev/pts/1` (mode 0600, owned by the
  app uid) and a **root** shell in init's context sourced it with
  `env -i /system/bin/sh -c '. /dev/pts/1'`; the script ran (`ok` marker). Root reaches the
  app-owned slave through DAC override, and SELinux is permissive after W1.

Each thread learns its own `task_struct` with the existing `perf_find_task()` (device-proven; the
comm address is `task + task.comm` from the profile). No page, no spray.

### 3.3 A trigger that runs `call_usermodehelper_exec_work` — hijack a static work item

Every kernel `work_struct` in `.data`/`.bss` is a candidate *subprocess_info host*: the workqueue
passes the work item itself to its `func`, and `_exec_work` takes `sub_info = work` (work is at
offset 0). So overwriting a static work item's `func` with the image's own
`call_usermodehelper_exec_work` pointer form and its `sub_info` tail makes the kernel's own
`queue_work()` trigger spawn the helper.

The host must satisfy one constraint: **every field we write must be a mapped pointer or zero**,
because the page-free route can write only those two values. From `call_usermodehelper_setup` and
`_exec_async`/`_exec_work` (A16 disassembly; **the offsets are per image** — the 6.1 build's
`subprocess_info` is 0x70 with `complete` at 0x30, and the 5.10 build shares that shape, so BTF
derivation is mandatory):

| offset (A16 6.12) | field | required | writable by route? |
|---|---|---|---|
| 0x00 | `work.data/entry` | kernel-owned | untouched |
| 0x18 | `work.func` | the image's own `call_usermodehelper_exec_work` pointer form (plain or `.cfi_jt`) | pointer ✓ |
| 0x20 | `complete` | forged completion in the anchor (non-NULL, else `kfree()` of a static) | pointer ✓ |
| 0x28 | `path` | `comm` of thread A | pointer ✓ |
| 0x30 | `argv` | argv array in the anchor | pointer ✓ |
| 0x38 | `envp` | 0 | zero ✓ |
| 0x40 | `wait` | 0 (`UMH_NO_WAIT`) | zero ✓ |
| 0x48 | `init` | 0 (called with a CFI check otherwise) | zero ✓ |
| 0x50 | `cleanup` | 0 | zero ✓ |
| 0x58 | `data` | untouched (only `init`/`cleanup` read it) | — |

The `complete` field is load-bearing: on any failure path `_exec_work`/`_exec_async` do
`xchg(&sub_info->complete, NULL); if (comp) complete(comp); else {cleanup; kfree(sub_info);}`, and
`kfree()` on a static object panics. A forged completion in the anchor (`done`=0, `lock`=0,
`wait.task_list.next` = `wait.task_list.prev` = **`&completion + 0x10`**, the `task_list` offset
from BTF) makes `complete()` a no-op on an empty, self-pointing swait list.

Host/trigger candidates (addresses from the A16 image; all are `.data`). The device verdicts
come from kprobes on the diting with the actions run as the app uid (2026-11-08):

| host | trigger an app can cause | tail the hijack clobbers | restore | device verdict |
|---|---|---|---|---|
| `key_gc_work` `0x825f9f30` | `add_key` then `keyctl(REVOKE)` → `key_schedule_gc(now)` → `schedule_work` | `key_type_dead.name` (pointer) only | full on 6.12 **and 6.1** | **verified**: the exact work item ran 3×; `add_key`/`keyctl` may be seccomp-filtered (open) |
| `binder_deferred_work` `0x826631b8` | open + close `/dev/binderfs/binder` → `binder_release` → `binder_defer_work` → `queue_work(system_wq, …)` | `trace_event_fields_binder_ioctl[]` (pointers + ints) | 6.12: all but `+0x30`; 6.1: several int fields | **verified**: the exact work item ran, plain syscalls, no seccomp risk; the only unrestorable-tail host |
| `netstamp_work` `0x82668610` | `setsockopt(SO_TIMESTAMP)` → `net_enable_timestamp` (0→1) | `xps_map_mutex` (owner, wait_list self-pointers), `dev_addr_sem` | full | enable path hit (`wanted=0`), but the work did **not** run in the tests — unconfirmed, do not rely on it |
| `bio_dirty_work` `0x826023f8` | async/`O_DIRECT` reads → `bio_check_pages_dirty` defer | `bio_slab_lock`/`elv_list` area | full | trigger did not fire on f2fs; not usable there |

Recommended order: **`key_gc_work` first** (cleanest tail on every sampled image) if the app's
seccomp allows key syscalls — a device diagnostic decides; **binder otherwise** (deterministic,
seccomp-safe, restore every field whose original is a pointer or zero and accept the int slots).
The app watches the script's first marker and falls back.

A per-image predicate must gate the choice: a host is usable only when every field the hijack
overwrites has an original that is zero or a mapped pointer (the route's write set), and the
`func` value must be the image's own `call_usermodehelper_exec_work` form.

## 4. Design

**Stage U (replaces W2+W3; W1 unchanged).**

1. **W1** — SELinux permissive, page-free select route (unchanged, device-proven).
2. **Slide** — perf sample (IP) with `exclude_user=1`. The refusal seen while enforcing is SELinux
   (cleared by W1); if the call is still refused afterwards, the kernel paranoid check is the
   cause and one zero write to `sysctl_perf_event_paranoid` lowers it. Derive the 2 MB-aligned
   text base from one IP and the profile's symbol offsets; cross-check with the rest.
3. **Strings** — three worker threads (`prctl(PR_SET_NAME)`) with the comm strings above; each
   learns its own task address via `perf_find_task()` and publishes `task + task.comm`.
4. **Anchor** — in the profile's page-free scratch window: the argv array (3 pointers + zero) and
   the forged completion (`done`/`lock` zero, two self-pointers into `task_list`). 5 route writes.
5. **Hijack the host** — write `complete`/`path`/`argv` (+`envp`/`wait`/`init`/`cleanup` where the
   host's original is not zero), and **`func` last**, in the image's own pointer form (plain or
   `.cfi_jt`), so a work that is already queued cannot run a half-built `subprocess_info`.
   4–8 route writes.
6. **Trigger** — open and close `/dev/binderfs/binder` (fallback `/dev/binder`; a `dup`+`close` of
   the app's existing binder fd also trips `binder_flush`), or the chosen host's trigger. The
   workqueue calls `_exec_work(host)`, which spawns `call_usermodehelper_exec_async` with init
   creds and `kernel_execve("/system/bin/sh", {"…/sh", "-c", ". /dev/pts/N"}, NULL)`.
7. **Script** — the app writes the root script to the pty (the helper sources it): log redirect,
   payload staging, the prior-art **DEFEX bind mount** over a dormant whitelisted system binary,
   `ksud late-load`, `KernelSU ready`, SELinux restore, and a terminal marker the app polls.
8. **Restore** — after the marker, restore the host's tail and `func` (every original that is a
   pointer or zero), close the pty, and leave the anchor. The helper's own exec is a system
   binary; the payload exec is the only DEFEX-sensitive step.

Nothing in the chain writes a credential, a page, a heap object, or the protected rodata range.

## 5. Parameters the extractor must emit (per image, fail closed)

- `kdp = 1` (from `CONFIG_KDP` or `security_integrity_current`) — the app must refuse the
  credential route and offer this stage only when KDP is present.
- `umh.text_base` — the image's **real `_text` link base** (`0xffffffc008000000` on 5.10/6.1,
  `0xffffffc080000000` on the A16). `KIMAGE_TEXT_BASE` is only the placeholder that cancels in
  `data_alias()`; text pointers need `text_base + offset + slide`. **Emitted as
  `umh.text_base_delta`**, the signed difference from the native's compiled `KIMAGE_TEXT_BASE`
  (an absolute arm64 VA does not fit HOCON's signed integer on every reader); the native computes
  `real_base = KIMAGE_TEXT_BASE + delta`.
- `umh.exec_work` — the pointer form the image's own `call_usermodehelper_setup` stores: the plain
  `call_usermodehelper_exec_work` symbol (6.1/6.12) or its `.cfi_jt` stub (5.10). Derived by
  disassembling the setup and matching an `adrp` + accumulated `add` materialization of either
  candidate; emitted as an image offset. The sampler found the 5.10 stub only after the adder was
  taught to accumulate the compiler's split `add #0xe18; add #0x20`.
- `umh.subprocess_info` — `work`/`complete`/`path`/`argv`/`envp`/`wait`/`init`/`cleanup`/`data`
  offsets from the image's BTF (randomized per build; the 6.12 shape is 0x60, the 6.1/5.10 shape
  is 0x70), plus the `completion`/`swait_queue_head` offsets (`task_list` at 0x10 on both sampled
  shapes). A target image must supply BTF (fail closed otherwise); the BTF-less diting test gate
  may use the measured 0x70 template, labelled `5.10-template` in the fact header.
- `umh.host.<trigger>` — the host symbol **image offset** and the original qwords of the tail the
  hijack overwrites (`func`, `complete`, `path`, `argv`, `envp`, `wait`, `init`, `cleanup`), as
  image offsets (zero stays zero). A field whose original is neither zero nor an image pointer is
  omitted and the host is marked `restorable = 0`: the page-free route can rewrite only mapped
  pointers or zero. On the A16 `key_gc` is fully restorable, `binder` is partial; on the diting
  `key_gc`/`binder` are partial and `netstamp`/`bio_dirty` are clean.
- `task.comm` (exists), `sysctl_perf_event_paranoid` (optional), the page-free scratch window.
- A missing symbol or layout disables the stage at profile load; no defaults. `--umh` forces the
  block on a non-KDP image **for test-profile generation only** (the QEMU/device stage gates);
  the default emission remains `kdp = 1`-gated so every existing profile stays byte-identical.

## 6. Gates (in order)

*Prerequisites settled on hardware 2026-11-08*: perf
delivers the slide in the app uid, an app-created pty is sourceable by root, and binder/key-GC
trigger the exact work items from the app uid. The stage itself (hijack → helper) is not built.

0. **Host — done (2026-11-08).** The extractor emits `kdp = 1` (config, else
   `security_integrity_current`) and, on a KDP image, the `umh` block; every non-KDP profile is
   byte-identical. Unit tests cover the detection, the layout/fact emission and the kdp/umh
   profile keys (app side). The app refuses a `kdp = 1` profile before the native starts (direct
   and Shizuku paths). The 5.10 `.cfi_jt` form and the 0x70 template derive on the diting image;
   the 6.12 plain form and the 0x60 BTF layout derive on the A16 and the sampled 6.12.23 GKI.
1. **QEMU — mechanism passed (2026-11-08).** The A16 image **cannot boot under QEMU**: KDP is
   live before userspace and its secure-service call in `prepare_ro_creds` panics
   (`KDP Call failed`) with no easy bypass, so the original "A16 under QEMU" formulation is
   impossible. The gate was run on two real images instead: a 6.12.23 GKI image with the A16's
   shape (plain `_exec_work`, `subprocess_info` 0x60) and the diting 5.10.236 image (`.cfi_jt`,
   0x70). In both, `key_gc_work` was hijacked, `key_schedule_gc` queued it, the workqueue ran
   `_exec_work` → `_exec_async` → `kernel_execve` with kernel-memory `path`/`argv`, the forged
   completion took `complete()` without a fault, and the helper wrote `STAGE-OK`; the guests
   reached `DONE` and powered off cleanly. Host-side gdbstub writes played the route; the app's
   own page-free writes remain device-proven, not QEMU-proven.
2. **diting (5.10.236, no KDP)** — a stage-only build that hijacks the diting's host, triggers it,
   and runs the root script through `_exec_work`. The kernel half of this gate now passes under
   QEMU; this device run is still needed for the **app-side** integration: the perf slide in the
   native's process, the `comm` strings, the pty delivery, the page-free route writes, and the
   handoff. (Refuse the credential stage when the profile says `kdp=0`.)
3. **A16 (KDP)** — one supervised run when a test unit exists: the full chain, KDP/DEFEX observed.
   The QEMU run cannot substitute for this; it is the only place the Samsung detection stack is
   exercised.

## 7. Risks / open questions

- **Host collateral.** The tail writes land in live static data (tracepoint fields, a static mutex,
  or a `key_type` name). All are restorable in the plan, but the window is real; choose the trigger
  per device and restore immediately after the marker.
- **Trigger availability.** `key_gc_work` depends on key syscalls surviving the app's seccomp
  (device-proven at the uid/kernel level, seccomp still open); binder is deterministic and
  seccomp-safe but has the worst tail; `netstamp_work`'s enable path fires but the work did not run
  in the tests (unconfirmed); `bio_dirty_work` did not fire on f2fs. The app should try a clean
  host first and fall back to binder, watching for the script's marker.
- **Repeated triggers.** Until `func` is restored, any further queue of the host spawns another
  root shell. Restore immediately after the first marker; the script itself is idempotent.
- **DEFEX variance.** The helper execs a system binary, so the safeplace rule should not fire; the
  payload exec from `/data` still needs the prior-art bind mount, whose target must be whitelisted
  and dormant on this build.
- **`complete` maturity.** The forged completion is a kernel `swait_queue_head`; it is only ever
  `complete()`d (never waited on). QEMU 2026-11-08: both layouts take the path without a fault and
  the guests survive to `DONE`; the device run still has to confirm it under the real workqueue
  load.
- **No test unit.** The Samsung half stays blocked on hardware; the host and QEMU gates need none,
  and the diting gate only needs the diting.

## 8. What this replaces, and what it keeps

The uncommitted `src/core/session/umh_stage.{h,cpp}` (page plan, `misc`/`simple_attr` carrier,
`inject()` with the pool-worklist walk) is superseded. Its pure encoders and tests are still useful
as reference; the page plan and the workqueue walk are not. Do not delete without the operator.

**Kept:** the uncommitted `WriteMode::Value` addition in `src/core/memory/payload_builder.{h,cpp}`
(and its fixed-vector test) is the new stage's write vehicle — the page-free route can write an
arbitrary mapped pointer at an arbitrary target with it, which is exactly what the host hijack
needs. Do not revert it with the page work.

## 9. Refuted on the diting (2026-11-08): the page-free host write

The first device run of the stage (diting 5.10.236, a forced `--umh` profile, W1 verified) wrote
the argv entries, the forged completion, the four zero fields, `complete`, `path` and `argv` — 12
successful route writes — and then the `func` write (the runtime
`call_usermodehelper_exec_work.cfi_jt`, a text address) never returned. No helper marker; the run
died. The device stayed up. The cause is not KDP; it is the write vehicle.

`WriteMode::Value`'s layout is `{pc = value, right = 0, left = target}`. The rb-erase stores
`value` at `target` (the intended write) **and** calls
`__rb_change_child(node, child = target, parent = value & ~3)`, which writes the **target pointer**
at `(value & ~3) + 16` (the parent's child slot; `+8` when the parent's left word matches the
node). Every pointer-valued write therefore also writes the target address into the object the
value points at:

- `func` (text) → the collateral lands in read-only text: the route faults/hangs. This is the
  blocker.
- host `argv` (the scratch array) → the collateral at `argv+16` overwrites `argv[2]` with the host
  field address; the command pointer is lost.
- host `complete` (the scratch completion) → the collateral at `completion+16` overwrites
  `task_list.next` with the host field address; `complete()` then walks a corrupted list.
- comm pointers → the collateral at `task+comm+16` writes a task field (the 16-byte comm string
  itself survives).
- scratch values → the collateral is in scratch; safe only if every value's `+16` slot is padding.

The argv/completion corruptions are fixable by write order and scratch layout (rewrite the damaged
slots after the host pointer writes, pad every value's `+16`). The text `func` is not: the value
must be a text address, and its `+16` is read-only text. The same applies to any other text
pointer the stage would store (the KCFI stub, a restore value in text). The QEMU gate did not
catch this because it wrote the host with the gdbstub, not through the route.

There is no static work item whose `func` is already `call_usermodehelper_exec_work`:
`call_usermodehelper_setup` is the only initializer, and with
`CONFIG_STATIC_USERMODEHELPER_PATH=""` every call frees its object without queueing the work.
The remaining paths are (a) a **page-based arbitrary-byte write** for `func` — the forged
miscdevice/`simple_attr` carrier (not the credential copy; see §10) can carry one, at the cost of
the page and its failure classes; (b) a different KDP-legal root path (none known: every
kernel-spawns-user path also needs a text pointer); or (c) a different write primitive not in
hand. Until one is chosen, the stage is blocked on construction, not on KDP.

## 10. The page carrier (2026-11-08 decision: go with (a))

**Correction first:** the page's credential-copy region is not an arbitrary-byte copy primitive.
`fill_profile_cred_copy` builds a *fake cred* at `CRED_COPY_OFF` and `payload_write_layout` names
that same region `credential_fops` for the page carrier's fake file operations; nothing copies the
page bytes to the target. The page-based way to store a text pointer is the **forged
miscdevice/`simple_attr` carrier** — the mechanism the 2026-11-07 draft built (`src/core/session/
umh_stage.{h,cpp}`, superseded as a plan but still the encoder reference).

**Carrier semantics (one page, one route write, then ordinary `write(2)`/`read(2)`).** The
single-object form (a `data` field pointing at itself) can be **retargeted only once**; the
working construction is the draft's two-object pair (`src/core/session/umh_stage.cpp`):

- Place two forged objects C (controller) and D (data) in the payload page, each overlaid as
  `struct miscdevice` and `struct simple_attr`: `minor` 0x00, `set` 0x08 = `debugfs_u64_set`,
  `fops` 0x10, `list` 0x18, `data` 0x40, `fmt` 0x48 = a page `"%llx\n"`, `mutex` 0x50 zero.
  C.data = `&C.minor` (so the first write zeroes C's minor/get), D.data = `&C.data` (so a write
  to D retargets C.data), C.list.next = `&D.list`, D.list.next = `uinput_misc.list`.
- A fake `file_operations` table in the page: `owner = 0`, `llseek = default_llseek`,
  `read = simple_attr_read`, `write = simple_attr_write`, at the image's offsets.
- Insert C at the head of `misc_list` with one page-free **Value** write:
  `target = data_alias(misc_list)`, `value = &C.list` (the collateral lands at `C + 0x28`, inside
  our page).
- Open the char node whose minor C carries — `/dev/ashmem` (0666, diting, minor 127) or
  `/dev/fuse` (A16, minor 229; the node is 0600 root there, so the unit needs a different
  app-openable major-10 node). `fdC` binds C; `write(fdC, "0")` zeroes C's minor; `fdD` then
  binds D; the pair zeroes D's minor too, so the real device is not shadowed. Then
  `misc_list.next = &D.list` (C leaves the list) and `C.get = debugfs_u64_get`.
- **Write**: `fdD write <target>` (sets C.data) then `fdC write <value>`
  (`debugfs_u64_set(target, value)`). **Read**: `fdD write <address>`, `lseek(fdC, 0)`,
  `read(fdC)` (`debugfs_u64_get(address)`, formatted by `%llx\n`).
- **Head recovery and cleanup**: walk `prev` (node + 8) backward from `uinput_misc.list` until
  the node whose prev is `&misc_list` — that is the true head H; `D.list.next = H` makes the
  chain whole again, and the final `misc_list.next = H` restores the pre-insert value exactly.
  The forward chain is briefly short (H..uinput's predecessor) during the walk only.
- The stage uses the carrier for the host `func`/`path`/`argv`/`complete`/zero fields, the argv
  array and completion words in the anchor scratch, and the restores. W1 stays page-free. The
  page is the one `prepare_good_kernel_page` produces for the `misc_list` insertion; the carrier
  objects are filled in `prepare_skb_payload` at a reserved plan that does not overlap the
  route's fake lock/waiter/task. The insertion write itself stays on the route's Value mode.

**Facts the extractor must add to `umh` (fail closed):** `misc_list`, `uinput_misc`,
`simple_attr_write`, `simple_attr_read`, `debugfs_u64_get`, `debugfs_u64_set`, `default_llseek`
(image offsets); the `miscdevice`, `simple_attr` and `file_operations` field offsets (5.10
template; 6.x BTF); the carrier page plan. The device minor is a **runtime** fact (the app probes
`/dev` for a major-10 node it can open), not a profile fact.

**Risks, stated:** the page's measured failure classes return (prepare rejection, post-spray
wedge, rate); the `misc_list` insertion is global and briefly hides/reorders the misc nodes after
`uinput_misc` (the walk and relink restore the true head before any host write; the forward chain
is short only during the walk); the fake `mutex` is the zeroed fast-path shape; the carrier's
fops/set pointers must satisfy KCFI (derive the image's form as with `_exec_work`); the A16 must
have an app-openable major-10 node (ashmem is gone there; `/dev/fuse` is 0600 root on the A16
unit, so a different node is required — device check); `debugfs_u64_set`/`get` need
`CONFIG_DEBUG_FS` (present in both sampled images).

**Gates:** host encoder tests for the page plan and the self-targeting `data`; a QEMU carrier
gate on the 5.10 and 6.12 images (place the page at the anchor scratch with the gdbstub, insert it
into `misc_list`, have the guest open the misc node and write a target/value pair, and read the
target back with the gdbstub); then the diting device run; then the A16 unit.

**Gate passed (2026-11-08, `external/port/kdp-carrier-qemu/`), full two-object protocol.** Both
images stored a text pointer through the carrier with no collateral and no oops, then read it
back, walked `prev` from `uinput_misc.list` to the original `misc_list` head, relinked the chain,
and restored `misc_list.next` bit-for-bit (the host's post-run read equals its pre-insert read):

| image | carrier minor | stored pointers | target read back | head walked / restored |
|---|---|---|---|---|
| diting 5.10.236 | 127 (`/dev/ashmem`) | `.cfi_jt` stubs | `0xffffffc00983de38` = `call_usermodehelper_exec_work.cfi_jt` | `0xffffffc00a7b55e8` (identical) |
| 6.12.23 GKI (myron) | 229 (`/dev/fuse`) | plain (KCFI) | `0xffffffc0800f6744` = `call_usermodehelper_exec_work` | `0xffffffc08240b550` (identical) |

The single-object form (self-targeting `data`) can only retarget **once**; the draft's
controller/data pair is the working construction: two forged objects C and D, C.data =
`&C.minor` (self-zero), D.data = `&C.data` (retarget), D.list.next = `uinput_misc.list`. The guest
opens the node twice: fdC binds C (minor M), writing "0" zeroes C's minor so fdD binds D; D's
write zeroes D's minor through the pair (both forged minors 0, so the real device owning M is not
shadowed); then `misc_list.next = &D.list` unlinks C. `C.get = debugfs_u64_get` enables reads:
`fdD write <address>; lseek(fdC,0); read(fdC)` returns `*(u64 *)address` (fops.read =
`simple_attr_read`; fmt = `"%llx\n"` in the page). The backward walk from `uinput_misc.list` reads
each node's `prev` (node + 8) until the node whose prev is `&misc_list` — that is the true head H;
`D.list.next = H` restores the full chain, and the final `misc_list.next = H` is the exact
cleanup. The forward chain skips H..uinput's predecessor during the walk (the 5.10 real-device
open returned ENODEV in that window); after the relink it is whole again before any host write.

Details the gate pinned down: the fops `write` offset is **0x18 on 5.10 and 0x20 on 6.12** (6.12
adds `fop_flags` at 0x08, shifting llseek/read/write); the 5.10 carrier needs the `.cfi_jt` forms
of all five functions (`simple_attr_write`, `simple_attr_read`, `debugfs_u64_set`,
`debugfs_u64_get`, `default_llseek`), the image's own pointer form, exactly as with `_exec_work`;
the miscdevice/simple_attr offset overlaps are the same on both families. `misc_list`,
`uinput_misc` (the walk's entry node), the five symbols, the three struct layouts and the
`file_operations` offsets join the extractor's carrier facts; the device minor stays a runtime
probe.

## 11. Device phase (2026-11-08): the insert's teardown and the parked walk

The device runs live in `external/port/kdp-carrier-diting-2026-11-08/` (one fresh-boot run per
`run-N/`, driven by `scripts/run-loop.sh`; the session README has the run table). What they
settled:

- **The seed rule** (runs 3–13): the forged controller's `list.prev` must be **zero** at
  insertion. `C.list.prev = misc_list` freezes the PI walk; zero completes (anchor-target
  control, run 13).
- **The insertion lands; the route teardown is what dies.** Runs 15 and 22 (target `misc_list`)
  reached `route_done status=0 clean=1/1` and then died before `[route] threads joined`, with an
  empty polled kmsg — a hard wedge, not an oops. The anchor-target control (run 13) completed
  route *and* teardown.
- **The two head zero writes are gone.** The Value erase reads the target's child slot out of the
  carrier page (`parent = &C.list`), never out of `misc_list`, so the head's `prev` and
  `misc_list+0x10` (`rng_miscdev.minor`, 0xb7) never mattered; they were two extra routes.
- **The page preparation is a coin flip** (the long-standing post-spray wedge): most runs die at
  `payload ready` or in the Kernelsnitch scan, before any route. Preparing the page first and
  reusing it (the `arm_prepared_page` hatch) moves the preparation into a healthier window but
  does not remove the class, and the reused page then carried the route into its own freeze
  (run-36 froze at the CMP_REQUEUE_PI).

**The parked walk (implemented 2026-11-08).** The reference driver for this primitive (the
Samsung pselect chain studied in `/tmp/ghostsam`, `exploit/src/chains/pselect/`) never tears the
PI race down: each fire runs in a forked child that, after the pulse, keeps the target futex
locked (no `FUTEX_UNLOCK_PI`), parks the waiter thread so the kernel stack holding the stamped
`rt_mutex_waiter` stays valid, parks itself and is never joined or killed. That is the direct fix
for the teardown wedge above, where the waiter thread returns (freeing its kernel stack) while the
owner's unlock still walks the stale waiter.

Implemented in this tree:

- `support::arm_parked_walk()` / `parked_walk_armed()` (util.cpp, decls.hpp).
- `PiRace::park_after_route` (pi_race.h/.cpp), set by `run_main_route_threads` from the support
  flag before the workers start. In park mode the epilogue skips `request_stop()`/`join()`,
  stops only the consumer, and returns the route status.
- `threads.cpp`: the waiter thread parks (`pause()`) after the chain unlock and
  `owner_chain_done` instead of returning; the owner thread parks right after
  `owner_chain_done` instead of sleeping and unlocking, so the target futex stays owned.
- `Cve2026_43499Policy::parked_write<M>()` (backend): fork, `setsid()`, arm the parked walk, run
  `attack_write`, report a one-byte verdict over a pipe, then park forever; the parent polls the
  verdict (20 s) and never kills the child. Used for the carrier insert (and the abort restore is
  routed through it as well).
- The stage's residue cut after the list restore writes zero over the page's fake-lock tree entry
  points (`+0x08/+0x10/+0x18`) and the fake task's `pi_waiters` root/leftmost, `pi_top_task` and
  `pi_blocked_on` through the carrier — the reference's `attr_zero_pi_trees`, using the profile's
  runtime `task.pi_*` offsets.

**State at this checkpoint.** The parked-walk runs (28, 29, 31 in the forked child; 36, 38
in-process) show a second, distinct freeze: the pulse completes (20–36 µs, W1's is 17 µs) but the
pselect never returns. The route's next step is the `ghost_disarm` — a *second* PI walk over the
same stale waiter — and the reference explicitly verdicts that walk (`pi_rc`) rather than
ignoring it. The current build prints a split line immediately after the pselect returns so the
next run says which of the two it is. The in-process park (no fork) is the variant under test;
if it holds, the residual question is the long-tail keep-alive (the reference's parked child
outlives the exploit; an in-process park dies with the native).

### Device phase findings (2026-11-08, later)

Two concrete results from `external/port/kdp-carrier-diting-2026-11-08/` (runs 30–63):

1. **The post-spray wedge is the 272-child reap loop.** Instrumenting the code after
   `payload ready` showed `snitch.reset()` completes and the box dies inside the loop that kills
   and reaps the 272 object-layer spray children (run-46: child 128/272, ~10 ms in). Those
   children are `pause()` loops with `PR_SET_PDEATHSIG`; skipping the reap (they die with the
   process) made the page preparation complete repeatedly (runs 48, 50, 52, 55, 59, 62). The
   long-standing "post-spray wedge" is at least largely this loop.

2. **The page is innocent; the spray poisons the next route.** A page-free probe route (leaf Zero
   to `misc_list+8`, the parked-walk machinery, forked child) completed **4/4 before** the spray
   (run 50/52/56/57: pulse ok, `pselect returned` at +30 ms, route clean, parked) and froze
   **after** the spray at the same post-pulse point as the page route (run 59: pulse 12 µs, no
   `pselect returned`). The insert's page route is therefore not failing because of its fake
   lock/task; the preparation leaves the kernel in a state that kills the next route's return.

3. **wake_on_pulse closes that window.** `support::publish_route_wake_fd()` (published by the
   select route's `prepare()` with the timerfd it blocks on) plus `support::route_wake_pselect()`
   (called by the consumer right after a successful pulse) arm the timerfd so the pselect returns
   immediately instead of sleeping its window — the reference driver's `wake_on_pulse`. Run-62:
   the same post-spray probe that froze in run-59 returned at **+5 ms** and completed. The
   profile's window is back to its default (a shortened window would break the attempt-2 delay
   ladder).

Remaining blockers, in order of frequency: the Kernelsnitch scan kills ~half of runs before the
leak; the insert's page route freezes at the `CMP_REQUEUE_PI` wake about half the time (the
waiter thread never reaches `prepare()`); the reference's `pi_rc` verdict for the `ghost_disarm`
second walk is still unimplemented.
