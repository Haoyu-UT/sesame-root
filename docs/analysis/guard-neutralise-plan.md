# vivo hooks_defend offset-free neutralisation (timer + GhostLock)

Status: implemented in `src/core/guard/hooks_defend.{c,h}` plus the shared
route-neutral driver `src/core/guard/guard_driver.{c,h}` and
`src/core/support/kernel_write.h`, and wired into both the timer fake endgame
behind `--guard-neutralise` and the GhostLock backend after W3
(`GHOSTLOCK_GUARD_NEUTRALISE`, default `auto`); QEMU-gated on the exact V2648
6.6.127 Image with `hooks_defend.ko` armed and the official KernelSU v3.3.0
`libksud.so` (timer), and on GhostLock route primitives against the QEMU-only
9-target fixture (2026-12-25).

## Problem

`hooks_defend.ko` (`/sys/kernel/bsp_security`) registers a content-hash module
allowlist, a `load_module` kprobe + kretprobe, six open-path kprobes and a
`module_notify_list` notifier. Earlier analyses neutralised it with per-build
`.bss`/`.data` offsets (`.bss+0x108`, `.bss+0x188`, `.data+0x140/0x148`, ...).
Any guard rebuild or OTA moves those offsets. The timer's fake-root worker can
instead find the live hook objects structurally.

## Design

No hooks_defend-private offset is used. Runtime discovery uses:

- `/sys/kernel/btf/vmlinux` for the running kernel's own `struct module`,
  `module_memory`, `kprobe`, `kretprobe`, `hlist_node`, `list_head`,
  `notifier_block`, `blocking_notifier_head` and `tracepoint` layouts;
- a raw `BPF_PROG_TYPE_SYSCALL` program (`bpf_kallsyms_lookup_name` 0xb3 and
  `bpf_probe_read_kernel` 0x71) for symbol resolution and kernel reads.

Discovery steps:

1. Resolve `modules`, `kprobe_table`, `module_notify_list` and
   `pre_handler_kretprobe`.
2. Walk the `modules` list, read the guard module's `mem[MOD_TEXT/MOD_DATA/...]`
   windows from BTF (`module.mem` is an array of `module_memory`).  Kernels
   before the `module_memory` refactor (Linux <= 6.1) carry
   `core_layout`/`init_layout` (`struct module_layout.base/size`) instead; the
   planner uses those windows when `module.mem` is absent.
3. Walk all 64 `kprobe_table` buckets. For every bucket node, also follow the
   embedded `kprobe.list` aggregation chain: multiple kprobes on one address
   (the guard's `load_module` kprobe and kretprobe) live there under an
   aggregator, not as separate bucket entries. A node is guard-owned when it
   or its `pre_handler`/`post_handler` lies in a guard module window, or when a
   kretprobe's `handler`/`entry_handler` does. Targets are the `pre_handler`
   (and nonzero `post_handler`) fields — one 8-byte zero each.
4. Walk `module_notify_list`'s `blocking_notifier_head.head` chain (up to 64
   links). A guard notifier is one whose block or `notifier_call` lies in a
   guard window. The target is the predecessor's `next` link (or the head's
   first-pointer field), never `notifier_call`.
5. Optional `--guard-neutralise-tp` also resolves `__tracepoint_sys_exit` and
   targets its `funcs` field (BTF offset; vr.ko's sys_exit hook).

On V2648 this yields 9 targets: 2 aggregated `load_module` kprobe children
(kprobe + kretprobe), 6 open-path kprobes, and 1 notifier link.

## Handshake and write vehicle

`src/core/guard/guard_driver.c` owns the route-neutral closeout: the auto
recheck, `hd_open`/`hd_discover`, the `PLAN`/`RETRY`/`DONE`/`SKIP`/`NEED_KPTR`
message protocol and the three-round BPF readback loop. It takes a
`struct kernel_write_primitive` (`core/support/kernel_write.h`) whose
`write_zero(ctx, addr, what)` callback is the route's own exploit write. The
timer passes an adapter over its parent-side `stage_write` (`mode=0`), which
keeps the route primitive out of the driver.

- The parent is the only process with the route write primitive; the fake-root
  child is the only process that can load BPF (full caps). After the uid=0
  verification and before forking the handoff worker:
  1. child: auto recheck (`SKIP` when unarmed), `hd_open` + `hd_discover`,
     sends the target list over the existing `st_fd` (fd 4) pipe as a small
     `PLAN`/`RETRY` message, waits for an `ACK` on `go_fd` (fd 3);
  2. parent: reads the message and calls `prim->write_zero` per target
     (timer: `stage_write(addr, 0, what, raw)`), acknowledges;
  3. child: reads every target back with `hd_read64`; any nonzero target is
     sent in a `RETRY` message (up to 3 rounds). A clean verify sends `DONE`
     and the child continues to the worker; a failure exits 5 so the chain
     fails closed.
- The write primitive's own retries apply to every target; the post-write
  BPF read-back is the authoritative check (the plant machinery has known
  false-positive bursts).
- The host test `core/tests/guard_driver_test.cpp` runs the real driver
  against scripted `hd_*` stubs over the real pipes (plan/retry, auto skip,
  NEED_KPTR, missing kptr).  The same driver has also been exercised in QEMU
  over the timer's `stage_write` (V2648 `hooks_defend`) and over three
  GhostLock route primitives (`SelectPolicy`, `SigreturnPolicy`,
  `MulticastPolicy`) against a QEMU-only 9-target guard fixture; see the
  `guard-driver` test record when filed.
- The GhostLock backend runs the same parent/child handshake after W3 (the
  rooted victim child handles the BPF child half over the existing cmd/uid
  pipes). Its adapter wraps `Cve2026_43499Policy::attack_write<M>()`: guard
  targets live in module/vmalloc memory, so the guard requests set
  `WriteRequest.non_direct_map`, which only relaxes that per-request
  direct-map check. `GHOSTLOCK_GUARD_NEUTRALISE` (`auto` default, `on`, `off`)
  selects the mode; `auto` checks the guard in the shell parent and rechecks
  the bsp_security attributes in the rooted child, skipping an unarmed guard.
  `kernel.symbols.kptr_restrict` is converted to its direct-map alias for the
  GhostLock write primitive and passed as `kptr_direct`.
- QEMU coverage: `SelectPolicy`, `SigreturnPolicy` and `MulticastPolicy`
  passed the 9-target fixture with the 9/9 BPF readback and post-neutralise
  handoff; `TcpPolicy` remains open because its non-page-free heap path is
  unstable in the QEMU bench and missed W2 on the ad-hoc device profile.

## Helper module fast path (2026-12-25)

`tools/vivo_guard_helper/vgo_helper.ko` (bundled for all five sgpatch KMIs as
`assets/modules/vgo-helper-<kmi>.ko`) reduces the exploit-write count on an
armed guard from 9 (10 with kptr=2) to 3 (4 with kptr=2):

1. discovery marks the guard kprobes on `load_module` and the notifier
   predecessor link as `HD_TGT_LOAD_GATE`;
2. the child asks the parent to write only those load-gate targets;
3. the child loads `vgo_helper` with `targets=0x...,...` containing the
   remaining open-path kprobe `pre_handler` addresses; the module zeros and
   reads back each target from kernel space;
4. the child's BPF readback verifies all targets.  A missing asset, a failed
   module load or a short write falls back to the parent's write primitive
   for the remaining targets, so the helper is an optimization, not a new
   hard dependency.

QEMU gates: V2648 exact Image + armed `hooks_defend` (`timer`) planted 3 and
the helper cleared 6 (9/9 verified, `handoff=ok`, `CHAIN-VERDICT ok`); the
GhostLock `select_stack` 9-target fixture behaved identically.

## Endgame-neutral parent gate (2026-12-26)

Guard neutralisation is decided outside the W2+W3/fake-cred endgames:
`guard_stage_parent_resolve` (`core/guard/guard_driver`) resolves Auto/On/Off once
in the shell-domain parent before endgame selection. Both the GhostLock backend
and the timer call it; the guard driver's child/parent halves remain unchanged.

- GhostLock: an active guard selects the W2+W3 endgame even when the profile
  carries `ghostlock.umh`. The UMH endgame has no rooted victim for the BPF/BTF
  discovery child, so taking it would silently skip neutralisation. An unarmed
  guard (Auto) keeps the UMH endgame unchanged (e.g. Samsung KDP).
- Timer: an active guard requires the `fake` endgame (the only one with a rooted
  guard child); other modes (`kdp`, default/real-cred, shell) fail closed rather
  than skipping. Auto-unarmed and `--guard-neutralise=off` are unchanged.
- Known limit: a guard-present device whose only working endgame is UMH/KDP still
  has no root agent for guard discovery; GhostLock falls back to W2+W3 (which can
  fail on a KDP image) and timer refuses. Running a guard child through the UMH
  root script is the next step if such a profile appears.

## Limits / open work

- **kptr_restrict window (implemented 2026-12-25).** `bpf_kallsyms_lookup_name`
  is gated by `kallsyms_show_value(current_cred())`; QEMU boots at 0
  (CAP_SYSLOG passes), while retail kptr_restrict=2 rejects everyone.  The
  profile symbol `kernel.symbols.kptr_restrict` (always stated by the extractor,
  `null` when the Image has no usable symbol) resolves `kptr_restrict + slide`.
  The runtime sysctl value is userspace-set and unknowable statically, so on
  a vivo/iQOO target (`--vivo`) the guard-neutralising routes (timer,
  GhostLock) assume it is active and the static verifier refuses any such
  profile without a non-zero offset. Non-vivo targets never load the guard
  and are exempt.
  The child tries `hd_lookup("modules")`; on `-EPERM` it sends
  `HD_MSG_NEED_KPTR`, the parent plants zero at that target with `stage_write`
  and acks, and the child retries immediately (no hooked `/proc` open in
  between).  On QEMU with kptr=2 the guard logs `kpkon_store krsaved=2`, the
  extra plant lands, the 9-target plan verifies, and KernelSU late-loads;
  a profile without the symbol fails closed with a clear message.
- **Static requirement (2026-12-28).**  The kptr_restrict pre-flight probe and
  its `KPTR_RESTRICT_SYMBOL_MISSING` refusal were removed: `validate.rs` now
  refuses every vivo-targeted timer/GhostLock profile that lacks a non-zero
  `kernel.symbols.kptr_restrict` offset (`--vivo`; the app passes it from the
  phone's manufacturer, the ship tool from the store meta / hand-finished
  table), so a stale golden fails verification, the ship tool and the app
  before any run starts (the app shows the regenerate-profile notice when the
  verifier reports that field).
- **Cost.** 9 sequential UAF plants. The QEMU gate at 2 GiB OOMed during the
  8th/9th plant (guest memory pressure, not a kernel fault); 4 GiB passed.
  The earlier public runner's early-load ordering (neutralise the 3 load-gate
  targets, try the module load, only then plant the open-path probes) is the
  next reduction if device runs show memory or time pressure.
- **Non-tail notifier.** A zero write cannot rewrite predecessor->next to
  guard->next; if the guard notifier is not the chain tail, the later links
  are detached too. V2648/PD2454 put the guard at the tail (logged).
- **Auto gate (implemented 2026-12-25).** `--guard-neutralise=auto|on|off`
  (bare `--guard-neutralise` = on) resolves in two stages: the shell-domain
  parent checks `/proc/modules` + `/sys/module/hooks_defend`; if absent it
  disables immediately. If present it passes `=auto` to the fake-root child,
  which re-checks the `bsp_security` attribute words with full caps and
  permissive SELinux (the shell usually cannot read them). An unarmed guard
  sends a `SKIP` handshake message and proceeds to the worker with no BTF/BPF
  discovery and no plants; an armed guard or unreadable attributes run the
  normal 9-target plan. `GhostlockUserService.runTimerBlocking` passes
  `--guard-neutralise=auto` for the app timer route; lab runs remain explicit.
- BTF must expose the named kernel structs; a kernel without BTF fails closed
  at `hd_open`.
