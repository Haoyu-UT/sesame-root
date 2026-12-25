# vivo hooks_defend offset-free neutralisation (timer route)

Status: implemented in `src/core/guard/hooks_defend.{c,h}` and wired into the
timer fake endgame behind `--guard-neutralise`; QEMU-gated on the exact V2648
6.6.127 Image with `hooks_defend.ko` armed and the official KernelSU v3.3.0
`libksud.so` (2026-12-25).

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
   windows from BTF (`module.mem` is an array of `module_memory`).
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

The parent is the only process with the timer's `stage_write` UAF primitive;
the fake-root child is the only process that can load BPF (full caps). After
the uid=0 verification and before forking the handoff worker:

- child: `hd_open` + `hd_discover`, sends the target list over the existing
  `st_fd` (fd 4) pipe as a small `PLAN`/`RETRY` message, waits for an `ACK` on
  `go_fd` (fd 3);
- parent: reads the message, calls `stage_write(addr, 0, what, raw)` per
  target, acknowledges;
- child: reads every target back with `hd_read64`; any nonzero target is sent
  in a `RETRY` message (up to 3 rounds). A clean verify sends `DONE` and the
  child continues to the worker; a failure exits 5 so the chain fails closed.
- `stage_write`'s existing retries apply to every target; the post-write
  BPF read-back is the authoritative check (the plant machinery has known
  false-positive bursts).

## Limits / open work

- **kptr_restrict window (implemented 2026-12-25).** `bpf_kallsyms_lookup_name`
  is gated by `kallsyms_show_value(current_cred())`; QEMU boots at 0
  (CAP_SYSLOG passes), while retail kptr_restrict=2 rejects everyone.  The
  optional profile symbol `kernel.symbols.kptr_restrict` (extracted from the
  Image when present; older profiles omit it) resolves `kptr_restrict + slide`.
  The child tries `hd_lookup("modules")`; on `-EPERM` it sends
  `HD_MSG_NEED_KPTR`, the parent plants zero at that target with `stage_write`
  and acks, and the child retries immediately (no hooked `/proc` open in
  between).  On QEMU with kptr=2 the guard logs `kpkon_store krsaved=2`, the
  extra plant lands, the 9-target plan verifies, and KernelSU late-loads;
  a profile without the symbol fails closed with a clear message.
- **Pre-flight (implemented 2026-12-25).**  `GhostlockRepository.preflight`
  (timer route, via the shell-UID Shizuku `probeGuardRuntime()` probe) reads
  `/proc/modules`/`/sys/module/hooks_defend` and
  `/proc/sys/kernel/kptr_restrict`; when the guard is present and kptr_restrict
  is 2 (or unreadable), a profile without the optional symbol is refused with
  `KPTR_RESTRICT_SYMBOL_MISSING` and a re-derive prompt.  The unit test
  `KptrRestrictPreflightTest` pins the decision/parser.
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
