# vgo_helper — vivo hooks_defend load-gate fast path

QEMU/product helper module for the shared guard neutraliser. Once the parent
has zeroed the guard's `load_module` kprobe/kretprobe `pre_handler` fields and
unlinked its `module_notify_list` notifier through the exploit write primitive,
the rooted child loads this module with the remaining (open-path kprobe)
addresses:

```
finit_module(fd, "targets=0xaddr1,0xaddr2,...", 0)
```

The module writes zero to each 8-byte target and reads it back; a short
write returns `-EIO`, and the driver falls back to the exploit write primitive
for whatever remains. Addresses come from the runtime BTF/BPF discovery in
`src/core/guard/hooks_defend.c`; no hooks_defend-private offsets are used.

Bundled assets (`app/src/main/assets/modules/vgo-helper-<kmi>.ko`) are built
by `build-assets.sh` from the workspace KMI trees:

- `android12-5.10` — `external/ack-5.10.246` + `external/port/gki-246/config-5.10.246.txt`
- `android13-5.15` — `external/android13-5.15` (5.15.197) + `external/port/cph2613-nordce4-2026-12-08/config-5.15.197-nobtf.txt`
- `android14-6.1` — `external/ack-6.1.138`
- `android15-6.6` — `external/ddk/src-extract/android15-6.6` + `external/ddk/kdir-extract/android15-6.6`
- `android17-6.18` — `external/android17-6.18` (pinned 6.18.21) + `external/port/cph2695-a5pro-2026-12-17/config-6.18.21-nobtf.txt`

Run `sh build-assets.sh --check` to verify the shipped bytes; the driver picks
the file by `uname -r` and treats an absent/unusable asset as a fallback to
all-primitive writes.
