# UMH carrier nodes — on-device, per-device, user-confirmed selection

Level: **L** (profile/wire addition, app run-plan and UI, native consumption of a new fact).

**Status (2026-12-13):** proposed and reviewed; operator decisions recorded in §7. Implementation
requires the operator's go-ahead. This is the design for the remaining product blocker found by
the app-uid audit: the carrier's two misc nodes are a per-device, app-credential fact that neither
the offline extractor nor the test-kernels store can supply.

## 1. Problem

The UMH stage's carrier insert needs two app-openable major-10 misc nodes with distinct minors.
The compiled candidate list (`/dev/ashmem`, `/dev/uinput`, `/dev/fuse`) is not usable as the app:

- `uinput` and `fuse` return `EACCES` for the app uid on all three lab rigs (group/root-only);
  only `ashmem` opens, so the two-node requirement fails closed.
- The app-openable nodes differ per ROM and are not image-derivable: diting
  metis/migt/uhid/vhost-vsock, POCO ashmem_ignore_unset_prot_{exec,read}/
  ashmem_unpinning_enable, OnePlus gunyah/oplus_consumer_ir/vhost-vsock.
- Ambient-open activity ("coldness") decides whether the fake miscdevice is opened by an
  unrelated process during the carrier window — the hot diting ashmem panics within ~1 s. The app
  cannot observe ambient opens, so coldness cannot be a runtime fact for the stage.
- The intended target, the Samsung A16 (SM-A165M), is not in hand: its `/dev` set, modes/groups
  and activity are unknown, and the test-kernels environment is image-derived only.

The lab and the app also differ in kind: all lab runs were root from an adb shell with
`GHOSTLOCK_LAB_CARRIER_NODES` and `--load-prebuilt-profile`; the product runs as the app uid with
its seccomp filter and a resolved profile. A lab-verified "ghostlock" profile does not prove the
app path.

## 2. Consequences for profiles and the store (operator decision, 2026-12-13)

**The carrier pair is part of the profile's UMH availability (operator clarification,
2026-12-13).** If there is no carrier available, UMH is unavailable in the profile. The ghostlock
verdict therefore requires the device's `umh_carrier_nodes` pair: image-only extraction has none,
so a store/test-kernels profile does not offer the UMH pipeline (its order is DirtyFrag when
feasible, otherwise nothing). The on-device selection supplies the pair; with KDP present, the
primitive vulnerable, the KDP-safe stage facts derived, a W1 route and the pair, pure GhostLock is
feasible independent of DirtyFrag, and DirtyFrag is only ordered first when it is itself feasible.

- Image-only extraction → no pair → no UMH availability (DirtyFrag-only when feasible).
- The native requires a node source — the profile's pair, or the explicit lab env — and **fails
  closed** without one. The compiled list is removed; there is no implicit fallback.
- The A16 bundled profile remains dirtyfrag-only until its device gate (the standing "no supported
  profile without real-device verification" rule); a pair from the on-device selection is what
  would make its UMH pipeline available, and the bundling rule keeps it out until the device run.
- Lab profiles are test artifacts; they carry a pair for the lab (or the env) but are not shipping
  orders.

## 3. Design

### 3.1 App: enumerate, test, hide dangerous nodes

The app's generation/validation flow gains a carrier-node step:

1. Enumerate `/dev` char devices with major 10, one level into subdirectories (e.g.
   `/dev/dma_heap/*`); record path, minor, mode, owner/group.
2. Test each in a **child process with a timeout** (`O_RDWR|O_NONBLOCK|O_CLOEXEC`, read 8 bytes,
   kill after a bounded interval) so a driver that ignores `O_NONBLOCK` cannot hang the UI. Mark
   openable/unopenable and record errno; a node whose open hangs or fails is not selectable.
3. **Known-dangerous names are hidden from the list, not merely warned about** (operator decision,
   2026-12-13): the known-hot set (ashmem and the measured hot nodes) is filtered out, with a note
   that some nodes are hidden for safety. Only unknown-hot nodes remain selectable; a one-line
   residual-risk note suffices, no acknowledgement gate.
4. The user picks **two distinct minors**.

**Blocker measured 2026-12-13 (diting, build 1045): the picker cannot enumerate under
Enforcing.** With `setenforce 1` (the shipped state), the app's `untrusted_app` domain is denied
`read` on the `/dev` directory (`avc: denied { read } name="/" … tclass=dir permissive=0`) and
`getattr` on the nodes (`/dev/uhid … tclass=chr_file permissive=0`), so `File.listFiles()` yields
nothing and the dialog reports `未找到可打开的主设备号为 10 的节点`. `Os.access` is no help:
`selinux_inode_permission()` still checks the read/write bits for `MAY_ACCESS` (only the audit
changes). Under `setenforce 0` the same build lists every major-10 node, hides the known-hot names
and the ashmem UUID aliases (minor-matching), saves the pair, and the route/ladder reflect it —
the UI, storage and overlay work. Consequently the 2026-12-13 app-uid audit's "app-openable"
list was measured with SELinux permissive; **the engine's post-W1 (permissive) open is the only
moment the pair is genuinely openable as the app uid**, which is exactly when the stage runs.
The selection source therefore cannot be a pre-W1 enumeration. Options for the operator:
(a) bundle the audited per-device candidate paths (the audit table) and let the picker show them
without any `stat`, the engine still validating every claim at run time; (b) enumerate through
Shizuku's shell domain when the user has Shizuku enabled; (c) let the engine enumerate and pick
the pair itself inside the (permissive) stage, with the picker as an optional override. None is
implemented: each changes the agreed "on-device, user-selected" shape.

### 3.2 Storage and run-time validation (operator decision, 2026-12-13)

- The selection is keyed by the **device name (codename)**, the same way the profile's other
  per-device fields are — in the resolved document under `devices.<codename>.umh_carrier_nodes`, and in
  app data keyed by the same codename. No ROM fingerprint, node-set hash or stale-selection
  machinery.
- Only the **paths** are stored. Minors are never persisted; the engine reads them at run time.
- At run time the engine validates the profile's pair against live facts: each path exists, is a
  char device with major 10, opens with the engine's own credentials, and the two minors are
  distinct. Any failure → **fail closed**; the stage does not run, and the app may prompt the user
  to re-select. The engine's validation is the only enforcement; nothing auto-falls back.

### 3.3 Overlay and wire

The app writes the validated pair into the resolved document for the current device:

```hocon
devices {
  <codename> {
    umh_carrier_nodes = ["/dev/metis", "/dev/migt"]   # optional; two paths, distinct runtime minors
  }
}
```

Wire JSON: `devices.<codename>.umh_carrier_nodes = [string, string]` (schema 3, additive). The native
reads it for the current device and applies the §3.2 validation. The stage facts themselves
(`exec_work`, `delivery`, the layouts) live inside `ghostlock.umh` — GhostLock-stage state, moved
there from the document's top level on 2026-12-13, so a timer-only document never carries it. `GHOSTLOCK_LAB_CARRIER_NODES`
keeps priority for lab runs; there is no compiled default.

The overlay is **shape-only** (two absolute paths) and does not `stat` the pair: it runs before
W1, where SELinux denies the app `getattr` on device nodes (measured 2026-12-13), and asking the
kernel there would silently drop a pair the user saved after a permissive window. The engine's
post-W1 validation is the only enforcement (the operator's decision). The preference key is
`Build.DEVICE` (the codename the profile's `devices` entry uses), never the marketing name.

### 3.4 Ladder rule

The app ladder applies the same availability rule:

- DirtyFrag is included when `kernel.dirtyfrag == feasible` (and comes first).
- GhostLock is included only when the umh block is complete (including `delivery`) **and** the
  device block carries a pair that the engine validates at run time — **no carrier, no UMH**.
- Both → `dirtyfrag, ghostlock`; one → that one; neither → nothing.
- A KDP document with a complete stage but no pair (store/imported) has no UMH availability; the
  on-device selection is what makes it available.

The store's pipeline order follows the same availability: DirtyFrag when feasible and nothing when
not; GhostLock only for a document that carries a pair, never from image-only extraction.

## 4. What the app and engine can verify

- Can: existence, major, openability with the engine's credentials, distinct minors — the things
  that blocked the audit.
- Cannot: ambient-open coldness. Mitigations: known-hot names hidden, the short carrier window
  (restore `misc_list` immediately after C/D open), and the fail-closed gate. The residual risk is
  stated in the app's note.

## 5. Risks

- **Unknown-hot node chosen.** A reboot during the run; the engine cannot prevent it. Mitigated by
  hiding the measured-hot names and by the short window; the user can re-select after a failure.
- **Blocking driver.** Handled by the child-process timeout; a hanging node is unselectable.
- **Node changed by a ROM update or another device.** The engine's run-time validation fails
  closed; the user re-selects. This is the accepted, deliberately simple behaviour.
- **Seccomp.** The node test runs in the app process; the exploit flow's own seccomp handling
  (W3 / the adb path) is unchanged and still to be validated in an app-uid run.
- **A16 unknown.** The on-device selection is the only source; without a unit the A16 UMH path
  stays unshipped (E6).

## 6. Gates

1. **App-uid node test on the lab rigs**: enumeration + open-test as the app's credentials matches
   the 2026-12-13 audit (uinput/fuse unselectable; the hot names hidden).

   **Run record (2026-12-13, diting, app build 1045).** Under `setenforce 0` the picker
   enumerated every major-10 node, hid ashmem/metis and the ashmem UUID aliases, and saved
   `/dev/migt` + `/dev/uhid`; the preference landed as `umh_carrier_nodes.diting`. Under
   `setenforce 1` (shipped state) the list is empty — SELinux denies the app the `/dev` read and
   the node `getattr`. The app builds, unit tests (71 profile-core + the app suite) and installs
   over the release build (same debug key, data kept). The pre-W1 selection source is the open
   design question recorded in §3.1; the engine-side gate remains the only enforcement.
2. **Lab stage with a user-selected pair**: one delivered insert per rig using the device-block
   pair (diting metis/migt, POCO ashmem control 122/123, OnePlus gunyah/oplus_consumer_ir), the
   engine's run-time validation passing, the oracle reached.

   **Run record (2026-12-13).** Diting, profile pair only (no lab env): the stage logged
   `carrier node=/dev/metis minor=124 second=/dev/migt minor=122`, the prepare ran, the probe
   delivered, and the run parked. Fail-closed with a nonexistent second path: `carrier node
   /dev/does-not-exist is not a major-10 char device; refusing the stage`, exit 255, no prepare.
   POCO: the profile pair (`ashmem_ignore_unset_prot_exec` 122 / `ashmem_ignore_unset_prot_read`
   123) was accepted and used — `carrier node=… 122 second=… 123`. That run's test profile
   accidentally carried the stale `kern_table` delivery block, so the probe correctly reported
   `write-miss` and the redirect then hit the known compat page-free write panic (comm
   `ghostlock32`, `_raw_spin_trylock` ← `rt_mutex_adjust_prio_chain+0x130` — the class the
   operator accepted on 2026-12-13). The correct pool-delivery profile plus the pair is restored.

   **Delivered insert + oracle, one per rig (2026-12-13, `GHOSTLOCK_LAB_STOP_AT=oracle`,
   `GHOSTLOCK_LAB_CARRIER_TRACE=1`).** No `GHOSTLOCK_LAB_CARRIER_NODES` in any of the three
   environments — the pair came from `devices.<id>.umh_carrier_nodes` only:
   - diting: `carrier node=/dev/metis minor=124 second=/dev/migt minor=123`, probe 1/3
     `delivered` (sentinel 0xa2f5ec6d), head gate ok, get-enable ok, `oracle done
     got=0x9e3779b97f4a7c15` (the marker).
   - POCO: `carrier node=/dev/ashmem_ignore_unset_prot_exec minor=122 second=/dev/ashmem_ignore_unset_prot_read minor=123`
     (both read back 2 bytes), probe 1/3 `delivered` (0x7824ce5a), oracle marker exact.
   - OnePlus: `carrier node=/dev/gunyah minor=124 second=/dev/oplus_consumer_ir minor=114`,
     probe 1/3 `delivered` (0x8aea81d8), oracle marker exact. The perf-vote slide was exact on
     this boot (`0x29eb200000`, kallsyms agreed), so the lab slide lever had nothing to correct.

   The diting also shows the minors are a **runtime** fact: `/dev/migt` was minor 122 in the
   first boot's run and 123 in the next, and the stage read both from the open nodes. One
   measurement trap cost a run and is worth remembering: the stage leaves the delivery entry
   redirected at the W1 scratch word, which reads 0, so a second run in the *same boot* starts
   with `before=0`; a landed write into a foreign page (also 0 at the probe offset) then reads
   unchanged and is reported `write-miss`. The OnePlus pair probe was rerun after a reboot to
   restore the entry before its verdict was trusted; delivered sentinels remain unambiguous in
   any case.
3. **Engine fail-closed gate**: a missing/unopenable/non-major-10/duplicate-minor pair refuses the
   stage before any route; no compiled fallback.

   **Run record (2026-12-13, diting, profile-only pairs).** Existing node twice:
   `carrier nodes /dev/metis and /dev/metis share minor 124; refusing the stage`, exit 255.
   A pair of `/dev/null` + `/dev/zero`: `carrier node /dev/null is not a major-10 char device;
   refusing the stage`, exit 255. A nonexistent path refuses the same way (recorded under gate 2).
   No run reached the prepare or a route.
4. **App-path run** on a lab rig: the profile overlay + the app's resolved pipeline, as the app uid
   with seccomp (W3 or the adb flow as appropriate).

   **Run record (2026-12-13, diting, app builds 1045/1094).** With the GhostLock route selected
   in the app, the run completed (`state=completed`, `native exited code=0`, handoff ok,
   enforcing restored). Its `profile.json` sidecar carries the `umh` block **without**
   `delivery`, so the native's `has_umh()` is false and the run took the classic W1→W1p→W2→W3
   chain — the UMH stage was correctly not selected. The document also lacked the pair, the
   pre-W1 overlay stat failing under Enforcing (fixed: the overlay is now shape-only).

   **App-uid UMH run (build 1094, imported lab document).** The runtime document cannot be
   imported as-is (`mode: invalid`, `safe_mode: invalid`); with those two run keys stripped, the
   app accepted it (`外部 · select_stack`). The run reached the UMH stage **as the app uid**:
   `carrier node=/dev/migt minor=122 second=/dev/uhid minor=239` — the picker's stored pair,
   shape-overlaid pre-W1 and opened by the engine after W1 turned SELinux permissive. The
   delivery probe did not deliver on this boot: run 1 had `landed/foreign` on attempt 1 then
   write-misses and a `code=137` (the trimmer class, mid-retry); run 2, same boot, 9/9
   write-misses and `carrier did not come up` with `native exited code=1` — the fail-closed path,
   no panic. The same-boot zeroed-entry trap makes the retry's miss verdicts ambiguous (the
   entry still pointed at the scratch, value 0). The app-uid pair/overlay/open path passes; the
   app-uid delivery rate (0/12 on this boot) is a measurement item, not a crash class.

   **Two app defects found while driving the UI.** (1) Under Enforcing the picker is empty
   (§3.1); it also has no dismiss path — `保存` is the only exit and returns without closing
   when fewer than two nodes are selected, so a user whose list is empty is stuck until the app
   is killed. Both need fixing before the picker ships; neither blocks the engine-side work.
5. **A16**: on-device enumeration, selection and a supervised run when a unit is available (E6).

   **Static re-check (2026-12-13).** The 5.10 `kern_table` copy finding had invalidated the old
   "no duplicate table ⇒ registered in place" reasoning, so the 6.12 registration path was read
   from upstream v6.12: `register_sysctl_init("kernel/random", random_table)` →
   `__register_sysctl_init` → `register_sysctl_sz` → `__register_sysctl_table` stores the
   caller's table pointer (`init_header`: `head->ctl_table = table`) and allocates only the
   header plus the `ctl_node` array; there is no `register_leaf_sysctl_tables` copy step and no
   entry copy in the path. The local ACK 6.6.66 tree is identical. The delivery channel is
   therefore expected to be in place on the A16; the device-side read-back (and the picker's
   enumeration) stays open until a unit exists.

## 7. Decisions (accepted 2026-12-13)

1. **UMH availability requires the carrier pair.** With no carrier available, UMH is unavailable
   in the profile: the ghostlock verdict is gated on the device `umh_carrier_nodes` pair, so
   image-only extraction never offers it. With KDP present, the primitive vulnerable, the
   KDP-safe stage facts and a W1 route and the pair, pure GhostLock is feasible independent of
   DirtyFrag; DirtyFrag is preferred first when feasible, not a hard gate. The native requires a
   node source and fails closed.
2. **Known-dangerous nodes are hidden in the app UI** (filtered out of the selectable list), not
   merely warned about.
3. **The selection is keyed by device name**, like the profile's other per-device fields; only the
   paths are stored, and the engine validates the pair against run-time facts and fails closed. No
   fingerprint/hash/stale-selection machinery.

## 8. Amendment (2026-12-16): exploit-time selection

**Operator decision.** The carrier pair is selected by the engine **at exploit time, after W1**
(while SELinux is permissive), not before W1 by a UI picker. This supersedes §2's "UMH availability
requires the carrier pair" and §7 decision 1; the rest of this plan is kept as history.

- **Profile key.** `devices.<id>.umh_carrier_nodes` is retained as an **optional, unchecked**
  override (two absolute paths when present; any other shape is ignored). No verifier checks it:
  profile-core accepts any value, the native parser ignores malformed values, and the extractor
  does not gate its ghostlock verdict on a pair. KDP + a complete `ghostlock.umh` block + a W1
  route is feasible from image facts alone. The stale "a KDP image requires the DirtyFrag ladder"
  rule now also accepts a complete UMH stage.
- **App.** The pre-W1 `/dev` enumerator/picker, its Advanced-settings entry, stored preferences
  and overlay are removed. Under Enforcing the app cannot `read` `/dev` or `stat` the nodes
  (§3.1), so they could never supply a pair before W1. The picker now exists only as the
  post-W1 confirmation described in §9.
- **Engine (`src/core/session/carrier_nodes.*`).** After W1 the stage selects the pair itself:
  enumerate major-10 char devices under `/dev` (one subdirectory level), hide the known-hot names
  (`ashmem`, `metis`, `ssc_screenshot_info`) and every node sharing their minor, drop paths the
  engine's DAC cannot open (`access(R_OK|W_OK)`), sort by path, then probe with
  `open(O_RDWR|O_NONBLOCK|O_CLOEXEC)` + one short read until two nodes with distinct minors open.
  The selection is logged with candidate/usable/tried counts and fails closed when fewer than two
  nodes qualify. The lab env (`GHOSTLOCK_LAB_CARRIER_NODES`) stays strict/fail-closed; an
  unusable profile override logs a warning and falls back to runtime selection.
- **Device probe (2026-12-16).** A standalone build of the selection module ran on the three lab
  rigs: diting 5.10.236 (as app uid under `setenforce 0`: `/dev/migt` 122 + `/dev/uhid` 239; the
  rest of the check as shell), duchamp 6.1.138 (as shell: `/dev/ashmem_ignore_unset_prot_exec` 122
  + `/dev/ashmem_ignore_unset_prot_read` 123), OnePlus 13T 6.6.66 (as shell: `/dev/uhid` 239 +
  `/dev/uinput` 223 — shell's supplementary groups admit nodes the app uid cannot open, so those
  two rigs' app-uid post-permissive selection remains a device-run gate).

## 9. Post-W1 confirmation picker (implemented 2026-12-16)

The safe form of the picker is a **bounded confirmation inside the exploit,
after W1** — never a pre-W1 screen and never an abort path.

- **Trigger.** `umh_stage()` runs after `w1<M>()`. Before it creates the pty,
  comm threads, perf probe, page preparation or any route state, it calls
  `probe_carrier_nodes()`. When no lab env and no valid profile override is
  present, the engine runs its automatic selection first, then (only with the
  status channel enabled) emits a request on stdout and waits on stdin:
  - native → app: `\x1eGLK_CARRIER_REQ <auto1> <auto2>`
  - app → native: `\x1eGLK_CARRIER_PICK <path1> <path2>` or `\x1eGLK_CARRIER_AUTO`
  The automatic pair is both the preselect hint and the fail-safe default.
  Timeout, EOF, malformed reply, an unopenable pair or a known-hot choice all
  keep the automatic pair. The native-side timeout is **35 s**; the app answers
  AUTO at **30 s** so it always beats the engine.
- **App.** Direct path: the native log tailer intercepts the request line and
  hands the auto pair to `CarrierSelectionHandler`; the picker is a modal
  `OverlayDialog` over the run sheet (`CarrierPickerDialog`) with the live
  `/dev` inventory enumerated after W1 (SELinux permissive), hidden names and
  their minor aliases filtered, non-openable rows disabled, two distinct-minor
  selections required, a visible per-second countdown, “Use automatic”, and
  “Confirm”. The response is written to the native's stdin without blocking the
  status-ACK tailer. Shizuku path: the same request/response travels through
  `IGhostlockStatusCallback.onCarrierRequest` and
  `IGhostlockUserService.sendCarrierSelection`.
- **Native validation.** The chosen paths are re-validated (`validate_pair`:
  major-10 char devices, openable with O_RDWR|O_NONBLOCK, distinct minors) and
  rejected if they name a known-hot node or a hidden minor alias; any failure
  logs a warning and falls back to the automatic pair.
- **Device check (diting, 5.10.236, external test profile = bundled profile +
  `umh.delivery`).** W1 ran, the picker appeared after W1 with the 22 major-10
  candidates (hidden filtered) and the automatic pair preselected; the first
  run timed out to AUTO (log: `prompt answered auto or timed out; using
  automatic pair`); an immediate Confirm run logged `carrier nodes from app
  selection` and used `/dev/migt` (122) + `/dev/uhid` (239). The later UMH
  delivery probe failed on the diting test profile (`carrier did not come
  up`), which is the stage's own delivery limitation, not the picker.

