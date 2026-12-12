# UMH carrier nodes — on-device, per-device, user-confirmed selection

Level: **L** (profile/wire addition, app run-plan and UI, native consumption of a new fact).

**Status (2026-12-13):** proposed. This is the design for the remaining product blocker found by
the app-uid audit: the carrier's two misc nodes are a per-device, app-credential fact that neither
the offline extractor nor the test-kernels store can supply. Approval is required before code.

## 1. Problem

The UMH stage's carrier insert needs two app-openable major-10 misc nodes with distinct minors.
The compiled candidate list (`/dev/ashmem`, `/dev/uinput`, `/dev/fuse`) is not usable as the app:

- `uinput` and `fuse` return `EACCES` for the app uid on all three lab rigs (they are
  group/root-only); only `ashmem` opens, so the two-node requirement fails closed.
- The nodes that *are* app-openable differ per ROM and are not image-derivable: diting
  metis/migt/uhid/vhost-vsock, POCO ashmem_ignore_unset_prot_{exec,read}/
  ashmem_unpinning_enable, OnePlus gunyah/oplus_consumer_ir/vhost-vsock.
- Ambient-open activity ("coldness") decides whether the fake miscdevice is opened by an
  unrelated process during the carrier window — the hot diting ashmem panics within ~1 s. The app
  cannot observe ambient opens (no root before the helper), so coldness cannot be a runtime fact
  for the stage.
- The intended target, the Samsung A16 (SM-A165M), is not in hand: its `/dev` set, modes/groups
  and activity are unknown, and the offline test-kernels environment is image-derived only.

The lab and the app also differ in kind: every lab run was root from an adb shell with
`GHOSTLOCK_LAB_CARRIER_NODES` and `--load-prebuilt-profile`; the product runs as the app uid with
its seccomp filter and a resolved profile. A lab-verified "ghostlock" profile therefore does not
prove the app path.

## 2. Consequences for profiles and the store (operator note, 2026-12-13)

**No GhostLock-UMH-route-only profile can be shipped from the local test-kernels environment.**
The store profile describes the *image* (symbols, structs, umh block, delivery entry) and may
state the ghostlock pipeline as a **capability**. The runtime choice of ghostlock requires the
per-device node selection plus the app's own validation. Therefore:

- A store/test-kernels profile for a KDP image stays **dirtyfrag-first** (or dirtyfrag-only where
  the second way applies); it is not marked UMH-only or supported-for-UMH.
- The A16 bundled profile remains dirtyfrag-only; the UMH stage is offered only after the on-device
  node selection and a real-device run (the standing "no supported profile without real-device
  verification" rule).
- The lab profiles used to exercise the stage are test artifacts; they may carry a node pair for
  the lab, but they are not shipping profile orders.

## 3. Design

### 3.1 App: enumerate and test

The app's generation/validation flow gains a carrier-node step:

1. Enumerate `/dev` char devices with major 10, one level into subdirectories (e.g.
   `/dev/dma_heap/*`); record path, minor, mode, owner/group, and the basename (the misc name
   where the ROM names it so).
2. Test each in a **child process with a timeout** (`O_RDWR|O_NONBLOCK|O_CLOEXEC`, read 8 bytes,
   kill after a bounded interval) so a driver that ignores `O_NONBLOCK` cannot hang the UI. Mark
   openable/unopenable and record errno; a node whose open hangs or fails is not selectable.
3. Show the list; require the user to pick **two distinct minors**. Nodes on the known-hot list
   (ashmem and the per-rig names measured on 2026-12-13) are warned against; a first-use
   acknowledgement says that a wrong or hot choice can reboot the phone during a run.

### 3.2 Storage and re-validation

- The selection is stored **per device** in app data, keyed by codename + kernel release + ROM
  fingerprint. It is not part of the shared store profile.
- Only the **paths** are stored. The minors are re-read on every run (they can change across
  boots); the stage's fake minor is always the node's runtime minor.
- Each run re-validates the saved pair (exists, major 10, openable, distinct minors) before the
  stage starts; a missing or failed node refuses the run with a prompt to re-select. This also
  covers a ROM update that renames or removes a node.

### 3.3 Overlay into the resolved profile

The app overlays the validated pair into the resolved document at run time, the way `mode` and
`heap.collisions` are already written, as an optional block:

```hocon
umh {
  carrier {
    nodes = ["/dev/metis", "/dev/migt"]   # optional, two paths, distinct runtime minors
  }
}
```

Wire JSON: `umh.carrier.nodes = [string, string]` (schema 3, additive). The native's
`probe_carrier_nodes` tries the profile's pair first, verifies every predicate at run time (stat,
major 10, open, distinct minor) and fails closed if either fails; the compiled list remains a
last-resort fallback for imported/lab profiles, and `GHOSTLOCK_LAB_CARRIER_NODES` keeps its
priority for lab runs.

### 3.4 Ladder and run-plan rule

The app offers the ghostlock pipeline for a KDP document only when **all** of these hold: the
document's umh block is complete (including `delivery`), the device has a saved node pair, and the
pair passes the run-time re-validation. Otherwise the ladder stays dirtyfrag-first/only. The
store's pipeline facts are unchanged (capability, not a runtime selection).

## 4. What the app can and cannot verify

- Can: existence, minor, mode/group, app-uid openability, distinctness, and that the pair is stable
  for the run.
- Cannot: ambient-open coldness. Mitigations: the hot-name warning, the acknowledgement, the
  immediate `misc_list` restore after C/D open, and the fail-closed gate. Residual risk is owned by
  the selection and documented in the app's warning text.

## 5. Risks

- **Hot node chosen.** A reboot during the run; the app cannot prevent it. Warn, default to the
  safest known-cold candidates where the ROM matches a measured rig, and keep the window short.
- **Blocking driver.** Handled by the child-process timeout; a hanging node is unselectable.
- **Minors change.** Re-read every run (never persist a minor).
- **Seccomp.** The node enumeration/open-test runs in the app process; the exploit flow's own
  seccomp handling (W3 / the adb path) is unchanged and still to be validated in an app-uid run.
- **A16 unknown.** The on-device selection is the only source; without a unit the A16 UMH path
  stays unshipped (E6).

## 6. Gates

1. **App-uid node test on the lab rigs**: enumeration + open-test as the app's credentials matches
   the 2026-12-13 audit (the negative uinput/fuse cases must remain unselectable).
2. **Lab stage with a user-selected cold pair**: one delivered insert per rig using the profile's
   `umh.carrier.nodes` (diting metis/migt, POCO ashmem control 122/123, OnePlus
   gunyah/oplus_consumer_ir), oracle reached; the minors are the selected nodes'.
3. **App-path run** on a lab rig: the profile overlay + the app's resolved pipeline, as the app
   uid with seccomp (W3 or adb flow as appropriate).
4. **A16**: on-device enumeration, selection and a supervised run when a unit is available (E6).

## 7. Decisions for the operator

- Confirm "no UMH-only store profile; the node pair is a per-device app overlay" (this document's
  §2), and that the store/test-kernels profiles keep the capability-only semantics.
- Confirm the app's warning/acknowledgement wording and whether known-hot names are hard-blocked
  or only warned.
- Confirm the per-device key (codename + kernel release + ROM fingerprint) and whether the
  selection should survive a ROM update (re-validation will refuse stale nodes).
