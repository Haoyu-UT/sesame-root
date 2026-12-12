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

**Derivation and runtime are separate.** The pipeline facts are derived from the kernel: with KDP
present and the primitive vulnerable, pure GhostLock is feasible when the KDP-safe stage facts
derive and a W1 route exists — independent of DirtyFrag. DirtyFrag is only an ordering preference:
it comes first when it is feasible, and its infeasibility does not remove GhostLock. The runtime
gate is the device node pair: the app offers the GhostLock pipeline only after the on-device
selection validates, and the native fails closed without a node source, so a derived pipeline is
never silently claimed to be runnable on a device that cannot run it.

- The store/test-kernels order follows the derived feasibility with DirtyFrag first when feasible;
  a **ghostlock-only order is valid** when DirtyFrag is infeasible. Image-only extraction does not
  gate the ghostlock verdict on the node pair.
- The native requires a node source — the profile's pair, or the explicit lab env — and **fails
  closed** without one. The compiled list is removed; there is no implicit fallback.
- The A16 bundled profile remains dirtyfrag-only until its device gate (the standing "no supported
  profile without real-device verification" rule); its derived facts may still say GhostLock is
  feasible.
- Lab profiles are test artifacts; they may carry a pair for the lab but are not shipping orders.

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
reads it for the current device and applies the §3.2 validation. `GHOSTLOCK_LAB_CARRIER_NODES`
keeps priority for lab runs; there is no compiled default.

### 3.4 Ladder rule

The app ladder mirrors the derived feasibility rather than treating DirtyFrag as a hard gate:

- DirtyFrag is included when `kernel.dirtyfrag == feasible` (and comes first).
- GhostLock is included when the umh block is complete (including `delivery`) **and** the device
  block carries a pair that the engine validates at run time.
- Both present → `dirtyfrag, ghostlock`; one present → that one alone; neither → nothing.
- A KDP document with a complete stage but no pair (store/imported) offers DirtyFrag only if it is
  feasible; the on-device selection is what adds GhostLock.

The store's pipeline facts/order are the derived feasibility (DirtyFrag first when feasible); they
do not make DirtyFrag a prerequisite for GhostLock.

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
2. **Lab stage with a user-selected pair**: one delivered insert per rig using the device-block
   pair (diting metis/migt, POCO ashmem control 122/123, OnePlus gunyah/oplus_consumer_ir), the
   engine's run-time validation passing, the oracle reached.
3. **Engine fail-closed gate**: a missing/unopenable/non-major-10/duplicate-minor pair refuses the
   stage before any route; no compiled fallback.
4. **App-path run** on a lab rig: the profile overlay + the app's resolved pipeline, as the app uid
   with seccomp (W3 or the adb flow as appropriate).
5. **A16**: on-device enumeration, selection and a supervised run when a unit is available (E6).

## 7. Decisions (accepted 2026-12-13)

1. **Derivation is vulnerability-based; runtime is gated by the node pair.** With KDP present,
   pure GhostLock is feasible when the KDP-safe stage facts derive and a W1 route exists,
   independent of DirtyFrag; DirtyFrag is a preference when feasible, not a hard gate. The app
   ladder offers GhostLock only with the validated device pair, and the native requires a node
   source and fails closed.
2. **Known-dangerous nodes are hidden in the app UI** (filtered out of the selectable list), not
   merely warned about.
3. **The selection is keyed by device name**, like the profile's other per-device fields; only the
   paths are stored, and the engine validates the pair against run-time facts and fails closed. No
   fingerprint/hash/stale-selection machinery.
