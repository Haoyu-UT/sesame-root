# sgpatch — 5.10 MKP unprotect and the no-handle case (plan, 2026-12-18)

L-level (attack path). Operator approved in session 2026-12-18. Scope: `tools/secureguard_patch/sgpatch.c`
and the staged `sgpatch-*.ko` assets; `handoff.sh`'s capability gate is unchanged.

## Problem (issue #35)

On the OPPO Reno8 T 4G (`CPH2481`, MT6789, `5.10.246-android12-9-o-g0d5b2702a9f0`) the timer
route and KSU handoff complete, then `sgpatch` logs
`present=oplus_security_guard armed=1 kmi=android12-5.10 … skip=mkp-no-unprotect` and the armed
guard kills every uid-0 `su`. The handoff gate fires on `^mkp ` in `/proc/modules` and on the
asset's `.modinfo` lacking `parm=mkp_unprotect`; the shipped 5.10 asset does not compile the MKP
path (the compile guard is `6.1.x` only).

The exact 22282 `CPH248122282_15.0.0.2000(EX01)` ROM was fetched and analysed (kernel banner
verbatim the reported uname; guard `.this_module` 0x400, matching the asset):

- Its `mkp.ko` (108,728 B, `modules.load` line 1) is the **same MKP generation as 6.1**: same
  symbols (`mkp_rbtree`, `mkp_destroy_handle_hvc_call`, `mkp_set_mapping_*`, …), same rbtree
  node layout (addr `+0x18`, size `+0x20`, u32 handle `+0x28`), same destroy-wrapper ABI
  (`int (u32 policy, u32 handle)`, HVC `0x82000000 | policy<<11 | 33`, 0 on success, -1
  otherwise), byte-identical `mkp_policy_action[]` (DRV id 1 = `0x00400001`). The 5.10
  `init_module` aborts its MKP init, logs `No mkp service, stop mkp initialization.` and
  returns 0 when the first HVC (`0x82000060`, ESS_0) fails, leaving the module loaded and
  inert (`mkp_rbtree` empty, `policy_ctrl` zero, no hooks registered).
- Its `gz.img` carries only `gz` + `unmap2` (+ certs); the **`mkp_service` part** that the 6.1
  Realme Neo7's `gz.img` carries as a separate signed 1.98 MB ELF (the HVC service with
  `destroy_handle`, `validate_handle`, `mkp_set_mapping_ro`, …) is **absent**, and
  ATF/TEE/LK/preloader carry only the region name `mkp`/`mkp-ns`.
- So the skip is very likely a false positive on this unit: `mkp.ko` is loaded but there is no
  service to protect anything. (Static evidence only; the export has no dmesg and the 22283
  package is not on the OTA server — confirming on the unit is the device gate.)

Two fail-closed decisions are wrong here:

1. The 5.10 asset has no `mkp_unprotect` at all, so the handoff never calls `insmod`.
2. If the 6.1 code were compiled for 5.10 unchanged, `mkp_unprotect_page()` would refuse on a
   well-formed lookup that finds no covering handle (`no mkp handle covers …; refusing to
   write`), skip every handler and `sgpatch_init` would return `-ENOENT`.

## Semantics

MKP protection is per handle over a physical range (`mkp_set_mapping_xxx_helper` inserts a
node {addr, size, handle} per protected module page/range; DRV covers every module when
enabled). A well-formed walk of `mkp_rbtree` that finds **no node covering the target IPA**
therefore means the page is not under an MKP stage-2 protection: either the service never
initialised (inert module) or DRV protection is disabled/absent. Writing through the vmap
alias is then safe, exactly as on a non-MKP unit (the kernel's own stage-1 RO is bypassed by
the alias).

The original 6.1 code refused this case because on an unverified layout a lookup miss could be
a false negative and the write would panic. On 5.10 and 6.1 the layout is now verified for the
shipping MTK generation, so the plan is:

- `mkp` module absent → unchanged (return 0, non-MKP unit).
- `mkp` present but `mkp_rbtree` unresolvable/invalid or malformed walk (invalid node pointer or
  walk bound exceeded) → **refuse** (unchanged).
- Covering handle found → issue the DESTROY_HANDLE HVC (same id/args the mkp.ko wrapper issues:
  `0x82000000 | policy<<11 | 33`, x1 = handle, success iff x0 == 0); non-zero return →
  **refuse** (unchanged); zero → write.
- **No covering handle** (empty tree or a well-formed walk with no covering node) → **write**
  with an info log naming `policy_ctrl`, the tree state and the node count, so the inert case
  is visible in dmesg.

## Changes

`tools/secureguard_patch/sgpatch.c`:

1. Extend the `SG_MKP_UNPROTECT` compile guard to 5.10.x and 6.1.x (both have the verified
   layout). 5.15, 6.6, 6.18 keep omitting the parameter, so their assets are still skipped on
   an MKP unit by `handoff.sh`'s `.modinfo` capability probe.
2. Issue DESTROY_HANDLE directly through the kernel's exported `__arm_smccc_hvc`
   (`arm_smccc_hvc()`), not by calling mkp.ko's `mkp_destroy_handle_hvc_call` through a
   function pointer. **5.10 CLANG CFI** resolves indirect calls against the target module's
   `__cfi_jt` trampoline table: mkp.ko's `__cfi_check` accepts type id
   `0xcea31f8c4f12503d` only for the five jump-table entries at `.text+0x44a0..0x44c8`
   (set/clear mapping wrappers), and `mkp_destroy_handle_hvc_call` has no `.cfi_jt` entry
   (its address is never taken in mkp.ko) — an indirect call to its kprobe address would be
   a CFI failure (panic). The wrapper's own HVC sequence was read from the 5.10 disassembly
   (`mov w9,#0x21; movk #0x8200; bfi policy,#11,#5; mov w1,w1; x2..x7=0; hvc; res.a0`).
   6.1 KCFI does not use jump tables, so the old indirect call worked there; both KMIs use
   the same direct HVC now.
3. In `mkp_unprotect_page()`:
   - resolve `mkp_rbtree` and read `policy_ctrl` (optional diagnostic; log its first u32 when
     resolvable);
   - empty root / well-formed walk with no covering node: log
     `sgpatch: mkp: no handle covers %px (ipa %pa; depth=%u, <rbtree empty|tree non-empty>, policy_ctrl=%#x); writing without unprotect`
     and return 0;
   - cap the walk (128 nodes) and fail closed on an invalid node pointer
     (`mkp rbtree walk …; refusing to write`), so a corrupted/mismatched tree cannot turn a
     walk into an infinite loop or a silent miss;
   - keep the existing unresolvable-rbtree / destroy-nonzero refusals and the per-range
     `mkp_done` cache; an unhandled HVC returns non-zero and fails closed.
4. Update the header comment (`mkp_unprotect=0 (5.10/6.1)`; the no-handle rule), and rename
   the module-local `BTI_C` to `SG_BTI_C` (5.10/5.15 `asm/linkage.h` defines `BTI_C`, which
   produced a `-Wmacro-redefined` warning in the sgpatch build).

`tools/secureguard_patch/build-assets.sh`: no script change required; the 5.10 asset is rebuilt
with the same ACK 5.10 tree/config and the retail 5.10 layout check (`.gnu.linkonce.this_module`
0x400, also against the new CPH2481 guard on disk). The 6.1 asset is rebuilt because the
no-handle semantics live in shared code; its layout check (0x440) is unchanged.

## Gates

- Module builds: `sh tools/secureguard_patch/build-assets.sh` (all five rows, `BUILD_ROOT`
  outside the quota-limited /tmp); verify `parm=mkp_unprotect` is in the 5.10 and 6.1
  `.modinfo` and absent from 5.15/6.6/6.18; `.gnu.linkonce.this_module` matches the retail
  guards; inspect the 5.10 disassembly: direct call to `__arm_smccc_hvc`, id built with
  `0x82000021` + `bfi policy,#11,#5`, no `__cfi_slowpath` in the destroy path; and zero
  `sgpatch.c` compile warnings.
- Host/handoff: existing `tools/secureguard_patch` build; `handoff_test.sh` if applicable;
  app build (`:app:assembleDebug`) to confirm the new assets stage.
- Native gates unaffected (no `src/` change), still run the standing set before a PR:
  `make -C src ghostlock`, `make -C src lint-tidy`, `make -C src native-host-tests`.
- **Device gate (the real one): the issue #35 CPH2481 unit.** Expect
  `sgpatch: … mkp=unprotect … rc=0` in the run log and `sgpatch: … patched` / the handlers
  patched in dmesg, with either no `no mkp handle covers` (active MKP) or that line with
  `policy_ctrl=0x0` (inert module), and a surviving app-uid `su`. A panic is the failure mode
  the old gate guarded against; the ROM analysis predicts none. A second device on the same
  ROM/another 5.10 MTK MKP unit is desirable; the 6.1 Neo7/POCO active-MKP regression (destroy
  still fails closed on a second load) and a non-MKP 5.10 smoke (diting) are the follow-ups.
- Rollout: the capability probe in `handoff.sh` automatically proceeds with the new 5.10
  asset; an old 5.10 asset still skips (`skip=mkp-no-unprotect`). 5.15/6.6/6.18 unchanged.

## Risks

- The only new fail-open branch is "well-formed tree, no covering node". If a future/different
  MKP generation on a 5.15/6.6/6.18 unit existed, those assets still omit the capability, so
  they remain skipped. On 5.10/6.1 the tree walk could misread a different generation
  (unverified layout) and look empty/non-covering; the rbtree-symbol resolution and
  the node-pointer/walk-bound checks narrow that, and the device gate is the contract.
- The direct HVC is issued from sgpatch's own text instead of mkp.ko's wrapper. At the ARM HVC
  interface the two are the same call (id, args and returned x0; no caller identity is passed),
  and mkp.ko's wrapper sets no extra state; evidence: the 5.10 wrapper disassembly. The device
  gate exercises it. If the service ever rejected a non-mkp caller, the HVC returns non-zero
  and the code refuses to write (fail closed, no panic).
- The stale `mkp.ko` rbtree node after a destroy is unchanged (one-shot window; a reload fails
  closed with `destroy returned -1`).
