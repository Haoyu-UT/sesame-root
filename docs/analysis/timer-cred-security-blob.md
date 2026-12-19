# Timer fake cred — the SELinux cred blob offset inside `cred->security` (Landlock ahead of SELinux)

**Status: fix implemented, full-chain QEMU gate implemented and witnessed 2026-12-19
(CPH2695 6.18.21).**

## Problem

The timer route's fake cred (mode 2, `src/timer/timer.c`) builds `cred->security` as a
pointer into the reclaimed page (`security = page + blob`) and writes the SELinux
`cred_security_struct` fields (`osid`, `sid` = 1) at `blob + 0` and `blob + sid_offset`. That
assumed the SELinux cred blob starts at offset 0 of the composite LSM `cred->security` blob.

That holds only while SELinux is the first enabled LSM with a cred blob. The LSM framework
assigns the blob offsets at boot in `lsm_set_blob_size()` (`security/security.c`): walk
`lsm_order` (CONFIG_LSM, or the `lsm=` command line), each enabled LSM gets
`offset = ALIGN(prev_total, sizeof(void *))`, `prev_total = offset + size`, and its
`lsm_blob_sizes.lbs_cred` is overwritten with the assigned offset (the Image's initial value
is the *size*).

On CPH2695 `6.18.21` (`CONFIG_SECURITY_LANDLOCK=y`, `CONFIG_AUDIT=y`,
`CONFIG_LSM="landlock,lockdown,yama,loadpin,safesetid,selinux,..."`) Landlock owns offset 0
(`struct landlock_cred_security`, 11 B packed) and SELinux starts at **16**
(`cred_security_struct`, 24 B). Every earlier timer-tested kernel had Landlock disabled, so
SELinux was at 0.

The device run (issue #21, report `20261219-123408`) crashed at the fake-cred child's
`fork()` in `hook_cred_prepare+0x3c` (Landlock's `cred_prepare`): `landlock_cred(old)->domain`
read the two SID u32s as `0x0000000100000001` and `refcount_inc(&domain->usage)` faulted at
`0x0000000100000041` (alignment fault → Oops → mtdump/panic). The real SELinux blob was
never written (its SID read 0), masked while SELinux was permissive.

## Fix

- **Extractor** (`tools/extract_rs/src/timer/derive.rs`): `derive_cred_security_blob()` replays
  `lsm_set_blob_size()` from the image's IKCONFIG (`CONFIG_LSM`, the enabled cred-blob LSMs
  `CONFIG_SECURITY_{LANDLOCK,SELINUX,SMACK,APPARMOR}`) and the Image's BTF struct sizes
  (`landlock_cred_security`, `cred_security_struct`/`task_security_struct`, `task_smack`,
  `8` for apparmor's pointer). The `lsm=`/`security=`/`selinux=0` command-line overrides are
  honoured fail-closed (they disable the derivation with a warning when another cred-blob LSM
  is enabled). The offset is recorded in the profile as the optional
  `kernel.struct.cred.security_blob` and **emitted only when nonzero**, so every existing
  non-Landlock profile stays byte-identical:
  - CPH2695 6.18.21: `security_blob = 16`
  - 6.12.69 myron (`g43b5ab7e247d` and `g014ca48a80ee`): `security_blob = 8`
    (`landlock_cred_security` is 8 B there, no audit fields)
  - all other store entries: unstated (= 0)
- **Native** (`src/timer/profile_fields.{c,h}`, `src/timer/timer.c`): parse the optional
  `security_blob` (range `security_blob + sid_offset + 4 <= 0x100`); the fake cred writes
  `osid`/`sid` at `blob + security_blob` and `+ sid_offset`, leaves the preceding bytes zero
  (Landlock's `domain == NULL`, a valid unconfined task), and sizes the blob candidate window
  by `security_blob + sid_offset + 4`. `src/core/profile/json_profile.cpp` accepts the key
  (ghostlock documents), as do the Kotlin `ProfileResolver` (optional, range-checked) and
  `FieldLabels`.
- **Full-chain QEMU gate** (`scripts/qemu-timer-full.sh`, `scripts/qemu-timer-full-init.c`):
  boots the device's own `vendor_boot` ramdisk userland as the guest root (mksh, toybox,
  linker64, libselinux, `/sepolicy`), loads the device SELinux policy into selinuxfs and sets
  `enforce=1`, loads the retail SecureGuard modules, stages the 6.18 sgpatch asset, and runs
  the timer's fake stage as uid 2000 with the app's handoff environment. It prints one
  `RUNG <name>` line per chain rung and only `CHAIN-VERDICT ok` when every required rung was
  observed; a guest panic mid-chain never prints it (unlike the old `DONE` marker, which meant
  only that the init finished).

## Verification

- **Pre-fix gate (same build, no `security_blob`)**: policy loaded, guard loaded, leak OK,
  fake_cred / selinux_ptr / fake_uid planted, child uid 0, then the child's worker `fork()`
  oopsed in QEMU exactly as on the device: `hook_cred_prepare+0x3c`,
  `0x0000000100000041`, `Kernel panic - not syncing: Oops`. The gate exited `INCOMPLETE`.
- **Post-fix gate** (`security_blob = 16`, SELinux enforcing=1 at start):
  `RUNG leak`, `child-uid0`, `worker-fork`, `worker-exec`
  (`[stage] worker uid=0 euid=0 ctx=u:r:kernel:s0`), `policy-repair`
  (`[stage] selinux repair attempt=1 rc=0`), `sgpatch`
  (`sgpatch: 5 handler(s) patched`, readback `d503245f d2800000 d65f03c0`),
  `handoff` (`HANDOFF-SUMMARY handoff=manager-not-ready targets=0`),
  `enforce-restart` (`ENFORCE-RESTORE reason=handoff before=0 wrote=1 readback=1`),
  `worker-exit`, `[+] done; fake cred page held`, `CHAIN-VERDICT ok`, power down.
  The exploit's `selinux_state` pointer write verified `enforce=0` from a running
  `enforce=1`; the worker's policy reload ran (the live `oplus_secure_guard_new` kprobe logged
  `oplus_sepolicy_reload:Detected illegal porcess reload policy!!!`, report-only).
- Native: `make -C src ghostlock` zero warnings, `lint-tidy` exit 0, `native-host-tests` all
  pass; extractor `cargo test --release --offline` all pass; `:profile-core:test` pass.

## Not covered by the QEMU gate

- The gate's default run used zero targets (`manager-not-ready`). With
  `KSUD=<KernelSU-Next v3.4.2 libksud.so>` the handoff completes:
  `HANDOFF-SUMMARY handoff=ok target=ksu idx=1`, `KernelSU: shell is allowed at init!`, worker
  exit 0. `su` from an unprivileged app and the reporter's own manager packages remain device
  legs.
