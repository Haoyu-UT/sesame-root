# Handoff vendor packs and common backend interfaces — plan

**Status (2026-12-29): APPROVED by operator ("I accept the plan and the suggested
decisions"), and operator noted OnePlus `sgpatch` refactoring is testable on the
connected OnePlus device. Commit 1 is IMPLEMENTED and gate-verified on host,
OnePlus and diting; it is UNCOMMITTED in the working tree awaiting the operator's
explicit per-commit approval (D16). Commit 2 (P5 `hshield` Steps A+B) is next.**

Approved scope confirmations on 2026-12-29: all recommended rows accepted as
written, including **D8** (generic read-only forensics stay cross-vendor in core)
and **D16** (two commits, each only on explicit operator approval). Earlier
operator-decided items: **D2** (Choice B `sgpatch`), **D5** (P3 generic opt-in
outside Gate 1), **D9** (two gates with `$0.conf` key `HONOR_VENDOR` + P4 healthy
`selprobe` pre+post precondition), **P5 automatic on HONOR with NO user option
anywhere**, and **D15 `sgpatch`-shaped `hshield` helper** (in-kernel `core_kallsyms`
lookup + semantic checks, zero `module_param`, `-ENOENT` auto-unload on no-op).

**Level:** L. Touches the `run.json` run contract, the root-script `$0.conf` contract, a
Shizuku AIDL transaction, shared `handoff.sh` control flow, and (in P5) a helper kernel
module loaded before Enforcing is restored. Per AGENTS.md, code starts only after this
document is reviewed and approved by the operator.

**Terminology — the `$0.conf` parameter file:**
Every root script that runs `handoff.sh` gets one sibling plain-text file named
`<script path>.conf` (`$0.conf` inside the running script). `handoff.sh` reads it at its
very first lines with `. "$0.conf"` (sources it as shell assignments), setting variables
like `LOG`, `TARGETS`, `SAFE_MODE`, `CLEAN_LATE_LOAD`. It is the only parameter channel
into `handoff.sh` (process env is not inherited by DirtyFrag's init shell or timer's
fake-cred child). Below it is always called the **parameter file** or **`$0.conf`**. The
two internal C/C++ functions that write it are renamed during the refactor to
`write_handoff_param_file` (internal names only — file name and format unchanged).

**Related docs in this directory:**
- `honor-post-late-load-plan.md` — the parent Phase 1–4 / reporter Phase 3 plan, P1–P6
  mechanisms, Phase 2 QEMU verdicts, and the P5 Steps A/B QEMU gate results.
- `handoff-resolution-plan.md` — handoff target ordering and readiness contract.
- `secureguard-patch-plan.md` — OPPO SecureGuard (`sgpatch`) design and QEMU/device gates.

**Relationship to the working tree right now:**
- Batch A (`ccd62d93`, committed on `document`) placed P2 hung-task disarm, batch A
  forensics (`hisecd`, HONOR DBs, logcat/adb-state/tombstones/features) directly inside
  generic `handoff.sh`.
- Batch B (P3 `Clean late-load`, P4 policy-health loop, `libselprobe.so`, AIDL
  `runExploitCleanLateLoad = 10`, top-level `run.json` `"clean_late_load"`) is **verified
  on host and diting but still uncommitted** in the working tree.
- If this plan is approved, that uncommitted batch B work is **refactored in place before
  its first commit** so the uncommitted per-flag transport and inline HONOR placement are
  never committed as the long-term shape. Batch A's committed HONOR logic moves from
  `handoff.sh` into the HONOR vendor pack as part of the refactor.
- Nothing in this plan is implemented yet. No commit, flash, or push is authorized by
  writing this document.

**Evidence note (fork rule):** QEMU gates and module disassembly referenced below were
run in the private root repository (paths deliberately not cited here because this file
is in the public fork). Their measured verdicts are stated in prose and summarized in
`honor-post-late-load-plan.md`.

---

## 1. Problem statement

Our Phase 4 work grew HONOR-specific handling directly inside the generic handoff core
and wired each new option through every layer by hand. That works on diting, but creates
four structural problems:

1. **Implicit non-HONOR isolation.** P2 writes `hung_task_panic` / `hung_task_timeout_secs`
   sysctls on every vendor's phone. P4 runs probes everywhere and could apply
   `ksud sepolicy apply` rules on a non-HONOR phone if transient `unlabeled` AVCs or
   context diffs happen to occur in its pre/post windows. HONOR-specific passive readers
   (`hisecd`, `/data/log/log.db`, `event.db`) run everywhere and rely on missing files
   being harmless.
2. **Ad-hoc `$0.conf` duplication has already drifted.** `ops.cpp` and `timer.c` each
   hand-write `$0.conf` separately, and `timer.c` hand-parses `run.json` separately from
   `RunDocument` (`run_document.cpp`). As a result, uncommitted batch B writes
   `SELPROBE_BIN` only in `ops.cpp`: **on timer-backend handoffs P4 currently runs zero
   `libselprobe.so` context probes (`unavailable`, rc=127) and only counts logcat AVCs.**
   `timer.c` also hardcodes `VRKO_SELINUX_BLOCK='auto'`, `MODULE_PATH=''`, `MODULE_KO=''`
   (pre-existing; left as-is unless needed).
3. **Existing hook slots cannot compose.** `handoff_pre_attempt`,
   `handoff_before_restore`, and `handoff_post_handoff` are single shell function slots
   that `ops.cpp` overrides by redefinition. A vendor pack cannot register work on those
   slots without overwriting or being overwritten by route-specific hooks.
4. **Per-flag transport explodes.** Adding `clean_late_load` touched two JSON parsers,
   two top-key allowlists, `RuntimeConfig` field/reset/env lookup, `main.cpp` env
   import/unset list, two `$0.conf` writers, Rust `extract_rs` CLI field + post-pass, shell
   `execute.sh` flag, and a **dedicated Shizuku AIDL method** with a new transaction ID.
   With P5 added, fixed-boolean AIDL methods cannot even express P3×P5 combinations
   without more transaction IDs. It also added a `RuntimeConfig` `bool` for a flag native
   code never reads, which shifted `g_exploit_session` `.bss` layout and produced two
   `cmp_disasm` `SHAPE-DIFF` (`adrp` fold-only) diffs.

---

## 2. Goals and non-goals

### Goals
- Generic `handoff.sh` owns the generic KSU/Magisk handoff sequence and generic bug
  fixes only — **zero HONOR policy inside `handoff_run`/`handoff_ksu`**, and zero OPPO
  policy (`sgpatch` moved verbatim to an OPPO pack).
- Vendor logic is attached through **composable lifecycle hooks**, and HONOR logic is
  registered **only when a single HONOR policy resolver says the device is HONOR**.
- Non-HONOR handoffs perform **no HONOR sysctl writes, no HONOR policy-health probes or
  `sepolicy apply`, no `hisecd`/HONOR DB reads, and no P5 helper module loads**.
- One canonical `run.json` sub-object (`handoff.options`) and **one shared C serializer**
  turn options into `$0.conf` lines for **both** backends. Adding a handoff boolean no
  longer touches `timer.c` parsing, `RuntimeConfig`, env-var tables, or AIDL signatures.
- One generic Shizuku AIDL method carries handoff options JSON, replacing the uncommitted
  single-purpose `runExploitCleanLateLoad`.
- All backends receive staged helper binary paths uniformly (closing the timer
  `SELPROBE_BIN` gap).
- Preserve P5's approved constraints: passive `hisecd` forensics by default on HONOR,
  neutralization **automatic on HONOR with no user option** (operator decision 2026-12-29),
  **Steps A+B only** on first build,
  loaded in the **pre-`restore_enforce` permissive window**, zero magic offsets, fail
  closed per step, never freeze/auto-`CONT` `hisecd`.

### Non-goals
- **Do not touch native `vr.ko` (`src/core/vrko/`) or `hooks_defend` / `guard_driver`
  neutralisation.** They run in native code before handoff (some in timer's fake-cred
  child near credential transitions), already use `Auto` probing and `work.guard_assets`,
  and need vivo/OPPO-specific device/QEMU gates we cannot run here.
- Do not change `SAFE_MODE` transport: `safe_mode` remains a profile top-level key read
  by both backends into `$0.conf` as `SAFE_MODE`.
- Do not change `VRKO_SELINUX_BLOCK`, `MODULE_PATH`, `MODULE_KO`, `MODULE_PATH` behavior,
  `SGPATCH_DIR` / `SGPATCH_FORCE` key names, or `sgpatch_load` call timing/order.
- Do not change route critical-window code or add syscalls between stamp and walk.
- Do not change reporter Phase 3 scope: still one normal run + standard report zip.

---

## 3. Decision table — recommended answers to all small open questions

Each row is a self-contained decision. If you want to change one, reference its ID.

| ID | Question | Recommended decision (this plan) | Alternative / notes |
|---|---|---|---|
| **D1** | Pack packaging mechanism | Build-time concatenation of `core/handoff/handoff.sh` + `core/handoff/vendor/oplus.sh` + `core/handoff/vendor/honor.sh` into the **single** `kHandoffScript` byte string. No runtime sourcing of external `.sh` files. | Runtime `. file` sourcing rejected: extra SELinux read/exec surface under fake-cred and Enforcing. |
| **D2** | OPPO `sgpatch` handling (operator picked **Choice B**) | Move `sgpatch_load` and `sg_log` **verbatim** into `vendor/oplus.sh`. Core keeps stub `sgpatch_load() { :; }` and **unchanged call sites** (`ops.cpp` early prologue call and `handoff_run` position after `handoff_safe_mode`). `SGPATCH_DIR`/`SGPATCH_FORCE` `$0.conf` keys unchanged. Add host stub tests. | Chosen by operator. |
| **D3** | Native `vrko` / `hooks_defend` vendor logic | Out of scope, untouched. | — |
| **D4** | Items that stay in generic core | P1 `ksu_state` (`err` vs `none`), P6(b) Magisk `rmdir`-only failure cleanup, P6(a) timer `SAFE_MODE` truthfulness, `read_enforce_enforcing` `EACCES`/`EPERM` fix, named TERM/HUP/INT trap, generic `ksu_ready`/`Live` logic. | Genuine cross-vendor bug fixes. |
| **D5** | P3 (`clean_late_load`) available on non-HONOR? (**Operator confirmed generic 2026-12-29**) | **Generic explicit option, outside Gate 1**, off by default, available on all vendors. Uses only its own Gate 2 target checks: runs only when user turns it on AND a real KSU late-load is about to execute (`pre_ksu` hook sits after `ksu_ready` early-return and `err` refusal, so an already-loaded or unreadable-module state never gets module flags). Non-destructive `disable` flags only; global scripts log-only. | — |
| **D6** | P2 (`hung_task_panic=0`, timeout ≥120 s) scope | **Gated by Gate 1 (`HONOR_VENDOR`) plus P2 Gate 2.** Non-HONOR does **zero** writes to `hung_task_*` sysctls (no P2 hook registered). On HONOR, write `0` to `hung_task_panic` only when current value != `0` (already `0` logs `wrote=0` and skips), raise timeout only when `<120` or non-numeric. | Gate 1 protects non-HONOR; Gate 2 avoids unnecessary writes on HONOR. |
| **D7** | P4 policy-health scope and Gate 2 rule | **Gate 1 (`HONOR_VENDOR`) plus strict Gate 2 probe-health precondition.** Pre/post probes run only on HONOR. **`sepolicy apply` requires a valid `selprobe` pre baseline AND a valid post probe run, plus positive diff/AVC signal, plus an executable `ksud` found at post time.** Logcat-only `unlabeled` AVC growth when baseline or post probe failed is recorded as `policy-health=observed-only` and **never** applied. Post `rc != 0` (e.g. `EACCES`) rows count as `unreadable`, not `context_diff`. | Operator approved probe precondition 2026-12-29. |
| **D8** | Read-only passive forensics (`logcat-pre/post.txt`, `adb-state-pre/post.txt`, `tombstones.txt`, `sysinfo-post.txt`, `features-post.txt`) | **Keep in core on all vendors** as bounded, read-only diagnostics (`timeout` on logcat/ksud, `chmod 644`, top-level `$DEBUG_DIR`). Move only HONOR-named readers (`hisecd.txt`, `honor-events.txt`) into the HONOR pack. | Alt: move all Phase 4 `.txt` files into HONOR pack for absolute minimal footprint on non-HONOR (one-line move). Keeping `logcat`+`adb-state` everywhere helps diagnose any user's report zip and never mutates system state. |
| **D9** | HONOR gating model (**Operator decided 2026-12-29: two gates**) | **Two gates, separate responsibilities.** **Gate 1 — vendor gate** (parameter-file key `HONOR_VENDOR`, values `auto` default \| `honor` \| `none`; invalid value logged and treated as `auto`): pure ROM/device vendor identity only — `ro.product.brand` or `ro.product.manufacturer` is `HONOR` (case-insensitive) OR MagicOS marker (`ro.build.version.magic` non-empty, or `ro.build.fingerprint` contains `/HONOR`). Computed once per `handoff_run`, cached in `HONOR_VENDOR_ON` (`0`/`1`), logged with raw prop values and reason. `kernel_stp` presence is **not** part of Gate 1. When Gate 1 is closed (`0`), `honor.sh` registers zero HONOR hooks: zero HONOR sysctl writes, probes, `sepolicy apply`, `hisecd`/DB reads or P5 loads. **Gate 2 — per-function applicability gate:** each function checks its own target prerequisites at the moment it runs (fresh check — e.g. `ksud` checked post-load, not pre-load) and logs uniform `apply` / `skip reason=<code>` (or `observed-only` for P4); passive forensics still write predictable non-empty files recording `present=0` when a target is absent on HONOR. See §4.5 Gate 2 bullets. | Parameter-file key named `HONOR_VENDOR` per operator rename request so nobody mistakes it for a pack-wide master switch. `HONOR_VENDOR=honor` override is for controlled host/QEMU harness tests: forcing Gate 1 open on real non-HONOR hardware can still let P2/P4 Gate 2 pass where sysctls/selinuxfs exist, so device tests on non-HONOR rigs use `auto`. |
| **D10** | `run.json` home for handoff options | Extend existing `"handoff"` object: `"handoff": { "targets": [...], "options": { "clean_late_load": true } }`. Add `"options"` once to the `handoff` sub-key allowlists. Remove uncommitted top-level `"clean_late_load"`. | Keeps `kTopKeys` untouched forever; groups handoff knobs together. |
| **D11** | `$0.conf` parameter-file generation & runtime config | One shared C module `src/core/handoff/handoff_options.c` + `.h` (uses existing `gl_json` C parser) validates `handoff.options` (strict allowlist + strict `bool` types) and renders canonical `KEY='1'\n` / `KEY='0'\n` lines into a single string stored in `RunDocument` and passed into `timer.c` run doc. Both `$0.conf` writers append that one pre-rendered block verbatim. No per-flag `RuntimeConfig` fields or env vars. | Pure-shell options never enter `RuntimeConfig` → no `.bss` layout churn. |
| **D12** | Staged helper binary directory | **Reuse `work.guard_assets`** (`<workDir>/guard-assets`, already staged by Kotlin `stageGuardAssets` and already parsed by `RunDocument` and `timer.c` in app, timer, and Shizuku paths). Extend `stageGuardAssets` to also stage `libselprobe.so` (and in P5 the `hshield-*.ko` asset) and return the directory non-null when *any* asset staged. Both `$0.conf` writers emit `HANDOFF_ASSETS_DIR='<guard_assets path>'`. | Zero new `work` schema keys; fixes timer `SELPROBE_BIN` with one line per `$0.conf` writer. |
| **D13** | Shizuku AIDL interface | Replace uncommitted `runExploitCleanLateLoad (= 10)` with one generic method `runExploitWithOptions` (exact 13-arg signature in §4.4: `runExploit`'s 10 payload args + `@nullable String handoffOptionsJson` + the 2 callbacks, `= 10`). `runExploit (= 2)` unchanged for old callers. `handoffOptionsJson` is a JSON object string (e.g. `{"clean_late_load":true}`), size-capped and passed straight to `RunDocumentCutter` / `extract_rs` so **one** merger writes `handoff.options`. | Pre-release uncommitted `= 10` so transaction ID `10` is safe to reuse; no external release shipped it. |
| **D14** | CLI (`execute.sh` + `extract_rs`) interface (**P5 excluded: P5 has no user option**) | `execute.sh` keeps only the P3 friendly flag `--clean-late-load` (explicitly ignored with a printed message under `--shell`). `execute.sh` passes it as `--handoff-opt clean_late_load=true` (repeatable `--handoff-opt key=value`, `true`/`false` only) to `extract_rs --cut-run`, which merges it into `handoff.options` alongside `--handoff-options '<json>'` (used by Kotlin/AIDL). **P5 is automatic on HONOR so it gets NO CLI flag, NO UI switch and NO `handoff.options` key.** | One Rust post-pass merges `handoff.options` into `result.json` preserving `handoff.targets`. P5 then needs zero transport additions at all. |
| **D15** | Helper LKM distribution and resolution (**operator approved `sgpatch` shape 2026-12-29**) | **Asset file:** prebuilt `hshield-<uname-r>.ko` flat in `app/src/main/assets/modules/` (same place `sgpatch-<kmi>.ko` lives), staged flat into `guard-assets` by a small `HshieldAssets.stage` mirroring `SgpatchAssets.stage` (byte-compare copy), found by one shell `[ -f "$dir/hshield-$(uname -r).ko" ]` check exactly like `sgpatch`'s `[ -f "$sg_ko" ]`. Full `uname -r` in filename (not bare KMI) **only** because AMG's kernel enforces `vermagic` (`CONFIG_MODULE_FORCE_LOAD` unset, unlike OPPO's relaxed loader); first build ships **AMG `6.1.157-android14-11-g2646292297b1` only**. **Build:** native kbuild recipe modeled on `tools/secureguard_patch/build.sh` (`build-assets.sh` + `build.sh` in fork `tools/honor_shield/`, target Image IKCONFIG, `CONFIG_DEBUG_INFO_BTF_MODULES` define, clang 22, exact `LOCALVERSION` so `vermagic` matches; `build-assets.sh` verifies `.gnu.linkonce.this_module` size equals AMG retail `kernel_stp.ko`'s size — the exact `sgpatch` `verify()` check — before staging). **Resolution & guards live inside `hshield.c`, zero `module_param`:** looks up `kernel_stp` module and its `core_kallsyms` symbols inside kernel (`sgpatch.c` `sg_module_symbol` pattern), checks symbol addresses lie in module's core memory range and `kernel_stp_upload` has its `cbz` NULL guard, uses bounded `mutex_trylock` in Step B, and returns `-ENOENT` when no step applied so kernel auto-unloads helper (stays `[permanent]` only when ≥1 step applied). | No userspace resolver binary, no ELF parser, no cross-check script, no sha256 manifests, no post-link `layout_noexit` layout surgery when native kbuild layout matches retail `this_module` size. |
| **D16** | Commit & build sequencing | Refactor uncommitted batch B in place first; land **two commits** (each only when operator explicitly approves): (1) `refactor(handoff): add vendor packs, hooks and options transport` (P3+P4 preserved, timer P4 probe fixed); (2) `feat(handoff): silence HONOR STP reporting automatically on HONOR` (P5 Steps A+B). Push each verified debug APK to NAS with `BUILD.txt` per standing rule. | Can be squashed to one commit if operator prefers. |

---

## 4. Target architecture

### 4.1 Directory and build layout

New/moved shell layout under `src/core/handoff/`:
```
src/core/handoff/
  handoff.sh                 # generic core: attempts, readiness, settle, restore_enforce,
                             # hook registry, route hook slots, generic read-only forensics (D8),
                             # P1 ksu_state, P3 generic functions (called via hook/core slot), sgpatch stub
  vendor/
    oplus.sh                 # sgpatch_load + sg_log (verbatim move from handoff.sh)
    honor.sh                 # Gate 1 vendor gate (honor_vendor_gate_init) + Gate 2 HONOR hooks:
                             # P2, HONOR forensics (hisecd/honor-events), P4 policy-health
                             # loop, P5 loader hook (commit 2). P3 is generic in core (D5).
  selprobe.c                 # freestanding selinuxfs context/access probe (already written in batch B)
```

**Build-time concatenation:**
- `src/Makefile` `HANDOFF_HDR` rule concatenates `handoff.sh`, `vendor/oplus.sh`,
  `vendor/honor.sh` in that order and escapes into `kHandoffScript`, so every binary that
  embeds `kHandoffScript` (both `ghostlock` and `timer`) carries all packs with no extra
  runtime files.
- Definition order guarantees stubs never shadow real functions: core stub definitions
  execute first when the script starts, `oplus.sh` and `honor.sh` definitions execute
  next, and the route prologue (which defines route hooks and calls `sgpatch_load` /
  `handoff_run`) runs **after** all three files' top-level lines.
- `handoff_test.sh` runs both against `handoff.sh` **alone** (core-only) and against the
  concatenated three files (full embedded script, matching device bytes).

### 4.2 Lifecycle hook registry (composable, no eval, no single-slot collisions)

Core keeps the existing three **route** hook functions and call sites unchanged
(`ops.cpp` continues to override `handoff_pre_attempt`, `handoff_before_restore`,
`handoff_post_handoff`). Vendor packs never touch those three.

Add separate **phase hook lists** held in plain space-separated strings (works in dash
and Android `mksh`, no bash arrays required):

```sh
handoff_hook_add() {
  # $1 = hook point name (fixed set), $2 = shell function name (strict identifier)
  case "$2" in ''|*[!A-Za-z0-9_]*) return 0 ;; esac
  case "$1" in
    pre_load)       HK_pre_load="${HK_pre_load:+$HK_pre_load }$2" ;;
    pre_ksu)        HK_pre_ksu="${HK_pre_ksu:+$HK_pre_ksu }$2" ;;
    post_ksu_live)  HK_post_ksu_live="${HK_post_ksu_live:+$HK_post_ksu_live }$2" ;;
    settle)         HK_settle="${HK_settle:+$HK_settle }$2" ;;
    post_fail)      HK_post_fail="${HK_post_fail:+$HK_post_fail }$2" ;;
  esac
  return 0
}

handoff_run_hooks() {
  # Invokes function names only (validated identifier charset again at call
  # time; never `eval`). Each hook's failure is logged and ignored.
  case "$1" in
    pre_load)      hk_list="$HK_pre_load" ;;
    pre_ksu)       hk_list="$HK_pre_ksu" ;;
    post_ksu_live) hk_list="$HK_post_ksu_live" ;;
    settle)        hk_list="$HK_settle" ;;
    post_fail)     hk_list="$HK_post_fail" ;;
    *)             return 0 ;;
  esac
  shift
  for hk_fn in $hk_list; do
    case "$hk_fn" in ''|*[!A-Za-z0-9_]*) continue ;; esac
    "$hk_fn" "$@" || handoff_log "[!] hook $hk_fn failed rc=$?"
  done
  return 0
}
```

`handoff_run_hooks` uses a 5-arm `case` to read the matching `HK_*` variable (no `eval`
anywhere), re-checks every function name against the identifier charset, and passes any
extra arguments (`"$@"` after `shift`, e.g. the staged `ksud` path for `pre_ksu`) through
to each hook. It always returns `0`. Initialize the five `HK_*` variables to `""` at the
top of `handoff.sh` so `set -u` (if ever enabled) is safe.

**Exact insertion points and order in `handoff_run` (preserving generic order):**

Current (batch A+B) `handoff_run` prologue is:
`hung_task_disarm` → `forensic_pre` → `policy_health_pre` → `safe_mode` → `sgpatch_load`
→ `pre_attempt` → target loop → `before_restore` → settle/post block → summary →
`restore_enforce`.

Refactored `handoff_run` prologue:
1. Core read-only generic forensics pre (`logcat-pre.txt`, `adb-state-pre.txt` — D8;
   skipped if `DEBUG_DIR` unset or `NO_INSTR=1`).
2. `handoff_run_hooks pre_load` — HONOR pack registers `honor_pre_load` here (P2 disarm,
   `hisecd` pre section of `hisecd.txt`, P4 `policy-health` pre baseline). Gate 1 setup
   (step 0, before step 1): core defaults `CLEAN_LATE_LOAD` (already defaulted at top of
   `handoff.sh`), registers core P3 `pre_ksu`/`settle` hooks when `CLEAN_LATE_LOAD=1`,
   registers `handoff_generic_forensic_post` into `settle` (right after P3 post so P3
   finishes before any later hook calls `ksud`), and calls `honor_vendor_gate_init`
   (via `command -v` guard, `HONOR_VENDOR_ON` pre-set `0`) which appends HONOR hooks.
3. `handoff_safe_mode`
4. `sgpatch_load` (core stub overridden by `vendor/oplus.sh`; **exact original call
   position preserved**; note relative to step 2: previously P2 ran before `sgpatch_load`
   — preserving P2-before-sgpatch is optional; record chosen order in test: `pre_load`
   runs before `safe_mode` and `sgpatch_load`, and `sgpatch_load` was already independent
   of P2/logcat probes. Also `ops.cpp` prologue still runs `sgpatch_load` even earlier
   before policy fixup, and its internal guard makes later calls no-ops).
5. `handoff_pre_attempt` (route hook, unchanged).

Inside `handoff_ksu` (after `ksu_ready` early-return "skipping late-load", after
`ksu_state = err` refusal with return 5, right before staging/`hk_run` late-load —
replacing batch B's direct `handoff_clean_late_load_pre` call):
6. `handoff_run_hooks pre_ksu "$hk_src"` (passes staged `ksud` source path as `$1`).
   HONOR pack (or a generic registration when `CLEAN_LATE_LOAD=1` — see placement note
   below) runs P3 pre. Placement note: because **D5** makes P3 generic (not HONOR-only),
   core registers `handoff_clean_late_load_pre` / `_post` into the hook lists whenever
   `CLEAN_LATE_LOAD=1` at the start of `handoff_run` (or calls them directly via a tiny
   core wrapper — prefer core registering its own P3 functions into `pre_ksu` and
   `settle` so even P3 exercises the common hook interface, demonstrating D5 cleanly).

After the target loop and `handoff_before_restore`:
7. When `hr_target = "ksu"`:
   - `handoff_run_hooks post_ksu_live` **synchronously, before** the settle subshell.
     General composable hook point (kept in registry). **P5 is NOT registered here**
     (implementation change justified by AMG QEMU evidence — see §5.1 note):
     `kernelsu_init` calls `setenforce(true)` during `ksud late-load`, so by the
     time `ksu_ready` succeeds and `post_ksu_live` fires, SELinux is already
     Enforcing on HONOR/QEMU and `post_ksu_live` `insmod`/file stat is denied.
   - Joined settle block (unchanged structure, preserving existing
     `HANDOFF_SHELL_POST_FORENSICS` test-only guard):
     when `[ "${HANDOFF_SHELL_POST_FORENSICS:-1}" = "1" ]` run
     `( handoff_run_hooks settle ) &` → `fp_pid=$!` → `sleep "$ks_settle"` (default 3 s) →
     `wait "$fp_pid"`. `settle` hook order is fixed by registration order: P3 post (if
     `CLEAN_LATE_LOAD=1`) → `handoff_generic_forensic_post` (core) → `honor_post_settle`
     (HONOR forensics + P4 post). Never detached. (`HANDOFF_SHELL_POST_FORENSICS=0` is a
     host-test-only switch — not set by `ops.cpp` or `timer.c` — and never skips
     `post_ksu_live`.)
   - `handoff_post_handoff` (route hook, unchanged — `ops.cpp` refreshes `dump_debug`).
8. `elif` (handoff did not reach KSU `Live`): when
   `[ "${HANDOFF_SHELL_POST_FORENSICS:-1}" = "1" ]`, run
   `handoff_generic_forensic_post` then `handoff_run_hooks post_fail` synchronously
   (bounded by internal `timeout`s — P4 post check runs so failure reports still capture
   post-state). Core never calls these post functions both directly and via a hook — one
   path only per branch above.
9. `HANDOFF-SUMMARY` line and `restore_enforce handoff` unchanged.

**`--shell` endgame:** unchanged — both `ops.cpp` and `timer.c` branch to
`exec /system/bin/sh -i` **without calling `handoff_run`**, so no vendor hook, P3, P4, or
P5 code runs in `--shell`. Flags in `$0.conf` are explicitly ignored in `--shell`.

### 4.3 `handoff.options` transport (one parser/validator/serializer for both backends)

**`run.json` shape:**
- `"handoff"` gains `"options"` alongside `"targets"`:
  - `RunDocument` `kHandoffKeys` becomes `{"targets", "options"}` and timer's
    `parse_timer_run_document` `handoff` sub-key check also adds `"options"`.
  - Remove uncommitted top-level `"clean_late_load"` from root `kTopKeys` in
    `json_profile.cpp` and `profile_fields.c`, from `RunDocument`, `run_document.cpp`
    root parse + test, and from `timer.c` (`timer_run_doc.clean_late_load`,
    `g_clean_late_load`, root parse).
- Allowed keys inside `handoff.options` (checked in shared C helper — single source of
  truth):
  - `clean_late_load`: JSON boolean, optional, default `false` → `$0.conf` line `CLEAN_LATE_LOAD='0'|'1'`.
  - Unknown key or non-boolean value → **fail closed** at run-document parse time
    (`run: handoff.options.<key> is not a boolean` / unknown key error), before the
    exploit runs — not half-way through handoff.

**Shared C module (`src/core/handoff/handoff_options.c` + `.h`):**
- Linked into **both** `ghostlock` and `timer` via `src/Makefile` (and into host unit
  tests). Uses existing `gl_json_*` C API (`src/core/profile/json.h`).
- API:
  - `int handoff_options_render_kv(const struct gl_json_value *options_obj, char *out, size_t out_size, char *err, size_t errlen)` — validates `options_obj` (NULL = absent = all defaults) and writes the canonical `$0.conf` line block (`CLEAN_LATE_LOAD='0'\n...`, deterministic key order, fixed small buffer e.g. 1024 B). Always emits known keys explicitly (defaults included) so a backend never inherits an accidental ambient value.
- Consumers:
  - Verified fact: `config::runtime_config_snapshot()` (`exploit_session.cpp:29`) returns
    **`g_exploit_session.runtime`** — `RuntimeConfig` is embedded inside
    `g_exploit_session`, and `handoff_targets`/`sgpatch_dir` are members of `RuntimeConfig`.
    That is why batch B's `bool clean_late_load` inside `RuntimeConfig` shifted later
    `g_exploit_session` offsets. Therefore the refactor stores handoff option text in a
    **file-scope static outside both `RuntimeConfig` and `ExploitSession`** (in
    `runtime_config.cpp` next to `runtime_config_snapshot`, with two tiny setters/getters
    or plain `const char *` accessors declared in `runtime_config.h`):
    `static char g_handoff_options_kv[1024]` and `static char g_handoff_assets_dir[512]`
    (fixed C arrays, zero heap init-order issues, zero `sizeof(RuntimeConfig)` /
    `g_exploit_session` layout change). `main.cpp` populates both once after
    `parse_run_document_file` (`handoff_options_kv` from the validated render; assets dir
    from exact `run_document.work.guard_assets`). No `setenv`/`unsetenv`, no `RuntimeConfig`
    or `ExploitSession` field added (`clean_late_load` field removed from both).
  - `run_document.cpp` `parse_run_document_file`: validates `handoff.options` via
    `handoff_options_render_kv` into a local/`RunDocument` `handoff_options_kv` string so
    run-document parsing fails closed **before** the exploit starts; `main.cpp` copies the
    already-rendered string into `g_handoff_options_kv` via the setter. `ops.cpp`
    `write_handoff_param_file()` reads those two getters: emits
    `HANDOFF_ASSETS_DIR=` (`shell_quote(g_handoff_assets_dir)`, never `cfg.sgpatch_dir`
    which can be overridden by `GHOSTLOCK_SGPATCH_DIR` env) plus the rendered block verbatim.
  - `timer.c` `parse_timer_run_document` already parses via `gl_json` (`gl_json_parse` /
    `gl_json_get` / `gl_json_check_keys` — verified `timer.c:7206+`), and `json.c` is already
    linked into the `timer` target. It adds `"options"` to the `handoff` sub-key allowlist,
    passes `gl_json_get(handoff_obj, "options")` to the **same**
    `handoff_options_render_kv` into a `char g_handoff_options_kv[1024]` static next to
    `g_sgpatch_dir`, and a static `char g_handoff_assets_dir[512]` from `rd.guard_assets`
    (`timer.c:7718` already copies `rd.guard_assets` to `g_sgpatch_dir`). Timer's
    `write_handoff_param_file` emits `HANDOFF_ASSETS_DIR` from `g_handoff_assets_dir` and
    appends `g_handoff_options_kv`.
  - `handoff.sh` derives `SELPROBE_BIN` at top after sourcing `$0.conf` (and respects host
    test override `KSU_SELPROBE_BIN` as today — `handoff_run_sel_probe` already prefers
    `KSU_SELPROBE_BIN` over `SELPROBE_BIN`, `handoff.sh:867`):
    `SELPROBE_BIN="${SELPROBE_BIN:-${HANDOFF_ASSETS_DIR:+$HANDOFF_ASSETS_DIR/libselprobe.so}}"`.
    Batch B's `ops.cpp` `SELPROBE_BIN` line via `/proc/self/exe` can then be dropped from
    the writer (drop it so both backends use one default).
  - Existing `$0.conf` keys (`LOG`, `HOME_DIR` when present, `SAFE_MODE`, `VRKO_SELINUX_BLOCK`,
    `MODULE_PATH`, `MODULE_KO`, `SGPATCH_DIR`, `SGPATCH_FORCE`, `TARGETS`) keep their exact
    current writers and formats. (Writers' log messages and internal names use
    `handoff_param_file` wording along with the function rename.)

### 4.4 Kotlin, AIDL and CLI plumbing

**Kotlin `RunDocumentCutter`:**
- `Options` replaces uncommitted `cleanLateLoad` transport detail with a typed field
  on `Options` (`cleanLateLoad: Boolean = false`) plus builds the `handoff.options` JSON
  string from it (explicit boolean value, e.g. `{"clean_late_load":false}` — always
  deterministic; future handoff options add their key to this one builder).
- `cut` passes `command += listOf("--handoff-options", handoffOptionsJson)` (only when
  non-empty; for default all-false document, omitting `--handoff-options` or passing it
  explicitly both yield explicit defaults in `$0.conf` because native serializer emits
  defaults anyway — pass only when at least one option is true or an override map is
  present so default `run.json` files stay clean and minimal).
- `tools/extract_rs`:
  - Replace uncommitted `--clean-late-load` field with:
    - `--handoff-opt key=value` (repeatable; keys restricted to known allowlist,
      values `true`/`false`; converts to JSON bool), and
    - `--handoff-options '<json object>'` (parsed with `serde_json`, must be a JSON
      object, values must be booleans, size cap 4 KiB).
  - One helper merges all supplied entries into `result.json["handoff"]["options"]`,
    creating `["handoff"]` as an object if absent and **preserving `handoff.targets`**.
  - Write output to `--run-json` file and stdout (existing behavior).

**Shizuku AIDL (`IGhostlockUserService.aidl`):**
- Remove uncommitted `runExploitCleanLateLoad(...)` and add (exact declaration; existing
  `runExploit` has 10 payload args plus the 2 callbacks):
  ```aidl
  void runExploitWithOptions(boolean safeMode, boolean anchorTrusted, in byte[] documentJson, @nullable String debugDir, in String[] targets, in String mode, @nullable String route, @nullable String carrier, @nullable String lockSource, @nullable String runDir, @nullable String handoffOptionsJson, IGhostlockCallback callback, IGhostlockStatusCallback statusCallback) = 10;
  ```
  `runExploit` (`= 2`) stays wire-compatible and delegates in-process to
  `runExploitImpl(..., handoffOptionsJson = null)` (Kotlin method delegation — no extra
  binder call). `@nullable` lets it share `runExploitImpl` without an overload.
- `GhostlockUserService.kt`:
  - `runExploit(...)` → `runExploitImpl(..., handoffOptionsJson = null)`.
  - `runExploitWithOptions(..., handoffOptionsJson, ...)` →
    `runExploitImpl(..., handoffOptionsJson = handoffOptionsJson)`.
  - `runExploitImpl` no longer takes a `cleanLateLoad` boolean; it passes
    `handoffOptionsJson` through `RunDocumentCutter.Options` (a new optional
    `handoffOptionsOverrideJson: String? = null` field on `Options` used by Shizuku;
    `RunDocumentCutter` passes it as `--handoff-options` verbatim, and `extract_rs`
    validates/merges it). If `handoffOptionsOverrideJson` is null, `RunDocumentCutter`
    derives the JSON from typed `Options.cleanLateLoad` (app path).
  - `ShizukuExploitRunner.run(..., handoffOptionsJson: String? = null)` replaces
    uncommitted `cleanLateLoad: Boolean = false` (last optional parameter — call sites
    using named arguments unaffected).
- `AndroidGhostlockRepository.kt` drops `cleanLateLoadEnabled` from its AIDL branching:
  it still holds the in-memory UI toggle field `cleanLateLoadEnabled` and builds
  `RunDocumentCutter.Options(cleanLateLoad = cleanLateLoadEnabled)` for timer and GhostLock
  cuts. For the Shizuku path it builds the
  `handoffOptionsJson` string via the same helper and passes it to `shizukuRunner.run(...,
  handoffOptionsJson = json)`. DirtyFrag cut leaves P3 off (as in batch B).
- UI switches (Run settings, in-memory like `safeModeEnabled`):
  - Label `Disable existing modules` / `停用现有模块` and summary `Run once, then turn off. Marks existing modules disabled; re-enable them in your root manager.` / `运行一次后关闭。会将现有模块标记为停用，完成后请在 Root 管理器中重新启用。` (final strings applied in batch B working tree 2026-12-29).
  - P5 adds **NO** UI switch (automatic on HONOR, §5 and §7).
  - Switch defaults `false` on process start (in-memory, same convention batch B
    used).

**CLI `execute.sh`:**
- `--clean-late-load` (P3 only; **P5 has no CLI flag**) sets a local shell boolean.
- In `--cut-run` argument assembly: append `--handoff-opt clean_late_load=true` when set.
- Under `MODE_SHELL -ne 0`: do not pass it and print
  `clean-late-load: ignored with --shell (no handoff runs in shell mode)`.

### 4.5 Vendor pack contents and non-HONOR behavior

**`vendor/oplus.sh` (D2 Choice B):**
- Contains `sg_log()` and `sgpatch_load()` moved **verbatim** from current `handoff.sh`
  (including `SGPATCH_DIR`, `SGPATCH_FORCE`, `oplus_security_guard` /
  `oplus_secure_guard` / `oplus_secure_guard_new` module-name detection, `secguard-patch`
  staging and module load logic — zero logic edits).
- Core `handoff.sh` keeps `sgpatch_load() { :; }` default stub (so running `handoff.sh`
  without packs in core-only tests still works) and the exact two call sites:
  `handoff_run` after `handoff_safe_mode`, and `ops.cpp` early prologue call (outside
  `handoff.sh`, unchanged).
- Both `$0.conf` writers keep emitting `SGPATCH_DIR` and `SGPATCH_FORCE` as today (and
  `timer.c` continues setting `g_sgpatch_dir` from `work.guard_assets`).
- `handoff_test.sh` gains first-ever host tests for `sgpatch_load`: guard module name in
  stub `/proc/modules` + present staged patch asset dir (asserts loader invoked and logs
  `present=oplus_... ... rc=<rc> readback=...`), guard absent (`present=none ... skip=no-guard`, no insmod), `SGPATCH_DIR`
  empty, and core-only stub no-op.

**`vendor/honor.sh` — two-gate model (D9, operator-decided):**

*Gate 1 (vendor gate, once per `handoff_run`):*
- `honor_vendor_gate_init()` called once from `handoff_run` (core sets
  `HONOR_VENDOR_ON=0` before calling it via `command -v honor_vendor_gate_init` so a
  missing pack always means closed gate):
  - `HONOR_VENDOR` default `auto`; only `auto`, `honor`, `none` accepted, anything else
    logs a warning and uses `auto`.
  - `none` → `HONOR_VENDOR_ON=0` (`reason=override-none`). `honor` →
    `HONOR_VENDOR_ON=1` (`reason=override-honor`).
  - `auto` reads brand/manufacturer/magic props once and decides `1` on HONOR brand or
    manufacturer (case-insensitive) or MagicOS marker, else `0`.
  - Logs one line: `[*] honor-vendor-gate profile=<value> brand=<...> manufacturer=<...> magic_ver_set=<0|1> decision=<honor|non-honor> reason=<...>`.
  - When `HONOR_VENDOR_ON=0`, returns without registering any hooks. `kernel_stp`
    presence is deliberately **not** consulted here.
- Core registers its own generic P3 hooks (when `CLEAN_LATE_LOAD=1`) into `pre_ksu` and
  `settle` **before** calling `honor_vendor_gate_init`, so `settle` runs P3 post before
  HONOR's `honor_post_settle` (guaranteeing P3's `ksud install`/`chmod` finish before P4
  calls `ksud`).

*Gate 2 (per-function applicability at execution time):*
Each hook function checks its own target state right when it runs and logs a single
`<tag> decision=apply|skip reason=<code>` line to `$LOG` (and to its summary `.txt` where
one exists). Uniform reason codes (so report analysis never has to read shell code):
- P2 (`honor_pre_load` → `hung_task_disarm`): sysctls writable; write `hung_task_panic=0`
  only if current value != `0` (`already-disarmed` skip otherwise); raise timeout only if
  `<120` or non-numeric (`timeout-ok` skip). Reasons: `sysctl-missing`, `sysctl-ro`,
  `applied`, `already-disarmed`.
- `hisecd` passive snapshot: read-only; always writes its non-empty `hisecd.txt` section
  on HONOR. Gate 2 selects contents: `pidof hisecd` non-empty → dump each PID's status
  fields (`present`); empty → write `hisecd_running=0` explicitly. Never signals
  `hisecd`, never touches `/proc/kernel_stp`.
- `honor-events.txt` DBs: per DB path checked for existence/readability at snapshot time
  → `ok` / `unreadable` / `absent`, always written into a non-empty `honor-events.txt`.
- P4 `handoff_policy_health_pre` (Gate 2 baseline):
  - Requires `/sys/fs/selinux` mounted (`context`/`access` nodes present),
    `SELPROBE_BIN` (defaulted from `HANDOFF_ASSETS_DIR/libselprobe.so`) executable and
    exits `0` (`PH_LAST_PROBE_RC=0`), and produces ≥8 of the 9 always-present context
    `rc=0` rows (`u:r:ksu:s0` may legitimately be `-22` before KSU loads).
  - If baseline invalid: write `policy-health.txt` with `baseline=invalid` and reason
    (`selinuxfs-missing` / `probe-missing` / `probe-exec-fail` / `probe-rows-low`), set
    `PH_BASELINE_OK=0`, still record logcat `unlabeled` pre count for observation, and
    return `0` cleanly.
- P4 `handoff_policy_health_post` (Gate 2 action):
  - Runs probe comparison and logcat post capture on HONOR (post non-`rc=0` rows counted
    as `unreadable`, never `context_diff`).
  - **Hard Gate 2 precondition for `sepolicy apply`:** `PH_BASELINE_OK=1` **AND** post
    probe executed cleanly (`PH_LAST_PROBE_RC=0` and post context `rc=0` rows ≥8) **AND**
    positive signal (`context_diff_count > 0` or `unlabeled_avcs_post > unlabeled_avcs_pre`)
    **AND** executable `ksud` found at **post** time (`KSU_KSUD_BIN` → `KSU_KSUD_PATH`
    default `/data/adb/ksud` → `HK_SAVED_KSUD`).
  - Status mapping in `policy-health.txt`:
    - `PH_BASELINE_OK=0` and logcat `unlabeled` count rose → `policy-health=observed-only`
      (`reason=baseline-invalid`, **zero** `sepolicy apply`); baseline invalid and no AVC
      rise → `policy-health=skipped-baseline-invalid` (also zero apply).
    - Baseline valid but post probe failed → `observed-only` (`reason=post-probe-invalid`,
      zero apply).
    - Baseline & post probe valid and positive signal, but `ksud` missing →
      `skipped` (`reason=ksud-missing`, zero apply).
    - Baseline & post probe valid, positive signal, `ksud` present → apply narrow rules,
      re-check after bounded wait, record `applied-improved` / `applied-still-failing`.
    - Valid post probe and no positive signal → `ok-noop` (with `context_unreadable_count` field as in batch B). (Post probes whose rows come back all `rc != 0`, e.g. all `EACCES`, are `post-probe-invalid` `observed-only` — see implementation note below.)

*Hook registration (only when `HONOR_VENDOR_ON=1`):*
- `handoff_hook_add pre_load honor_pre_load`:
  - P2 `hung_task_disarm` (moved into `honor.sh`, with Gate 2 write-if-needed above);
  - `hisecd` pre passive snapshot (`hisecd.txt` `pre-load` section);
  - `handoff_policy_health_pre` (P4 baseline Gate 2 above).
- `handoff_hook_add settle honor_post_settle`:
  - `honor_forensic_post`: `hisecd` post snapshot + `honor-events.txt` DBs (generic
    read-only `logcat`/`adb-state`/tombstones/sysinfo/`features` post files stay in core
    `handoff_generic_forensic_post` per D8);
  - `handoff_policy_health_post` (P4 post Gate 2 above).
- `handoff_hook_add post_fail honor_post_fail` (non-KSU outcome): runs
  `honor_forensic_post` and `handoff_policy_health_post` synchronously with their
  internal `timeout` bounds (P4 Gate 2 still applies — `post_fail` also runs before
  `restore_enforce`, so if KSU module actually loaded but our `Live` poll timed out, a
  valid positive health check can still help; otherwise `observed-only`/`ok-noop`).
- In P5 commit: `handoff_hook_add pre_load honor_hshield_load` (first hook on
  `pre_load`, before `honor_pre_load` — §5.1 — runs in-module
  `core_kallsyms` lookup and semantic checks so even `HONOR_VENDOR=honor` forced in a
  QEMU test on a kernel without `kernel_stp` skips instead of changing state).

- What moves where from `handoff.sh` (explicit function-by-function disposition):
  - Move to `vendor/honor.sh` (with Gate 2 adjustments above): `handoff_hung_task_disarm`, `handoff_hisecd_snapshot`,
    `honor-events` portion of `handoff_forensic_post` (split cleanly into core generic
    post forensics vs HONOR DB/section part), and the entire P4 block
    (`handoff_unlabeled_net_count`, `handoff_run_sel_probe`,
    `handoff_count_probe_diff`, `handoff_policy_health_pre`,
    `handoff_policy_health_post`) and its `PH_*` globals (P4 trigger/apply logic updated with Gate 2 `observed-only` precondition; P2 write-if-needed per D6).
  - Stay in core `handoff.sh` (D8 generic read-only): `handoff_logcat_snapshot`,
    `handoff_adb_state_snapshot`, tombstone/sysinfo/`features-post` generic snapshot
    code (`handoff_generic_forensic_pre` called directly by core in `handoff_run` step 1;
    `handoff_generic_forensic_post` registered once by core into `settle` and called once
    directly in the `elif` non-KSU branch — never both). If operator flips D8 to
    HONOR-only, all of these move into `honor.sh` too — noted as a one-block move.
  - Update `handoff.sh` top banner comment (lines 19–22, which still describe inline
    `hung-task disarm` in core) to describe generic forensics + vendor pack hooks.
  - Stay in core (D5 generic P3): `handoff_clean_late_load_pre`,
    `handoff_clean_late_load_post`; core registers them into `pre_ksu` and `settle` hooks
    at start of `handoff_run` when `CLEAN_LATE_LOAD=1`. (P3 pre still respects "KSU
    already `Live` → skip" because `pre_ksu` fires inside `handoff_ksu` after the
    `ksu_ready` early-return; also explicitly guard inside P3 pre against running if
    `CLEAN_P3_PRE_DONE=1`.)

---

## 5. P5 Steps A+B neutralization under this architecture (commit 2 of D16)

**Operator decision (2026-12-29): P5 neutralization is AUTOMATIC on HONOR with NO user
option anywhere** — no UI switch, no CLI flag (`execute.sh` has only `--clean-late-load`
for P3), no `handoff.options` key, and no `$0.conf` toggle variable. Operator rationale:
users cannot know these kernel modules' behavior better than us; if anything goes wrong
we fetch the exact firmware for that build and investigate and improve the code.
Passive `hisecd.txt` forensics also stay automatic on HONOR. Consequence: P5 adds **zero**
changes to `handoff_options.c`, `RunDocument`/`timer.c` JSON options, AIDL, Kotlin
`RunDocumentCutter.Options`, UI screens/strings, or `execute.sh` — it is purely a HONOR
pack hook plus staged helper binaries.

### 5.1 Shell loader — `vendor/honor.sh` `honor_hshield_load` (~30 lines, modeled on `sgpatch_load`)

Registered via `handoff_hook_add pre_load honor_hshield_load` (registered **before**
`honor_pre_load` inside `honor_vendor_gate_init`, so **only when Gate 1 `HONOR_VENDOR` is
open**). Runs synchronously on `pre_load` (before `safe_mode`/`sgpatch_load`/KSU
late-load, in the handoff permissive window with `sig_enforce` already `0`).

**Why `pre_load` and not `post_ksu_live` (measured in product AMG QEMU 2026-12-29):**
the earlier draft placed P5 on `post_ksu_live` assuming SELinux is still permissive
after `ksu_ready`. Running the product script on exact AMG Image proved otherwise:
KSU's `kernelsu_init` runs `setenforce(true)` during `late-load`, so P4's pre probe
in `pre_load` succeeded (`baseline=valid ctx_checked=9 probe_runner_rc=0`) while after
KSU `Live` the post probe became invalid and `honor_hshield_load` could not even
`stat` its `.ko` (`[ -f "$ko" ]` false under Enforcing → spurious `no-asset`). Moving
P5 to `pre_load` runs `insmod` at measured `enforce=0` (verified `P5-PRELOAD-DONE
enforce=0` and `insmod rc=0`), and as a bonus silences `kernel_stp` before KSU's own
module load so KSU's load-time STP report is also suppressed. `pre_load` also runs
on HONOR Magisk handoff attempts, so P5 is not limited to KSU target success. Steps,
all cheap shell like `sgpatch_load` (module presence check reads
`${KSU_PROC_MODULES:-/proc/modules}` and `${KSU_PROC_ROOT:-/proc}` so host stubs
override cleanly):
1. If `grep -q '^kernel_stp ' /proc/modules` is false AND `[ ! -e /proc/kernel_stp ]`
   → log `HSHIELD skip reason=module-absent`, write/append `$DEBUG_DIR/hshield.txt`
   (`chmod 644`, best-effort on `[ -n "${DEBUG_DIR:-}" ]`), return 0.
2. If `grep -q '^hshield ' /proc/modules` → log `HSHIELD skip reason=already-loaded`
   (per-boot idempotency on repeat runs in same boot), also write that line to
   `hshield.txt` when `DEBUG_DIR` is non-empty, return 0.
3. `ko="$HANDOFF_ASSETS_DIR/hshield-$(uname -r).ko"`; if `[ ! -f "$ko" ]` → log
   `HSHIELD skip reason=no-asset release=$(uname -r)`, write line to `hshield.txt`,
   return 0. (Exact-release filename match because AMG kernel enforces `vermagic`; any
   other HONOR build cleanly does nothing here until we build and verify an asset for
   its exact Image and module layout.)
4. `timeout 5 insmod "$ko" >>"$LOG" 2>&1` (`insmod` path `${KSU_INSMOD_BIN:-insmod}` overridable
   for host stub tests only), capture `rc=$?`.
5. Readback: `timeout 2 dmesg 2>/dev/null | command grep 'HSHIELD' | tail -n 20` written to
   `$DEBUG_DIR/hshield.txt` together with `insmod_rc=$rc` and `release=...` (`chmod 644`),
   plus a one-line summary to `$LOG` (`HSHIELD insmod rc=... readback=...`).
6. Also append the last 20 `HSHIELD` dmesg lines (or the `skip` line) to `$LOG` so timer
   handoffs — whose root script leaves `DEBUG_DIR` unset (`timer.c` never sets `DEBUG_DIR`,
   only `ops.cpp` does) and therefore write no `.txt` files — still record full readback
   in the log. Always `return 0`. Never touches `enforce`, never unloads anything, never
   sleeps for settle (≤ ~8 s worst-case hard `timeout` cap across commands, target < 1 s
   typical). Hook runner catches non-zero with `|| handoff_log ...`.
   Report zip needs zero Kotlin changes: `RunLogStore` `zipDir` archives every file in the
   run dir recursively, so a top-level `hshield.txt` (GhostLock `DEBUG_DIR` is the run's
   debug dir) is included automatically.

### 5.2 Helper LKM `tools/honor_shield/hshield.c` — `sgpatch.c` patterns in kernel C

- **Build & layout (`tools/honor_shield/` in fork):**
  - Files mirror `tools/secureguard_patch/`: `hshield.c`, `Makefile`, `build.sh`
    (`<ack-tree> <image-config> <localversion> <outdir>`), `build-assets.sh`
    (`--check` mode supported, verifies shipped `.ko` `.gnu.linkonce.this_module` size).
  - Native kbuild build against target Image IKCONFIG (`6.1.157-android14-11-g2646292297b1`
    Image), clang 22 (dynamic SCS / PAC rule learned from `sgpatch`), `-DCONFIG_DEBUG_INFO_BTF_MODULES`
    so `struct module` BTF fields match, exact `LOCALVERSION` so `vermagic` matches AMG
    target, `CONFIG_MODULE_SIG=y` fields kept / `MODULE_SIG_ALL` off (same as `sgpatch`).
  - `build-assets.sh` gates staging on: `modinfo -F vermagic` equals exact target vermagic,
    `.gnu.linkonce.this_module` size equals AMG retail `kernel_stp.ko`'s `.gnu.linkonce.this_module`
    size (the exact `sgpatch` `verify()` check that catches `struct module` layout drift),
    and `llvm-readelf -r` check of `this_module` relocations.
  - **MODVERSIONS note (checked):** AMG `kernel_stp.ko` carries a populated `__versions`
    (`0xc00` bytes, so `CONFIG_MODVERSIONS=y`), whereas `sgpatch`'s `build.sh` runs only
    `modules_prepare` (no tree `Module.symvers`) with `KBUILD_MODPOST_WARN=1` and emits an
    **empty `__versions`** section. AMG's loader accepted that exact recipe in the P5
    param-passing QEMU prototype gate, so copy `sgpatch`'s `KBUILD_MODPOST_WARN=1` recipe
    unchanged and assert in QEMU that product `hshield.ko` loads (`insmod rc=0`) with no
    `disagrees about version` refusal. `mutex_trylock` and `msleep` are standard exported
    kernel symbols called as normal extern C imports.
  - `module_init(hshield_init)` with **no `module_exit`**: when `module_init` returns `0`
    the module stays resident inert (`exit` NULL → `[permanent]`). When `module_init`
    returns non-zero the kernel frees/unloads it immediately — so we never ship a resident
    module that did nothing.

- **Symbol lookup inside kernel (no `module_param` at all, no userspace helper):**
  - Locate `struct module *` named `"kernel_stp"` by walking module list with the same
    pointer sanity guard pattern `sgpatch.c` uses (`sg_ptr_ok`), then look up data and
    function symbols in `kernel_stp`'s own `core_kallsyms` using `sgpatch.c`'s
    `sg_module_symbol` pattern (`ks->num_symtab` bounded 1..5000, `st_shndx != SHN_UNDEF`,
    exact name match — finds `LOCAL` `b`/`d` static symbols, KASLR already applied by
    kernel). **No built-in `vmlinux` fallback:** if `kernel_stp` is not a loaded module in
    the module list, skip both steps (`reason=module-not-found`) and return `-ENOENT`
    (`kallsyms_lookup_name` is unexported on GKI 6.1 and must not be referenced).
  - Data-address sanity: every resolved data symbol address must lie **within
    `kernel_stp`'s own core module memory range** (`mod->core_layout.base` to
    `base + mod->core_layout.size`) and be
    8-byte aligned (`kobj_slot` 8-byte pointer alignment, mutex pointer alignment as
    appropriate) — otherwise that step skips with `reason=range-check`.

- **Step A (`kobj_slot` NULL silencing) — semantic guard check before write:**
  - Resolve both `g_kernel_stp_kobj` and `kernel_stp_upload` via `core_kallsyms`.
  - Check `kernel_stp_upload` code contains a **`cbz` instruction** (`(insn & 0x7f000000) == 0x34000000`
    — covers 32- and 64-bit `cbz`, excludes `cbnz` via bit 24 in mask) within its first
    **16 instructions** (`u32` words read via `READ_ONCE`, each instruction pointer
    checked within module core range — verifying `kernel_stp_upload` really has its
    early NULL-branch guard on this build, the same role as `sgpatch`'s prologue check).
  - Check current slot value `READ_ONCE(*(void **)slot)` is either NULL or a plausible
    kernel pointer (`((unsigned long)v >> 48) == 0xffff`). If plausible and non-NULL:
    `WRITE_ONCE(*(void **)slot, NULL)` and verify `READ_ONCE(*(void **)slot) == NULL`
    → Step A newly applied. If slot was already NULL at entry → log `step=A state=already-null`
    (does **not** count as newly applied on its own; only an actual non-NULL→NULL
    transition counts as `a_applied`, so if Step B also did nothing the module returns
    `-ENOENT` and unloads rather than lingering for an effect someone else produced).
    Otherwise skip Step A with logged `reason`.

- **Step B (scanner list detach) — non-deadlocking bounded lock:**
  - Resolve `g_stp_scanner_node` and `stp_scanner_list_lock` via `core_kallsyms` + range
    checks.
  - Acquire lock with **`mutex_trylock` + `msleep` loop** (`mutex_trylock` and `msleep`
    called as normal exported `extern` C functions — direct `bl` relocations, KCFI-safe):
    up to 25 attempts × 20 ms (≤ 500 ms total) instead of blocking `mutex_lock`. On
    failure → skip Step B (`reason=lock-busy`), never sleep uninterruptibly in
    `module_init`.
  - Under lock: bounded walk from `head->next` (hard cap 64 nodes; stop on `p == head` or
    on `((unsigned long)next >> 48) != 0xffff` non-kernel-VA pointer — never an unbounded
    `list_for_each`), then `WRITE_ONCE(head->next, head); WRITE_ONCE(head->prev, head);`,
    `mutex_unlock`. Original nodes' neighbor links left intact (orphan chain stays
    list-valid). Never `kfree`, never `kobject_put`, never `list_del` nodes ourselves.
  - Log `HSHIELD step=B ok drained=<n>` (or `step=B skip reason=...`).

- **Module return policy (clean per-boot footprint, mirrors `sgpatch_init`):**
  - If **at least one step** applied (`a_applied || b_applied`): log
    `HSHIELD-OK a=<0|1> b=<0|1> drained=<n>` and `return 0` — helper stays resident inert
    `[permanent]` with no hooks/timers/sysfs/proc files of its own.
  - If **neither step** applied: log `HSHIELD-SKIP a=<reason> b=<reason>` and
    **`return -ENOENT`** — kernel loader automatically unloads and frees `hshield`
    immediately, so no helper module appears in `/proc/modules` afterwards. `honor.sh`
    records `insmod` non-zero rc and the `HSHIELD-SKIP` dmesg line in `hshield.txt` and
    continues handoff unaffected.
  - **Scope boundary:** Steps A+B only (Step C `rootscan` timer/work/notifier code is **not
    compiled** into this file at all). Never touches `rainbow` or `libc_sec_dlkm`, never
    patches `.text`, never writes `/proc/kernel_stp`, never calls `root_scan_pause()`.

### 5.3 `stageGuardAssets` changes (Kotlin)
Currently:
```kotlin
val sgpatch = SgpatchAssets.stage(appContext, dir)
val helper = GuardHelperAssets.stage(appContext, dir)
return if (sgpatch != null || helper != null) dir.absolutePath else null
```
Change to also stage handoff helper files into `dir`:
- Copy `libselprobe.so` from `appContext.applicationInfo.nativeLibraryDir` into `dir`
  (atomic temp-file rename, `setReadable(true, false)`, `setExecutable(true, false)`).
- In P5 commit also call a small `HshieldAssets.stage(context, dir)` (exact mirror of
  `SgpatchAssets.stage`: copies bundled flat `modules/hshield-*.ko` assets into flat
  `dir/hshield-<release>.ko` with byte-compare rewrite-only-when-different semantics —
  only 1 `.ko` bundled in first build, a few KB). `honor_hshield_load` then looks for
  exact flat filename `hshield-$(uname -r).ko`.
- Return `dir.absolutePath` when **any** staged item succeeded (`libselprobe.so` is
  bundled for every device, so `work.guard_assets` becomes non-null for every normal
  run — that also makes `sgpatch_dir` non-null point to a dir without `sgpatch` files,
  which is harmless: `sgpatch_load` looks for `sgpatch-$kmi.ko` inside it, fails its
  `[ -f "$sg_ko" ]` check cleanly and skips; verify in `sgpatch` host tests).

## 6. Non-HONOR and endgame behavior matrix (what we guarantee)

| Feature | Gate 1 open (`HONOR_VENDOR` → HONOR; subject also to each row's Gate 2) | Gate 1 closed (`auto` non-HONOR / `HONOR_VENDOR=none`) | `--shell` (any vendor) |
|---|---|---|---|
| P1 `ksu_state` `err` vs `none` | active | active (generic bug fix) | not run (`handoff_run` never called) |
| P2 `hung_task_panic` / timeout sysctl write | Gate 2 writes only when needed (`hung_task_panic` != 0 → 0; timeout < 120 → 120) | **never runs — zero sysctl writes** | not run |
| `sgpatch_load` | runs at unchanged call sites (self-skips if no OPPO guard module) | runs at unchanged call sites (self-skips `present=none` unless OPPO guard present) | not run from `handoff_run` (`ops.cpp` early prologue `sgpatch_load` runs as before — pre-existing behavior unchanged) |
| Generic read-only forensics (D8: `logcat`, `adb-state`, tombstones, `features`) | pre + post in settle window | pre + post in settle window (read-only, bounded `timeout`, `chmod 644`) | not run |
| `hisecd.txt`, `honor-events.txt` | written passive | **never read or written** | not run |
| P4 probes + `sepolicy apply` | probes run when Gate 2 baseline check passes; `sepolicy apply` only with valid pre+post probes + positive signal + `ksud` found (else `observed-only`/`skipped`/`ok-noop`) | **never runs — no probes, no `sepolicy apply`** | not run |
| P3 `Clean late-load` | runs only when `CLEAN_LATE_LOAD=1` and KSU not already `Live` | runs only when `CLEAN_LATE_LOAD=1` and KSU not already `Live` (D5) | not run; CLI prints ignored message |
| P5 helper `.ko` (automatic, NO user option) | loads automatically on `pre_load` when Gate 2 passes (in-module `core_kallsyms` + `cbz`/range checks, exact release `.ko` asset staged, not already loaded, at least one step resolved); otherwise logs `skip` reason | **hook not registered; never loads** | not run |

---

## 7. User-facing strings (instructive rule)

- P3 keeps its batch B strings (`clean_late_load_label` / summary in EN and zh), already
  reviewed as instructive.
- **P5 has NO user-facing strings at all** (operator decision: automatic on HONOR, no UI
  switch, no CLI flag, no dialog). Users are told nothing about `kernel_stp` internals in
  UI; all P5 actions, timings and skip reasons are written to `$LOG` and `hshield.txt`
  for us to read in the report zip.

---

## 8. Test and gate plan

### Host gates (run for each commit)
1. NDK builds `make -C src ghostlock timer selprobe` with **0 warnings from new/modified code** (`source env.sh`; pre-existing
   `vrko_tag.c` 2 warnings baseline unchanged).
2. `make -C src lint-tidy` and `make -C src native-host-tests` (add host tests for
   `handoff_options.c`: defaults, explicit `true`/`false`, string `"yes"` rejected, integer `1`
   rejected, unknown key rejected, NULL/absent `options` → defaults, deterministic
   output bytes).
3. `run_document_test.cpp` updated: top-level `clean_late_load` removed; `handoff.options`
   parsing tests; unknown `handoff` key still refused; `handoff.options` bad type refused.
   Timer `parse_timer_run_document` coverage via host-compilable test or existing timer
   host harness if present (otherwise verified through `test_execute_cli.py` + QEMU).
4. `handoff_test.sh` (extend existing cases 1–29):
   - Mode A: core-only `handoff.sh` without vendor packs → `sgpatch_load` stub no-op,
     all hook lists empty → `handoff_run` completes cleanly.
   - Mode B: concatenated core+`oplus`+`honor` with Gate 1 closed:
     - explicit `HONOR_VENDOR=none`, and `HONOR_VENDOR=auto` with non-HONOR stub `getprop`
       — **even with a fake `kernel_stp` line in stub `/proc/modules`** (proves
       `kernel_stp` does not open Gate 1);
     - default run: **zero writes** to `hung_task_panic`/`timeout` fixtures, no
       `policy-health.txt`, no `hisecd.txt`/`honor-events.txt`, no `hshield` load; generic
       read-only forensics files present and `chmod 644`;
     - `CLEAN_LATE_LOAD=1` (P3 generic outside Gate 1, D5): P3 pre/post work, no P4 apply;
     - default run in P5 commit: P5 never attempts to load on Gate-1-closed devices
       (`insmod` stub for `hshield` never called, no `hshield.txt`).
   - Mode C: concatenated script with Gate 1 open (`HONOR_VENDOR=honor` override and
     `HONOR_VENDOR=auto` with stub `getprop` brand=HONOR — never forcing it on real
     non-HONOR hardware in device tests):
     - P2 Gate 2: fixture `hung_task_panic` starts at `1` → writes `0`; starts at `0` →
       leaves `0` with `wrote=0` / `already-disarmed` reason;
     - P4 Gate 2 healthy cases (all existing batch B cases run under Gate 1 open):
       `ok-noop`, positive AVCs `applied-improved`, `HARNESS_P4_STAY=1`
       `applied-still-failing`, context-flip `context_diff_count=1`, post `EACCES`
       counted as unreadable not diff (`ok-noop`, no apply);
     - **new P4 Gate 2 negative cases:**
       - `selprobe` unavailable/fails pre while logcat `unlabeled` count rises →
         `policy-health=observed-only` and **0** `sepolicy apply` calls;
       - `selprobe` pre valid, post run fails (probe stub variant exiting non-zero on
         second run) → `policy-health=observed-only` (`reason=post-probe-invalid`),
         **0** apply;
       - valid pre+post probes + positive signal, but all `ksud` paths non-executable →
         `skipped` (`reason=ksud-missing`), **0** apply;
     - `CLEAN_LATE_LOAD` pre runs before `settle` post; KSU already `Live` skips P3.
   - `sgpatch_load` new host tests (D2): present/absent OPPO guard module in stub
     `/proc/modules`, staged `sgpatch` asset presence/absence, `SGPATCH_DIR` with only
     `libselprobe.so` → clean skip, no syntax/runtime errors, `present=none` log line.
5. `python3 tools/test_execute_cli.py`: update for `--clean-late-load` via
   `--handoff-opt` and assert `--shell` no-op + printed message (P5 has no CLI flag to test).
6. `tools/extract_rs` `cargo test --offline --manifest-path tools/extract_rs/Cargo.toml`:
   replace `clean_late_load_run_json_flag` test with `handoff_opt` and `--handoff-options`
   JSON merge tests asserting `handoff.targets` preserved and `handoff.options` merged.
7. Gradle `:app:assembleDebug :app:testDebugUnitTest` full unit suite green; add unit test
   coverage for `RunDocumentCutter` emitting `--handoff-options` JSON and
   `stageGuardAssets` staging `libselprobe.so`.
8. `tools/cmp_disasm.py` vs clean pre-Phase-4 baseline binaries (with `LLVM_OBJDUMP`
   explicitly exported): all route target instruction counts unchanged. With P3 removed
   from `RuntimeConfig` and `clean_late_load` removed from `RunDocument` env plumbing, the
   two `adrp` fold-only `SHAPE-DIFF`s from batch B should disappear — verify and report
   exact instruction and `bl`/`svc` counts either way.

### QEMU gates
- **AMG QEMU bench (`hshield` product mode)** in private repo (extends existing QEMU
  HONOR bench `hshield` mode, raw QEMU logs kept out of the curated committed archive):
  - boot exact AMG `Image` + `precompiled_sepolicy` + signed HONOR module suite +
    KSU LKM, with the **product** `honor.sh` + core `handoff.sh` and staged
    staged `hshield-<release>.ko` asset in the guest (`guard-assets`);
  - run product `handoff_run` with `HONOR_VENDOR=auto` (HONOR props in guest) and NO option — P5 runs automatically on Gate 1 open;
  - positive verify: `honor_hshield_load` runs automatically on `pre_load` (permissive `enforce=0`),
    `insmod` returns `0` and `/proc/modules` shows `hshield ... [permanent], Live`,
    `hshield.txt` present `chmod 644` with `HSHIELD-OK`; pre-shield module load (`hd1`)
    emits STP upload while post-shield module load (`hd2`) emits **zero**
    `event upload finished` and `/proc/kernel_stp` trigger produces 0 uploads; KSU stays
    `Live`, Enforcing restored (`enforce=1`), 0 Oops/BUG/panic, clean poweroff;
  - in-module fail-closed / auto-unload verify: in a separate harness build of `hshield.c`
    compiled with a harness `-D` wrong symbol lookup name (shipped source keeps **zero**
    `module_param` options), neither step resolves/applies → `module_init` returns
    `-ENOENT` and `/proc/modules` contains **no** `hshield` afterwards (kernel unloaded
    helper cleanly);
  - negative QEMU sub-cases:
    - Gate 2 asset miss (stage dir without matching `hshield-<uname-r>.ko`) → hook runs
      shell check, logs `HSHIELD skip reason=no-asset`, never calls `insmod`, handoff
      still reaches `restore_enforce` cleanly;
    - Gate 1 closed (`HONOR_VENDOR=none` override in harness) → hook not registered,
      neutralization does not run and baseline STP uploads still occur.
- Timer QEMU smoke (non-AMG or AMG timer route) to verify `timer.c`'s `$0.conf` writer emits
  `HANDOFF_ASSETS_DIR` and `handoff.options` block and handoff completes.

### diting real-device gates (no flashing; `adb -s cb7548c8` only)
- Fresh boot (or clean boot state), `su` available, CPU hold `0-7` where needed:
  1. **Default GhostLock app run:** `state=completed`, `handoff=ok`, no `signal=`
     interruption, `enforce=1`. Because diting is Xiaomi:
     - `HONOR_VENDOR=auto` resolves `HONOR_VENDOR_ON=0` (`decision=non-honor` in log);
     - `hung_task_panic` unchanged from pre-run value (assert read-back before/after);
     - **no** `hisecd.txt`, **no** `honor-events.txt`, **no** `policy-health.txt`;
     - generic read-only files present and `run-as` readable.
  2. **UI P3 toggle ON run:** toggle `Disable existing modules` (zh `停用现有模块`) switch via `checkable=true` node,
     run → `$0.conf` contains `CLEAN_LATE_LOAD='1'` (note new quoting format `'1'` in
     `$0.conf` — tests and verifiers read key=value semantically, not `CLEAN_LATE_LOAD=1`
     literal without quotes), run completes `handoff=ok`, `enforce=1`.
  3. **Non-HONOR P5 inertness proof (P5 commit, no user toggle exists):** default
     Xiaomi diting run (`HONOR_VENDOR=auto` → Gate 1 closed) completes cleanly, P5 hook
     not registered, `/proc/modules` has no `hshield`, no `hshield.txt` written,
     `enforce=1`, and `$0.conf` contains no P5 variable. Never force
     `HONOR_VENDOR=honor` on diting outside controlled host tests (and never `insmod`
     an AMG-mismatched helper on diting).
  4. **Timer backend spot check:** run timer handoff once (on diting KSU already `Live`
     from `boot_a` so it exercises `ksu_ready` skip path — do **not** flash stock
     `boot_a` to force a fresh timer load) → assert `timer` `$0.conf` now contains
     `HANDOFF_ASSETS_DIR` and `CLEAN_LATE_LOAD`, and P4 on diting (non-HONOR) is skipped
     by design. Fresh-load timer behavior gated in QEMU only (no flashing).
  5. **`--shell` spot check:** via `execute.sh --shell --clean-late-load` (proper CPU hold
     `0-7`, stayon) → confirms printed ignored message, interactive uid-0 shell works,
     no handoff hook side effects, exit restores cleanly per `--shell` semantics.
  6. **SAF report zip export:** `导出报告` → `不附加，直接导出` → `保存`; verify zip
     contains expected non-empty `.txt` files for HONOR-inactive mode.
- Clean all test fixtures from `/data/local/tmp` and `/sdcard/Download`, dismiss HyperOS
  updater dialog with BACK only (never tap update), leave diting Enforcing (`enforce=1`).

### NAS build provenance
Every APK build pushed to `ghostlock-builds/<date>-<topic>/` on NAS with `BUILD.txt`
recording branch, commit (or base + uncommitted note), versionCode, size, md5, sha256,
verified items and explicitly unverified items (e.g. P5 real HONOR hardware behavior
remains gated on Phase 3 reporter bundle), hash-verified copy (`cmp`/`md5sum`).

---

## 9. Commit sequence (only on explicit operator approval per commit)

1. **Commit 1 (fork `document`):** `refactor(handoff): add vendor packs, hooks and options transport`
   - Build-time pack concatenation (`handoff.sh` + `vendor/oplus.sh` + `vendor/honor.sh`).
   - `sgpatch_load`/`sg_log` verbatim move + host tests.
   - Hook registry (`pre_load`, `pre_ksu`, `post_ksu_live`, `settle`, `post_fail`) and
     generic `handoff.sh` cleanup: P2 and P4 and `hisecd`/`honor-events` moved to
     `vendor/honor.sh` under two-gate model (`HONOR_VENDOR` Gate 1 + per-function Gate 2); P1/P6/generic fixes stay in
     core; generic read-only forensics placement per D8.
   - `handoff.options` + `handoff_options.c` shared serializer + `HANDOFF_ASSETS_DIR`
     from `work.guard_assets` (fixes timer `SELPROBE_BIN` gap) + `libselprobe.so`
     staging in `stageGuardAssets`.
   - Generic Shizuku AIDL `runExploitWithOptions` (`= 10`, reusing uncommitted slot);
     `extract_rs` `--handoff-opt` / `--handoff-options`; `execute.sh --clean-late-load`
     on top.
   - Plan doc updates (`handoff-vendor-packs-plan.md` implementation record +
     cross-reference note in `honor-post-late-load-plan.md`).
   - Full host + diting gates green before asking operator to approve commit; push NAS
     APK with `BUILD.txt`.
2. **Commit 2 (fork `document`, after P5 review and QEMU gate):**
   `feat(handoff): silence HONOR STP reporting automatically on HONOR`
   - `tools/honor_shield/` (`hshield.c` Steps A+B only with in-kernel `core_kallsyms`
     lookup and semantic checks, zero `module_param`, `build.sh` + `build-assets.sh`
     modeled on `tools/secureguard_patch`), prebuilt AMG
     `6.1.157-android14-11-g2646292297b1` flat asset
     `app/src/main/assets/modules/hshield-6.1.157-android14-11-g2646292297b1.ko` +
     `HshieldAssets` + `stageGuardAssets`.
   - `honor.sh` registers `honor_hshield_load` on `pre_load` automatically
     whenever Gate 1 (`HONOR_VENDOR`) is open; **zero** changes to `handoff_options.c`,
     AIDL, `RunDocumentCutter.Options`, UI screens/strings or `execute.sh` (P5 has no user
     option). Adds `hshield.txt` output file into report zip.
   - QEMU product-chain P5 gate + diting non-HONOR inertness gate + NAS APK + `BUILD.txt`.
   - Track prebuilt `app/src/main/assets/modules/hshield-<uname-r>.ko` directly in git
     (fork `.gitignore` has no `*.ko` rule, same as `sgpatch-<kmi>.ko` assets).

**Other Phase 4 open item before Phase 3 (unchanged):** AMG `honor` store entry + Tier-1
`--vendor honor` product integration bench in the private root repo (tracked in
`honor-post-late-load-plan.md`, does not touch dirty `qemu-ghostlock-full*` files).

---

## 10. Risks and mitigations

| Risk | Mitigation |
|---|---|
| Refactoring working `sgpatch` breaks OPPO guard patching order/idempotency | Verbatim function move; call sites and order unchanged; core stub only used when pack absent; `oplus.sh` concatenated before prologue runs; new host tests for `sgpatch_load`; early `ops.cpp` prologue call preserved. |
| Timer fake-cred or KDP domain cannot execute `libselprobe.so` staged in `workDir` | All runs happen before `restore_enforce` while SELinux is permissive; stage into `work.guard_assets` exactly where `ksud`/helper binaries already run from; verified on diting timer spot check and QEMU. |
| P5 `insmod` or hook work delays handoff past native teardown (`SIGTERM`) | P5 runs once in fast synchronous `pre_load` (bounded `timeout 5` on `insmod`, Step B lock wait capped at 25×20 ms in kernel, target < 1 s typical); heavy forensics + P4 stay in joined `settle` subshell overlapping the existing 3 s `ks_settle` window (proven pattern on diting); never detached. |
| `$0.conf` quoting regression (`KEY='1'` vs `KEY=1`) | Core shell sources `$0.conf` so `'1'` and `1` both set value `1` (already written `shell_quote` style); host tests source `$0.conf` and check shell values, not raw text literal without quotes. |
| AIDL transaction mismatch with old Shizuku service APK | `= 10` was never in any committed/released build; `= 2` `runExploit` untouched; app and Shizuku service ship in the same APK. |
| P5 helper `.ko` load hangs or fails on a different `kernel_stp` build | Exact-`uname -r` asset filename check prevents load on other kernel releases; inside `hshield.c` module-range checks + `kernel_stp_upload` `cbz` check + bounded `mutex_trylock` prevent wrong-slot writes and uninterruptible lock deadlocks, and `module_init` returns `-ENOENT` on no-op so kernel unloads helper cleanly. QEMU AMG gate runs product `hshield.c` (not only prototype) before shipping. |

---

## 11. Open checks to close during implementation (not design blockers)

1. ~~`.ko` git tracking~~ **Resolved while drafting:** fork `.gitignore` has no `*.ko`
   rule and `app/src/main/assets/modules/sgpatch-*.ko` are tracked directly in fork git.
   `hshield-<uname-r>.ko` lives flat in `app/src/main/assets/modules/` alongside them.
2. ~~Helper extern-call mechanism~~ **Resolved while drafting:** QEMU gate `hshield.c`
   already calls exported `mutex_lock`/`mutex_unlock` as normal C extern imports (direct
   `bl` relocations resolved by kernel loader at `insmod`, no function-pointer params).
3. ~~Where `handoff_options_kv` / `handoff_assets_dir` live so `RuntimeConfig` and
   `g_exploit_session` layout never change~~ **Resolved 2026-12-29 review:** fixed-size
   file-scope static buffers in `runtime_config.cpp` (outside both structs — `handoff_targets`
   was itself inside `RuntimeConfig`), with `cmp_disasm.py` still run as the gate.


---

## 12. Commit 1 implementation record (2026-12-29, uncommitted pending approval)

### Small implementation facts settled while coding (all within plan intent)
- **`--stamp-run` would have dropped `handoff.options` (found and fixed):**
  `tools/extract_rs/src/cut.rs` `stamp_run_document` replaced the whole `"handoff"`
  node with `handoff_targets_node(...)`, discarding `"options"` written earlier by
  `--cut-run --handoff-opt/--handoff-options` (the path `execute.sh` and CLI use).
  Changed `stamp_run_document` to set `"targets"` inside the existing `handoff`
  object so `options` survives; regression test added in `cut.rs` and end-to-end
  CLI test in `tools/test_execute_cli.py` cases 6–7.
- **`pre_ksu` hook exact placement:** placed at batch B's existing
  `handoff_clean_late_load_pre` call site in `handoff_ksu` — after `ksu_ready`
  early return, `ksu_state = err` refusal (`rc 5`), `loading` wait branch, and
  `[ ! -x "$hk_src" ]` check, after the `/data/local/tmp` exec copy is prepared.
  Invoked as `handoff_run_hooks pre_ksu "$hk_src" "$hk_run"`, matching
  `handoff_clean_late_load_pre`'s existing `$1`/`$2` signature (source and exec
  copy for `restorecon`) with zero P3 body edits. `CLEAN_P3_PRE_DONE` guard kept.
- **`honor_pre_load` ordering vs generic pre forensics:** core step 1 runs
  `handoff_generic_forensic_pre` (`logcat-pre.txt`, `adb-state-pre.txt`), then
  `pre_load` (`honor_pre_load` = P2, `hisecd` pre, P4 pre). P4 pre therefore finds
  `logcat-pre.txt` already on disk and reuses it rather than running a second
  pre-load logcat capture (previously P4 pre ran after `forensic_pre` too). P2
  moves from before `logcat-pre` to after it — read-only log capture, P2 still
  runs well before `sgpatch_load` and any late-load.
- **P4 all-unreadable post probe status:** post probe rows with `rc=-13`
  (`EACCES`) still count into `context_unreadable_count` and never into
  `context_diff_count` (batch B rule kept); because post `rc=0` context rows are
  `< 8` (`post_context_rc0=0`), the post probe is invalid under D7's strict Gate 2
  and `policy-health.txt` records `policy-health=observed-only
  reason=post-probe-invalid` with `sepolicy_apply_count=0` (still never applies
  rules). Host case `p4_ctx_eacces` updated to assert this stricter outcome.
- **Files added for Commit 1:** `src/core/handoff/vendor/oplus.sh`,
  `src/core/handoff/vendor/honor.sh`, `src/core/handoff/handoff_options.{c,h}`,
  `src/core/tests/handoff_options_test.c`,
  `app/src/main/kotlin/com/sesame/app/data/SelprobeAssets.kt`,
  `app/src/test/kotlin/com/sesame/app/data/HandoffOptionsPlumbingTest.kt`, plus
  this plan doc. All other changes are edits to the files already listed in §4
  and §9 (`RunDocumentCutter.kt` gained `handoffOptionsCommandArgs` pure helper
  for unit testing).
- **P3 UI strings:** final operator-approved wording applied in `strings.xml`
  and `values-zh/strings.xml`: label `Disable existing modules` / `停用现有模块`;
  summary `Run once, then turn off. Marks existing modules disabled; re-enable
  them in your root manager.` / `运行一次后关闭。会将现有模块标记为停用，完成后请在
  Root 管理器中重新启用。`. Parent doc updated to match.

### Gate results (Commit 1 candidate APK, md5 `ceaa0bb4356820fb3eca21ef3884ceec`)
- **Host:** NDK `ghostlock`/`timer`/`selprobe` 0 warnings from new/modified code;
  `make lint-tidy` exit 0; `make native-host-tests` all pass (incl. new C
  `handoff_options_test` and updated `run_document_test`); `handoff_test.sh` all
  cases pass (core-only, Gate 1 closed, Gate 1 open, 3 new P4 Gate 2 negatives,
  `sgpatch_load` tests, hook registry safety/args/failure tests, `HONOR_VENDOR`
  `none`/invalid/MagicOS tests, P3 skipped on `ksu_state=err`); Rust `cargo test
  --offline` pass; `python3 tools/test_execute_cli.py` ALL PASS; Gradle
  `:app:assembleDebug` and full `:app:testDebugUnitTest` pass.
- **`cmp_disasm` vs pre-Phase-4 baseline (`c414f26a`):** zero `SHAPE-DIFF` (batch
  B's two `adrp` fold-only `SHAPE-DIFF`s are gone — `RuntimeConfig` and
  `ExploitSession` layout unchanged). Checked route functions show identical
  instruction counts and shape (`181 / 446 / 495 / 386 / 211` instructions, only
  `LAYOUT-SHIFT` annotated address operands differ). `RESULT: FAIL` is only the
  known `MISSING` symbols absent in both binaries (`run_main_route_threads`,
  `multicast_owner_worker`, `multicast_waiter_worker`).
- **OnePlus PKX110 (`e9b70795`, 6.6.66, `oplus_secure_guard_new`, `green`):**
  real app timer handoff via Shizuku with this APK: run `state=completed`,
  `timer verdict=0`; `sgpatch_load` (now in `oplus.sh`) loaded
  `sgpatch-android15-6.6.ko` `rc=0` with `3 handler(s) patched` and exact
  `d503245f d2800000 d65f03c0` readbacks; `sgpatch` Live in `/proc/modules`;
  Gate 1 `brand=OnePlus ... decision=non-honor reason=non-honor-props`, zero P2/P4
  lines; timer `$0.conf` has `HANDOFF_ASSETS_DIR`, `CLEAN_LATE_LOAD='0'`,
  `SGPATCH_DIR`; `guard-assets/libselprobe.so` staged executable (mode 777 from
  service copy + `setExecutable`, readable/executable by root script); SELinux
  `Enforcing` restored. Note: two preliminary direct-shell timer attempts before
  running through the standard app timer path missed the probabilistic race and
  never entered handoff; cleared via clean reboots (no flashes).
- **diting (`cb7548c8`, Redmi K50 Ultra, KSU `Live` from boot):**
  - Default run: `state=completed`, `handoff=ok`, Enforcing restored, no
    interruption; Gate 1 `profile=auto brand=Redmi manufacturer=Xiaomi ...
    decision=non-honor`; `$0.conf` has `HANDOFF_ASSETS_DIR` and
    `CLEAN_LATE_LOAD='0'` and no hardcoded `SELPROBE_BIN`; zero P2/P4 log lines;
    all 7 generic read-only `.txt` files non-empty mode 644 and `run-as` readable;
    all HONOR-only `.txt` files absent; `hung_task_panic` unchanged (`0` → `0`).
  - UI `停用现有模块` switch ON (verified via `checkable=true` switch node): run
    `state=completed`, `handoff=ok`, `$0.conf` `CLEAN_LATE_LOAD='1'`, `/data/adb`
    mode `700` unchanged (KSU already `Live` so P3 pre skipped), Enforcing;
    fresh app process resets switch to OFF.
  - Real SAF report export zip verified: run's generic `.txt` files present
    non-empty, zero HONOR-only `.txt` entries for the Gate-1-closed run; test zip
    removed from `/sdcard/Download`. diting left clean (`Enforcing`, KSU `Live`,
    CPU hold off, `/sdcard/ui.xml` removed).
- **NAS:** `ghostlock-builds/2026-12-29-honor-vendor-packs-commit1/` with APK and
  `BUILD.txt` (md5 and sha256 in `BUILD.txt`, `cmp`-verified copy).
- **Deferred verification notes (stated in `BUILD.txt`):** diting `--shell
  --clean-late-load` PTY run not repeated on hardware (covered by host CLI case 7
  and unchanged `ops.cpp` `--shell` branch); Shizuku `runExploitWithOptions`
  (GhostLock-via-Shizuku) not run on hardware (timer-via-Shizuku ran on OnePlus);
  diting timer `$0.conf` already proven on OnePlus timer hardware.


---

## 13. Commit 2 implementation and gate record (2026-12-29, uncommitted pending approval)

Commit 1 landed on fork `document` as **`b6a31639`** (`refactor(handoff): add vendor packs,
hooks and options transport`). Commit 2 (P5 automatic Steps A+B) is implemented and verified,
uncommitted in the working tree awaiting the operator's explicit Commit 2 approval.

### Scope verification (D15/D16 boundary held)
`git diff b6a31639 --stat` touches only `vendor/honor.sh` (loader + `pre_load`
registration + numeric guards), `handoff_test.sh` (P5 loader + registration tests),
`AndroidGhostlockRepository.kt` and `GhostlockUserService.kt` (3-line `HshieldAssets`
addition inside `stageGuardAssets`), and `BuiltinProfilesTest.kt` (expected bundled
asset set includes `HshieldAssets.RELEASES`). **Zero** changes to `handoff_options.c`,
AIDL, `timer.c` options, `RunDocumentCutter.Options`, UI screens/strings or
`execute.sh`. New files: `tools/honor_shield/` (`Makefile`, `hshield.c`, `build.sh`,
`build-assets.sh`), `app/src/main/kotlin/com/sesame/app/data/HshieldAssets.kt`, and
tracked flat prebuilt `app/src/main/assets/modules/hshield-6.1.157-android14-11-g2646292297b1.ko`
(13,928 B stripped).

### Native kbuild — zero post-link surgery proven
- Built natively via `tools/honor_shield/build.sh` against AMG Image IKCONFIG and clean
  ACK tree with `KERNELVERSION=6.1.157-android14-11-g2646292297b1`,
  `KCFLAGS="-DCONFIG_DEBUG_INFO_BTF_MODULES -Wno-default-const-init-field-unsafe"`,
  `KBUILD_EXTRA_SYMBOLS` from Image-derived `image.symvers` (so `__versions` carries
  exact MODVERSIONS CRCs — `mutex_trylock`, `mutex_unlock`, `msleep` all verified in
  Image `__ksymtab` and CRC table).
- Verified (`build-assets.sh --check` passes): `vermagic` exact
  `6.1.157-android14-11-g2646292297b1 SMP preempt mod_unload modversions aarch64`;
  `.gnu.linkonce.this_module` size `0x440` == AMG retail `kernel_stp.ko` (`0x440`);
  `.rela.gnu.linkonce.this_module` has **exactly 1** `init_module` relocation at offset
  **`0x170`**, matching retail `kernel_stp.ko`'s `init_module` at `0x170`, and no
  `cleanup_module` relocation. **No `layout_noexit` or binary patching at all.**
- Note on retail blob: the 5.15 `kernel_stp.ko` (`external/.../honor-antiroot-...`,
  `0x3c0` `this_module`, vermagic `5.15.104...`) is NOT AMG; `build-assets.sh` defaults
  `HSHIELD_VENDOR_KO` and `HSHIELD_IMAGE` to the AMG `10.0.0.175` suite (`this_module`
  `0x440`). All four target symbol names exist in AMG `kernel_stp.ko` symtab
  (`g_kernel_stp_kobj` LOCAL `.bss+0x78`, `g_stp_scanner_node` GLOBAL `.bss+0x58`,
  `stp_scanner_list_lock` LOCAL `.data+0x320`, `kernel_stp_upload` GLOBAL `.text`
  with `cbz x8` (`0xb4000348`) at instruction index 12 — inside our 16-insn guard).

### In-kernel fail-closed details
- Zero `module_param`, no `module_exit`, `MODULE_LICENSE("GPL")`. Only external kernel
  symbols imported are `mutex_trylock`, `mutex_unlock`, `msleep` (all exported non-GPL).
- `kernel_stp` module walked from `THIS_MODULE` circular `list` (safe under loader's
  `module_mutex`, same as `sgpatch`). No built-in `vmlinux` fallback.
- Data addresses checked inside `m->core_layout.base..+size` and aligned; Step A checks
  `kernel_stp_upload` `cbz` in first 16 insns and slot value NULL or kernel VA; only a
  real non-NULL→NULL transition sets `a_applied`. Step B uses `mutex_trylock` +
  `msleep(20)` (max 25 tries), bounded walk ≤64 kernel-VA nodes, refuses to write on
  corrupt node/cap hit, and counts only a non-empty detach (`n > 0`) as `b_applied`
  (already-empty list logs `state=already-empty` and does not linger a no-op module).
- Returns `0` (resident `[permanent]`) iff `a_applied || b_applied`; else `-ENOENT`
  (kernel immediately unloads/frees helper). Harness negative uses compile-time
  `-DHSHIELD_TEST_BAD_SYM` (never compiled into shipped asset).

### Product AMG QEMU gate — 4/4 PASS (product `hshield.c` + product concatenated script)
Boots exact AMG Image + signed HONOR suite (`libc_sec_dlkm`/`kernel_stp`/`rainbow`/
`rscan`/`eima` all `rc=0`) + real `precompiled_sepolicy` + guest busybox `/bin/sh` in
`u:r:shell:s0` via bench `t9` init mode; product `handoff.sh`+`oplus.sh`+`honor.sh`
`handoff_run` with real KSU LKM `late-load` (loaded by `fake-ksud`), staged flat
`hshield-<release>.ko` and `libselprobe.so`. Harness STP trigger ran via `handoff_pre_attempt`
route hook (pre-restore window). Raw logs kept in scratch (`/tmp/p5-product-qemu/`).

- **Positive (`pos`, `HONOR_VENDOR=auto` + HONOR brand props, NO user option):**
  Gate 1 `decision=honor reason=brand-honor`; `P5-PRELOAD-DONE enforce=0`; plain
  `insmod` of shipped asset `rc=0` (`HSHIELD step=A ok kobj=NULL`,
  `HSHIELD step=B ok drained=1 self_linked=1`, `HSHIELD-OK a=1 b=1 drained=1`);
  `/proc/modules` has `hshield 16384 0 [permanent], Live`; `hshield.txt` mode `644`
  with `HSHIELD insmod rc=0` and dmesg lines. Baseline `hd1` load before handoff
  produced `P5-BASE-UPLOADS=1`; post-shield `/proc/kernel_stp` trigger + `hd2`
  load produced **`P5-POST-UPLOADS=0`** (and KSU's own module load also emitted
  0 STP uploads). `P5-HANDOFF-RC rc=0`, `P5-FINAL-EXEC state=1` (Enforcing restored).
- **Gate 1 closed (`gate1closed`, `HONOR_VENDOR=none` with HONOR brand props):**
  `reason=override-none`, zero HONOR hooks registered (`hshield` absent), `P5-POST-UPLOADS=7`
  (uploads not suppressed), `handoff=ok`, `enforce=1`.
- **Asset miss (`noasset`):** `HSHIELD skip reason=no-asset` in `hshield.txt` (644) and
  `$LOG`, `insmod` never called (`hshield` absent), `P5-POST-UPLOADS=7`, `handoff=ok`, `enforce=1`.
- **Symbol fail / auto-unload (`badsym`, `-DHSHIELD_TEST_BAD_SYM` harness build):**
  `HSHIELD-SKIP a=sym-missing b=sym-missing`, `-ENOENT` → `insmod rc=2`, **`hshield` NOT
  in `/proc/modules` afterwards**, `hshield.txt` (644) records `insmod rc=2`, handoff
  continues `handoff=ok` `enforce=1`, `P5-POST-UPLOADS=7`.
- All 4 boots: **0 Oops / BUG / Call trace / Kernel panic lines**, clean `reboot: Power down`.

### Host gates & real-device non-HONOR inertness (Commit 2 APK)
- Host: `handoff_test.sh` all pass (new `honor_hshield_load` cases: Gate 1 closed
  registers no hook, Gate 1 open registers on `pre_load`, module-absent / no-asset /
  already-loaded / insmod rc=0 readback + mode 644 / insmod failure returns 0);
  NDK build 0 new warnings, `lint-tidy` rc=0, `native-host-tests` all pass; Gradle
  `:app:assembleDebug` + full `:app:testDebugUnitTest` pass (updated bundle set test).
- `cmp_disasm` vs pre-Phase-4 baseline: zero `SHAPE-DIFF`, route instruction counts
  unchanged (`181/446/495/386/211`, only `LAYOUT-SHIFT` address operands; `RESULT: FAIL`
  only from missing-in-both control symbols).
- **diting (`cb7548c8`, non-HONOR `auto`):** default app run `state=completed`,
  `handoff=ok`, Gate 1 `decision=non-honor` (`Redmi`/`Xiaomi`), `hshield` absent from
  `/proc/modules`, no `hshield.txt`, zero `HSHIELD` lines in logs, `$0.conf` has no P5
  variable, `hung_task_panic` unchanged (`0`→`0`), `Enforcing` after run; rig left clean.
- **P4 observation for Phase 3 (not changed here):** in QEMU on HONOR where
  `kernelsu_init` restores Enforcing during `late-load`, P4's post probe runs after
  KSU `Live` and saw invalid post reads → Gate 2 recorded `observed-only` /
  `skipped-baseline-invalid` with **`sepolicy_apply=0`** (D7 gate prevented any blind
  apply). Real HONOR reporter domain results come from Phase 3 bundle (`policy-health.txt`).

### NAS & hashes
- APK: `Sesame-v1.2(1230)-arm64-v8a-debug.apk` (versionCode 1230 — includes Commit 1
  commit count now that Commit 1 is committed), size `24975657` bytes,
  md5 `201f0dea821aba908ca5955b8c5cd91d`,
  sha256 `ac9d4d62a35928801bf9c11ea094a8b3ae3c6fe0646c72f120567676f86f04d7`.
- NAS folder: `ghostlock-builds/2026-12-29-honor-shield-p5-commit2/` (APK + `BUILD.txt`,
  `cmp`-verified).
