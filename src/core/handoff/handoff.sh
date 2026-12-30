# The shared root-manager handoff core.
#
# Written verbatim into the root script by the native that owns it (ops.cpp's
# synthetic root script, the timer tool's stage script). Its parameters come
# from the parameter file beside the script (`$0.conf`), never from the environment:
# the DirtyFrag init shell does not inherit the app's environment, and the
# timer's fake-cred child has a fixed envp[].
#
# The wrapper may only add a prologue and epilogue around this core. It calls
# `handoff_run` once the permissive window is open, and may override the two
# hooks (defined as no-ops below) for route-specific work:
#
#   handoff_pre_attempt      once, before the first attempt (ops: the dump)
#   handoff_before_restore   after the last attempt, before enforcing returns
#                            (ops: unload the switch module)
#   handoff_post_handoff     after KSU Live settle, before restore_enforce
#                            (ops: refresh the dump)
#
# Generic read-only forensics run into DEBUG_DIR top-level .txt files (chmod 644).
# Vendor-specific behaviour (OPPO sgpatch, HONOR P2/P4/forensics) attaches via
# composable phase hooks registered from vendor packs concatenated after this
# file; the three route hook slots above stay owned by the route prologue.
#
# The attempt list is TARGETS, one wire entry per line, in order — each
# `kind|package|source|kmi` (the same form the app sends over AIDL; the
# receiving site has already staged `source` for this uid).

HANDOFF_PARAMS="$0.conf"
if [ -r "$HANDOFF_PARAMS" ]; then
  . "$HANDOFF_PARAMS"
fi
LOG="${LOG:-}"
# The timer's fake-cred stage carries an empty LOG in its sidecar: the stage's
# stdout is denied once enforcing returns, so default to a file the timer
# parent pre-creates and dumps to its own stdout after the worker exits.
if [ -z "$LOG" ]; then
  LOG="/data/local/tmp/.timer_handoff.log"
fi
SAFE_MODE="${SAFE_MODE:-0}"
CLEAN_LATE_LOAD="${CLEAN_LATE_LOAD:-0}"
HANDOFF_ASSETS_DIR="${HANDOFF_ASSETS_DIR:-}"
SELPROBE_BIN="${SELPROBE_BIN:-${HANDOFF_ASSETS_DIR:+$HANDOFF_ASSETS_DIR/libselprobe.so}}"
HONOR_VENDOR="${HONOR_VENDOR:-auto}"
HK_pre_load=""
HK_pre_ksu=""
HK_post_ksu_live=""
HK_settle=""
HK_post_fail=""
VRKO_SELINUX_BLOCK="${VRKO_SELINUX_BLOCK:-auto}"
MODULE_PATH="${MODULE_PATH:-}"
MODULE_KO="${MODULE_KO:-}"
TARGETS="${TARGETS:-}"
# The directory a manager copy is exec'd from when probing via /data/local/tmp.
# Both OPPO guard generations act on a /data exec and exempt /data/local/tmp;
# Samsung DEFEX does not (it whitelists system paths). The target below is the
# system-path fallback; both knobs exist for the host harness.
HANDOFF_EXEC_DIR="${HANDOFF_EXEC_DIR:-/data/local/tmp}"
HANDOFF_LMKD_TARGET="${HANDOFF_LMKD_TARGET:-/system/bin/lmkd}"

handoff_pre_attempt() { :; }
handoff_before_restore() { :; }
handoff_post_handoff() { :; }

handoff_log() {
  echo "$*" >>"${LOG:-/dev/null}"
  return 0
}

# Single-line value read via builtins only (no external `cat`, which may be
# denied exec once KSU flips enforcing before Live). Prints `unreadable` on
# missing/unreadable/empty input so numeric callers fail closed as before.
handoff_read_node() {
  hrn_v=""
  IFS= read -r hrn_v 2>/dev/null < "$1" || true
  printf '%s\n' "${hrn_v:-unreadable}"
  return 0
}

# Composable phase hook lists (plain space-separated function identifiers, no
# eval). Route hooks handoff_pre_attempt / handoff_before_restore /
# handoff_post_handoff are separate single slots and never registered here.
handoff_hook_add() {
  case "${2:-}" in ''|*[!A-Za-z0-9_]*) return 0 ;; esac
  case "${1:-}" in
    pre_load)       HK_pre_load="${HK_pre_load:+$HK_pre_load }$2" ;;
    pre_ksu)        HK_pre_ksu="${HK_pre_ksu:+$HK_pre_ksu }$2" ;;
    post_ksu_live)  HK_post_ksu_live="${HK_post_ksu_live:+$HK_post_ksu_live }$2" ;;
    settle)         HK_settle="${HK_settle:+$HK_settle }$2" ;;
    post_fail)      HK_post_fail="${HK_post_fail:+$HK_post_fail }$2" ;;
  esac
  return 0
}

handoff_run_hooks() {
  case "${1:-}" in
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



# Machine-readable readiness goes ONLY to a pre-opened anonymous pipe fd 8
# (REPORT_PIPE=/proc/<native_pid>/fd/<wfd>), never to a file on disk. It is
# separate from LOG so debug LOG files/copies never touch control signals and
# open fd 8 never needs reopening after enforcing returns. (Issue #96.)
# kernelsu_init calls setenforce(true) before the module reaches Live. On
# nubia-style policy u:r:kernel:s0 loses /proc/modules read, toybox exec and
# pipe/file writes once Enforcing returns (issue #105). Switch to the maintained
# shell domain while SELinux is still permissive and BEFORE fd 8 or handoff_run's
# here-doc temp file are opened (an fd opened in kernel:s0 keeps that SID label and
# fails SELinux fd:use for shell:s0 on later exec). Guarded to kernel:s0 only.
HK_DOMAIN_SWITCH_FAILED=0
hk_attr="${KSU_ATTR_CURRENT:-/proc/self/attr/current}"
if [ -e "$hk_attr" ]; then
  hk_ctx=""
  IFS= read -r hk_ctx < "$hk_attr" 2>/dev/null || true
  if [ "$hk_ctx" = "u:r:kernel:s0" ]; then
    echo u:r:shell:s0 > "$hk_attr" 2>/dev/null || true
    hk_ctx2=""
    IFS= read -r hk_ctx2 < "$hk_attr" 2>/dev/null || true
    handoff_log "[*] ksu handoff context: switched from kernel:s0 to ${hk_ctx2:-unknown}"
    if [ "$hk_ctx2" = "u:r:shell:s0" ]; then
      # Reopen stdin in the new domain: an inherited fd (the UMH helper's
      # /dev/null) keeps its kernel:s0 label and fails shell:s0 fd:use for
      # every external child we exec later. Stdout/stderr are left untouched
      # (stdout carries HANDOFF-SUMMARY / ENFORCE-RESTORE).
      exec 0</dev/null 2>/dev/null || true
    else
      HK_DOMAIN_SWITCH_FAILED=1
      handoff_log '[!] ksu handoff context: domain switch unverified; refusing handoff'
    fi
  fi
fi

REPORT_PIPE="${REPORT_PIPE:-}"
HANDOFF_TOKEN="${HANDOFF_TOKEN:-}"
REPORT_FD_OPEN=0
if [ -n "$REPORT_PIPE" ]; then
  if exec 8>>"$REPORT_PIPE" 2>/dev/null; then REPORT_FD_OPEN=1; fi
fi

handoff_report() {
  if [ "$REPORT_FD_OPEN" = "1" ]; then
    echo "$*" >&8 2>/dev/null || true
  fi
  return 0
}
handoff_say() {
  echo "$*"
  handoff_log "$*"
  handoff_report "$*"
}

# Failure diagnostics for the KernelSU attempt: the core's own lines and the
# manager's stderr go to LOG; the kernel ring buffer and logcat add the reason
# init_module or the detached loader gave up. Both run inside the permissive
# window, before the restore.
handoff_diag_dmesg() {
  handoff_log "[!] ksu diagnostics: kernel log tail"
  timeout 2 dmesg 2>/dev/null |
    command grep -iE 'kernelsu|module|vermagic|version magic|signature|blacklist|disallowed|denied|kallsyms|protected symbol' |
    tail -n 60 |
    while IFS= read -r hd_line; do handoff_log "  $hd_line"; done
}

handoff_diag_logcat() {
  [ -x /system/bin/logcat ] || return 0
  handoff_log "[!] ksu diagnostics: logcat tail"
  timeout 2 /system/bin/logcat -d -t 120 2>/dev/null |
    command grep -iE 'ksud|KernelSU|kernelsu|init_module|vermagic' |
    tail -n 30 |
    while IFS= read -r hd_line; do handoff_log "  $hd_line"; done
}

# One restore for every exit of the handoff phase. The DirtyFrag shell may set
# but not read the enforce node: the successful write is the fact the stage
# can use, and it goes to stdout, which survives the enforcing restore where a
# $LOG write does not.
restore_enforce() {
  h_reason="${1:-handoff}"
  h_node="${KSU_ENFORCE_NODE:-/sys/fs/selinux/enforce}"
  [ -e "$h_node" ] || return 0
  # Builtins only (`echo` and `read`): under KSU's Enforcing policy external
  # toybox `cat` may be denied exec while selinuxfs read itself is allowed, and
  # the enforce node carries no trailing newline (`read` sets h_* and returns
  # nonzero at EOF, so `|| true` keeps the value).
  h_before=""
  IFS= read -r h_before < "$h_node" 2>/dev/null || true
  handoff_log "[*] enforcing restore: reason=$h_reason before=${h_before:-unreadable}"
  if echo 1 > "$h_node" 2>/dev/null; then h_wrote=1; else h_wrote=0; fi
  h_after=""
  IFS= read -r h_after < "$h_node" 2>/dev/null || true
  echo "ENFORCE-RESTORE reason=$h_reason before=${h_before:-unreadable} wrote=$h_wrote readback=${h_after:-unreadable}"
  handoff_report "ENFORCE-RESTORE reason=$h_reason before=${h_before:-unreadable} wrote=$h_wrote readback=${h_after:-unreadable}"
  # Fail closed when enforcing is demonstrably NOT on (readback still 0, or a
  # failed write with before=0 and no readback=1). An unreadable readback after
  # a successful write stays accepted: DirtyFrag shells may be allowed to set
  # selinuxfs without permission to read it back.
  if [ "$h_after" = "0" ] || { [ "$h_wrote" -eq 0 ] && [ "$h_after" != "1" ] && [ "$h_before" = "0" ]; }; then
    handoff_log "[!] enforcing restore failed verification: reason=$h_reason wrote=$h_wrote readback=${h_after:-unreadable}"
    handoff_report "ENFORCE-RESTORE-FAIL reason=$h_reason wrote=$h_wrote readback=${h_after:-unreadable}"
    return 1
  fi
  return 0
}

# Safe mode marks every module disabled before any manager starts.
handoff_safe_mode() {
  [ "$SAFE_MODE" = "1" ] || return 0
  handoff_log "[*] safe mode: disabling all modules under /data/adb/modules"
  n=0
  for m in /data/adb/modules/*/; do
    [ -d "$m" ] || continue
    if touch "${m}disable" 2>/dev/null; then
      n=$((n+1))
      handoff_log "  disabled ${m}"
    fi
  done
  handoff_log "[*] safe mode: $n module(s) disabled"
}

# Module state from /proc/modules: none | loading | live | other | err. ksud late-load
# daemonizes before finit_module, so `late-load` exiting 0 says nothing about
# the module; and a module in MODULE_STATE_COMING is listed as `Loading` while
# kernelsu_init() is still rebuilding sepolicy, hooking and calling setenforce.
# Ready means Live (kernelsu_init has returned). Field 5 is the state (field 7
# can be a taint suffix like `(O)`); KSU_PROC_MODULES overrides the path in tests.
# `err` means the modules file exists but could not be read (e.g. SELinux EACCES
# under Enforcing): `err` is never treated as confirmed absence (`none`).
ksu_state() {
  ks_mf="${KSU_PROC_MODULES:-/proc/modules}"
  if [ ! -e "$ks_mf" ]; then
    printf 'none\n'
    return 0
  fi
  # test builtins use access(2)/stat(2): a directory (read() would fail EISDIR
  # after open succeeded) or an unreadable file is `err`, never `none`.
  if [ -d "$ks_mf" ] || [ ! -r "$ks_mf" ]; then
    printf 'err\n'
    return 0
  fi
  # Pure shell builtins: no external `cat` (toybox exec is denied for shell and
  # kernel domains once KSU enforces on some OEM policies, issue #105), no
  # pipeline and no <<EOF temp file. Only `$( )` fork subshell is used (process
  # fork, no exec). A failed redirection (EACCES or directory EISDIR) makes the
  # subshell exit nonzero -> `err` (fail closed, never lmkd-retried); a readable
  # file with no kernelsu line exits 0 with empty output -> `none`.
  ks_st=$( while read -r ks_name ks_sz ks_ref ks_deps ks_st_word _ks_rest; do
    if [ "$ks_name" = "kernelsu" ]; then
      case "$ks_st_word" in
        Live) printf 'live' ;;
        Loading) printf 'loading' ;;
        *) printf 'other' ;;
      esac
      break
    fi
  done < "$ks_mf" ) 2>/dev/null
  ks_rc=$?
  if [ "$ks_rc" -ne 0 ]; then
    printf 'err\n'
    return 0
  fi
  printf '%s\n' "${ks_st:-none}"
}

# Sanitized single read: a crashed $( ) subshell (rc != 0, e.g. 139) or empty /
# unexpected output becomes `err`, never a trusted `live` or empty state that
# would bypass the loading/other/err retry guard.
ksu_read_once() {
  kr_st=$(ksu_state) 2>/dev/null
  kr_rc=$?
  if [ "$kr_rc" -ne 0 ]; then
    kr_st="err"
  fi
  case "$kr_st" in
    live|loading|other|none|err) ;;
    *) kr_st="err" ;;
  esac
  printf '%s\n' "$kr_st"
  return 0
}

ksu_ready() {
  kr_ok_st=$(ksu_read_once)
  [ "$kr_ok_st" = "live" ]
}

# Centiseconds from /proc/uptime with shell builtins only. Used to bound
# ksu_wait by wall time so a failed external `sleep` (denied toybox exec under
# enforcing) cannot burn the polling budget in milliseconds. rc=1 if unreadable.
handoff_uptime_cs() {
  hu_s=""
  hu_frac=""
  IFS=" ." read -r hu_s hu_frac _hu_rest < "${KSU_PROC_UPTIME:-/proc/uptime}" 2>/dev/null || true
  case "$hu_s" in ''|*[!0-9]*) return 1 ;; esac
  case "$hu_frac" in ''|*[!0-9]*) return 1 ;; esac
  hu_s=${hu_s#0}
  [ -n "$hu_s" ] || hu_s=0
  while [ "${#hu_frac}" -gt 2 ]; do hu_frac=${hu_frac%?}; done
  if [ "${#hu_frac}" -eq 1 ]; then
    hu_cs=$(( hu_s * 100 + ${hu_frac#0} * 10 ))
  else
    hu_cs=$(( hu_s * 100 + ${hu_frac#0} ))
  fi
  printf '%s\n' "$hu_cs"
  return 0
}

# Polls until the module is Live; $1 = tenths of a second. Logs each state
# change once and leaves the last state in KSU_LAST_STATE for the caller (a
# module still `loading` must never be late-loaded a second time).
KSU_LAST_STATE="none"
ksu_wait() {
  case "${1:-}" in ''|*[!0-9]*) KSU_LAST_STATE="err"; return 1 ;; esac
  kw_budget="$1"
  kw_now_cs=$(handoff_uptime_cs 2>/dev/null)
  if [ $? -eq 0 ]; then
    kw_clock=1
    kw_end_cs=$((kw_now_cs + kw_budget * 10))
    kw_prev_cs="$kw_now_cs"
    kw_stuck_i=0
  else
    kw_clock=0
  fi
  kw_i=0
  kw_prev=""
  while :; do
    kw_st=$(ksu_read_once 2>/dev/null)
    if [ $? -ne 0 ]; then
      kw_st="err"
    fi
    case "$kw_st" in
      live|loading|other|none|err) ;;
      *) kw_st="err" ;;
    esac
    KSU_LAST_STATE="$kw_st"
    if [ "$kw_st" != "$kw_prev" ]; then
      handoff_log "[*] kernelsu state=$kw_st"
      kw_prev="$kw_st"
    fi
    [ "$kw_st" = "live" ] && return 0
    if [ "$kw_clock" -eq 1 ]; then
      kw_cur_cs=$(handoff_uptime_cs 2>/dev/null)
      if [ $? -eq 0 ]; then
        if [ "$kw_cur_cs" -ge "$kw_end_cs" ]; then
          return 1
        fi
        if [ "$kw_cur_cs" = "$kw_prev_cs" ]; then
          # Frozen clock source: fall back to bounded tick counting.
          kw_stuck_i=$((kw_stuck_i+1))
          if [ "$kw_stuck_i" -gt 200 ]; then kw_clock=0; fi
        else
          kw_stuck_i=0
          kw_prev_cs="$kw_cur_cs"
        fi
      fi
    fi
    if [ "$kw_clock" -eq 0 ] && [ "$kw_i" -ge "$kw_budget" ]; then
      return 1
    fi
    kw_i=$((kw_i+1))
    sleep 0.1 2>/dev/null || true
  done
}

# SecureGuard patch loader lives in vendor/oplus.sh (appended at build time
# after this core). Stub keeps core-only runs and early prologue calls safe.
sgpatch_load() { :; }

# Runs `late-load --help` on path $1 and sets hk_help_rc plus the hk_if_* flag
# bits. Returns 0 only when the exit code is 0 and both --kmi and --allow-shell
# appear. Must be called on the exact path the caller will exec for late-load.
handoff_ksu_probe() {
  hk_help=$("$1" late-load --help 2>&1)
  hk_help_rc=$?
  case "$hk_help" in *--kmi*) hk_if_kmi=1 ;; *) hk_if_kmi=0 ;; esac
  case "$hk_help" in *--allow-shell*) hk_if_shell=1 ;; *) hk_if_shell=0 ;; esac
  case "$hk_help" in *--package-name*) hk_if_pkg=1 ;; *) hk_if_pkg=0 ;; esac
  [ "$hk_help_rc" -eq 0 ] && [ "$hk_if_kmi" -eq 1 ] && [ "$hk_if_shell" -eq 1 ]
}

# KernelSU: late-load the staged ksud. When the module is already loaded (root
# from boot) there is nothing to do; the readiness check is the same fact
# either way.
#
# The exec path is the guard's input, not the caller. Two guards constrain it
# differently, and a single /data path cannot satisfy both:
# - OPPO guards (both generations) block or report a /data exec except under
#   /data/local/tmp, so $HANDOFF_EXEC_DIR is probed first and kept when it
#   works (zero behaviour change on OPPO).
# - Samsung DEFEX's safeplace whitelist covers system paths, not /data/local/tmp:
#   a root exec of ksud from /data/local/tmp is SIGKILLed at execve (rc=137, no
#   output) before ksud parses argv. Binding ksud over /system/bin/lmkd gives a
#   whitelisted system path — and since that path is not a /data exec, it also
#   does not trip OPPO's /data rule if ever reached there. lmkd itself never
#   re-execs, so shadowing its file for the few seconds of handoff is safe.
# The probe and `late-load` (and `boot-info`) must use the SAME path (hk_exec):
# probing path A while running path B can reject a binary that runs on B, or
# approve a path that dies at execve.
handoff_ksu() {
  hk_kmi="$1"
  hk_src="$2"
  HK_SAVED_KSUD="$hk_src"
  hk_sys_env() { hk_v=""; IFS= read -r hk_v < "$1" 2>/dev/null || true; printf '%s' "${hk_v:-unknown}"; }
  handoff_log "[*] ksu env: modules_disabled=$(hk_sys_env /proc/sys/kernel/modules_disabled) kptr_restrict=$(hk_sys_env /proc/sys/kernel/kptr_restrict) dmesg_restrict=$(hk_sys_env /proc/sys/kernel/dmesg_restrict) uid=${UID:-unknown}"
  # One snapshot for the pre-load branch decision (previously three separate
  # $(ksu_state) subshells could disagree across a state transition).
  hk_pre_st=$(ksu_read_once 2>/dev/null)
  case "$hk_pre_st" in
    live|loading|other|none|err) ;;
    *) hk_pre_st="err" ;;
  esac
  if [ "$hk_pre_st" = "live" ]; then
    handoff_log "[*] kernelsu already loaded; skipping late-load"
    handoff_say "[+] KernelSU already loaded"
    return 0
  fi
  if [ "$hk_pre_st" = "err" ]; then
    # Module list unreadable: module presence cannot be ruled out, so never
    # blind late-load and never lmkd-retry.
    handoff_log '[!] kernelsu state=err (/proc/modules unreadable); refusing late-load and lmkd retry'
    handoff_say '[!] KernelSU module state unreadable'
    return 5
  fi
  if [ "$hk_pre_st" = "loading" ]; then
    # A previous attempt left the module mid-init: never late-load again.
    handoff_log "[*] kernelsu already Loading; waiting for Live instead of late-load"
    if ksu_wait "${KSU_LOAD_WAIT_TENTHS:-150}"; then
      handoff_say "[+] KernelSU module loaded"
      return 0
    fi
    handoff_say "[!] KernelSU module not loaded"
    return 1
  fi
  if [ ! -x "$hk_src" ]; then
    handoff_log "[!] ksud missing: $hk_src"
    handoff_say "[!] KernelSU module not loaded"
    return 4
  fi
  hk_run="$HANDOFF_EXEC_DIR/ghostlock-ksud-$$"
  mkdir -p "$HANDOFF_EXEC_DIR" 2>/dev/null
  if cp -f "$hk_src" "$hk_run" 2>/dev/null && chmod 755 "$hk_run" 2>/dev/null; then
    handoff_log "[*] ksud exec copy: $hk_run"
  else
    handoff_log "[!] cannot copy ksud to $HANDOFF_EXEC_DIR; running $hk_src in place"
    rm -f "$hk_run" 2>/dev/null
    hk_run="$hk_src"
  fi
  handoff_run_hooks pre_ksu "$hk_src" "$hk_run"
  # The authoritative probe, after root: `late-load --help` must exit 0 and
  # name both flags this script passes. On failure via /data/local/tmp, retry
  # through the lmkd bind mount before concluding anything about the CLI: a
  # SIGKILL (rc=128+9=137) killed the exec, not an interface query. The mount
  # stays up only when the probe through it passed, and covers boot-info and
  # late-load too so every exec in this block uses the verified path.
  hk_exec="$hk_run"
  hk_mounted=0
  if ! handoff_ksu_probe "$hk_exec"; then
    handoff_log "[*] ksud probe via $hk_exec failed (rc=$hk_help_rc); retrying via $HANDOFF_LMKD_TARGET bind mount"
    umount -l "$HANDOFF_LMKD_TARGET" 2>/dev/null
    if [ -e "$HANDOFF_LMKD_TARGET" ] && mount --bind "$hk_run" "$HANDOFF_LMKD_TARGET" 2>>"${LOG:-/dev/null}"; then
      if handoff_ksu_probe "$HANDOFF_LMKD_TARGET"; then
        hk_exec="$HANDOFF_LMKD_TARGET"
        hk_mounted=1
      else
        umount -l "$HANDOFF_LMKD_TARGET" 2>/dev/null
      fi
    else
      handoff_log '[!] lmkd bind mount unavailable for interface probe'
    fi
  fi
  if [ "$hk_help_rc" -ne 0 ] || [ "$hk_if_kmi" -ne 1 ] || [ "$hk_if_shell" -ne 1 ]; then
    if [ "$hk_help_rc" -lt 128 ]; then
      # A normal non-zero exit (usage error, unknown subcommand) is a real CLI
      # refusal: do not run late-load with unverified flags.
      handoff_log "[!] late-load interface missing: rc=$hk_help_rc kmi=$hk_if_kmi allow-shell=$hk_if_shell source=$hk_src"
      handoff_diag_dmesg
      handoff_say "[!] KernelSU late-load interface missing"
      [ "$hk_run" = "$hk_src" ] || rm -f "$hk_run" 2>/dev/null
      return 4
    fi
    # Every probe was killed by a signal and no bind-mount path answered: the
    # CLI is still unknown, so pass only the flags the resolver already relies
    # on (never --package-name) and let late-load itself report what happened.
    hk_if_pkg=0
    handoff_log "[*] probe killed by signal (rc=$hk_help_rc); attempting late-load without interface confirmation"
  else
    handoff_log "[*] late-load interface confirmed (rc=$hk_help_rc --kmi=$hk_if_kmi --allow-shell=$hk_if_shell) path=$hk_exec"
  fi
  # The manager's own KMI, now that it can be asked. A first line that is not
  # a KMI (an error banner, an empty answer) leaves the resolver's value.
  hk_current=$("$hk_exec" boot-info current-kmi 2>/dev/null | head -n 1)
  case "$hk_current" in
    android[0-9]*-[0-9]*)
      handoff_log "[*] kmi: manager answer '$hk_current' (resolver '$hk_kmi')"
      hk_kmi="$hk_current"
      ;;
    *)
      handoff_log "[*] kmi: no manager answer ('${hk_current:-empty}'); using '$hk_kmi'"
      ;;
  esac
  handoff_log "[*] late-load kmi=$hk_kmi source=$hk_exec"
  chmod 755 "$hk_run" 2>/dev/null
  # ksud late-load finishes by `am force-stop` + `am start` on the manager
  # package. That foreground start backgrounds the calling app; while the app
  # is backgrounded, Android's phantom-process trimmer kills the native (an
  # untracked child) and every parked spray child -- measured on the OnePlus
  # 13T 6.6: the trim fires ~0.3 s after the manager start and the native
  # dies with code=137 after handoff. When the CLI supports --package-name,
  # point its restart at a non-existent package (no activity launch, the app
  # stays foreground) and stop the real manager separately without starting
  # it, so the user's next launch is fresh.
  hk_pkg_skip='gl.ghostlock.no-manager'
  if [ "$hk_if_pkg" -eq 1 ]; then
    "$hk_exec" late-load --kmi "$hk_kmi" --allow-shell --package-name "$hk_pkg_skip" >>"${LOG:-/dev/null}" 2>&1
  else
    "$hk_exec" late-load --kmi "$hk_kmi" --allow-shell >>"${LOG:-/dev/null}" 2>&1
  fi
  hk_rc=$?
  if [ "$hk_mounted" -eq 1 ]; then
    # Lazy detach drops our namespace reference only; the already-exec'd ksud
    # (and its daemonized child) keep the inode open until they exit.
    umount -l "$HANDOFF_LMKD_TARGET" 2>/dev/null
    hk_mounted=0
  fi
  handoff_log "[*] late-load exit=$hk_rc"
  # First wait for Live. Only a completely absent module may take the lmkd
  # fallback; a Loading module is still inside kernelsu_init (policydb rebuild
  # plus tp_marker takes seconds on HONOR) and a second insmod would collide.
  if ! ksu_wait "${KSU_LOAD_WAIT_TENTHS:-150}"; then
    if [ "$KSU_LAST_STATE" = "loading" ] || [ "$KSU_LAST_STATE" = "other" ] || [ "$KSU_LAST_STATE" = "err" ]; then
      handoff_log "[*] kernelsu still state=$KSU_LAST_STATE after first wait; not retrying late-load"
    elif [ "$hk_exec" != "$HANDOFF_LMKD_TARGET" ]; then
      # Samsung DEFEX kills a root exec of a /data binary; the same exec under a
      # whitelisted system path is what gets through. The mount is detached
      # immediately and lmkd never re-execs.
      handoff_log '[*] late-load did not load; retrying via the lmkd bind mount'
      umount -l "$HANDOFF_LMKD_TARGET" 2>/dev/null
      if [ -e "$HANDOFF_LMKD_TARGET" ] && mount --bind "$hk_run" "$HANDOFF_LMKD_TARGET" 2>>"${LOG:-/dev/null}"; then
        if [ "$hk_if_pkg" -eq 1 ]; then
          "$HANDOFF_LMKD_TARGET" late-load --kmi "$hk_kmi" --allow-shell --package-name "$hk_pkg_skip" >>"${LOG:-/dev/null}" 2>&1
        else
          "$HANDOFF_LMKD_TARGET" late-load --kmi "$hk_kmi" --allow-shell >>"${LOG:-/dev/null}" 2>&1
        fi
        handoff_log "[*] mounted late-load exit=$?"
        umount -l "$HANDOFF_LMKD_TARGET" 2>/dev/null
      else
        handoff_log '[!] lmkd bind mount unavailable for late-load retry'
      fi
      ksu_wait "${KSU_LOAD_WAIT_TENTHS:-150}"
    else
      handoff_log "[*] late-load already ran via $hk_exec; not repeating the same path"
    fi
  fi
  if ksu_ready; then
    if [ "$hk_if_pkg" -eq 1 ] && [ -n "${hp_pkg:-}" ]; then
      case "$hp_pkg" in
        *[!A-Za-z0-9_.]*) ;;
        *)
          # The root script's domain cannot reach the activity service (`am`
          # answers "Can't find service: activity"), so stop the old manager
          # process directly; without its activity start it does not steal the
          # foreground and the next user launch is fresh.
          hp_mpid=$(pidof "$hp_pkg" 2>/dev/null | head -n 1)
          if [ -n "$hp_mpid" ]; then
            kill -9 "$hp_mpid" 2>/dev/null
            hp_mrc=$?
            handoff_log "[*] manager stop: pkg=$hp_pkg pid=$hp_mpid rc=$hp_mrc"
          else
            handoff_log "[*] manager stop: pkg=$hp_pkg pid=none"
          fi
          ;;
      esac
    fi
    handoff_say "[+] KernelSU module loaded"
    hk_out=0
  else
    handoff_log "[!] late-load did not load kernelsu (exit=$hk_rc)"
    handoff_log "[*] /proc/modules kernelsu: $(command grep '^kernelsu ' "${KSU_PROC_MODULES:-/proc/modules}" 2>/dev/null | head -n 1)"
    handoff_diag_dmesg
    handoff_diag_logcat
    handoff_say "[!] KernelSU module not loaded"
    hk_out=1
  fi
  [ "$hk_run" = "$hk_src" ] || rm -f "$hk_run" 2>/dev/null
  return "$hk_out"
}

# Magisk: reproduce magiskinit by hand while the window is permissive. The
# live policy patch needs security:security load_policy, which no shipped
# domain holds; everything that needs the pre-patch permissions runs here.
# On a failed attempt, remove only the /data/adb skeleton directories this
# attempt created and that remain EMPTY (rmdir only, never recursive delete),
# so a failed Magisk try (or Magisk-then-KSU fallback) leaves no root-indicator
# skeleton on a device that had no /data/adb.
handoff_magisk_adb_cleanup() {
  hm_c_adb="${KSU_ADB_DIR:-/data/adb}"
  for hm_c_sub in magisk modules post-fs-data.d service.d; do
    case " $hm_new_subs " in
      *" $hm_c_sub "*) rmdir "$hm_c_adb/$hm_c_sub" 2>/dev/null || true ;;
    esac
  done
  if [ "$hm_had_adb" = "0" ]; then
    rmdir "$hm_c_adb" 2>/dev/null || true
  fi
  handoff_log "[*] magisk: skeleton cleanup done (empty-only rmdir; pre-existing dirs kept)"
  return 0
}

handoff_magisk() {
  hm_bin="$1"
  hm_tmp="${MAGISKTMP:-/debug_ramdisk}"
  hm_adb="${KSU_ADB_DIR:-/data/adb}"
  handoff_log "[*] magisk: bin=$hm_bin tmp=$hm_tmp script_module=${MODULE_PATH:-none}"
  hm_had_adb=1
  [ -d "$hm_adb" ] || hm_had_adb=0
  hm_new_subs=''
  for hm_sub in magisk modules post-fs-data.d service.d; do
    [ -d "$hm_adb/$hm_sub" ] || hm_new_subs="$hm_new_subs $hm_sub"
  done
  mkdir -p "$hm_tmp" "$hm_adb/magisk" "$hm_adb/modules" "$hm_adb/post-fs-data.d" "$hm_adb/service.d" 2>>"${LOG:-/dev/null}"
  if ! grep -q " $hm_tmp " /proc/mounts 2>/dev/null; then
    mount -t tmpfs -o mode=0755 tmpfs "$hm_tmp" 2>>"${LOG:-/dev/null}" || \
      handoff_log '[!] magisk: tmpfs mount failed; using the directory'
  fi
  for f in magisk magisk32 magiskboot magiskinit magiskpolicy busybox bootctl init-ld; do
    [ -f "$hm_bin/$f" ] || continue
    cp -f "$hm_bin/$f" "$hm_tmp/$f" 2>>"${LOG:-/dev/null}"
    cp -f "$hm_bin/$f" "$hm_adb/magisk/$f" 2>>"${LOG:-/dev/null}"
    chmod 755 "$hm_tmp/$f" "$hm_adb/magisk/$f" 2>/dev/null
  done
  ln -sf "$hm_tmp/magisk" "$hm_tmp/su"
  ln -sf "$hm_tmp/magisk" "$hm_tmp/resetprop"
  ln -sf "$hm_tmp/magiskpolicy" "$hm_tmp/supolicy"
  mkdir -p "$hm_tmp/.magisk/device" "$hm_tmp/.magisk/worker" 2>>"${LOG:-/dev/null}"
  touch "$hm_tmp/.magisk/config" 2>/dev/null
  hm_pol=''
  for p in /vendor/etc/selinux/precompiled_sepolicy /system/etc/selinux/precompiled_sepolicy; do
    [ -f "$p" ] && { hm_pol="$p"; break; }
  done
  if [ -x "$hm_tmp/magiskpolicy" ]; then
    if [ -n "$hm_pol" ]; then
      "$hm_tmp/magiskpolicy" --load "$hm_pol" --live --magisk >>"${LOG:-/dev/null}" 2>&1
      hm_pol_rc=$?
    else
      # No monolithic precompiled policy on this ROM: patch the live policy
      # (already the fixup's repacked one).
      "$hm_tmp/magiskpolicy" --live --magisk >>"${LOG:-/dev/null}" 2>&1
      hm_pol_rc=$?
    fi
    handoff_log "MAGISK-PHASE policy rc=$hm_pol_rc source=${hm_pol:-live}"
  else
    hm_pol_rc=1
    handoff_log '[!] magisk: magiskpolicy missing'
  fi
  if [ -x "$hm_tmp/magisk" ]; then
    "$hm_tmp/magisk" --post-fs-data >>"${LOG:-/dev/null}" 2>&1
    handoff_log "MAGISK-PHASE post-fs-data rc=$?"
  fi
  hm_pid=''
  for i in $(seq 1 30); do
    hm_pid=$(pidof magiskd 2>/dev/null)
    [ -n "$hm_pid" ] && break
    sleep 0.1 2>/dev/null || true
  done
  handoff_log "[*] magiskd=${hm_pid:-none}"
  if [ -z "$hm_pid" ]; then
    handoff_magisk_adb_cleanup
    return 3
  fi
  [ -x "$hm_tmp/magisk" ] && "$hm_tmp/magisk" --service >>"${LOG:-/dev/null}" 2>&1
  [ -x "$hm_tmp/magisk" ] && "$hm_tmp/magisk" --boot-complete >>"${LOG:-/dev/null}" 2>&1
  echo "MAGISK-SUMMARY magiskd=$hm_pid enforce=$(cat /sys/fs/selinux/enforce 2>/dev/null) policy=${hm_pol:-live} policy_rc=${hm_pol_rc:-na} su=$(ls -l "$hm_tmp/su" 2>/dev/null)"
  return 0
}

# Splits one wire entry into kind / package / source / kmi. `cut`, not shell
# parameter stripping: the device's sh treats a bare `|` inside a ${var%%|*}
# pattern as an empty alternative and strips the whole value. All four fields
# are always written by the app; a short line yields an empty field, which the
# attempt loop then rejects by kind or by a missing source.
handoff_parse() {
  hp_kind=$(printf '%s\n' "$1" | cut -d'|' -f1)
  hp_pkg=$(printf '%s\n' "$1" | cut -d'|' -f2)
  hp_src=$(printf '%s\n' "$1" | cut -d'|' -f3)
  hp_kmi=$(printf '%s\n' "$1" | cut -d'|' -f4)
}

# --- P2 hung-task disarm + batch A passive forensics -------------------------
# Everything below runs in handoff prep or the post-attempt handoff stage —
# never in the exploit route's critical window. All functions are best-effort
# (return 0 always), write top-level $DEBUG_DIR/*.txt files chmod 644, bound
# external commands with timeout and line/byte caps, and accept KSU_* overrides
# for host stub tests. Never read or write /proc/kernel_stp.

handoff_logcat_snapshot() {
  fs_lc_out="$DEBUG_DIR/logcat-$1.txt"
  fs_lc_bin="${KSU_LOGCAT_BIN:-/system/bin/logcat}"
  if [ ! -x "$fs_lc_bin" ]; then
    fs_lc_bin=$(command -v logcat 2>/dev/null || true)
  fi
  fs_lc_dir="${TMPDIR:-/data/local/tmp}"
  [ -d "$fs_lc_dir" ] || fs_lc_dir="/tmp"
  fs_lc_tmp="$fs_lc_dir/.gl-logcat-$$.txt"
  rm -f "$fs_lc_tmp" 2>/dev/null
  echo "== logcat snapshot $1 ==" >"$fs_lc_out" 2>/dev/null || return 0
  if [ -z "$fs_lc_bin" ] || [ ! -x "$fs_lc_bin" ]; then
    echo "logcat unavailable (no executable logcat binary)" >>"$fs_lc_out"
    echo "logcat_rc=unavailable" >>"$fs_lc_out"
  else
    timeout 3 "$fs_lc_bin" -b all -d -t 800 >"$fs_lc_tmp" 2>&1
    fs_lc_rc=$?
    echo "cmd=$fs_lc_bin -b all -d -t 800 logcat_rc=$fs_lc_rc" >>"$fs_lc_out"
    echo "avc_lines=$(command grep -c -E 'avc:.*denied' "$fs_lc_tmp" 2>/dev/null || true) fatal_lines=$(command grep -c -E 'FATAL EXCEPTION|Fatal signal' "$fs_lc_tmp" 2>/dev/null || true)" >>"$fs_lc_out"
    echo "== highlights (avc / crash) ==" >>"$fs_lc_out"
    command grep -E 'avc:.*denied|FATAL EXCEPTION|Fatal signal|backtrace:' "$fs_lc_tmp" 2>/dev/null | tail -n 120 >>"$fs_lc_out"
    echo "== bounded tail (last 1000 lines) ==" >>"$fs_lc_out"
    tail -n 1000 "$fs_lc_tmp" >>"$fs_lc_out" 2>/dev/null
  fi
  rm -f "$fs_lc_tmp" 2>/dev/null
  chmod 644 "$fs_lc_out" 2>/dev/null
  return 0
}

handoff_adb_state_snapshot() {
  fs_a_out="$DEBUG_DIR/adb-state-$1.txt"
  fs_a_dir="${KSU_ADB_DIR:-/data/adb}"
  {
    echo "== adb state $1 dir=$fs_a_dir =="
    ls -ld "$fs_a_dir" 2>&1
  } >"$fs_a_out" 2>&1 || return 0
  if [ ! -d "$fs_a_dir" ]; then
    echo "adb dir absent (nothing created)" >>"$fs_a_out"
    chmod 644 "$fs_a_out" 2>/dev/null
    return 0
  fi
  echo "== entries (find -maxdepth 3, includes dotfiles) ==" >>"$fs_a_out"
  find "$fs_a_dir" -maxdepth 3 2>&1 | head -n 300 >>"$fs_a_out"
  echo "== modules ==" >>"$fs_a_out"
  for fs_a_m in "$fs_a_dir"/modules/*/; do
    [ -d "$fs_a_m" ] || continue
    echo "-- $fs_a_m" >>"$fs_a_out"
    head -n 12 "$fs_a_m/module.prop" >>"$fs_a_out" 2>&1
    printf 'flags:' >>"$fs_a_out"
    for fs_a_f in disable remove update; do
      [ -e "$fs_a_m/$fs_a_f" ] && printf ' %s' "$fs_a_f" >>"$fs_a_out"
    done
    echo "" >>"$fs_a_out"
  done
  echo "== top-level listing and .feature_config hex ==" >>"$fs_a_out"
  ls -la "$fs_a_dir" >>"$fs_a_out" 2>&1
  if [ -f "$fs_a_dir/.feature_config" ]; then
    od -An -tx1 -N64 "$fs_a_dir/.feature_config" >>"$fs_a_out" 2>&1
  else
    echo ".feature_config absent" >>"$fs_a_out"
  fi
  chmod 644 "$fs_a_out" 2>/dev/null
  return 0
}

# Core generic read-only forensics (D8): cross-vendor diagnostics only.
handoff_generic_forensic_pre() {
  [ -n "${DEBUG_DIR:-}" ] || return 0
  [ "${NO_INSTR:-0}" -eq 0 ] || return 0
  mkdir -p "$DEBUG_DIR" 2>/dev/null || return 0
  FS_PRE_SS_PID=$(pidof system_server 2>/dev/null | tr '\n' ' ')
  FS_PRE_ZY_PID=$(pidof zygote64 2>/dev/null | tr '\n' ' ')
  FS_PRE_ENF=$(getenforce 2>/dev/null || echo unknown)
  handoff_logcat_snapshot pre
  handoff_adb_state_snapshot pre
  chmod 644 "$DEBUG_DIR"/*.txt 2>/dev/null
  return 0
}

handoff_generic_forensic_post() {
  [ -n "${DEBUG_DIR:-}" ] || return 0
  [ "${NO_INSTR:-0}" -eq 0 ] || return 0
  mkdir -p "$DEBUG_DIR" 2>/dev/null || return 0
  handoff_logcat_snapshot post
  handoff_adb_state_snapshot post

  fs_s_out="$DEBUG_DIR/sysinfo-post.txt"
  {
    echo "== sysinfo post =="
    echo "system_server_pid pre=${FS_PRE_SS_PID:-unknown} post=$(pidof system_server 2>/dev/null | tr '\n' ' ')"
    echo "zygote64_pid pre=${FS_PRE_ZY_PID:-unknown} post=$(pidof zygote64 2>/dev/null | tr '\n' ' ') zygote_all=$(pidof zygote 2>/dev/null | tr '\n' ' ')"
    echo "boot_completed=$(getprop sys.boot_completed 2>/dev/null)"
    echo "getenforce pre=${FS_PRE_ENF:-unknown} post=$(getenforce 2>/dev/null) enforce_node=$(cat /sys/fs/selinux/enforce 2>/dev/null)"
    echo "ksu_state=$(ksu_state)"
    cat /proc/uptime 2>/dev/null
  } >"$fs_s_out" 2>&1
  echo "== kernelsu line in modules file ==" >>"$fs_s_out"
  command grep '^kernelsu ' "${KSU_PROC_MODULES:-/proc/modules}" >>"$fs_s_out" 2>&1
  chmod 644 "$fs_s_out" 2>/dev/null

  fs_t_out="$DEBUG_DIR/tombstones.txt"
  fs_t_dir="${KSU_TOMBSTONE_DIR:-/data/tombstones}"
  echo "== tombstones ($fs_t_dir) ==" >"$fs_t_out" 2>/dev/null
  if [ -d "$fs_t_dir" ]; then
    for fs_t_f in $(ls -1t "$fs_t_dir"/* 2>/dev/null | head -n 3); do
      [ -f "$fs_t_f" ] || continue
      echo "---- $fs_t_f ----" >>"$fs_t_out"
      head -c 24576 "$fs_t_f" >>"$fs_t_out" 2>&1
      echo "" >>"$fs_t_out"
    done
  else
    echo "tombstone dir absent or not a directory: $fs_t_dir" >>"$fs_t_out"
  fi
  chmod 644 "$fs_t_out" 2>/dev/null

  fs_f_out="$DEBUG_DIR/features-post.txt"
  fs_f_bin="${KSU_KSUD_BIN:-}"
  if [ -z "$fs_f_bin" ] && [ -x "${KSU_KSUD_PATH:-/data/adb/ksud}" ]; then
    fs_f_bin="${KSU_KSUD_PATH:-/data/adb/ksud}"
  fi
  if [ -z "$fs_f_bin" ] && [ -n "${HK_SAVED_KSUD:-}" ] && [ -x "$HK_SAVED_KSUD" ]; then
    fs_f_bin="$HK_SAVED_KSUD"
  fi
  echo "== ksud features (post-Live) bin=${fs_f_bin:-none} ==" >"$fs_f_out" 2>/dev/null
  fs_f_dir="${TMPDIR:-/data/local/tmp}"
  [ -d "$fs_f_dir" ] || fs_f_dir="/tmp"
  fs_f_tmp="$fs_f_dir/.gl-feat-$$"
  if [ -n "$fs_f_bin" ] && [ -x "$fs_f_bin" ]; then
    timeout 3 "$fs_f_bin" feature list >"$fs_f_tmp" 2>&1
    fs_fl_rc=$?
    echo "feature list rc=$fs_fl_rc" >>"$fs_f_out"
    head -n 60 "$fs_f_tmp" >>"$fs_f_out" 2>/dev/null
    if [ "$fs_fl_rc" -ne 0 ]; then
      echo "== fallback: ksud feature get ids 0-6 ==" >>"$fs_f_out"
      for fs_f_id in 0 1 2 3 4 5 6; do
        timeout 2 "$fs_f_bin" feature get "$fs_f_id" >"$fs_f_tmp" 2>&1
        fs_f_rc=$?
        echo "feature id=$fs_f_id rc=$fs_f_rc out=$(head -n 3 "$fs_f_tmp" 2>/dev/null | tr '\n' ' ')" >>"$fs_f_out"
      done
    fi
    rm -f "$fs_f_tmp" 2>/dev/null
  else
    echo "ksud feature list/get unavailable (no executable ksud found)" >>"$fs_f_out"
  fi
  chmod 644 "$fs_f_out" 2>/dev/null
  chmod 644 "$DEBUG_DIR"/*.txt 2>/dev/null
  return 0
}

# --- P3 clean late-load (generic explicit option, fixed sequence) -----------
# Outside vendor Gate 1 (D5): registered by core into pre_ksu / settle hooks when
# CLEAN_LATE_LOAD=1. Overrides for host stub tests: KSU_ADB_DIR,
# KSU_RESTORECON_BIN, KSU_KSUD_BIN, KSU_KSUD_PATH.

handoff_clean_late_load_pre() {
  [ "$CLEAN_LATE_LOAD" = "1" ] || return 0
  [ "${CLEAN_P3_PRE_DONE:-0}" = "1" ] && return 0
  CLEAN_P3_PRE_DONE=1
  cl_adb="${KSU_ADB_DIR:-/data/adb}"
  cl_rsrc="${1:-}"
  cl_rrun="${2:-}"

  cl_rcb="${KSU_RESTORECON_BIN:-/system/bin/restorecon}"
  if [ -x "$cl_rcb" ]; then
    cl_rpaths=""
    for cl_rf in "$cl_rsrc" "$cl_rrun" "$0"; do
      [ -n "$cl_rf" ] && [ -f "$cl_rf" ] && cl_rpaths="$cl_rpaths $cl_rf"
    done
    if [ -n "$cl_rpaths" ]; then
      # Intentional word split on our own staged file paths (no spaces).
      cl_rout=$(timeout 5 "$cl_rcb" $cl_rpaths 2>&1)
      cl_rrc=$?
      handoff_log "[*] clean late-load: restorecon rc=$cl_rrc on staged files only (count=$(printf '%s' "$cl_rpaths" | wc -w | tr -d ' '))"
      [ -n "$cl_rout" ] && handoff_log "  restorecon out: $(printf '%s' "$cl_rout" | head -c 200)"
    fi
  else
    handoff_log "[*] clean late-load: restorecon unavailable at $cl_rcb (non-fatal)"
  fi

  cl_new=0
  cl_old=0
  cl_ids=""
  cl_moddir="$cl_adb/modules"
  if [ -d "$cl_moddir" ]; then
    cl_md_list=$(find "$cl_moddir" -mindepth 1 -maxdepth 1 -type d 2>/dev/null | sort)
    for cl_m in $cl_md_list; do
      cl_m="${cl_m%/}"
      cl_id="${cl_m##*/}"
      case "$cl_id" in
        ''|*[!A-Za-z0-9._-]*) handoff_log "[*] clean late-load: skipped unusual module dir name '$cl_id'"; continue ;;
      esac
      if [ -e "$cl_m/disable" ] || [ -e "$cl_m/remove" ]; then
        cl_old=$((cl_old + 1))
      elif touch "$cl_m/disable" 2>/dev/null; then
        cl_new=$((cl_new + 1))
        cl_ids="${cl_ids}${cl_ids:+ }$cl_id"
      else
        handoff_log "[!] clean late-load: could not mark $cl_id disabled (non-fatal)"
      fi
    done
  fi
  handoff_log "[*] clean late-load pre: modules marked_new_disabled=$cl_new already_flagged=$cl_old ids=[${cl_ids:-none}] (non-destructive flags; nothing deleted)"

  # Global scripts are logged only — never moved or deleted (find includes dotfiles).
  cl_scount=0
  for cl_sd in "$cl_adb/service.d" "$cl_adb/post-fs-data.d"; do
    if [ -d "$cl_sd" ]; then
      find "$cl_sd" -mindepth 1 -maxdepth 1 \( -type f -o -type l \) 2>/dev/null |
        while IFS= read -r cl_sf; do
          handoff_log "[*] clean late-load: script log-only (not moved/deleted): $cl_sf"
        done
    fi
  done
  return 0
}

handoff_clean_late_load_post() {
  [ "$CLEAN_LATE_LOAD" = "1" ] || return 0
  [ "${CLEAN_P3_PRE_DONE:-0}" = "1" ] || return 0
  cl_adb="${KSU_ADB_DIR:-/data/adb}"
  cl_inst="${KSU_KSUD_PATH:-$cl_adb/ksud}"
  cl_td="${TMPDIR:-/data/local/tmp}"
  [ -d "$cl_td" ] || cl_td="/tmp"
  cl_tmp="$cl_td/.gl-p3-$$"
  rm -f "$cl_tmp" 2>/dev/null

  if [ ! -x "$cl_inst" ]; then
    cl_src="${KSU_KSUD_BIN:-${HK_SAVED_KSUD:-}}"
    if [ -n "$cl_src" ] && [ -x "$cl_src" ]; then
      timeout 15 "$cl_src" install >"$cl_tmp" 2>&1
      cl_irc=$?
      handoff_log "[*] clean late-load post: ksud install rc=$cl_irc ($cl_src install)"
      [ -s "$cl_tmp" ] && handoff_log "  ksud install out: $(head -c 300 "$cl_tmp" | tr '\n' ' ')"
    else
      handoff_log "[!] clean late-load post: /data/adb/ksud missing and no staged installer available"
    fi
  else
    handoff_log "[*] clean late-load post: $cl_inst already present; skipping ksud install"
  fi

  cl_bin=""
  if [ -x "$cl_inst" ]; then cl_bin="$cl_inst"
  elif [ -n "${KSU_KSUD_BIN:-}" ] && [ -x "$KSU_KSUD_BIN" ]; then cl_bin="$KSU_KSUD_BIN"
  elif [ -n "${HK_SAVED_KSUD:-}" ] && [ -x "$HK_SAVED_KSUD" ]; then cl_bin="$HK_SAVED_KSUD"
  fi
  if [ -n "$cl_bin" ]; then
    timeout 10 "$cl_bin" debug mark refresh >"$cl_tmp" 2>&1
    cl_mrc=$?
    handoff_log "[*] clean late-load post: debug mark refresh rc=$cl_mrc"
    [ -s "$cl_tmp" ] && handoff_log "  mark refresh out: $(head -c 200 "$cl_tmp" | tr '\n' ' ')"
  else
    handoff_log "[!] clean late-load post: ksud binary unavailable for mark refresh (non-fatal)"
  fi

  cl_bmode=$(stat -c '%a' "$cl_adb" 2>/dev/null || echo absent)
  if [ -d "$cl_adb" ]; then
    chmod 771 "$cl_adb" 2>/dev/null
  fi
  if [ -f "$cl_inst" ]; then
    chmod 755 "$cl_inst" 2>/dev/null
  fi
  cl_amode=$(stat -c '%a' "$cl_adb" 2>/dev/null || echo absent)
  handoff_log "[*] clean late-load post: $cl_adb mode before=$cl_bmode after=$cl_amode"

  if [ -x "$cl_inst" ]; then
    timeout 5 "$cl_inst" -V >"$cl_tmp" 2>&1
    cl_vrc=$?
    handoff_log "[*] clean late-load post: ksud -V rc=$cl_vrc out=$(head -c 120 "$cl_tmp" 2>/dev/null | tr '\n' ' ')"
  fi
  rm -f "$cl_tmp" 2>/dev/null
  return 0
}

# The ordered attempt loop. One readiness contract: Magisk is ready when
# magiskd is alive, KSU when the kernelsu module is Live in /proc/modules;
# anything less is a failure of that target, and the next target is attempted.
handoff_run() {
  handoff_report "HANDOFF-TOKEN=$HANDOFF_TOKEN"

  if [ "${HK_DOMAIN_SWITCH_FAILED:-0}" = "1" ]; then
    handoff_log '[!] handoff refused: domain switch from kernel:s0 to shell:s0 was not verified'
    restore_enforce domain-switch
    handoff_say "HANDOFF-SUMMARY handoff=manager-not-ready targets=0"
    return 1
  fi

  # Step 0: composable hooks — core P3 + generic post forensics first, then the
  # vendor gate (which registers HONOR hooks after core's so P3 post runs before
  # P4's ksud calls).
  HONOR_VENDOR_ON=0
  if [ "$CLEAN_LATE_LOAD" = "1" ]; then
    handoff_hook_add pre_ksu handoff_clean_late_load_pre
    handoff_hook_add settle handoff_clean_late_load_post
  fi
  handoff_hook_add settle handoff_generic_forensic_post
  if command -v honor_vendor_gate_init >/dev/null 2>&1; then
    honor_vendor_gate_init
  fi
  handoff_generic_forensic_pre
  handoff_run_hooks pre_load
  handoff_safe_mode
  sgpatch_load
  handoff_pre_attempt
  hr_target=''
  hr_kind=''
  hr_idx=0
  hr_attempted=0
  # Pure parameter-expansion line loop (never eval: an expanded `|` stays data,
  # not syntax). Unlike a here-document loop it creates no `.tmp` file and no
  # extra fd for children to inherit, and unlike a pipeline it keeps
  # hr_target/hr_attempted updates in this shell.
  hr_rest="${TARGETS:-}"
  hr_nl='
'
  while [ -n "$hr_rest" ]; do
    case "$hr_rest" in
      *"$hr_nl"*)
        hr_entry=${hr_rest%%"$hr_nl"*}
        hr_rest=${hr_rest#*"$hr_nl"}
        ;;
      *)
        hr_entry="$hr_rest"
        hr_rest=''
        ;;
    esac
    [ -n "$hr_entry" ] || continue
    handoff_parse "$hr_entry"
    hr_attempted=$((hr_attempted+1))
    hr_rc=127
    hr_ready=0
    case "$hp_kind" in
      magisk)
        if [ -n "$hp_src" ]; then
          handoff_magisk "$hp_src"
          hr_rc=$?
        fi
        if [ -n "$(pidof magiskd 2>/dev/null)" ]; then hr_ready=1; fi
        ;;
      ksu)
        if [ -n "$hp_src" ] && [ -n "$hp_kmi" ]; then
          handoff_ksu "$hp_kmi" "$hp_src"
          hr_rc=$?
        fi
        if ksu_ready; then hr_ready=1; fi
        ;;
      *)
        handoff_log "[!] handoff: unknown target kind '$hp_kind'"
        ;;
    esac
    handoff_say "handoff-attempt idx=$hr_attempted kind=$hp_kind package=$hp_pkg rc=$hr_rc ready=$hr_ready"
    if [ "$hr_ready" -eq 1 ]; then
      hr_target=$hp_kind
      hr_idx=$hr_attempted
      handoff_say "handoff-target=$hp_kind idx=$hr_idx package=$hp_pkg"
      break
    fi
  done
  handoff_before_restore
  # On a KSU handoff the module is already Live, so kernelsu_init() (including
  # its own setenforce(true) and escape_to_root_for_init) has finished; only
  # now is writing enforce=1 safe and useful. Keep a short settle window before
  # restoring/reporting so the caller's kernel-log drain captures the tail of
  # KSU init and the first post-load events rather than stopping mid-init.
  if [ "$hr_target" = "ksu" ]; then
    # Synchronous post-Live hooks (P5 helper load in HONOR pack): fast, bounded,
    # runs while KSU is Live and SELinux is still permissive before restore.
    handoff_run_hooks post_ksu_live
    ks_settle="${KSU_POST_LIVE_SETTLE_SEC:-3}"
    case "$ks_settle" in ''|*[!0-9]*) ks_settle=3 ;; esac
    # Joined settle subshell: never detached, finishes before restore_enforce.
    if [ "${HANDOFF_SHELL_POST_FORENSICS:-1}" = "1" ]; then
      ( handoff_run_hooks settle ) &
      fp_pid=$!
      if [ "$ks_settle" -gt 0 ]; then
        handoff_log "[*] post-handoff settle ${ks_settle}s (kernelsu Live; log drain active)"
        sleep "$ks_settle"
      fi
      wait "$fp_pid" 2>/dev/null || true
    else
      if [ "$ks_settle" -gt 0 ]; then
        handoff_log "[*] post-handoff settle ${ks_settle}s (kernelsu Live; log drain active)"
        sleep "$ks_settle"
      fi
    fi
    handoff_post_handoff
  elif [ "${HANDOFF_SHELL_POST_FORENSICS:-1}" = "1" ]; then
    handoff_generic_forensic_post
    handoff_run_hooks post_fail
  fi
  # The result line is printed before enforcing returns.  A root script that
  # carries the timer's fake-cred SID is checked as u:r:kernel:s0, which may
  # not write the log's file type; once restore_enforce flips the state, every
  # later stdout write from that script is denied.  The caller that owns a
  # writable domain reports the final enforce state instead.
  if [ -n "$hr_target" ]; then
    handoff_say "HANDOFF-SUMMARY handoff=ok target=$hr_target idx=$hr_idx"
    hr_out=0
  else
    handoff_say "HANDOFF-SUMMARY handoff=manager-not-ready targets=$hr_attempted"
    hr_out=1
  fi
  restore_enforce handoff
  hr_enf_rc=$?
  if [ "$hr_enf_rc" -ne 0 ]; then
    hr_out=1
  fi
  return "$hr_out"
}
