# HONOR vendor pack: two-gate model (operator decision 2026-12-29, D9).
# Gate 1: honor_vendor_gate_init checks vendor identity only (HONOR_VENDOR
# parameter-file key: auto | honor | none) and registers HONOR hooks only when
# HONOR_VENDOR_ON=1. kernel_stp presence is NOT part of Gate 1.
# Gate 2: every function checks its own target prerequisites when it runs.

honor_vendor_gate_init() {
  hv_pref="${HONOR_VENDOR:-auto}"
  case "$hv_pref" in
    auto|honor|none) ;;
    *)
      handoff_log "[!] honor-vendor-gate invalid HONOR_VENDOR='$hv_pref' (treating as auto)"
      hv_pref="auto"
      ;;
  esac
  hv_brand=$(getprop ro.product.brand 2>/dev/null || true)
  hv_manu=$(getprop ro.product.manufacturer 2>/dev/null || true)
  hv_magic=$(getprop ro.build.version.magic 2>/dev/null || true)
  hv_fp=$(getprop ro.build.fingerprint 2>/dev/null || true)
  hv_magic_set=0
  [ -n "$hv_magic" ] && hv_magic_set=1
  HONOR_VENDOR_ON=0
  hv_reason=non-honor-props
  case "$hv_pref" in
    none)
      HONOR_VENDOR_ON=0
      hv_reason=override-none
      ;;
    honor)
      HONOR_VENDOR_ON=1
      hv_reason=override-honor
      ;;
    auto)
      case "$hv_brand" in [hH][oO][nN][oO][rR]) HONOR_VENDOR_ON=1; hv_reason=brand-honor ;; esac
      case "$hv_manu" in [hH][oO][nN][oO][rR]) [ "$HONOR_VENDOR_ON" = 1 ] || hv_reason=manufacturer-honor; HONOR_VENDOR_ON=1 ;; esac
      if [ "$HONOR_VENDOR_ON" = 0 ] && [ -n "$hv_magic" ]; then
        HONOR_VENDOR_ON=1; hv_reason=magicos-version
      fi
      if [ "$HONOR_VENDOR_ON" = 0 ]; then
        case "$hv_fp" in */[hH][oO][nN][oO][rR]*) HONOR_VENDOR_ON=1; hv_reason=fingerprint-honor ;; esac
      fi
      ;;
  esac
  hv_dec=non-honor
  [ "$HONOR_VENDOR_ON" = "1" ] && hv_dec=honor
  handoff_log "[*] honor-vendor-gate profile=$hv_pref brand=$hv_brand manufacturer=$hv_manu magic_ver_set=$hv_magic_set decision=$hv_dec reason=$hv_reason"
  [ "$HONOR_VENDOR_ON" = "1" ] || return 0
  # P5 runs FIRST on pre_load (SELinux still permissive, before kernelsu_init
  # calls its own setenforce(true) during ksud late-load; post_ksu_live is too
  # late for module insmod/stat under Enforcing — proven in AMG QEMU).
  handoff_hook_add pre_load honor_hshield_load
  handoff_hook_add pre_load honor_pre_load
  handoff_hook_add settle honor_post_settle
  handoff_hook_add post_fail honor_post_fail
  return 0
}

# --- P2 hung-task disarm (Gate 2: write only if needed) ----------------------
handoff_hung_task_disarm() {
  ht_p="${KSU_HUNG_TASK_PANIC_SYSCTL:-/proc/sys/kernel/hung_task_panic}"
  ht_t="${KSU_HUNG_TASK_TIMEOUT_SYSCTL:-/proc/sys/kernel/hung_task_timeout_secs}"
  ht_p_before=$(handoff_read_node "$ht_p")
  ht_t_before=$(handoff_read_node "$ht_t")
  ht_p_w=0
  ht_t_w=0
  if [ ! -e "$ht_p" ]; then
    handoff_log "[*] p2-hung-task decision=skip reason=sysctl-missing node=hung_task_panic wrote=0"
  elif [ "$ht_p_before" = "0" ]; then
    handoff_log "[*] p2-hung-task decision=skip reason=already-disarmed node=hung_task_panic value=0 wrote=0"
  else
    echo 0 >"$ht_p" 2>/dev/null
    if [ "$(handoff_read_node "$ht_p")" = "0" ]; then
      ht_p_w=1
      handoff_log "[*] p2-hung-task decision=apply reason=applied node=hung_task_panic value=0 wrote=1"
    else
      handoff_log "[*] p2-hung-task decision=skip reason=sysctl-ro node=hung_task_panic wrote=0"
    fi
  fi
  case "$ht_t_before" in
    ''|*[!0-9]*) ht_need_t=1 ;;
    *) if [ "$ht_t_before" -lt 120 ]; then ht_need_t=1; else ht_need_t=0; fi ;;
  esac
  if [ ! -e "$ht_t" ]; then
    handoff_log "[*] p2-hung-task decision=skip reason=sysctl-missing node=hung_task_timeout_secs"
  elif [ "$ht_need_t" -eq 0 ]; then
    handoff_log "[*] p2-hung-task decision=skip reason=timeout-ok node=hung_task_timeout_secs value=$ht_t_before"
  else
    echo 120 >"$ht_t" 2>/dev/null
    if [ "$(handoff_read_node "$ht_t")" = "120" ]; then
      ht_t_w=1
      handoff_log "[*] p2-hung-task decision=apply reason=applied node=hung_task_timeout_secs value=120 wrote=1"
    else
      handoff_log "[*] p2-hung-task decision=skip reason=sysctl-ro node=hung_task_timeout_secs wrote=0"
    fi
  fi
  ht_p_after=$(handoff_read_node "$ht_p")
  ht_t_after=$(handoff_read_node "$ht_t")
  handoff_log "[*] hung-task disarm: hung_task_panic before=$ht_p_before wrote=$ht_p_w after=$ht_p_after timeout_secs before=$ht_t_before wrote=$ht_t_w after=$ht_t_after"
  return 0
}

# --- HONOR passive forensics --------------------------------------------------
handoff_hisecd_snapshot() {
  fs_h_out="$DEBUG_DIR/hisecd.txt"
  fs_h_pids=$(pidof hisecd 2>/dev/null | tr '\n' ' ')
  fs_h_proot="${KSU_PROC_ROOT:-/proc}"
  fs_h_run=0
  [ -n "$fs_h_pids" ] && fs_h_run=1
  {
    echo "== hisecd $1 pids=${fs_h_pids:-none} =="
    echo "hisecd_running=$fs_h_run"
    echo "note=passive-only kernel_stp_proc=never-touched"
  } >>"$fs_h_out" 2>/dev/null || return 0
  for fs_h_pid in $fs_h_pids; do
    command grep -E '^(Name|State|Uid|SigPnd|SigCgt):' "$fs_h_proot/$fs_h_pid/status" >>"$fs_h_out" 2>&1
  done
  getprop 2>/dev/null | command grep -iE 'hisec|stp|verifiedboot' | head -n 30 >>"$fs_h_out"
  fs_h_phase=$2
  if [ -n "$fs_h_phase" ] && [ -r "$DEBUG_DIR/logcat-$fs_h_phase.txt" ]; then
    echo "== logcat-$fs_h_phase hisecd/HISEC/mod-sign lines ==" >>"$fs_h_out"
    command grep -iE 'hisecd|HISEC|mod-sign|rootagent|imonitor' "$DEBUG_DIR/logcat-$fs_h_phase.txt" 2>/dev/null | tail -n 25 >>"$fs_h_out"
  fi
  chmod 644 "$fs_h_out" 2>/dev/null
  handoff_log "[*] hisecd-snapshot decision=apply present=$fs_h_run phase=$1"
  return 0
}

handoff_honor_events_snapshot() {
  fs_e_out="$DEBUG_DIR/honor-events.txt"
  fs_e_sq="${KSU_SQLITE_BIN:-/system/bin/sqlite3}"
  echo "== honor db rows ==" >"$fs_e_out" 2>/dev/null
  for fs_e_db in "${KSU_HONOR_LOG_DB:-/data/log/log.db}" "${KSU_HONOR_EVENT_DB:-/data/misc/reliability/faultdetect/event.db}"; do
    echo "---- db: $fs_e_db ----" >>"$fs_e_out"
    if [ ! -e "$fs_e_db" ]; then
      echo "status=absent" >>"$fs_e_out"
      echo "db absent or unreadable: $fs_e_db" >>"$fs_e_out"
    elif [ ! -r "$fs_e_db" ]; then
      echo "status=unreadable" >>"$fs_e_out"
      echo "db absent or unreadable: $fs_e_db" >>"$fs_e_out"
    else
      echo "status=ok" >>"$fs_e_out"
      if [ -x "$fs_e_sq" ]; then
        echo "== .dump (first 60 lines) ==" >>"$fs_e_out"
        timeout 2 "$fs_e_sq" -readonly "$fs_e_db" '.dump' 2>&1 | head -n 60 >>"$fs_e_out"
      else
        echo "sqlite3 not executable at $fs_e_sq; printable tail:" >>"$fs_e_out"
        tail -c 16384 "$fs_e_db" 2>/dev/null | tr -cd '[:print:]\n' | head -n 40 >>"$fs_e_out"
      fi
    fi
  done
  chmod 644 "$fs_e_out" 2>/dev/null
  handoff_log "[*] honor-events decision=apply path=$fs_e_out"
  return 0
}

honor_forensic_honor_post() {
  [ -n "${DEBUG_DIR:-}" ] || return 0
  [ "${NO_INSTR:-0}" -eq 0 ] || return 0
  mkdir -p "$DEBUG_DIR" 2>/dev/null || return 0
  handoff_hisecd_snapshot post-load post
  handoff_honor_events_snapshot
  return 0
}

honor_pre_load() {
  handoff_hung_task_disarm
  if [ -n "${DEBUG_DIR:-}" ] && [ "${NO_INSTR:-0}" -eq 0 ]; then
    mkdir -p "$DEBUG_DIR" 2>/dev/null || true
    handoff_hisecd_snapshot pre-load pre
  fi
  handoff_policy_health_pre
  return 0
}

honor_post_settle() {
  honor_forensic_honor_post
  handoff_policy_health_post
  return 0
}

honor_post_fail() {
  honor_forensic_honor_post
  handoff_policy_health_post
  return 0
}


# --- P5 helper loader (sgpatch-shaped: insmod + dmesg readback, no params) -----
# Runs on pre_load synchronously (permissive handoff window before ksud late-load,
# before kernelsu_init's setenforce(true)). Also suppresses the STP upload of
# KSU's own later module load. Always returns 0; failures/skips go to $LOG,
# $DEBUG_DIR/hshield.txt (644)
# and the HSHIELD dmesg lines also go to $LOG for timer runs (no DEBUG_DIR).
honor_hshield_load() {
  hs_pm="${KSU_PROC_MODULES:-/proc/modules}"
  hs_proot="${KSU_PROC_ROOT:-/proc}"
  hs_action=""
  if ! command grep -q '^kernel_stp ' "$hs_pm" 2>/dev/null && [ ! -e "$hs_proot/kernel_stp" ]; then
    hs_action="skip reason=module-absent"
  elif command grep -q '^hshield ' "$hs_pm" 2>/dev/null; then
    hs_action="skip reason=already-loaded"
  else
    hs_rel=$(uname -r)
    hs_ko="${HANDOFF_ASSETS_DIR:-}/hshield-$hs_rel.ko"
    if [ -z "${HANDOFF_ASSETS_DIR:-}" ] || [ ! -f "$hs_ko" ]; then
      hs_action="skip reason=no-asset release=$hs_rel"
    else
      hs_bin="${KSU_INSMOD_BIN:-insmod}"
      timeout 5 "$hs_bin" "$hs_ko" >>"${LOG:-/dev/null}" 2>&1
      hs_irc=$?
      hs_action="insmod rc=$hs_irc release=$hs_rel"
    fi
  fi
  handoff_log "[*] HSHIELD $hs_action"
  if [ -n "${DEBUG_DIR:-}" ]; then
    mkdir -p "$DEBUG_DIR" 2>/dev/null || true
    hs_f="$DEBUG_DIR/hshield.txt"
    {
      echo "HSHIELD $hs_action"
      echo "release=$(uname -r) enforce=$(handoff_read_node /sys/fs/selinux/enforce)"
      timeout 2 dmesg 2>/dev/null | command grep 'HSHIELD' | tail -n 20
    } >"$hs_f" 2>/dev/null || true
    chmod 644 "$hs_f" 2>/dev/null || true
  fi
  timeout 2 dmesg 2>/dev/null | command grep 'HSHIELD' | tail -n 5 |
    while IFS= read -r hs_line; do handoff_log "  HSHIELD-dmesg $hs_line"; done
  return 0
}

# --- P4 policy-health loop (Gate 2 probe-health precondition, D7) ------------
handoff_unlabeled_net_count() {
  command grep -E 'avc:.*denied' "$1" 2>/dev/null |
    command grep 'tcontext=u:object_r:unlabeled:s0' |
    command grep -E 'tclass=(packet|netif|node|tcp_socket|udp_socket|rawip_socket)([[:space:]]|$)' 2>/dev/null |
    wc -l | tr -d '[:space:]'
}

handoff_run_sel_probe() {
  # Writes freestanding selprobe stdout into $1; runner rc in PH_LAST_PROBE_RC.
  ph_out="$1"
  ph_sdir="${KSU_SELINUXFS:-/sys/fs/selinux}"
  ph_bin="${KSU_SELPROBE_BIN:-${SELPROBE_BIN:-}}"
  if [ -n "$ph_bin" ] && [ -x "$ph_bin" ]; then
    "$ph_bin" "$ph_sdir" >"$ph_out" 2>&1
    PH_LAST_PROBE_RC=$?
  else
    printf 'probe-error|unavailable|rc=-1\n' >"$ph_out"
    PH_LAST_PROBE_RC=127
  fi
  return 0
}

# Pure shell builtin field parser (no awk binary needed on minimal ramdisks,
# zero child forks per line, and NO ${var%%|*} expansions because mksh treats a
# bare `|` in parameter-expansion patterns as an empty alternative — use
# IFS='|' read -r instead). Semantics identical to batch B awk: pre rows with
# rc=0 compared against first matching post key; missing key or changed full
# line -> diff; post field 3 != rc=0 -> unreadable, never context diff.
# Split $1 on '|' into hb_f1..hb_f4 with pure builtins and NO here-doc temp
# files (one pair of here-docs per row used to create thousands of .tmp files
# and churn in /tmp, plus child fd inheritance). Function-local positional
# params mean the caller's positional parameters are untouched; IFS is
# restored and globbing re-enabled before returning.
handoff_split_bar4() {
  hsb_ifs="$IFS"
  set -f
  IFS='|'
  # shellcheck disable=SC2086
  set -- $1
  IFS="$hsb_ifs"
  set +f
  hb_f1="${1:-}"; hb_f2="${2:-}"; hb_f3="${3:-}"; hb_f4="${4:-}"
  return 0
}

handoff_count_probe_diff() {
  pf="$1"; tf="$2"; kind="$3"
  tot=0; pdiff=0; punread=0
  while IFS= read -r pline; do
    handoff_split_bar4 "$pline"
    a1="$hb_f1"; a2="$hb_f2"; a3="$hb_f3"; a4="$hb_f4"
    [ "$a1" = "$kind" ] || continue
    [ "$a3" = "rc=0" ] || continue
    tot=$((tot + 1))
    found=0; prc=""
    while IFS= read -r tline; do
      handoff_split_bar4 "$tline"
      b1="$hb_f1"; b2="$hb_f2"; b3="$hb_f3"; b4="$hb_f4"
      [ "$b1" = "$a1" ] || continue
      [ "$b2" = "$a2" ] || continue
      if [ "$kind" != "ctx" ]; then
        [ "$b3" = "$a3" ] || continue
        [ "$b4" = "$a4" ] || continue
      fi
      found=1; prc="$b3"; pfull="$tline"
      break
    done < "$tf"
    if [ "$found" -eq 0 ]; then
      pdiff=$((pdiff + 1))
    elif [ "$prc" != "rc=0" ]; then
      punread=$((punread + 1))
    elif [ "$pfull" != "$pline" ]; then
      pdiff=$((pdiff + 1))
    fi
  done < "$pf"
  printf '%s %s %s\n' "$tot" "$pdiff" "$punread"
}

# Count `ctx` rows with rc=0 in probe file $1 (prints integer, pure builtins).
honor_count_ctx_rc0() {
  n=0
  while IFS='|' read -r c1 c2 c3 _crest; do
    if [ "$c1" = "ctx" ] && [ "$c3" = "rc=0" ]; then n=$((n + 1)); fi
  done < "$1"
  printf '%s\n' "$n"
}

handoff_policy_health_pre() {
  PH_PRE_DONE=0
  PH_BASELINE_OK=0
  PH_BASELINE_REASON=""
  ph_td="${TMPDIR:-/data/local/tmp}"
  [ -d "$ph_td" ] || ph_td="/tmp"
  PH_PRE_CTX="$ph_td/.gl-p4-ctxpre-$$"
  PH_PRE_LC="$ph_td/.gl-p4-lcpre-$$"
  rm -f "$PH_PRE_CTX" "$PH_PRE_LC" 2>/dev/null

  handoff_run_sel_probe "$PH_PRE_CTX"
  ph_pre_probe_rc=$PH_LAST_PROBE_RC
  PH_PRE_COUNTS=$(handoff_count_probe_diff "$PH_PRE_CTX" "$PH_PRE_CTX" ctx)
  PH_PRE_CTX_N="${PH_PRE_COUNTS%% *}"
  case "$PH_PRE_CTX_N" in ''|*[!0-9]*) PH_PRE_CTX_N=0 ;; esac

  ph_sdir="${KSU_SELINUXFS:-/sys/fs/selinux}"
  ph_bin_chk="${KSU_SELPROBE_BIN:-${SELPROBE_BIN:-}}"
  if [ ! -e "$ph_sdir/context" ] || [ ! -e "$ph_sdir/access" ]; then
    PH_BASELINE_REASON=selinuxfs-missing
  elif [ -z "$ph_bin_chk" ] || [ ! -x "$ph_bin_chk" ]; then
    PH_BASELINE_REASON=probe-missing
  elif [ "$ph_pre_probe_rc" -ne 0 ]; then
    PH_BASELINE_REASON=probe-exec-fail
  elif [ "$PH_PRE_CTX_N" -lt 8 ]; then
    PH_BASELINE_REASON=probe-rows-low
  else
    PH_BASELINE_OK=1
    PH_BASELINE_REASON=ok
  fi

  ph_lsrc=""
  if [ -n "${DEBUG_DIR:-}" ] && [ -s "$DEBUG_DIR/logcat-pre.txt" ]; then
    ph_lsrc="$DEBUG_DIR/logcat-pre.txt"
  else
    ph_lb="${KSU_LOGCAT_BIN:-/system/bin/logcat}"
    if [ -x "$ph_lb" ] && timeout 3 "$ph_lb" -b all -d -t 800 >"$PH_PRE_LC" 2>&1; then
      ph_lsrc="$PH_PRE_LC"
    fi
  fi
  PH_PRE_UNLAB=0
  [ -n "$ph_lsrc" ] && PH_PRE_UNLAB=$(handoff_unlabeled_net_count "$ph_lsrc")
  case "$PH_PRE_UNLAB" in ''|*[!0-9]*) PH_PRE_UNLAB=0 ;; esac
  PH_PRE_DONE=1

  handoff_log "[*] policy-health pre: baseline=$([ "$PH_BASELINE_OK" = 1 ] && echo valid || echo invalid) reason=$PH_BASELINE_REASON ctx_checked=${PH_PRE_CTX_N:-0} unlabeled_avcs_pre=$PH_PRE_UNLAB probe_runner_rc=$ph_pre_probe_rc"
  if [ -n "${DEBUG_DIR:-}" ]; then
    ph_f="$DEBUG_DIR/policy-health.txt"
    {
      echo "== policy-health baseline (pre-load) =="
      echo "baseline=$([ "$PH_BASELINE_OK" = 1 ] && echo valid || echo invalid) baseline_reason=$PH_BASELINE_REASON"
      echo "context_rc0_lines=${PH_PRE_CTX_N:-0} unlabeled_avcs_pre=$PH_PRE_UNLAB probe_runner_rc=$ph_pre_probe_rc"
      echo "enforce_at_pre=$(handoff_read_node /sys/fs/selinux/enforce)"
      echo "== pre probe lines =="
      cat "$PH_PRE_CTX"
    } >>"$ph_f" 2>&1
    chmod 644 "$ph_f" 2>/dev/null
  fi
  return 0
}

handoff_policy_health_post() {
  ph_td="${TMPDIR:-/data/local/tmp}"
  [ -d "$ph_td" ] || ph_td="/tmp"
  ph_f=""
  [ -n "${DEBUG_DIR:-}" ] && ph_f="$DEBUG_DIR/policy-health.txt"
  if [ "${PH_PRE_DONE:-0}" != "1" ] || [ ! -f "${PH_PRE_CTX:-/nonexistent}" ]; then
    [ -n "$ph_f" ] && { echo "policy-health=skipped-no-baseline reason=no-baseline" >>"$ph_f"; chmod 644 "$ph_f" 2>/dev/null; }
    handoff_log '[*] policy-health=skipped-no-baseline reason=no-baseline decision=skip'
    return 0
  fi

  ph_post_ctx="$ph_td/.gl-p4-ctxpost-$$"
  ph_post_lc="$ph_td/.gl-p4-lcpost-$$"
  ph_after_ctx="$ph_td/.gl-p4-ctxafter-$$"
  ph_after_lc="$ph_td/.gl-p4-lcafter-$$"
  ph_cmd_out="$ph_td/.gl-p4-cmd-$$"
  ph_rule="$ph_td/.gl-p4-rule-$$"
  rm -f "$ph_post_ctx" "$ph_post_lc" "$ph_after_ctx" "$ph_after_lc" "$ph_cmd_out" "$ph_rule" 2>/dev/null

  handoff_run_sel_probe "$ph_post_ctx"
  ph_post_probe_rc=$PH_LAST_PROBE_RC
  ph_post_ctx_rc0=$(honor_count_ctx_rc0 "$ph_post_ctx")
  case "$ph_post_ctx_rc0" in ''|*[!0-9]*) ph_post_ctx_rc0=0 ;; esac
  set -- $(handoff_count_probe_diff "$PH_PRE_CTX" "$ph_post_ctx" ctx)
  ph_checked=${1:-0}
  ph_cdiff=${2:-0}
  ph_unread=${3:-0}
  case "$ph_cdiff" in ''|*[!0-9]*) ph_cdiff=0 ;; esac
  case "$ph_unread" in ''|*[!0-9]*) ph_unread=0 ;; esac
  set -- $(handoff_count_probe_diff "$PH_PRE_CTX" "$ph_post_ctx" av)
  ph_av_diff=$2

  ph_lb="${KSU_LOGCAT_BIN:-/system/bin/logcat}"
  [ -x "$ph_lb" ] || ph_lb=$(command -v logcat 2>/dev/null || true)
  ph_lc_rc=unavailable
  ph_post_unlab=0
  if [ -n "$ph_lb" ] && [ -x "$ph_lb" ]; then
    timeout 3 "$ph_lb" -b all -d -t 800 >"$ph_post_lc" 2>&1
    ph_lc_rc=$?
    [ "$ph_lc_rc" -eq 0 ] 2>/dev/null && ph_post_unlab=$(handoff_unlabeled_net_count "$ph_post_lc")
  fi
  case "$ph_post_unlab" in ''|*[!0-9]*) ph_post_unlab=0 ;; esac

  ph_pos=0
  [ "$ph_cdiff" -gt 0 ] 2>/dev/null && ph_pos=1
  [ "$ph_post_unlab" -gt "$PH_PRE_UNLAB" ] 2>/dev/null && ph_pos=1
  ph_avc_rose=0
  [ "$ph_post_unlab" -gt "$PH_PRE_UNLAB" ] 2>/dev/null && ph_avc_rose=1

  ph_post_valid=0
  if [ "$ph_post_probe_rc" -eq 0 ] && [ "$ph_post_ctx_rc0" -ge 8 ]; then ph_post_valid=1; fi

  if [ -n "$ph_f" ]; then
    {
      echo "== policy-health post (after settle, pre restore_enforce) =="
      echo "context_checked=$ph_checked context_diff_count=$ph_cdiff context_unreadable_count=$ph_unread post_context_rc0=$ph_post_ctx_rc0 avc_diff_count_info=$ph_av_diff (info only; KSU adds allow rules)"
      echo "unlabeled_avcs_pre=$PH_PRE_UNLAB unlabeled_avcs_post=$ph_post_unlab logcat_post_rc=$ph_lc_rc probe_runner_rc_post=$ph_post_probe_rc post_probe_valid=$ph_post_valid"
      echo "== post probe lines =="
      cat "$ph_post_ctx"
    } >>"$ph_f" 2>&1
  fi

  ph_status=""
  ph_reason=""
  if [ "$PH_BASELINE_OK" != "1" ]; then
    if [ "$ph_avc_rose" -eq 1 ]; then
      ph_status="observed-only"; ph_reason="baseline-invalid"
    else
      ph_status="skipped-baseline-invalid"; ph_reason="baseline-invalid"
    fi
  elif [ "$ph_post_valid" -ne 1 ]; then
    ph_status="observed-only"; ph_reason="post-probe-invalid"
  elif [ "$ph_pos" -eq 0 ]; then
    ph_status="ok-noop"; ph_reason="no-signal"
  else
    ph_ksud=""
    if [ -n "${KSU_KSUD_BIN:-}" ] && [ -x "$KSU_KSUD_BIN" ]; then ph_ksud="$KSU_KSUD_BIN"
    elif [ -x "${KSU_KSUD_PATH:-/data/adb/ksud}" ]; then ph_ksud="${KSU_KSUD_PATH:-/data/adb/ksud}"
    elif [ -n "${HK_SAVED_KSUD:-}" ] && [ -x "$HK_SAVED_KSUD" ]; then ph_ksud="$HK_SAVED_KSUD"
    fi
    if [ -z "$ph_ksud" ]; then
      ph_status="skipped"; ph_reason="ksud-missing"
    fi
  fi

  if [ -n "$ph_status" ]; then
    if [ "$ph_status" = "ok-noop" ]; then
      ph_after_unlab="$ph_post_unlab"
      ph_cdiff_after=$ph_cdiff
    else
      if [ -n "$ph_f" ]; then
        {
          echo "action=none sepolicy_apply_count=0"
          echo "policy-health=$ph_status reason=$ph_reason"
          echo "enforce_end=$(handoff_read_node /sys/fs/selinux/enforce)"
        } >>"$ph_f" 2>&1
        chmod 644 "$ph_f" 2>/dev/null
      fi
      handoff_log "[*] policy-health=$ph_status reason=$ph_reason decision=skip sepolicy_apply=0 context_diff_count=$ph_cdiff unlabeled_avcs_pre=$PH_PRE_UNLAB unlabeled_avcs_post=$ph_post_unlab"
      rm -f "$ph_post_ctx" "$ph_post_lc" "$ph_after_ctx" "$ph_after_lc" "$ph_cmd_out" "$ph_rule" \
            "$PH_PRE_CTX" "$PH_PRE_LC" 2>/dev/null
      return 0
    fi
  else
    # Narrow rule transport: base unlabeled->unlabeled rule plus any narrow
    # domain->unlabeled network-class rules for domains actually denied in logcat.
    printf 'allow unlabeled unlabeled:* *;\n' >"$ph_rule"
    if [ -s "$ph_post_lc" ]; then
      ph_doms=$(command grep -E 'avc:.*denied' "$ph_post_lc" 2>/dev/null |
        command grep 'tcontext=u:object_r:unlabeled:s0' |
        sed -n 's/.*scontext=u:r:\([A-Za-z0-9_]*\):s0.*/\1/p' | sort -u | head -n 6)
      ph_clss=$(command grep -E 'avc:.*denied' "$ph_post_lc" 2>/dev/null |
        command grep 'tcontext=u:object_r:unlabeled:s0' |
        sed -n 's/.*tclass=\([a-z_][a-z_]*\).*/\1/p' | sort -u | head -n 6)
      ph_extra=0
      for ph_d in $ph_doms; do
        [ -n "$ph_d" ] || continue
        case "$ph_d" in *[!A-Za-z0-9_]*) continue ;; esac
        for ph_c in $ph_clss; do
          case "$ph_c" in packet|netif|node|tcp_socket|udp_socket|rawip_socket) ;; *) continue ;; esac
          if [ "$ph_extra" -lt 18 ]; then
            printf 'allow %s unlabeled:%s *;\n' "$ph_d" "$ph_c" >>"$ph_rule"
            ph_extra=$((ph_extra + 1))
          fi
        done
      done
    fi

    ph_arc=127
    if [ -n "$ph_ksud" ] && [ -x "$ph_ksud" ]; then
      timeout 15 "$ph_ksud" sepolicy apply "$ph_rule" >"$ph_cmd_out" 2>&1
      ph_arc=$?
    fi
    if [ -n "$ph_f" ]; then
      {
        echo "== narrow action taken =="
        echo "unlabeled_avcs_before=$ph_post_unlab"
        echo "ksud sepolicy apply rc=$ph_arc (ksud=${ph_ksud:-none})"
        echo "== rules applied verbatim =="
        cat "$ph_rule"
        echo "== apply output =="
        cat "$ph_cmd_out" 2>/dev/null
      } >>"$ph_f" 2>&1
    fi
    rm -f "$ph_rule" 2>/dev/null

    ph_wait="${KSU_P4_RECHECK_SEC:-2}"
    case "$ph_wait" in ''|*[!0-9]*) ph_wait=2 ;; esac
    if [ "$ph_wait" -gt 10 ] 2>/dev/null; then ph_wait=10; fi
    [ "$ph_wait" -gt 0 ] && sleep "$ph_wait"

    ph_after_unlab="$ph_post_unlab"
    ph_cdiff_after=$ph_cdiff
    if [ -n "$ph_lb" ] && [ -x "$ph_lb" ]; then
      timeout 3 "$ph_lb" -b all -d -t 800 >"$ph_after_lc" 2>&1
      ph_alc_rc=$?
      [ "$ph_alc_rc" -eq 0 ] 2>/dev/null && ph_after_unlab=$(handoff_unlabeled_net_count "$ph_after_lc")
      case "$ph_after_unlab" in ''|*[!0-9]*) ph_after_unlab=$ph_post_unlab ;; esac
    fi
    if [ "$ph_post_probe_rc" -eq 0 ]; then
      handoff_run_sel_probe "$ph_after_ctx"
      if [ "$PH_LAST_PROBE_RC" -eq 0 ]; then
        set -- $(handoff_count_probe_diff "$PH_PRE_CTX" "$ph_after_ctx" ctx)
        ph_cdiff_after=$2
      fi
    fi
    if [ "$ph_after_unlab" -lt "$ph_post_unlab" ] || [ "$ph_cdiff_after" -lt "$ph_cdiff" ]; then
      ph_status="applied-improved"
    else
      ph_status="applied-still-failing"
    fi
  fi

  if [ -n "$ph_f" ]; then
    {
      echo "unlabeled_avcs_before=$ph_post_unlab unlabeled_avcs_after=$ph_after_unlab"
      echo "context_diff_after=$ph_cdiff_after policy-health=$ph_status reason=$ph_reason"
      echo "enforce_end=$(handoff_read_node /sys/fs/selinux/enforce)"
    } >>"$ph_f" 2>&1
    chmod 644 "$ph_f" 2>/dev/null
  fi
  handoff_log "[*] policy-health=$ph_status reason=$ph_reason decision=$([ "$ph_status" = "ok-noop" ] && echo skip || echo apply) context_diff_count=$ph_cdiff unlabeled_avcs_before=$ph_post_unlab unlabeled_avcs_after=$ph_after_unlab"

  rm -f "$ph_post_ctx" "$ph_post_lc" "$ph_after_ctx" "$ph_after_lc" "$ph_cmd_out" "$ph_rule" \
        "$PH_PRE_CTX" "$PH_PRE_LC" 2>/dev/null
  return 0
}
