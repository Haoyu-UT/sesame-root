# The shared root-manager handoff core.
#
# Written verbatim into the root script by the native that owns it (ops.cpp's
# synthetic root script, the timer tool's stage script). Its parameters come
# from the sidecar beside the script (`$0.conf`), never from the environment:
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

# Machine-readable readiness goes ONLY to a pre-opened anonymous pipe fd 8
# (REPORT_PIPE=/proc/<native_pid>/fd/<wfd>), never to a file on disk. It is
# separate from LOG so debug LOG files/copies never touch control signals and
# open fd 8 never needs reopening after enforcing returns. (Issue #96.)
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
  [ -e /sys/fs/selinux/enforce ] || return 0
  h_before=$(cat /sys/fs/selinux/enforce 2>/dev/null)
  handoff_log "[*] enforcing restore: reason=$h_reason before=${h_before:-unreadable}"
  if echo 1 > /sys/fs/selinux/enforce 2>/dev/null; then h_wrote=1; else h_wrote=0; fi
  h_after=$(cat /sys/fs/selinux/enforce 2>/dev/null)
  echo "ENFORCE-RESTORE reason=$h_reason before=${h_before:-unreadable} wrote=$h_wrote readback=${h_after:-unreadable}"
  handoff_report "ENFORCE-RESTORE reason=$h_reason before=${h_before:-unreadable} wrote=$h_wrote readback=${h_after:-unreadable}"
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

# Module state from /proc/modules: none | loading | live | other. ksud late-load
# daemonizes before finit_module, so `late-load` exiting 0 says nothing about
# the module; and a module in MODULE_STATE_COMING is listed as `Loading` while
# kernelsu_init() is still rebuilding sepolicy, hooking and calling setenforce.
# Ready means Live (kernelsu_init has returned). Field 5 is the state (field 7
# can be a taint suffix like `(O)`); KSU_PROC_MODULES overrides the path in tests.
ksu_state() {
  ks_st=""
  while read -r ks_name ks_sz ks_ref ks_deps ks_st_word _ks_rest; do
    if [ "$ks_name" = "kernelsu" ]; then
      case "$ks_st_word" in
        Live) ks_st="live" ;;
        Loading) ks_st="loading" ;;
        *) ks_st="other" ;;
      esac
      break
    fi
  done 2>/dev/null < "${KSU_PROC_MODULES:-/proc/modules}"
  printf '%s\n' "${ks_st:-none}"
}

ksu_ready() {
  [ "$(ksu_state)" = "live" ]
}

# Polls until the module is Live; $1 = tenths of a second. Logs each state
# change once and leaves the last state in KSU_LAST_STATE for the caller (a
# module still `loading` must never be late-loaded a second time).
KSU_LAST_STATE="none"
ksu_wait() {
  kw_i=0
  kw_prev=""
  while :; do
    kw_st=$(ksu_state)
    KSU_LAST_STATE="$kw_st"
    if [ "$kw_st" != "$kw_prev" ]; then
      handoff_log "[*] kernelsu state=$kw_st"
      kw_prev="$kw_st"
    fi
    [ "$kw_st" = "live" ] && return 0
    [ "$kw_i" -ge "$1" ] && return 1
    kw_i=$((kw_i+1))
    sleep 0.1
  done
}

# SecureGuard neutralisation (secureguard-patch-plan.md §17). Loads the per-KMI
# sgpatch module whose asset the caller staged and named in SGPATCH_DIR.
#
# Best-effort by operator decision (2026-11-29): guard absent, unit unlocked,
# asset missing, insmod refused, short patch — every outcome is logged and the
# run continues, because the post-patch behaviour is the diagnosis. Nothing
# here is fatal and nothing here unloads.
#
# Two call sites, one definition: the GhostLock prologue calls it early (before
# the SELinux policy fixup), and handoff_run calls it here — which is the timer
# tool's only call site. SGPATCH_DONE makes the second call a no-op.
# One record per outcome, written once: the GhostLock paths have a LOG the app
# tails; the timer runs with LOG empty and its only sink is stdout.
sg_log() {
  if [ -n "${LOG:-}" ]; then handoff_log "$*"; else printf '%s\n' "$*"; fi
}

SGPATCH_FORCE="${SGPATCH_FORCE:-0}"
sgpatch_load() {
  [ "${SGPATCH_DONE:-0}" = 1 ] && return 0
  SGPATCH_DONE=1
  if [ -z "${SGPATCH_DIR:-}" ]; then
    sg_log '[*] sgpatch: staged=none (no asset dir) skip=no-assets'
    return 0
  fi
  sg_present=''
  for m in oplus_security_guard oplus_secure_guard oplus_secure_guard_new; do
    command grep -q "^$m " /proc/modules 2>/dev/null &&
      sg_present="${sg_present:+$sg_present,}$m"
  done
  sg_rel=$(uname -r)
  sg_av=$(echo "$sg_rel" | command grep -o 'android[0-9]*' | head -n 1)
  sg_mm=$(echo "$sg_rel" | cut -d- -f1 | cut -d. -f1-2)
  sg_kmi="$sg_av-$sg_mm"
  sg_armed=1
  case "$(getprop ro.boot.verifiedbootstate 2>/dev/null)" in orange) sg_armed=0 ;; esac
  # Lab override (plan §18): an armed copy of the guard can be loaded on an
  # unlocked unit, where the boot property still says orange. Never a product
  # default; the app sets it only when its `sgpatch.force` marker exists.
  if [ "$sg_armed" -eq 0 ] && [ "$SGPATCH_FORCE" = 1 ]; then
    sg_armed=1
    sg_forced=1
  fi
  sg_tag="armed=$sg_armed"
  [ "${sg_forced:-0}" = 1 ] && sg_tag="$sg_tag forced=1"
  if [ -z "$sg_present" ]; then
    sg_log "[*] sgpatch: present=none $sg_tag kmi=$sg_kmi skip=no-guard"
    return 0
  fi
  if [ "$sg_armed" -eq 0 ]; then
    sg_log "[*] sgpatch: present=$sg_present $sg_tag kmi=$sg_kmi skip=unlocked"
    return 0
  fi
  if command grep -q '^sgpatch ' /proc/modules 2>/dev/null; then
    sg_log "[*] sgpatch: present=$sg_present $sg_tag kmi=$sg_kmi already-loaded"
    return 0
  fi
  sg_ko="$SGPATCH_DIR/sgpatch-$sg_kmi.ko"
  if [ ! -f "$sg_ko" ]; then
    sg_log "[*] sgpatch: present=$sg_present $sg_tag kmi=$sg_kmi asset=missing skip=no-asset"
    return 0
  fi
  # MediaTek MKP: the module's .text is read-only in stage 2, so a build without
  # the handle destroy would panic at the first write. An asset that carries the
  # `mkp_unprotect` parameter (its .modinfo names the parameter) is allowed; an
  # older asset keeps the safe skip.
  sg_mkp=''
  command grep -q '^mkp ' /proc/modules 2>/dev/null && sg_mkp=mkp
  if [ -n "$sg_mkp" ]; then
    if command grep -a -q 'parm=mkp_unprotect' "$sg_ko" 2>/dev/null; then
      sg_tag="$sg_tag mkp=unprotect"
    else
      sg_log "[*] sgpatch: present=$sg_present $sg_tag kmi=$sg_kmi asset=$sg_ko skip=mkp-no-unprotect"
      return 0
    fi
  fi
  insmod "$sg_ko" >>"${LOG:-/dev/null}" 2>&1
  sg_rc=$?
  sg_back=$(timeout 2 dmesg 2>/dev/null | command grep -o 'sgpatch: .*' | tail -n 3 | tr '\n' ';')
  sg_log "[*] sgpatch: present=$sg_present $sg_tag kmi=$sg_kmi asset=$sg_ko rc=$sg_rc readback=${sg_back:-none}"
  return 0
}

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
  handoff_log "[*] ksu env: modules_disabled=$(cat /proc/sys/kernel/modules_disabled 2>/dev/null) kptr_restrict=$(cat /proc/sys/kernel/kptr_restrict 2>/dev/null) dmesg_restrict=$(cat /proc/sys/kernel/dmesg_restrict 2>/dev/null) uid=$(id -u 2>/dev/null)"
  if ksu_ready; then
    handoff_log "[*] kernelsu already loaded; skipping late-load"
    handoff_say "[+] KernelSU already loaded"
    return 0
  fi
  if [ "$(ksu_state)" = "loading" ]; then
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
    if [ "$KSU_LAST_STATE" = "loading" ] || [ "$KSU_LAST_STATE" = "other" ]; then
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
handoff_magisk() {
  hm_bin="$1"
  hm_tmp="${MAGISKTMP:-/debug_ramdisk}"
  handoff_log "[*] magisk: bin=$hm_bin tmp=$hm_tmp script_module=${MODULE_PATH:-none}"
  mkdir -p "$hm_tmp" /data/adb/magisk /data/adb/modules /data/adb/post-fs-data.d /data/adb/service.d 2>>"${LOG:-/dev/null}"
  if ! grep -q " $hm_tmp " /proc/mounts 2>/dev/null; then
    mount -t tmpfs -o mode=0755 tmpfs "$hm_tmp" 2>>"${LOG:-/dev/null}" || \
      handoff_log '[!] magisk: tmpfs mount failed; using the directory'
  fi
  for f in magisk magisk32 magiskboot magiskinit magiskpolicy busybox bootctl init-ld; do
    [ -f "$hm_bin/$f" ] || continue
    cp -f "$hm_bin/$f" "$hm_tmp/$f" 2>>"${LOG:-/dev/null}"
    cp -f "$hm_bin/$f" /data/adb/magisk/$f 2>>"${LOG:-/dev/null}"
    chmod 755 "$hm_tmp/$f" /data/adb/magisk/$f 2>/dev/null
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
    sleep 0.1
  done
  handoff_log "[*] magiskd=${hm_pid:-none}"
  if [ -z "$hm_pid" ]; then return 3; fi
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

# The ordered attempt loop. One readiness contract: Magisk is ready when
# magiskd is alive, KSU when the kernelsu module is Live in /proc/modules;
# anything less is a failure of that target, and the next target is attempted.
handoff_run() {
  handoff_report "HANDOFF-TOKEN=$HANDOFF_TOKEN"
  handoff_safe_mode
  sgpatch_load
  handoff_pre_attempt
  hr_target=''
  hr_kind=''
  hr_idx=0
  hr_attempted=0
  # A here-document, not eval: an expanded `|` is data to read, never syntax
  # (mksh reparses an eval string; the wire entries contain separators).
  while IFS= read -r hr_entry; do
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
  done <<HANDOFF_TARGETS
${TARGETS}
HANDOFF_TARGETS
  handoff_before_restore
  # On a KSU handoff the module is already Live, so kernelsu_init() (including
  # its own setenforce(true) and escape_to_root_for_init) has finished; only
  # now is writing enforce=1 safe and useful. Keep a short settle window before
  # restoring/reporting so the caller's kernel-log drain captures the tail of
  # KSU init and the first post-load events rather than stopping mid-init.
  if [ "$hr_target" = "ksu" ]; then
    ks_settle="${KSU_POST_LIVE_SETTLE_SEC:-3}"
    case "$ks_settle" in ''|*[!0-9]*) ks_settle=3 ;; esac
    if [ "$ks_settle" -gt 0 ]; then
      handoff_log "[*] post-handoff settle ${ks_settle}s (kernelsu Live; log drain active)"
      sleep "$ks_settle"
    fi
    handoff_post_handoff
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
  return "$hr_out"
}
