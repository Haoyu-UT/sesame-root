# OPPO vendor pack: SecureGuard neutralisation (sgpatch).
# Verbatim `sg_log` and `sgpatch_load` extracted from handoff.sh (Choice B).
# Self-gates on OPPO guard module names, verifiedbootstate/SGPATCH_FORCE,
# SGPATCH_DIR and KMI asset. SGPATCH_DONE keeps the second call site a no-op.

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
