#!/bin/sh
# Host harness for the shared handoff core: the attempt order, the readiness
# contract, the fallback, the single restore and the report. The manager
# bodies themselves are device-gated; here `handoff_magisk`, `restore_enforce`
# and `pidof` are stubs, while `ksu_state`/`ksu_wait` run on a fixture
# $KSU_PROC_MODULES file and `handoff_ksu` runs for real against a stub ksud so
# the `late-load --kmi … --allow-shell` invocation and the already-loaded
# short-circuit are exercised.
set -u

HERE=$(cd "$(dirname "$0")" && pwd)
CORE="$HERE/handoff.sh"
FULL_WORK=$(mktemp -d)
WORK=$(mktemp -d)
trap 'rm -rf "$WORK" "$FULL_WORK"' EXIT
FULL="$FULL_WORK/handoff-full.sh"
cat "$CORE" "$HERE/vendor/oplus.sh" "$HERE/vendor/honor.sh" >"$FULL"
FAILED=0

fail() {
    echo "FAIL: $*"
    FAILED=1
}

check_contains() {
    file=$1
    needle=$2
    grep -qF "$needle" "$file" || fail "expected '$needle' in $file"
}

# One case: $1 = name, $2 = target count, $3.. = wire entries. The stub state
# comes from the exported HARNESS_* variables.
run_case() {
    name=$1
    count=$2
    shift 2
    dir="$WORK/$name"
    mkdir -p "$dir"
    script="$dir/handoff.sh"
    cat "${HARNESS_SCRIPT_SRC:-$FULL}" >"$script"
    cat >>"$script" <<'EOF'
# --- host overrides -------------------------------------------------------
pidof() {
    case "$1" in
        magiskd) [ -n "${HARNESS_MAGISKD:-}" ] && echo 4242 ;;
        hisecd) [ -n "${HARNESS_HISECD_PID:-}" ] && echo "${HARNESS_HISECD_PID}" ;;
    esac
}
getprop() {
    if [ -z "${1:-}" ]; then echo '[ro.hisec.test]: [1]'; return 0; fi
    case "$1" in
        sys.boot_completed) echo 1 ;;
        ro.product.brand) [ -n "${HARNESS_BRAND:-}" ] && echo "$HARNESS_BRAND" ;;
        ro.product.manufacturer) [ -n "${HARNESS_MANUFACTURER:-}" ] && echo "$HARNESS_MANUFACTURER" ;;
        ro.build.version.magic) [ -n "${HARNESS_MAGIC_VER:-}" ] && echo "$HARNESS_MAGIC_VER" ;;
        ro.build.fingerprint) [ -n "${HARNESS_FP:-}" ] && echo "$HARNESS_FP" ;;
        ro.boot.verifiedbootstate) [ -n "${HARNESS_VBOOT:-}" ] && echo "$HARNESS_VBOOT" ;;
    esac
    return 0
}
getenforce() { echo Enforcing; }
mount() {
    if [ "${1:-}" = "--bind" ]; then
        echo "mount $*" >>"$HARNESS_MOUNT_LOG"
        if [ "${HARNESS_MOUNT_OK:-0}" = "1" ]; then
            cp -f "$2" "$3" && chmod 755 "$3"
            return $?
        fi
    fi
    return 1
}
umount() {
    last=""
    for a in "$@"; do last="$a"; done
    if [ "$last" = "${HARNESS_LMKD_TARGET:-}" ]; then
        echo "umount $*" >>"$HARNESS_MOUNT_LOG"
        rm -f "$HARNESS_LMKD_TARGET"
        : >"$HARNESS_LMKD_TARGET"
    fi
    return 0
}
restore_enforce() {
    echo "restore_enforce $1 state=$(ksu_state)" >>"${HARNESS_RESTORE_LOG}"
    return "${HARNESS_RESTORE_RC:-0}"
}
handoff_magisk() { [ -n "${HARNESS_MAGISK_OK:-}" ]; }
handoff_run
EOF
    printf '%s\n' "${HARNESS_HT_PANIC_INIT:-1}" >"$dir/hung_task_panic"
    printf '%s\n' "${HARNESS_HT_TOUT_INIT:-120}" >"$dir/hung_task_timeout_secs"
    {
        echo "LOG='$dir/core.log'"
        echo "SAFE_MODE=0"
        echo "VRKO_SELINUX_BLOCK='auto'"
        echo "MODULE_PATH=''"
        echo "MODULE_KO=''"
        echo "HANDOFF_EXEC_DIR='$WORK/exec'"
        echo "HANDOFF_LMKD_TARGET='$dir/lmkd'"
        echo "KSU_PROC_MODULES='${HARNESS_KSU_MODFILE}'"
        echo "KSU_POST_LIVE_SETTLE_SEC='${HARNESS_KSU_SETTLE_SEC:-0}'"
        echo "KSU_LOAD_WAIT_TENTHS='${HARNESS_KSU_LOAD_WAIT_TENTHS:-150}'"
        echo "KSU_HUNG_TASK_PANIC_SYSCTL='$dir/hung_task_panic'"
        echo "KSU_HUNG_TASK_TIMEOUT_SYSCTL='$dir/hung_task_timeout_secs'"
        echo "HONOR_VENDOR='${HARNESS_HONOR_VENDOR:-auto}'"
        [ -n "${HARNESS_DEBUG_DIR:-}" ] && echo "DEBUG_DIR='$HARNESS_DEBUG_DIR'"
        printf "TARGETS='"
        for entry in "$@"; do
            printf '%s\n' "$entry"
        done
        printf "'\n"
    } >"$script.conf"
    OUTPUT="$dir/stdout.txt"
    : >"$dir/lmkd"
    HARNESS_LMKD_TARGET="$dir/lmkd"
    export HARNESS_LMKD_TARGET
    sh "$script" >"$OUTPUT" 2>&1
    RC=$?
}

# Stub ksud: records its arguments, prints the late-load usage the interface
# probe requires, answers boot-info with HARNESS_KSU_KMI, and marks readiness
# on the real late-load only. HARNESS_KSU_NO_INTERFACE=1 models a token-only
# candidate: --help exits 1 with no usage. HARNESS_KSU_DEFEX_KILL=data kills
# every invocation (SIGKILL) whose $0 is not HARNESS_LMKD_TARGET, modelling
# Samsung DEFEX safeplace; =all kills every invocation regardless of path.
ksud_stub() {
    target=$1
    cat >"$target" <<'EOF'
#!/bin/sh
echo "$@" >>"$HARNESS_KSU_ARGS"
echo "$0 $1 $2" >>"$HARNESS_KSU_PATHS"
case "${HARNESS_KSU_DEFEX_KILL:-}" in
all) kill -9 $$ ;;
data) [ "$0" != "${HARNESS_LMKD_TARGET:-}" ] && kill -9 $$ ;;
esac
case "$1" in
sepolicy)
    [ "$2" = "apply" ] || exit 2
    cat "$3" >>"${HARNESS_P4_RULES_COPY:-/dev/null}" 2>/dev/null
    [ -n "${HARNESS_P4_APPLIED_FLAG:-}" ] && touch "$HARNESS_P4_APPLIED_FLAG"
    exit "${HARNESS_P4_APPLY_RC:-0}"
    ;;
install)
    [ -n "${HARNESS_P3_EVENTS:-}" ] && echo "install ran" >>"$HARNESS_P3_EVENTS"
    if [ -n "${HARNESS_P3_INSTALL_PATH:-}" ]; then
        cp "$0" "$HARNESS_P3_INSTALL_PATH" 2>/dev/null || true
        chmod 755 "$HARNESS_P3_INSTALL_PATH" 2>/dev/null || true
    fi
    exit 0
    ;;
debug)
    [ -n "${HARNESS_P3_EVENTS:-}" ] && echo "debug $2 $3" >>"$HARNESS_P3_EVENTS"
    exit 0
    ;;
-V)
    [ -n "${HARNESS_P3_EVENTS:-}" ] && echo "version 3.4.2-test" >>"$HARNESS_P3_EVENTS"
    exit 0
    ;;
feature)
    [ "${1:-}" = "feature" ] && { echo "feature $3 value=1"; exit 0; }
    ;;
late-load)
    case "$2" in
    --help)
        if [ "${HARNESS_KSU_NO_INTERFACE:-}" = 1 ]; then
            echo "ksud: unrecognized subcommand" >&2
            exit 1
        fi
        if [ "${HARNESS_KSU_PKG:-}" = 1 ]; then
            echo "Usage: ksud late-load --kmi <kmi> --allow-shell --package-name <pkg>"
        else
            echo "Usage: ksud late-load --kmi <kmi> --allow-shell"
        fi
        exit 0
        ;;
    esac
    case "${HARNESS_KSU_LOAD_MODE:-immediate}" in
    immediate)
        echo "kernelsu 400000 0 - Live 0xffffff8000000000 (O)" >"$HARNESS_KSU_MODFILE"
        ;;
    delayed)
        echo "kernelsu 400000 0 - Loading 0xffffff8000000000 (O)" >"$HARNESS_KSU_MODFILE"
        (
            sleep 1
            echo "kernelsu 400000 0 - Live 0xffffff8000000000 (O)" >"$HARNESS_KSU_MODFILE.tmp"
            mv "$HARNESS_KSU_MODFILE.tmp" "$HARNESS_KSU_MODFILE"
        ) >/dev/null 2>&1 &
        ;;
    never)
        :
        ;;
    modunreadable)
        rm -f "$HARNESS_KSU_MODFILE"
        mkdir -p "$HARNESS_KSU_MODFILE"
        ;;
    esac
    ;;
boot-info)
    [ "${HARNESS_KSU_NO_INTERFACE:-}" = 1 ] && exit 1
    case "$2" in
    current-kmi) echo "${HARNESS_KSU_KMI:-android12-5.10}" ;;
    supported-kmis) echo "${HARNESS_KSU_KMI:-android12-5.10}" ;;
    esac
    ;;
esac
exit 0
EOF
    chmod 755 "$target"
}

ksud_stub "$WORK/ksud"
export HARNESS_KSU_ARGS="$WORK/ksud.args"
export HARNESS_KSU_FLAG="$WORK/ksud.flag"
export HARNESS_KSU_PATHS="$WORK/ksud.paths"
export HARNESS_MOUNT_LOG="$WORK/mount.log"
export HARNESS_MOUNT_OK=0
export HARNESS_KSU_DEFEX_KILL=""
export HARNESS_LMKD_TARGET=""
# The overrides run in the generated script's child shell, so the stub state
# must be exported (not merely assigned for the function call).
export HARNESS_MAGISKD=""
export HARNESS_MAGISK_OK=""
export HARNESS_KSU_KMI="android12-5.10"
export HARNESS_KSU_NO_INTERFACE=""
export HARNESS_KSU_PKG=""
export HARNESS_KSU_MODFILE="$WORK/proc-modules"
export HARNESS_RESTORE_LOG="$WORK/restore.log"
export HARNESS_KSU_LOAD_MODE="immediate"
export HARNESS_KSU_SETTLE_SEC="0"

ksu_live_fixture() {
    echo "kernelsu 400000 1 - Live 0xffffff8000000000 (O)" >"$HARNESS_KSU_MODFILE"
}
ksu_loading_fixture() {
    echo "kernelsu 400000 0 - Loading 0xffffff8000000000 (O)" >"$HARNESS_KSU_MODFILE"
}
rm -f "$HARNESS_KSU_MODFILE"

# 1. Magisk first and ready: one attempt, no ksud invocation.
rm -f "$HARNESS_KSU_ARGS" "$HARNESS_KSU_FLAG" "$HARNESS_KSU_MODFILE" "$HARNESS_RESTORE_LOG"
HARNESS_MAGISKD=1 HARNESS_MAGISK_OK=1
run_case magisk_ready 1 \
    "magisk|com.topjohnwu.magisk|$WORK/magiskbin|"
[ "$RC" -eq 0 ] || fail "magisk_ready: exit $RC"
check_contains "$OUTPUT" "handoff-target=magisk idx=1"
check_contains "$OUTPUT" "HANDOFF-SUMMARY handoff=ok target=magisk idx=1"
[ -f "$HARNESS_KSU_ARGS" ] && fail "magisk_ready: ksud was invoked"

# 2. KSU first with its KMI and staged source.
rm -f "$HARNESS_KSU_ARGS" "$HARNESS_KSU_FLAG" "$HARNESS_KSU_MODFILE" "$HARNESS_RESTORE_LOG"
HARNESS_MAGISKD= HARNESS_MAGISK_OK=
run_case ksu_ready 1 \
    "ksu|com.resukisu.resukisu|$WORK/ksud|android12-5.10"
[ "$RC" -eq 0 ] || fail "ksu_ready: exit $RC"
check_contains "$OUTPUT" "handoff-target=ksu idx=1"
check_contains "$OUTPUT" "HANDOFF-SUMMARY handoff=ok target=ksu idx=1"
check_contains "$HARNESS_KSU_ARGS" "late-load --help"
check_contains "$HARNESS_KSU_ARGS" "boot-info current-kmi"
check_contains "$HARNESS_KSU_ARGS" "late-load --kmi android12-5.10 --allow-shell"
check_contains "$WORK/ksu_ready/core.log" "ksud exec copy: $WORK/exec/ghostlock-ksud-"
check_contains "$WORK/ksu_ready/core.log" "late-load interface confirmed (rc=0 --kmi=1 --allow-shell=1)"
check_contains "$WORK/ksu_ready/core.log" "ksu env: modules_disabled="

# 3. Magisk attempted and not ready, then the KSU fallback carries it.
rm -f "$HARNESS_KSU_ARGS" "$HARNESS_KSU_FLAG" "$HARNESS_KSU_MODFILE" "$HARNESS_RESTORE_LOG"
HARNESS_MAGISKD= HARNESS_MAGISK_OK=
run_case fallback_to_ksu 2 \
    "magisk|com.topjohnwu.magisk|$WORK/magiskbin|" \
    "ksu|com.resukisu.resukisu|$WORK/ksud|android12-5.10"
[ "$RC" -eq 0 ] || fail "fallback_to_ksu: exit $RC"
check_contains "$OUTPUT" "handoff-attempt idx=1 kind=magisk"
check_contains "$OUTPUT" "handoff-attempt idx=2 kind=ksu"
check_contains "$OUTPUT" "handoff-target=ksu idx=2"

# 4. Nothing ready: every target attempted, exit 1, the failure report.
rm -f "$HARNESS_KSU_ARGS" "$HARNESS_KSU_FLAG" "$HARNESS_KSU_MODFILE" "$HARNESS_RESTORE_LOG"
HARNESS_MAGISKD= HARNESS_MAGISK_OK=
run_case none_ready 2 \
    "magisk|com.topjohnwu.magisk|$WORK/magiskbin|" \
    "ksu|com.resukisu.resukisu|$WORK/nowhere|android12-5.10"
[ "$RC" -eq 1 ] || fail "none_ready: exit $RC"
check_contains "$OUTPUT" "HANDOFF-SUMMARY handoff=manager-not-ready targets=2"

# 5. KSU already loaded (Live): no late-load invocation at all.
rm -f "$HARNESS_KSU_ARGS"
ksu_live_fixture
HARNESS_MAGISKD= HARNESS_MAGISK_OK=
run_case ksu_already 1 \
    "ksu|com.resukisu.resukisu|$WORK/ksud|android12-5.10"
[ "$RC" -eq 0 ] || fail "ksu_already: exit $RC"
check_contains "$OUTPUT" "[+] KernelSU already loaded"
[ -f "$HARNESS_KSU_ARGS" ] && fail "ksu_already: late-load was invoked"
rm -f "$HARNESS_KSU_MODFILE"

# 6. An empty list fails closed.
HARNESS_MAGISKD= HARNESS_MAGISK_OK=
run_case empty 0
[ "$RC" -eq 1 ] || fail "empty: exit $RC"
check_contains "$OUTPUT" "HANDOFF-SUMMARY handoff=manager-not-ready targets=0"

# 7. A malformed kind is rejected without attempting a manager.
HARNESS_MAGISKD= HARNESS_MAGISK_OK=
run_case bad_kind 1 "bogus|pkg|$WORK/x|"
[ "$RC" -eq 1 ] || fail "bad_kind: exit $RC"
check_contains "$WORK/bad_kind/core.log" "unknown target kind 'bogus'"

# 8. The post-root probe takes the manager's own KMI over the resolver's.
rm -f "$HARNESS_KSU_ARGS" "$HARNESS_KSU_FLAG" "$HARNESS_KSU_MODFILE" "$HARNESS_RESTORE_LOG"
HARNESS_MAGISKD= HARNESS_MAGISK_OK= HARNESS_KSU_KMI="android13-5.15"
run_case kmi_override 1 \
    "ksu|com.resukisu.resukisu|$WORK/ksud|android12-5.10"
[ "$RC" -eq 0 ] || fail "kmi_override: exit $RC"
check_contains "$HARNESS_KSU_ARGS" "boot-info current-kmi"
check_contains "$HARNESS_KSU_ARGS" "late-load --kmi android13-5.15 --allow-shell"
check_contains "$WORK/kmi_override/core.log" \
    "manager answer 'android13-5.15' (resolver 'android12-5.10')"
HARNESS_KSU_KMI="android12-5.10"

# 9. A token-only candidate is refused by the post-root probe before any
#    late-load: the static verdict was the preflight's, not this binary's.
rm -f "$HARNESS_KSU_ARGS" "$HARNESS_KSU_FLAG" "$HARNESS_KSU_MODFILE" "$HARNESS_RESTORE_LOG"
HARNESS_MAGISKD= HARNESS_MAGISK_OK= HARNESS_KSU_NO_INTERFACE=1
run_case no_interface 1 \
    "ksu|com.bogus.manager|$WORK/ksud|android12-5.10"
[ "$RC" -eq 1 ] || fail "no_interface: exit $RC"
check_contains "$OUTPUT" "KernelSU late-load interface missing"
check_contains "$WORK/no_interface/core.log" "ksu diagnostics: kernel log tail"
grep -q 'late-load --kmi' "$HARNESS_KSU_ARGS" && fail "no_interface: late-load --kmi was invoked"
HARNESS_KSU_NO_INTERFACE=""

# 10. ksud supports --package-name: the manager restart is redirected away
#     from the caller's foreground (non-existent package) and the real
#     manager is stopped directly without launching its activity.
rm -f "$HARNESS_KSU_ARGS" "$HARNESS_KSU_FLAG" "$HARNESS_KSU_MODFILE" "$HARNESS_RESTORE_LOG"
HARNESS_MAGISKD= HARNESS_MAGISK_OK= HARNESS_KSU_PKG=1
run_case ksu_no_manager 1 \
    "ksu|com.resukisu.resukisu|$WORK/ksud|android12-5.10"
[ "$RC" -eq 0 ] || fail "ksu_no_manager: exit $RC"
check_contains "$HARNESS_KSU_ARGS" \
    "late-load --kmi android12-5.10 --allow-shell --package-name gl.ghostlock.no-manager"
check_contains "$WORK/ksu_no_manager/core.log" \
    "manager stop: pkg=com.resukisu.resukisu"
HARNESS_KSU_PKG=""


# 11. delayed Live after ksud returns 0: must wait through Loading, must NOT
#     run the lmkd retry, must call restore_enforce only after Live.
rm -f "$HARNESS_KSU_ARGS" "$HARNESS_KSU_MODFILE" "$HARNESS_RESTORE_LOG"
HARNESS_KSU_LOAD_MODE=delayed
HARNESS_KSU_SETTLE_SEC=1
export HARNESS_KSU_LOAD_WAIT_TENTHS=80
run_case ksu_delayed_live 1 \
    "ksu|com.resukisu.resukisu|$WORK/ksud|android12-5.10"
HARNESS_KSU_LOAD_MODE=immediate
[ "$RC" -eq 0 ] || fail "ksu_delayed_live: exit $RC"
check_contains "$WORK/ksu_delayed_live/core.log" "kernelsu state=loading"
check_contains "$WORK/ksu_delayed_live/core.log" "kernelsu state=live"
check_contains "$HARNESS_KSU_ARGS" "late-load --kmi android12-5.10 --allow-shell"
[ "$(grep -c '^late-load --kmi' "$HARNESS_KSU_ARGS")" -eq 1 ] || \
    fail "ksu_delayed_live: late-load was invoked more than once"
check_contains "$HARNESS_RESTORE_LOG" "restore_enforce handoff state=live"
check_contains "$WORK/ksu_delayed_live/core.log" "post-handoff settle"

# 12. module already Loading before handoff: never run ksud late-load.
rm -f "$HARNESS_KSU_ARGS" "$HARNESS_KSU_MODFILE" "$HARNESS_RESTORE_LOG"
ksu_loading_fixture
(
    sleep 1
    ksu_live_fixture
) >/dev/null 2>&1 &
export HARNESS_KSU_LOAD_WAIT_TENTHS=80
run_case ksu_already_loading 1 \
    "ksu|com.resukisu.resukisu|$WORK/ksud|android12-5.10"
[ "$RC" -eq 0 ] || fail "ksu_already_loading: exit $RC"
[ -f "$HARNESS_KSU_ARGS" ] && fail "ksu_already_loading: ksud was invoked"
check_contains "$WORK/ksu_already_loading/core.log" "kernelsu already Loading; waiting for Live"
check_contains "$HARNESS_RESTORE_LOG" "restore_enforce handoff state=live"
rm -f "$HARNESS_KSU_MODFILE"

# 13. module stays Loading past the first wait: must NOT lmkd-retry and must NOT
#     write restore_enforce handoff on a non-ready handoff? (failure path still
#     restores permissive device, which is desired -- check it is after summary).
rm -f "$HARNESS_KSU_ARGS" "$HARNESS_KSU_MODFILE" "$HARNESS_RESTORE_LOG"
HARNESS_KSU_LOAD_MODE=never
(
    sleep 0.3
    ksu_loading_fixture
) >/dev/null 2>&1 &
HARNESS_KSU_SETTLE_SEC=0
export HARNESS_KSU_LOAD_WAIT_TENTHS=5
run_case ksu_stuck_loading 1 \
    "ksu|com.resukisu.resukisu|$WORK/ksud|android12-5.10"
wait
rm -f "$HARNESS_KSU_MODFILE"
[ "$RC" -eq 1 ] || fail "ksu_stuck_loading: exit $RC"
check_contains "$OUTPUT" "HANDOFF-SUMMARY handoff=manager-not-ready"
grep -q 'lmkd' "$HARNESS_KSU_ARGS" && fail "ksu_stuck_loading: lmkd fallback ran"
grep -q 'state=live' "$HARNESS_RESTORE_LOG" 2>/dev/null && \
    fail "ksu_stuck_loading: restore_enforce saw live unexpectedly"

# 14. P1: ksu_state distinguishes err (exists but unreadable) from none.
mkdir -p "$WORK/unreadable-mods"
u_st=$(KSU_PROC_MODULES="$WORK/unreadable-mods" sh -c '. "$1"; ksu_state' sh "$CORE")
[ "$u_st" = "err" ] || fail "ksu_state directory fixture expected err, got '$u_st'"
n_st=$(KSU_PROC_MODULES="$WORK/does-not-exist-modules" sh -c '. "$1"; ksu_state' sh "$CORE")
[ "$n_st" = "none" ] || fail "ksu_state absent fixture expected none, got '$n_st'"

# 14b. ksu_state must not create here-doc temp files in cwd (fails once KSU enforces
# and drops the shell out of a writable temp dir).
mkdir -p "$WORK/no-tmp-cwd"
echo "kernelsu 400000 0 - Live 0xffffff8000000000 (O)" >"$WORK/live-modules-notmp"
nt_st=$(cd "$WORK/no-tmp-cwd" && KSU_PROC_MODULES="$WORK/live-modules-notmp" sh -c '. "$1"; ksu_state' sh "$CORE")
[ "$nt_st" = "live" ] || fail "ksu_state from non-writable cwd expected live, got '$nt_st'"
[ -z "$(ls -A "$WORK/no-tmp-cwd")" ] || fail "ksu_state left temp files in cwd"

# 14c. ksu_state runs on shell builtins only: PATH pointing nowhere must not break
# live / loading / none / err (issue #105: external toybox `cat` fails EACCES once
# KSU enforces).
st_np_live=$(KSU_PROC_MODULES="$WORK/live-modules-notmp" sh -c 'PATH=/nonexistent; export PATH; . "$1"; ksu_state' sh "$CORE")
[ "$st_np_live" = "live" ] || fail "ksu_state empty-PATH live expected live, got '$st_np_live'"
echo "kernelsu 400000 0 - Loading 0xffffff8000000000 (O)" >"$WORK/loading-modules-np"
st_np_load=$(KSU_PROC_MODULES="$WORK/loading-modules-np" sh -c 'PATH=/nonexistent; export PATH; . "$1"; ksu_state' sh "$CORE")
[ "$st_np_load" = "loading" ] || fail "ksu_state empty-PATH Loading expected loading, got '$st_np_load'"
echo "othermod 100 0 - Live 0x0" >"$WORK/other-modules-np"
st_np_none=$(KSU_PROC_MODULES="$WORK/other-modules-np" sh -c 'PATH=/nonexistent; export PATH; . "$1"; ksu_state' sh "$CORE")
[ "$st_np_none" = "none" ] || fail "ksu_state empty-PATH absent expected none, got '$st_np_none'"
st_np_err=$(KSU_PROC_MODULES="$WORK/unreadable-mods" sh -c 'PATH=/nonexistent; export PATH; . "$1"; ksu_state' sh "$CORE")
[ "$st_np_err" = "err" ] || fail "ksu_state empty-PATH dir expected err, got '$st_np_err'"

# 14d. Sourcing handoff.sh switches u:r:kernel:s0 -> u:r:shell:s0 before fd 8 is
# opened (issue #105), handles an attr file without trailing newline, and leaves
# other domains untouched. Fixture file stands in for /proc/self/attr/current.
printf 'u:r:kernel:s0' >"$WORK/attr-current"
LOG="$WORK/attr-switch.log" KSU_ATTR_CURRENT="$WORK/attr-current" \
    sh -c '. "$1"' sh "$CORE"
attr_val=$(cat "$WORK/attr-current")
[ "$attr_val" = "u:r:shell:s0" ] || fail "attr-current expected u:r:shell:s0, got '$attr_val'"
check_contains "$WORK/attr-switch.log" "ksu handoff context: switched from kernel:s0 to u:r:shell:s0"
printf 'u:r:init:s0' >"$WORK/attr-other"
LOG="$WORK/attr-other.log" KSU_ATTR_CURRENT="$WORK/attr-other" \
    sh -c '. "$1"' sh "$CORE"
attr_other=$(cat "$WORK/attr-other")
[ "$attr_other" = "u:r:init:s0" ] || fail "attr-other expected unchanged u:r:init:s0, got '$attr_other'"

# 15. P1: pre-load err refuses blind late-load and lmkd retry.
rm -f "$HARNESS_KSU_ARGS" "$HARNESS_RESTORE_LOG"
HARNESS_KSU_MODFILE="$WORK/unreadable-mods"
export HARNESS_KSU_LOAD_WAIT_TENTHS=5
run_case ksu_err_pre 1 "ksu|com.resukisu.resukisu|$WORK/ksud|android12-5.10"
HARNESS_KSU_MODFILE="$WORK/proc-modules"
rm -f "$HARNESS_KSU_MODFILE"
[ "$RC" -eq 1 ] || fail "ksu_err_pre: exit $RC"
check_contains "$WORK/ksu_err_pre/core.log" "refusing late-load and lmkd retry"
[ -f "$HARNESS_KSU_ARGS" ] && grep -q 'late-load' "$HARNESS_KSU_ARGS" && fail "ksu_err_pre: late-load ran on err"
[ -f "$HARNESS_KSU_ARGS" ] && grep -q 'lmkd' "$HARNESS_KSU_ARGS" && fail "ksu_err_pre: lmkd retry ran on err"
check_contains "$HARNESS_RESTORE_LOG" "state=err"

# 16. P1: modules becomes unreadable right after late-load -> no lmkd, no second late-load.
rm -f "$HARNESS_KSU_ARGS" "$HARNESS_KSU_MODFILE" "$HARNESS_RESTORE_LOG"
HARNESS_KSU_LOAD_MODE=modunreadable
run_case ksu_err_after 1 "ksu|com.resukisu.resukisu|$WORK/ksud|android12-5.10"
HARNESS_KSU_LOAD_MODE=immediate
rm -rf "$HARNESS_KSU_MODFILE"
[ "$RC" -eq 1 ] || fail "ksu_err_after: exit $RC"
check_contains "$WORK/ksu_err_after/core.log" "kernelsu still state=err after first wait; not retrying late-load"
[ "$(grep -c '^late-load --kmi' "$HARNESS_KSU_ARGS" 2>/dev/null || true)" -eq 1 ] || fail "ksu_err_after: late-load count wrong"
grep -q 'lmkd' "$HARNESS_KSU_ARGS" && fail "ksu_err_after: lmkd fallback ran"

# 17. P2: hung-task disarm writes panic=0 and lifts timeout <120 to 120, never touches host sysctls.
export HARNESS_HT_PANIC_INIT=1 HARNESS_HT_TOUT_INIT=45 HARNESS_SCRIPT_SRC="$FULL" HARNESS_HONOR_VENDOR=honor
ksu_live_fixture
run_case hung_disarm 1 "ksu|com.resukisu.resukisu|$WORK/ksud|android12-5.10"
[ "$(cat "$WORK/hung_disarm/hung_task_panic")" = "0" ] || fail "hung_disarm: panic not set to 0"
[ "$(cat "$WORK/hung_disarm/hung_task_timeout_secs")" = "120" ] || fail "hung_disarm: timeout not raised to 120"
check_contains "$WORK/hung_disarm/core.log" "hung-task disarm: hung_task_panic before=1 wrote=1 after=0 timeout_secs before=45 wrote=1 after=120"

# 17b. P2 Gate 2 already-disarmed: writes skipped, values stay 0 and 120.
HARNESS_HT_PANIC_INIT=0 HARNESS_HT_TOUT_INIT=120
run_case hung_already_zero 1 "ksu|com.resukisu.resukisu|$WORK/ksud|android12-5.10"
[ "$(cat "$WORK/hung_already_zero/hung_task_panic")" = "0" ] || fail "already_zero: panic changed"
[ "$(cat "$WORK/hung_already_zero/hung_task_timeout_secs")" = "120" ] || fail "already_zero: timeout changed"
check_contains "$WORK/hung_already_zero/core.log" "reason=already-disarmed"
check_contains "$WORK/hung_already_zero/core.log" "wrote=0"
export HARNESS_HT_PANIC_INIT=1 HARNESS_HT_TOUT_INIT=120 HARNESS_SCRIPT_SRC="$CORE" HARNESS_HONOR_VENDOR=auto
rm -f "$HARNESS_KSU_MODFILE"

# 18. P6(b): failed Magisk removes only newly created empty /data/adb skeleton dirs.
p6_out=$(LOG="$WORK/p6-a.log" MAGISKTMP="$WORK/p6-a/magisk_tmp" KSU_ADB_DIR="$WORK/p6-a/adb" sh -c '
    . "$1"
    pidof() { return 0; }
    mount() { return 1; }
    sleep() { :; }
    handoff_magisk "$2"
    echo "rc=$?"
' sh "$CORE" "$WORK/empty-magisk-bin")
echo "$p6_out" | grep -q 'rc=3' || fail "P6(b) absent-adb expected rc=3, got $p6_out"
[ ! -e "$WORK/p6-a/adb" ] || fail "P6(b) newly created /data/adb skeleton left behind"

mkdir -p "$WORK/p6-b/adb/modules" "$WORK/p6-b/adb/service.d"
echo keep >"$WORK/p6-b/adb/modules/keep.txt"
# service.d pre-existed -> must survive; magisk/modules/post-fs-data.d handled per pre-existence.
p6_b_out=$(LOG="$WORK/p6-b.log" MAGISKTMP="$WORK/p6-b/magisk_tmp" KSU_ADB_DIR="$WORK/p6-b/adb" sh -c '
    . "$1"
    pidof() { return 0; }
    mount() { return 1; }
    sleep() { :; }
    handoff_magisk "$2"
    echo "rc=$?"
' sh "$CORE" "$WORK/empty-magisk-bin")
echo "$p6_b_out" | grep -q 'rc=3' || fail "P6(b) pre-existing case expected rc=3"
[ -f "$WORK/p6-b/adb/modules/keep.txt" ] || fail "P6(b) pre-existing modules dir touched"
[ -d "$WORK/p6-b/adb/service.d" ] || fail "P6(b) pre-existing service.d removed"
[ ! -d "$WORK/p6-b/adb/magisk" ] || fail "P6(b) newly created magisk subdir not removed"
[ ! -d "$WORK/p6-b/adb/post-fs-data.d" ] || fail "P6(b) newly created post-fs-data.d not removed"

# 19. P6(b): KSU-only handoff with real handoff_magisk never creates KSU_ADB_DIR.
ksu_live_fixture
p6_c_adb="$WORK/p6-ksu-only/adb"
KSU_ADB_DIR="$p6_c_adb" KSU_PROC_MODULES="$HARNESS_KSU_MODFILE" LOG="$WORK/p6c.log" TARGETS="ksu|pkg|$WORK/ksud|android12-5.10" KSU_POST_LIVE_SETTLE_SEC=0 sh -c '
    . "$1"
    pidof() { return 0; }
    handoff_run >/dev/null 2>&1
' sh "$CORE"
rm -f "$HARNESS_KSU_MODFILE"
[ ! -e "$p6_c_adb" ] || fail "P6(b) KSU-only handoff created /data/adb skeleton"

# 20. Batch A forensics end-to-end into DEBUG_DIR with stubbed commands
# (HANDOFF_SHELL_POST_FORENSICS=1 selects the in-script post runner; default 0
# leaves post capture to GhostLock's native post-handoff runner).
FX="$WORK/forensic-fixture"
rm -rf "$FX"
mkdir -p "$FX/adb/modules/modA" "$FX/adb/service.d" "$FX/tombs" "$FX/proc/555" "$FX/db"
printf 'name=DemoMod\nversion=1\n' >"$FX/adb/modules/modA/module.prop"
: >"$FX/adb/modules/modA/disable"
printf '\001\002\003\004' >"$FX/adb/.feature_config"
echo 'echo hidden' >"$FX/adb/service.d/.hidden.sh"
echo 'tombstone body marker' >"$FX/tombs/tombstone_00"
printf 'Name:\thisecd\nState:\tS (sleeping)\nUid:\t0\t0\t0\t0\nSigPnd:\t0000000000000000\nSigCgt:\t0000000000000000\n' >"$FX/proc/555/status"
printf 'DBBYTES printable tail row marker' >"$FX/db/log.db"
printf 'DBBYTES event db marker' >"$FX/db/event.db"

cat >"$FX/logcat.sh" <<'EOF'
#!/bin/sh
if [ "${HARNESS_LOGCAT_FAIL:-}" = 1 ]; then
    echo "logcat: permission denied" >&2
    exit 1
fi
echo "01-01 00:00:00 I stub: boot line"
echo "avc: denied { read } for comm=ksud tcontext=u:object_r:unlabeled:s0"
echo "hisecd: mod-sign notice"
exit 0
EOF
cat >"$FX/sqlite.sh" <<'EOF'
#!/bin/sh
echo "$@" >>"$HARNESS_SQL_ARGS"
echo "CREATE TABLE event_info(id INTEGER); stub db row"
EOF
cat >"$FX/ksud-feat.sh" <<'EOF'
#!/bin/sh
if [ "$1" = "feature" ] && [ "$2" = "list" ]; then
    echo "[ENABLED (1)] su_compat (ID=0) value=1"
    exit 0
fi
[ "$1" = "feature" ] && { echo "feature $3 = 1"; exit 0; }
exit 0
EOF
chmod 755 "$FX/logcat.sh" "$FX/sqlite.sh" "$FX/ksud-feat.sh"
export HARNESS_SQL_ARGS="$FX/sql.args"
: >"$HARNESS_SQL_ARGS"

HARNESS_DEBUG_DIR="$FX/dump-ok" HARNESS_HISECD_PID=555 \
DEBUG_DIR="$FX/dump-ok" KSU_PROC_ROOT="$FX/proc" KSU_LOGCAT_BIN="$FX/logcat.sh" \
KSU_ADB_DIR="$FX/adb" KSU_TOMBSTONE_DIR="$FX/tombs" KSU_HONOR_LOG_DB="$FX/db/log.db" \
KSU_HONOR_EVENT_DB="$FX/db/event.db" KSU_SQLITE_BIN="$FX/sqlite.sh" KSU_KSUD_BIN="$FX/ksud-feat.sh" \
export HARNESS_SCRIPT_SRC="$FULL" HARNESS_HONOR_VENDOR=honor
HARNESS_DEBUG_DIR="$FX/dump-ok" HARNESS_HISECD_PID=555 \
DEBUG_DIR="$FX/dump-ok" KSU_PROC_ROOT="$FX/proc" KSU_LOGCAT_BIN="$FX/logcat.sh" \
KSU_ADB_DIR="$FX/adb" KSU_TOMBSTONE_DIR="$FX/tombs" KSU_HONOR_LOG_DB="$FX/db/log.db" \
KSU_HONOR_EVENT_DB="$FX/db/event.db" KSU_SQLITE_BIN="$FX/sqlite.sh" KSU_KSUD_BIN="$FX/ksud-feat.sh" \
run_case forensic_ok 1 "ksu|com.resukisu.resukisu|$WORK/ksud|android12-5.10"
export HARNESS_SCRIPT_SRC="$CORE" HARNESS_HONOR_VENDOR=auto
[ "$RC" -eq 0 ] || fail "forensic_ok: handoff rc=$RC"
for fn in logcat-pre.txt logcat-post.txt adb-state-pre.txt adb-state-post.txt hisecd.txt sysinfo-post.txt tombstones.txt honor-events.txt features-post.txt; do
    fp="$FX/dump-ok/$fn"
    [ -s "$fp" ] || fail "forensic_ok: missing/empty $fn"
    mode=$(stat -c '%a' "$fp" 2>/dev/null)
    [ "$mode" = "644" ] || fail "forensic_ok: $fn mode=$mode expected 644"
done
check_contains "$FX/dump-ok/logcat-post.txt" "logcat_rc=0"
check_contains "$FX/dump-ok/logcat-post.txt" "avc: denied"
check_contains "$FX/dump-ok/adb-state-pre.txt" "DemoMod"
check_contains "$FX/dump-ok/adb-state-pre.txt" "flags: disable"
check_contains "$FX/dump-ok/adb-state-pre.txt" ".hidden.sh"
check_contains "$FX/dump-ok/adb-state-pre.txt" "01 02 03 04"
check_contains "$FX/dump-ok/hisecd.txt" "hisecd pre-load pids=555"
check_contains "$FX/dump-ok/hisecd.txt" "hisecd post-load pids=555"
check_contains "$FX/dump-ok/hisecd.txt" "State:"
check_contains "$FX/dump-ok/hisecd.txt" "ro.hisec.test"
check_contains "$FX/dump-ok/sysinfo-post.txt" "ksu_state=live"
check_contains "$FX/dump-ok/sysinfo-post.txt" "boot_completed=1"
check_contains "$FX/dump-ok/tombstones.txt" "tombstone body marker"
check_contains "$FX/dump-ok/honor-events.txt" "stub db row"
check_contains "$HARNESS_SQL_ARGS" "-readonly"
check_contains "$FX/dump-ok/features-post.txt" "feature list rc=0"
check_contains "$FX/dump-ok/features-post.txt" "su_compat"

# 20b. Gate 1 closed (auto non-HONOR brand): generic read-only forensics present, zero HONOR files/probes/sysctls.
export HARNESS_SCRIPT_SRC="$FULL" HARNESS_HONOR_VENDOR=auto
export HARNESS_BRAND=Redmi
HARNESS_DEBUG_DIR="$FX/dump-g1closed"
DEBUG_DIR="$FX/dump-g1closed" KSU_PROC_ROOT="$FX/proc" KSU_LOGCAT_BIN="$FX/logcat.sh" \
KSU_ADB_DIR="$FX/adb" KSU_TOMBSTONE_DIR="$FX/tombs" KSU_SQLITE_BIN="$FX/sqlite.sh" KSU_KSUD_BIN="$FX/ksud-feat.sh" \
run_case forensic_g1closed 1 "ksu|com.resukisu.resukisu|$WORK/ksud|android12-5.10"
for fn in logcat-pre.txt logcat-post.txt adb-state-pre.txt adb-state-post.txt sysinfo-post.txt tombstones.txt features-post.txt; do
    fp="$FX/dump-g1closed/$fn"
    [ -s "$fp" ] || fail "gate1closed: missing generic $fn"
    [ "$(stat -c '%a' "$fp")" = "644" ] || fail "gate1closed: $fn not mode 644"
done
for fn in hisecd.txt honor-events.txt policy-health.txt; do
    [ ! -e "$FX/dump-g1closed/$fn" ] || fail "gate1closed: HONOR-only $fn was written"
done
[ "$(cat "$WORK/forensic_g1closed/hung_task_panic")" = "1" ] || fail "gate1closed: hung_task_panic was modified"
check_contains "$WORK/forensic_g1closed/core.log" "honor-vendor-gate profile=auto brand=Redmi"
check_contains "$WORK/forensic_g1closed/core.log" "decision=non-honor"
export HARNESS_SCRIPT_SRC="$CORE" HARNESS_HONOR_VENDOR=auto
HARNESS_BRAND=
HARNESS_DEBUG_DIR=
[ ! -e "$FX/dump-ok/.logcat-raw" ] || fail "forensic_ok: raw temp left"
ls "$FX/dump-ok"/.* 2>/dev/null | grep -q '\.feat-' && fail "forensic_ok: feat temp left"

# 21. Forensics record logcat failure rc/stderr rather than silent empty file.
HARNESS_LOGCAT_FAIL=1 \
DEBUG_DIR="$FX/dump-lcfail" KSU_PROC_ROOT="$FX/proc" KSU_LOGCAT_BIN="$FX/logcat.sh" \
KSU_ADB_DIR="$FX/adb" KSU_TOMBSTONE_DIR="$FX/tombs" KSU_HONOR_LOG_DB="$FX/db/log.db" \
KSU_HONOR_EVENT_DB="$FX/db/event.db" KSU_SQLITE_BIN="$FX/nonexistent-sqlite" KSU_KSUD_BIN="" KSU_KSUD_PATH="$FX/no-ksud" \
HARNESS_DEBUG_DIR="$FX/dump-lcfail" HARNESS_HISECD_PID="" \
HARNESS_SCRIPT_SRC="$FULL" HARNESS_HONOR_VENDOR=honor \
run_case forensic_lcfail 1 "ksu|com.resukisu.resukisu|$WORK/ksud|android12-5.10"
HARNESS_SCRIPT_SRC="$CORE" HARNESS_HONOR_VENDOR=auto
check_contains "$FX/dump-lcfail/logcat-post.txt" "logcat_rc=1"
check_contains "$FX/dump-lcfail/logcat-post.txt" "logcat: permission denied"
check_contains "$FX/dump-lcfail/honor-events.txt" "sqlite3 not executable"
# Case 21: features-post unavailable branch with no ksud anywhere; and feature list failure -> get fallback.
unav=$(DEBUG_DIR="$FX/dump-noksud" KSU_LOGCAT_BIN="$FX/logcat.sh" KSU_KSUD_BIN="$FX/no-ksud" KSU_KSUD_PATH="$FX/no-ksud" sh -c '
    . "$1"
    HK_SAVED_KSUD=""
    handoff_generic_forensic_post
    cat "$DEBUG_DIR/features-post.txt"
' sh "$FULL")
echo "$unav" | grep -q 'unavailable' || fail "features-post unavailable branch not reached"
cat >"$FX/ksud-feat-fail-list.sh" <<'EOF'
#!/bin/sh
if [ "$1" = "feature" ] && [ "$2" = "list" ]; then exit 1; fi
[ "$1" = "feature" ] && [ "$2" = "get" ] && { echo "feature $3 val=0"; exit 0; }
exit 0
EOF
chmod 755 "$FX/ksud-feat-fail-list.sh"
fback=$(DEBUG_DIR="$FX/dump-fback" KSU_LOGCAT_BIN="$FX/logcat.sh" KSU_KSUD_BIN="$FX/ksud-feat-fail-list.sh" sh -c '
    . "$1"
    HK_SAVED_KSUD=""
    handoff_generic_forensic_post
    cat "$DEBUG_DIR/features-post.txt"
' sh "$FULL")
echo "$fback" | grep -q 'feature list rc=1' || fail "feature list rc=1 not logged"
echo "$fback" | grep -q 'feature id=4' || fail "feature get fallback lines missing"

# 22. NO_INSTR=1 suppresses forensic dump (and empty DEBUG_DIR does nothing).
NO_INSTR=1 DEBUG_DIR="$FX/dump-noinstr" KSU_LOGCAT_BIN="$FX/logcat.sh" \
HARNESS_DEBUG_DIR="$FX/dump-noinstr" \
run_case forensic_noinstr 1 "ksu|com.resukisu.resukisu|$WORK/ksud|android12-5.10"
NO_INSTR=0
unset DEBUG_DIR KSU_PROC_ROOT KSU_LOGCAT_BIN KSU_ADB_DIR KSU_TOMBSTONE_DIR KSU_HONOR_LOG_DB KSU_HONOR_EVENT_DB KSU_SQLITE_BIN KSU_KSUD_BIN KSU_KSUD_PATH
[ ! -e "$FX/dump-noinstr/logcat-post.txt" ] || fail "NO_INSTR=1 wrote forensic files"

# --- Step 4.2 batch B: P3 clean-late-load option and P4 health loop ----------
make_p3_adb_fixture() {
    rm -rf "$1"
    mkdir -p "$1/modules/mA" "$1/modules/mB" "$1/modules/mC" "$1/service.d" "$1/post-fs-data.d"
    printf 'id=mA\nname=ModA\n' >"$1/modules/mA/module.prop"
    printf 'id=mB\nname=ModB\n' >"$1/modules/mB/module.prop"
    : >"$1/modules/mB/disable"
    printf 'id=mC\nname=ModC\n' >"$1/modules/mC/module.prop"
    : >"$1/modules/mC/remove"
    echo 'echo a' >"$1/service.d/real.sh"
    echo 'echo h' >"$1/service.d/.hidden.sh"
    echo 'echo p' >"$1/post-fs-data.d/p.sh"
    chmod 700 "$1"
}

# 23. P3 option OFF: zero changes to modules, mode or ksud install/mark calls.
P3A="$WORK/p3-off-adb"
make_p3_adb_fixture "$P3A"
rm -f "$HARNESS_KSU_ARGS" "$HARNESS_KSU_MODFILE"
export CLEAN_LATE_LOAD=0 KSU_ADB_DIR="$P3A" HARNESS_DEBUG_DIR=""
run_case p3_off 1 "ksu|com.resukisu.resukisu|$WORK/ksud|android12-5.10"
unset CLEAN_LATE_LOAD KSU_ADB_DIR
[ ! -e "$P3A/modules/mA/disable" ] || fail "P3 off marked mA disabled"
[ "$(stat -c '%a' "$P3A")" = "700" ] || fail "P3 off changed /data/adb mode"
! grep -qE 'install|mark refresh' "$HARNESS_KSU_ARGS" || fail "P3 off ran install/mark"
[ -f "$P3A/service.d/.hidden.sh" ] || fail "P3 off touched hidden script"

# 24. P3 option ON on fresh late-load: fixed sequence executes once, flags non-destructive.
P3B="$WORK/p3-on-adb"
make_p3_adb_fixture "$P3B"
P3EVENTS="$WORK/p3-events.log"
: >"$P3EVENTS"
cat >"$WORK/restorecon-stub" <<'EOF'
#!/bin/sh
echo "$@" >>"$HARNESS_RC_LOG"
exit 0
EOF
chmod 755 "$WORK/restorecon-stub"
rm -f "$HARNESS_KSU_ARGS" "$HARNESS_KSU_MODFILE"
export HARNESS_P3_EVENTS="$P3EVENTS" HARNESS_P3_INSTALL_PATH="$P3B/ksud" \
HARNESS_RC_LOG="$WORK/rc.log" KSU_RESTORECON_BIN="$WORK/restorecon-stub" \
CLEAN_LATE_LOAD=1 KSU_ADB_DIR="$P3B" KSU_P4_RECHECK_SEC=0 \
HARNESS_DEBUG_DIR="$WORK/p3-on-debug"
run_case p3_on 1 "ksu|com.resukisu.resukisu|$WORK/ksud|android12-5.10"
unset CLEAN_LATE_LOAD KSU_ADB_DIR KSU_RESTORECON_BIN KSU_P4_RECHECK_SEC HARNESS_P3_INSTALL_PATH
[ "$RC" -eq 0 ] || fail "P3 on handoff rc=$RC"
[ -f "$P3B/modules/mA/disable" ] || fail "P3 on did not create disable flag on mA"
[ ! -e "$P3B/modules/mC/disable" ] || fail "P3 on added disable to remove-flagged mC"
[ -f "$P3B/modules/mB/disable" ] || fail "P3 on removed mB disable"
[ "$(stat -c '%a' "$P3B")" = "771" ] || fail "P3 on /data/adb mode not 771"
[ -x "$P3B/ksud" ] || fail "P3 on ksud install did not leave executable ksud"
[ -f "$P3B/service.d/.hidden.sh" ] && [ -f "$P3B/service.d/real.sh" ] && [ -f "$P3B/post-fs-data.d/p.sh" ] || fail "P3 on touched scripts"
check_contains "$WORK/p3_on/core.log" "marked_new_disabled=1 already_flagged=2 ids=[mA]"
check_contains "$WORK/p3_on/core.log" ".hidden.sh"
check_contains "$WORK/p3_on/core.log" "debug mark refresh rc=0"
check_contains "$WORK/p3_on/core.log" "ksud -V rc=0"
check_contains "$WORK/p3_on/core.log" "ksud install rc=0"
check_contains "$HARNESS_P3_EVENTS" "install ran"
check_contains "$HARNESS_P3_EVENTS" "debug mark refresh"
check_contains "$HARNESS_P3_EVENTS" "version 3.4.2-test"
unset HARNESS_P3_EVENTS HARNESS_RC_LOG
check_contains "$HARNESS_KSU_ARGS" "install"
check_contains "$HARNESS_KSU_ARGS" "debug mark refresh"
[ "$(grep -c '^install$' "$HARNESS_KSU_ARGS")" -eq 1 ] || fail "P3 install not run exactly once"
[ ! -e "$WORK/p3-on-debug/policy-health.txt" ] || fail "P3 on Gate-1-closed run wrote HONOR policy-health.txt"
[ -s "$WORK/p3-on-debug/adb-state-post.txt" ] || fail "P3 on missing generic adb-state-post.txt"
check_contains "$WORK/p3-on-debug/adb-state-post.txt" "flags: disable"

# 25. P3 option ON when KSU already loaded from boot: skips late-load, never touches modules.
P3C="$WORK/p3-loaded-adb"
make_p3_adb_fixture "$P3C"
ksu_live_fixture
rm -f "$HARNESS_KSU_ARGS"
export CLEAN_LATE_LOAD=1 KSU_ADB_DIR="$P3C" HARNESS_DEBUG_DIR=""
run_case p3_already_loaded 1 "ksu|com.resukisu.resukisu|$WORK/ksud|android12-5.10"
unset CLEAN_LATE_LOAD KSU_ADB_DIR
rm -f "$HARNESS_KSU_MODFILE"
[ ! -e "$P3C/modules/mA/disable" ] || fail "P3 already-loaded marked modules disabled"
[ "$(stat -c '%a' "$P3C")" = "700" ] || fail "P3 already-loaded chmodded /data/adb"
grep -q '^late-load --kmi' "$HARNESS_KSU_ARGS" 2>/dev/null && fail "P3 already-loaded late-loaded"

# --- P4 policy health loop fixtures -----------------------------------------
P4D="$WORK/p4-stubs"
mkdir -p "$P4D"
cat >"$P4D/probe-ok.sh" <<'EOF'
#!/bin/sh
for c in u:r:kernel:s0 u:r:shell:s0 u:r:netd:s0 u:r:init:s0 u:r:untrusted_app:s0 u:object_r:unlabeled:s0 u:object_r:netif:s0 u:object_r:shell_exec:s0 u:object_r:system_file:s0; do
    printf 'ctx|%s|rc=0|%s\n' "$c" "$c"
done
printf 'av|u:r:shell:s0|u:object_r:netif:s0|netif|20|rc=0|7144453\n'
exit 0
EOF
cat >"$P4D/probe-flip.sh" <<'EOF'
#!/bin/sh
# First call (pre baseline) clean; later calls report netif-like context changed to unlabeled.
n=$(cat "$HARNESS_P4_PCNT" 2>/dev/null || echo 0)
n=$((n+1))
echo "$n" >"$HARNESS_P4_PCNT"
for c in u:r:kernel:s0 u:r:shell:s0 u:r:netd:s0 u:r:init:s0 u:r:untrusted_app:s0 u:object_r:unlabeled:s0 u:object_r:shell_exec:s0 u:object_r:system_file:s0; do
    printf 'ctx|%s|rc=0|%s\n' "$c" "$c"
done
if [ "$n" -eq 1 ]; then
    printf 'ctx|u:object_r:netif:s0|rc=0|u:object_r:netif:s0\n'
else
    printf 'ctx|u:object_r:netif:s0|rc=0|u:object_r:unlabeled:s0\n'
fi
exit 0
EOF
cat >"$P4D/probe-eacces.sh" <<'EOF'
#!/bin/sh
n=$(cat "$HARNESS_P4_PCNT" 2>/dev/null || echo 0)
n=$((n+1))
echo "$n" >"$HARNESS_P4_PCNT"
for c in u:r:kernel:s0 u:r:shell:s0 u:r:netd:s0 u:r:init:s0 u:r:untrusted_app:s0 u:object_r:unlabeled:s0 u:object_r:netif:s0 u:object_r:shell_exec:s0 u:object_r:system_file:s0; do
    if [ "$n" -eq 1 ]; then
        printf 'ctx|%s|rc=0|%s\n' "$c" "$c"
    else
        # Post-load selinuxfs reads denied (-13) -> must be unreadable, NOT context diff.
        printf 'ctx|%s|rc=-13|-\n' "$c"
    fi
done
exit 0
EOF
cat >"$P4D/logcat-clean.sh" <<'EOF'
#!/bin/sh
echo "01-01 00:00:00 I stub: clean log line"
exit 0
EOF
cat >"$P4D/logcat-p4.sh" <<'EOF'
#!/bin/sh
# Pre-load + forensic logcat-post see clean; P4 fresh post sees 2 unlabeled network AVCs.
# Once the rule is applied ($HARNESS_P4_APPLIED_FLAG) emit 0 AVCs unless HARNESS_P4_STAY=1.
cnt=$(cat "$HARNESS_P4_LCNT" 2>/dev/null || echo 0)
cnt=$((cnt+1))
echo "$cnt" >"$HARNESS_P4_LCNT"
if [ -f "$HARNESS_P4_APPLIED_FLAG" ] && [ "${HARNESS_P4_STAY:-0}" != "1" ]; then
    echo "post-apply clean line"
    exit 0
fi
if [ "$cnt" -le 2 ]; then
    echo "clean line $cnt"
else
    echo 'avc:  denied { send } for pid=1 comm="x" scontext=u:r:shell:s0 tcontext=u:object_r:unlabeled:s0 tclass=packet permissive=0'
    echo 'avc:  denied { connect } for pid=2 comm="y" scontext=u:r:netd:s0 tcontext=u:object_r:unlabeled:s0 tclass=tcp_socket permissive=0'
fi
exit 0
EOF
chmod 755 "$P4D"/probe-*.sh "$P4D"/logcat-*.sh

# 26. P4 healthy clean run: no-op, zero sepolicy apply, Enforcing restored normally.
mkdir -p "$P4D/selinuxfs"
: >"$P4D/selinuxfs/context"
: >"$P4D/selinuxfs/access"
rm -f "$HARNESS_KSU_ARGS" "$HARNESS_KSU_MODFILE" "$HARNESS_RESTORE_LOG"
P4C="$WORK/p4-clean-dump"
export KSU_SELINUXFS="$P4D/selinuxfs" HARNESS_SCRIPT_SRC="$FULL" HARNESS_HONOR_VENDOR=honor
export KSU_LOGCAT_BIN="$P4D/logcat-clean.sh" KSU_SELPROBE_BIN="$P4D/probe-ok.sh" KSU_P4_RECHECK_SEC=0 HARNESS_DEBUG_DIR="$P4C"
run_case p4_clean_noop 1 "ksu|com.resukisu.resukisu|$WORK/ksud|android12-5.10"
[ "$RC" -eq 0 ] || fail "P4 clean rc=$RC"
check_contains "$P4C/policy-health.txt" "policy-health=ok-noop"
check_contains "$P4C/policy-health.txt" "unlabeled_avcs_before=0"
unset HARNESS_DEBUG_DIR
grep -q 'sepolicy apply' "$HARNESS_KSU_ARGS" 2>/dev/null && fail "P4 clean applied policy rules"
check_contains "$HARNESS_RESTORE_LOG" "state=live"
[ "$(stat -c '%a' "$P4C/policy-health.txt")" = "644" ] || fail "P4 clean policy-health mode not 644"

# 27. P4 positive unlabeled network AVCs -> apply narrow rule once -> improved.
rm -f "$HARNESS_KSU_ARGS" "$HARNESS_KSU_MODFILE" "$HARNESS_RESTORE_LOG"
P4I="$WORK/p4-imp-dump"
rm -f "$P4D/lc.cnt" "$P4D/applied.flag"
P4RULES="$WORK/p4-imp-rules.txt"
: >"$P4RULES"
export HARNESS_P4_LCNT="$P4D/lc.cnt" HARNESS_P4_APPLIED_FLAG="$P4D/applied.flag" HARNESS_P4_RULES_COPY="$P4RULES"
export HARNESS_P4_STAY=0 KSU_LOGCAT_BIN="$P4D/logcat-p4.sh" KSU_SELPROBE_BIN="$P4D/probe-ok.sh" KSU_P4_RECHECK_SEC=0 HARNESS_DEBUG_DIR="$P4I"
run_case p4_imp 1 "ksu|com.resukisu.resukisu|$WORK/ksud|android12-5.10"
unset HARNESS_P4_LCNT HARNESS_P4_APPLIED_FLAG HARNESS_P4_RULES_COPY HARNESS_P4_STAY
[ "$RC" -eq 0 ] || fail "P4 improved handoff rc=$RC"
check_contains "$P4I/policy-health.txt" "policy-health=applied-improved"
check_contains "$P4I/policy-health.txt" "unlabeled_avcs_before=2"
check_contains "$P4I/policy-health.txt" "unlabeled_avcs_after=0"
check_contains "$P4I/policy-health.txt" "ksud sepolicy apply rc=0"
check_contains "$P4RULES" "allow unlabeled unlabeled:* *;"
check_contains "$P4RULES" "allow shell unlabeled:packet *;"
check_contains "$P4RULES" "allow netd unlabeled:tcp_socket *;"
! grep -q 'allow u:r:' "$P4RULES" || fail "P4 emitted context string instead of type in rule"
check_contains "$HARNESS_RESTORE_LOG" "state=live"
ls /tmp/.gl-p4-* 2>/dev/null | grep -q . && fail "P4 left temp files behind in /tmp"
unset KSU_LOGCAT_BIN KSU_SELPROBE_BIN KSU_P4_RECHECK_SEC HARNESS_DEBUG_DIR

# 28. P4 positive AVCs persist after apply -> applied-still-failing, still restores Enforcing.
rm -f "$HARNESS_KSU_ARGS" "$HARNESS_KSU_MODFILE" "$HARNESS_RESTORE_LOG"
P4S="$WORK/p4-stay-dump"
rm -f "$P4D/lc.cnt" "$P4D/applied.flag"
P4RULES2="$WORK/p4-stay-rules.txt"
: >"$P4RULES2"
export HARNESS_P4_LCNT="$P4D/lc.cnt" HARNESS_P4_APPLIED_FLAG="$P4D/applied.flag" HARNESS_P4_RULES_COPY="$P4RULES2"
export HARNESS_P4_STAY=1 KSU_LOGCAT_BIN="$P4D/logcat-p4.sh" KSU_SELPROBE_BIN="$P4D/probe-ok.sh" KSU_P4_RECHECK_SEC=0 HARNESS_DEBUG_DIR="$P4S"
run_case p4_stay 1 "ksu|com.resukisu.resukisu|$WORK/ksud|android12-5.10"
unset HARNESS_P4_LCNT HARNESS_P4_APPLIED_FLAG HARNESS_P4_RULES_COPY HARNESS_P4_STAY
check_contains "$P4S/policy-health.txt" "policy-health=applied-still-failing"
check_contains "$HARNESS_RESTORE_LOG" "state=live"

# 29. P4 context canonical flip (rc=0 both) triggers even with 0 AVCs; post EACCES counts unreadable only.
rm -f "$HARNESS_KSU_ARGS" "$HARNESS_KSU_MODFILE"
P4F="$WORK/p4-flip-dump"
echo 0 >"$P4D/pc.cnt"
export HARNESS_P4_PCNT="$P4D/pc.cnt"
export KSU_LOGCAT_BIN="$P4D/logcat-clean.sh" KSU_SELPROBE_BIN="$P4D/probe-flip.sh" KSU_P4_RECHECK_SEC=0 HARNESS_DEBUG_DIR="$P4F"
run_case p4_ctx_flip 1 "ksu|com.resukisu.resukisu|$WORK/ksud|android12-5.10"
# Context flip persists (stub flips on every call after pre) -> status applied-still-failing, action ran.
check_contains "$P4F/policy-health.txt" "context_diff_count=1"
grep -q 'sepolicy apply' "$HARNESS_KSU_ARGS" || fail "P4 context flip did not apply rule"

rm -f "$HARNESS_KSU_ARGS" "$HARNESS_KSU_MODFILE"
P4E="$WORK/p4-eacces-dump"
echo 0 >"$P4D/pc.cnt"
export KSU_LOGCAT_BIN="$P4D/logcat-clean.sh" KSU_SELPROBE_BIN="$P4D/probe-eacces.sh" KSU_P4_RECHECK_SEC=0 HARNESS_DEBUG_DIR="$P4E"
run_case p4_ctx_eacces 1 "ksu|com.resukisu.resukisu|$WORK/ksud|android12-5.10"
unset HARNESS_P4_PCNT
check_contains "$P4E/policy-health.txt" "context_diff_count=0 context_unreadable_count=9"
check_contains "$P4E/policy-health.txt" "policy-health=observed-only reason=post-probe-invalid"
! grep -q 'sepolicy apply' "$HARNESS_KSU_ARGS" || fail "P4 EACCES false-triggered sepolicy apply"

# 30. Gate 2 negative: baseline selprobe unavailable (pre probe rc 127), AVC count rises -> observed-only, 0 apply.
rm -f "$HARNESS_KSU_ARGS" "$HARNESS_KSU_MODFILE" "$P4D/applied.flag"
P4NB="$WORK/p4-nobase-dump"
rm -f "$P4D/lc.cnt"
export HARNESS_P4_LCNT="$P4D/lc.cnt" HARNESS_P4_APPLIED_FLAG="$P4D/applied.flag" HARNESS_P4_STAY=0
export KSU_LOGCAT_BIN="$P4D/logcat-p4.sh" KSU_SELPROBE_BIN="$P4D/no-such-selprobe" KSU_P4_RECHECK_SEC=0 HARNESS_DEBUG_DIR="$P4NB"
run_case p4_baseline_invalid_avc 1 "ksu|com.resukisu.resukisu|$WORK/ksud|android12-5.10"
check_contains "$P4NB/policy-health.txt" "baseline=invalid"
check_contains "$P4NB/policy-health.txt" "policy-health=observed-only reason=baseline-invalid"
! grep -q 'sepolicy apply' "$HARNESS_KSU_ARGS" || fail "P4 baseline-invalid applied sepolicy rules from logcat alone"
[ ! -e "$P4D/applied.flag" ] || fail "P4 baseline-invalid touched applied flag"

# 31. Gate 2 negative: valid pre probe, post probe runner exits non-zero, AVC rises -> observed-only post-probe-invalid.
cat >"$P4D/probe-fail-post.sh" <<'EOF'
#!/bin/sh
n=$(cat "$HARNESS_P4_PCNT" 2>/dev/null || echo 0)
n=$((n+1))
echo "$n" >"$HARNESS_P4_PCNT"
if [ "$n" -gt 1 ]; then
    echo "probe failed" >&2
    exit 1
fi
for c in u:r:kernel:s0 u:r:shell:s0 u:r:netd:s0 u:r:init:s0 u:r:untrusted_app:s0 u:object_r:unlabeled:s0 u:object_r:netif:s0 u:object_r:shell_exec:s0 u:object_r:system_file:s0; do
    printf 'ctx|%s|rc=0|%s\n' "$c" "$c"
done
exit 0
EOF
chmod 755 "$P4D/probe-fail-post.sh"
echo 0 >"$P4D/pc.cnt"
rm -f "$HARNESS_KSU_ARGS" "$HARNESS_KSU_MODFILE" "$P4D/applied.flag"
P4NP="$WORK/p4-postfail-dump"
rm -f "$P4D/lc.cnt"
export HARNESS_P4_PCNT="$P4D/pc.cnt"
export KSU_LOGCAT_BIN="$P4D/logcat-p4.sh" KSU_SELPROBE_BIN="$P4D/probe-fail-post.sh" KSU_P4_RECHECK_SEC=0 HARNESS_DEBUG_DIR="$P4NP"
run_case p4_post_probe_invalid 1 "ksu|com.resukisu.resukisu|$WORK/ksud|android12-5.10"
check_contains "$P4NP/policy-health.txt" "policy-health=observed-only reason=post-probe-invalid"
! grep -q 'sepolicy apply' "$HARNESS_KSU_ARGS" || fail "P4 post-probe-invalid applied sepolicy rules"
[ ! -e "$P4D/applied.flag" ] || fail "P4 post-probe-invalid touched applied flag"

# 32. Gate 2 negative: valid pre+post probes + positive signal, but ksud missing at post time -> skipped ksud-missing.
P4NK="$WORK/p4-noksud-adb"
mkdir -p "$P4NK"
P4KDUMP="$WORK/p4-noksud-dump"
mkdir -p "$P4KDUMP"
rm -f "$P4D/applied.flag"
echo 1 >"$P4D/lc.cnt"
ksud_out=$(TMPDIR="$WORK" LOG="$P4KDUMP/p4.log" DEBUG_DIR="$P4KDUMP" HONOR_VENDOR=honor \
    KSU_SELINUXFS="$P4D/selinuxfs" KSU_SELPROBE_BIN="$P4D/probe-ok.sh" KSU_LOGCAT_BIN="$P4D/logcat-p4.sh" \
    KSU_ADB_DIR="$P4NK" KSU_KSUD_BIN="" KSU_KSUD_PATH="$P4NK/no-ksud" HK_SAVED_KSUD="" \
    KSU_P4_RECHECK_SEC=0 HARNESS_P4_LCNT="$P4D/lc.cnt" HARNESS_P4_APPLIED_FLAG="$P4D/applied.flag" HARNESS_P4_STAY=0 \
    sh -c '. "$1"; handoff_policy_health_pre; handoff_policy_health_post; grep "policy-health=" "$DEBUG_DIR/policy-health.txt" | tail -n 1' sh "$FULL")
echo "$ksud_out" | grep -q 'policy-health=skipped reason=ksud-missing' || fail "P4 ksud-missing status wrong: $ksud_out"
[ ! -e "$P4D/applied.flag" ] || fail "P4 ksud-missing applied policy"

unset HARNESS_P4_PCNT HARNESS_P4_LCNT HARNESS_P4_APPLIED_FLAG HARNESS_P4_STAY KSU_LOGCAT_BIN KSU_SELPROBE_BIN KSU_SELINUXFS KSU_P4_RECHECK_SEC HARNESS_DEBUG_DIR HARNESS_SCRIPT_SRC HARNESS_HONOR_VENDOR

# 33. sgpatch_load tests (D2): core-only stub no-op; pack verbatim loader gates.
sg_core_out=$(LOG="$WORK/sg-core.log" SGPATCH_DIR="/nonexistent" sh -c '. "$1"; sgpatch_load; echo rc=$?' sh "$CORE")
[ "$sg_core_out" = "rc=0" ] || fail "core sgpatch_load stub not clean no-op: $sg_core_out"

REAL_GREP=$(command -v grep)
SGB="$WORK/sg-bin"
mkdir -p "$SGB"
cat >"$SGB/grep" <<EOF
#!/usr/bin/env python3
import os, sys
args = [os.environ["FAKE_PROC_MODULES"] if a == "/proc/modules" else a for a in sys.argv[1:]]
os.execv("$REAL_GREP", ["grep"] + args)
EOF
cat >"$SGB/insmod" <<'EOF'
#!/bin/sh
echo "$@" >>"$FAKE_INSMOD_LOG"
exit 0
EOF
cat >"$SGB/dmesg" <<'EOF'
#!/bin/sh
echo "sgpatch: patched 5 handlers"
exit 0
EOF
cat >"$SGB/uname" <<'EOF'
#!/bin/sh
if [ "${1:-}" = "-r" ]; then echo "6.1.138-android14-11-test"; else /bin/uname "$@"; fi
EOF
chmod 755 "$SGB/grep" "$SGB/insmod" "$SGB/dmesg" "$SGB/uname"

run_sg() {
    # $1 = case name, $2 = modules content, $3 = SGPATCH_DIR, $4 = vboot
    sg_dir="$WORK/sg-$1"
    mkdir -p "$sg_dir"
    printf '%b\n' "$2" >"$sg_dir/modules"
    : >"$sg_dir/insmod.log"
    PATH="$SGB:$PATH" FAKE_PROC_MODULES="$sg_dir/modules" FAKE_INSMOD_LOG="$sg_dir/insmod.log" \
        LOG="$sg_dir/core.log" SGPATCH_DIR="$3" SGPATCH_FORCE=0 HARNESS_VBOOT="$4" \
        sh -c '
            getprop() { [ "$1" = "ro.boot.verifiedbootstate" ] && echo "$HARNESS_VBOOT"; }
            . "$1"
            sgpatch_load
            sgpatch_load
        ' sh "$FULL" >/dev/null 2>&1
}

SG_ASSETS="$WORK/sg-assets"
mkdir -p "$SG_ASSETS"
printf 'fake module' >"$SG_ASSETS/sgpatch-android14-6.1.ko"

run_sg no-assets "oplus_secure_guard_new 100 0 - Live 0x0 (O)" "" green
check_contains "$WORK/sg-no-assets/core.log" "staged=none (no asset dir) skip=no-assets"
[ ! -s "$WORK/sg-no-assets/insmod.log" ] || fail "sgpatch no-assets called insmod"

run_sg no-guard "kernelsu 100 0 - Live 0x0 (O)" "$SG_ASSETS" green
check_contains "$WORK/sg-no-guard/core.log" "present=none armed=1 kmi=android14-6.1 skip=no-guard"
[ ! -s "$WORK/sg-no-guard/insmod.log" ] || fail "sgpatch no-guard called insmod"

run_sg present "oplus_secure_guard_new 53248 0 - Live 0x0000000000000000 (O)" "$SG_ASSETS" green
check_contains "$WORK/sg-present/core.log" "present=oplus_secure_guard_new armed=1 kmi=android14-6.1 asset=$SG_ASSETS/sgpatch-android14-6.1.ko rc=0 readback=sgpatch: patched 5 handlers"
[ "$(wc -l <"$WORK/sg-present/insmod.log" | tr -d ' ')" = "1" ] || fail "sgpatch insmod not exactly once across two calls"

SG_ONLY="$WORK/sg-only-probe"
mkdir -p "$SG_ONLY"
: >"$SG_ONLY/libselprobe.so"
run_sg no-ko-asset "oplus_secure_guard_new 53248 0 - Live 0 (O)" "$SG_ONLY" green
check_contains "$WORK/sg-no-ko-asset/core.log" "asset=missing skip=no-asset"
[ ! -s "$WORK/sg-no-ko-asset/insmod.log" ] || fail "sgpatch missing asset called insmod"

run_sg mkp-block "oplus_secure_guard_new 1 0 - Live 0 (O)\nmkp 100 0 - Live 0 (O)" "$SG_ASSETS" green
check_contains "$WORK/sg-mkp-block/core.log" "skip=mkp-no-unprotect"
[ ! -s "$WORK/sg-mkp-block/insmod.log" ] || fail "sgpatch mkp block called insmod"
printf 'fake parm=mkp_unprotect module' >"$SG_ASSETS/sgpatch-android14-6.1.ko"
run_sg mkp-ok "oplus_secure_guard_new 1 0 - Live 0 (O)\nmkp 100 0 - Live 0 (O)" "$SG_ASSETS" green
check_contains "$WORK/sg-mkp-ok/core.log" "mkp=unprotect"
[ -s "$WORK/sg-mkp-ok/insmod.log" ] || fail "sgpatch mkp=unprotect did not insmod"

# 34. Hook registry safety and ordering (identifier validation, args pass-through, failure ignored).
cat >"$WORK/hk_run.sh" <<'EOF'
. "$1"
a_fn() { echo "a:$1" >>"$LOG"; return 7; }
b_fn() { echo "b:$1" >>"$LOG"; }
handoff_hook_add pre_load a_fn
handoff_hook_add pre_load "bad;name"
handoff_hook_add pre_load 'evil $(touch /tmp/gl-evil-test)'
handoff_hook_add pre_load b_fn
handoff_hook_add bogus_point a_fn
handoff_run_hooks pre_load arg1
echo "HK_pre_load=[$HK_pre_load] rc=$? evil=$([ -e /tmp/gl-evil-test ] && echo yes || echo no)"
EOF
hk_out=$(LOG="$WORK/hk.log" sh "$WORK/hk_run.sh" "$CORE")
rm -f /tmp/gl-evil-test
echo "$hk_out" | grep -q 'HK_pre_load=\[a_fn b_fn\] rc=0 evil=no' || fail "hook registry safety failed: $hk_out"
check_contains "$WORK/hk.log" "a:arg1"
check_contains "$WORK/hk.log" "b:arg1"
check_contains "$WORK/hk.log" "hook a_fn failed rc=7"


# 35. Gate 1 values: none forces closed, invalid value warns and treats as auto, MagicOS prop opens auto.
g35=$(LOG="$WORK/g35a.log" HARNESS_BRAND="" sh -c '. "$1"; HONOR_VENDOR=none; honor_vendor_gate_init; echo "none=$HONOR_VENDOR_ON HK=$HK_pre_load"' sh "$FULL")
echo "$g35" | grep -q 'none=0 HK=$' || fail "HONOR_VENDOR=none failed: $g35"
g35b=$(sh -c 'getprop() { [ "$1" = "ro.build.version.magic" ] && echo "8.0.0"; }; . "$1"; HONOR_VENDOR=bogus; honor_vendor_gate_init; echo "auto_magic=$HONOR_VENDOR_ON reason_log=$(tail -n 1 "$LOG")"' sh "$FULL" 2>/dev/null)
# LOG not set above -> write via LOG file
g35b=$(LOG="$WORK/g35.log" sh -c 'getprop() { [ "$1" = "ro.build.version.magic" ] && echo "8.0.0"; }; . "$1"; HONOR_VENDOR=bogus; honor_vendor_gate_init; echo "$HONOR_VENDOR_ON"' sh "$FULL")
[ "$g35b" = "1" ] || fail "MagicOS marker did not open auto Gate 1: $g35b"
check_contains "$WORK/g35.log" "invalid HONOR_VENDOR='bogus'"
check_contains "$WORK/g35.log" "magic_ver_set=1 decision=honor reason=magicos-version"

# 36. P3 generic hook placement: KSU state=err refusal never runs P3 pre (no module flags touched).
P3E="$WORK/p3-err-adb"
make_p3_adb_fixture "$P3E"
mkdir -p "$WORK/unreadable-mods-p3"
rm -f "$HARNESS_KSU_ARGS" "$HARNESS_KSU_MODFILE"
HARNESS_KSU_MODFILE="$WORK/unreadable-mods-p3" HARNESS_SCRIPT_SRC="$FULL" HARNESS_HONOR_VENDOR=auto CLEAN_LATE_LOAD=1 \
    KSU_ADB_DIR="$P3E" HARNESS_DEBUG_DIR="" \
    run_case p3_on_ksu_err 1 "ksu|com.resukisu.resukisu|$WORK/ksud|android12-5.10"
[ ! -e "$P3E/modules/mA/disable" ] || fail "P3 ran on ksu_state=err refusal"
rm -rf "$WORK/unreadable-mods-p3"

# 37. P5 honor_hshield_load: Gate 1 closed never loads; Gate 2 shell checks and readback.
P5B="$WORK/p5-stubs"
mkdir -p "$P5B"
cat >"$P5B/insmod" <<'EOF'
#!/bin/sh
echo "$@" >>"$P5_INSMOD_LOG"
exit "${P5_INSMOD_RC:-0}"
EOF
cat >"$P5B/dmesg" <<'EOF'
#!/bin/sh
echo "[  10.0] HSHIELD step=A ok kobj=NULL"
echo "[  10.1] HSHIELD-OK a=1 b=1 drained=1"
exit 0
EOF
chmod 755 "$P5B/insmod" "$P5B/dmesg"
P5PROC="$WORK/p5-proc"
mkdir -p "$P5PROC"

# Gate 1 closed: post_ksu_live list empty and handoff_run never invokes insmod on hshield
export PATH="$P5B:$PATH"
rm -f "$WORK/p5-insmod.log"
touch "$WORK/p5-insmod.log"
p5_g1=$(PATH="$P5B:$PATH" P5_INSMOD_LOG="$WORK/p5-insmod.log" LOG="$WORK/p5-g1.log" \
    KSU_PROC_MODULES="$WORK/p5-modfile" KSU_PROC_ROOT="$P5PROC" HANDOFF_ASSETS_DIR="$WORK/p5-assets" \
    HONOR_VENDOR=none sh -c '. "$1"; honor_vendor_gate_init; echo "list=[$HK_pre_load] on=$HONOR_VENDOR_ON"' sh "$FULL")
echo "$p5_g1" | grep -q 'list=\[\] on=0' || fail "Gate 1 closed registered pre_load hook: $p5_g1"

# Gate 1 open registers honor_hshield_load
p5_reg=$(LOG="$WORK/p5-reg.log" KSU_PROC_MODULES="$WORK/p5-modfile" HONOR_VENDOR=honor sh -c '. "$1"; honor_vendor_gate_init; echo "$HK_pre_load"' sh "$FULL")
echo "$p5_reg" | grep -q 'honor_hshield_load' || fail "Gate 1 open did not register honor_hshield_load: $p5_reg"

P5ASSETS="$WORK/p5-assets"
mkdir -p "$P5ASSETS"

# a. module-absent (empty modules file, no /proc/kernel_stp fixture)
: >"$P5ASSETS/mod-absent"
PATH="$P5B:$PATH" P5_INSMOD_LOG="$WORK/p5-insmod.log" LOG="$WORK/p5-a.log" DEBUG_DIR="$WORK/p5-a-dbg" \
    KSU_PROC_MODULES="$P5ASSETS/mod-absent" KSU_PROC_ROOT="$P5PROC" HANDOFF_ASSETS_DIR="$P5ASSETS" \
    sh -c '. "$1"; honor_hshield_load; echo "rc=$?"' sh "$FULL" | grep -q 'rc=0' || fail "P5 module-absent non-zero rc"
[ ! -s "$WORK/p5-insmod.log" ] || fail "P5 module-absent called insmod"
[ "$(stat -c '%a' "$WORK/p5-a-dbg/hshield.txt")" = "644" ] || fail "P5 hshield.txt mode not 644"
check_contains "$WORK/p5-a-dbg/hshield.txt" "skip reason=module-absent"

# b. kernel_stp present but asset missing -> no-asset skip, 0 insmod
printf 'kernel_stp 100 0 - Live 0x0 (O)\n' >"$P5ASSETS/mod-stp"
PATH="$P5B:$PATH" P5_INSMOD_LOG="$WORK/p5-insmod.log" LOG="$WORK/p5-b.log" DEBUG_DIR="$WORK/p5-b-dbg" \
    KSU_PROC_MODULES="$P5ASSETS/mod-stp" KSU_PROC_ROOT="$P5PROC" HANDOFF_ASSETS_DIR="$P5ASSETS" \
    sh -c '. "$1"; honor_hshield_load' sh "$FULL"
check_contains "$WORK/p5-b-dbg/hshield.txt" "skip reason=no-asset"
[ ! -s "$WORK/p5-insmod.log" ] || fail "P5 no-asset called insmod"

# c. already-loaded -> skip, 0 insmod
printf 'kernel_stp 100 0 - Live 0x0 (O)\nhshield 16384 0 [permanent], Live 0x0 (O)\n' >"$P5ASSETS/mod-both"
PATH="$P5B:$PATH" P5_INSMOD_LOG="$WORK/p5-insmod.log" LOG="$WORK/p5-c.log" DEBUG_DIR="$WORK/p5-c-dbg" \
    KSU_PROC_MODULES="$P5ASSETS/mod-both" KSU_PROC_ROOT="$P5PROC" HANDOFF_ASSETS_DIR="$P5ASSETS" \
    sh -c '. "$1"; honor_hshield_load' sh "$FULL"
check_contains "$WORK/p5-c-dbg/hshield.txt" "skip reason=already-loaded"
[ ! -s "$WORK/p5-insmod.log" ] || fail "P5 already-loaded called insmod"

# d. happy path -> insmod called with exact release ko, hshield.txt has rc=0 and dmesg HSHIELD-OK, LOG has readback
P5REL=$(uname -r)
printf 'dummy hshield ko' >"$P5ASSETS/hshield-$P5REL.ko"
PATH="$P5B:$PATH" P5_INSMOD_LOG="$WORK/p5-insmod.log" LOG="$WORK/p5-d.log" DEBUG_DIR="$WORK/p5-d-dbg" \
    KSU_PROC_MODULES="$P5ASSETS/mod-stp" KSU_PROC_ROOT="$P5PROC" HANDOFF_ASSETS_DIR="$P5ASSETS" \
    sh -c '. "$1"; honor_hshield_load; echo "rc=$?"' sh "$FULL" | grep -q 'rc=0'
[ "$(wc -l <"$WORK/p5-insmod.log" | tr -d ' ')" = "1" ] || fail "P5 insmod not called once"
check_contains "$WORK/p5-insmod.log" "$P5ASSETS/hshield-$P5REL.ko"
check_contains "$WORK/p5-d-dbg/hshield.txt" "insmod rc=0"
check_contains "$WORK/p5-d-dbg/hshield.txt" "HSHIELD-OK a=1 b=1 drained=1"
check_contains "$WORK/p5-d.log" "HSHIELD-dmesg"

# e. insmod fails (e.g. -ENOENT auto-unload) -> loader returns 0, records rc
PATH="$P5B:$PATH" P5_INSMOD_LOG="$WORK/p5-insmod.log" P5_INSMOD_RC=1 LOG="$WORK/p5-e.log" DEBUG_DIR="$WORK/p5-e-dbg" \
    KSU_PROC_MODULES="$P5ASSETS/mod-stp" KSU_PROC_ROOT="$P5PROC" HANDOFF_ASSETS_DIR="$P5ASSETS" \
    sh -c '. "$1"; honor_hshield_load; echo "rc=$?"' sh "$FULL" | grep -q 'rc=0'
check_contains "$WORK/p5-e-dbg/hshield.txt" "insmod rc=1"
export PATH="$(echo "$PATH" | tr ':' '\n' | grep -vx "$P5B" | paste -sd: -)"
rm -f "$WORK/p5-insmod.log"

# D1. Non-regression (OPPO/default path): when /data/local/tmp probe works,
#     never bind-mount over lmkd even when mounting would succeed.
rm -f "$HARNESS_KSU_ARGS" "$HARNESS_KSU_MODFILE" "$HARNESS_RESTORE_LOG" \
    "$HARNESS_KSU_PATHS" "$HARNESS_MOUNT_LOG"
HARNESS_MOUNT_OK=1 HARNESS_KSU_DEFEX_KILL="" HARNESS_KSU_NO_INTERFACE=""
HARNESS_KSU_LOAD_MODE=immediate
run_case no_mount_when_data_ok 1 \
    "ksu|com.resukisu.resukisu|$WORK/ksud|android12-5.10"
[ "$RC" -eq 0 ] || fail "no_mount_when_data_ok: exit $RC"
[ -e "$HARNESS_MOUNT_LOG" ] && fail "no_mount_when_data_ok: mount/umount was touched"

# D2. Samsung DEFEX model: ksud from /data/local/tmp is SIGKILLed (rc=137) even
#     for --help; the probe retries via the lmkd bind mount, and both --help and
#     the real late-load run from that bind-mounted path. Exactly one late-load.
rm -f "$HARNESS_KSU_ARGS" "$HARNESS_KSU_MODFILE" "$HARNESS_RESTORE_LOG" \
    "$HARNESS_KSU_PATHS" "$HARNESS_MOUNT_LOG"
HARNESS_MOUNT_OK=1 HARNESS_KSU_DEFEX_KILL=data HARNESS_KSU_LOAD_MODE=immediate
run_case defex_killed_probe 1 \
    "ksu|com.resukisu.resukisu|$WORK/ksud|android12-5.10"
[ "$RC" -eq 0 ] || fail "defex_killed_probe: exit $RC"
check_contains "$OUTPUT" "HANDOFF-SUMMARY handoff=ok target=ksu idx=1"
check_contains "$WORK/defex_killed_probe/core.log" "retrying via"
check_contains "$WORK/defex_killed_probe/core.log" "late-load interface confirmed (rc=0 --kmi=1 --allow-shell=1)"
check_contains "$WORK/defex_killed_probe/core.log" "late-load exit=0"
grep -q "/lmkd late-load --help" "$HARNESS_KSU_PATHS" || fail "defex_killed_probe: --help not run via lmkd"
grep -q "/lmkd late-load --kmi" "$HARNESS_KSU_PATHS" || fail "defex_killed_probe: late-load not run via lmkd"
[ "$(grep -c '^late-load --kmi' "$HARNESS_KSU_ARGS")" -eq 1 ] || fail "defex_killed_probe: late-load --kmi count != 1"
check_contains "$HARNESS_MOUNT_LOG" "umount -l $WORK/defex_killed_probe/lmkd"
HARNESS_MOUNT_OK=0 HARNESS_KSU_DEFEX_KILL="" HARNESS_KSU_LOAD_MODE=immediate

# D3. Probe SIGKILLed everywhere and bind mount unavailable: do NOT report a
#     false 'interface missing'; attempt late-load once (rc=137) and fail via
#     the module-not-loaded path instead.
rm -f "$HARNESS_KSU_ARGS" "$HARNESS_KSU_MODFILE" "$HARNESS_RESTORE_LOG" \
    "$HARNESS_KSU_PATHS" "$HARNESS_MOUNT_LOG"
HARNESS_KSU_DEFEX_KILL=all
HARNESS_KSU_LOAD_WAIT_TENTHS=5
run_case defex_killed_no_mount 1 \
    "ksu|com.resukisu.resukisu|$WORK/ksud|android12-5.10"
HARNESS_KSU_LOAD_WAIT_TENTHS=150
[ "$RC" -eq 1 ] || fail "defex_killed_no_mount: exit $RC"
check_contains "$WORK/defex_killed_no_mount/core.log" "probe killed by signal"
check_contains "$WORK/defex_killed_no_mount/core.log" "late-load exit=137"
grep -q "KernelSU late-load interface missing" "$OUTPUT" && fail "defex_killed_no_mount: misleading interface missing message"
grep -q '^late-load --kmi' "$HARNESS_KSU_ARGS" || fail "defex_killed_no_mount: late-load was never attempted"
HARNESS_KSU_DEFEX_KILL=""

# D4. Genuine CLI refusal (rc=1 on both paths, mount available): still refused
#     cleanly and /system/bin/lmkd is unmounted after the failed second probe.
rm -f "$HARNESS_KSU_ARGS" "$HARNESS_KSU_MODFILE" "$HARNESS_RESTORE_LOG" \
    "$HARNESS_KSU_PATHS" "$HARNESS_MOUNT_LOG"
HARNESS_MOUNT_OK=1 HARNESS_KSU_NO_INTERFACE=1
run_case no_interface_mount_ok 1 \
    "ksu|com.bogus.manager|$WORK/ksud|android12-5.10"
[ "$RC" -eq 1 ] || fail "no_interface_mount_ok: exit $RC"
check_contains "$OUTPUT" "KernelSU late-load interface missing"
grep -q '^late-load --kmi' "$HARNESS_KSU_ARGS" && fail "no_interface_mount_ok: late-load --kmi was invoked"
check_contains "$HARNESS_MOUNT_LOG" "umount -l $WORK/no_interface_mount_ok/lmkd"
HARNESS_MOUNT_OK=0 HARNESS_KSU_NO_INTERFACE=""
# --- Batch 1 hardening regressions (A1, inherited-fd reopen, A2, B5, C6) -------

# B1a. Domain switch failure is verified and fails handoff_run closed.
printf 'u:r:kernel:s0' >"$WORK/attr-ro"
chmod 444 "$WORK/attr-ro"
RESTORE_FLAG="$WORK/attr-ro-flag"
rm -f "$RESTORE_FLAG"
b1_ds_out=$(LOG="$WORK/attr-ro.log" RESTORE_FLAG="$RESTORE_FLAG" KSU_ATTR_CURRENT="$WORK/attr-ro" sh -c '
    . "$1"
    restore_enforce() { echo "restore $1" >>"$RESTORE_FLAG"; }
    export TARGETS="ksu|pkg|/bin/true|kmi"
    handoff_run
' sh "$CORE" 2>&1)
b1_ds_rc=$?
[ "$b1_ds_rc" -eq 1 ] || fail "domain switch refusal expected rc=1, got $b1_ds_rc"
echo "$b1_ds_out" | grep -q "HANDOFF-SUMMARY handoff=manager-not-ready targets=0" ||
    fail "domain switch refusal missing summary: $b1_ds_out"
[ -f "$RESTORE_FLAG" ] || fail "domain switch refusal did not restore enforcing"

# B1b. Verified switch reopens inherited stdin (drops kernel:s0-labelled fd);
#      non-kernel domains leave stdin untouched.
printf 'stale-data\n' >"$WORK/stdin-seed"
printf 'u:r:kernel:s0' >"$WORK/attr-swap"
b1_fd_out=$(sh -c 'exec 0<"$3"; LOG="$2" KSU_ATTR_CURRENT="$4" sh -c ". \"\$1\"; if IFS= read -r l; then echo OPEN:\$l; else echo EOF; fi" sh "$1"' _ "$CORE" "$WORK/fd-swap.log" "$WORK/stdin-seed" "$WORK/attr-swap" 2>&1)
printf '%s\n' "$b1_fd_out" | grep -q '^EOF$' || fail "reopened stdin expected /dev/null EOF, got: $b1_fd_out"
printf 'u:r:init:s0' >"$WORK/attr-init"
b1_fd_keep=$(sh -c 'exec 0<"$3"; LOG="$2" KSU_ATTR_CURRENT="$4" sh -c ". \"\$1\"; if IFS= read -r l; then echo OPEN:\$l; else echo EOF; fi" sh "$1"' _ "$CORE" "$WORK/fd-keep.log" "$WORK/stdin-seed" "$WORK/attr-init" 2>&1)
printf '%s\n' "$b1_fd_keep" | grep -q '^OPEN:stale-data$' || fail "non-kernel domain stdin changed: $b1_fd_keep"

# B5a. Outer $( ) failure (rc=139 even with partial 'live' output) or garbage
#      becomes err, never live or empty.
b1_crash_st=$(sh -c '. "$1"; ksu_state() { printf "live"; return 139; }; ksu_read_once' sh "$CORE")
[ "$b1_crash_st" = "err" ] || fail "ksu_read_once rc=139 partial live expected err, got '$b1_crash_st'"
b1_junk_st=$(sh -c '. "$1"; ksu_state() { echo garbage; return 0; }; ksu_read_once' sh "$CORE")
[ "$b1_junk_st" = "err" ] || fail "ksu_read_once garbage expected err, got '$b1_junk_st'"
b1_wait_rc=$(sh -c '
    . "$1"
    KSU_LAST_STATE=""
    ksu_state() { printf "live"; return 139; }
    ksu_wait 2
    rc=$?
    printf "rc=%d last=%s\n" "$rc" "$KSU_LAST_STATE"
' sh "$CORE")
[ "$b1_wait_rc" = "rc=1 last=err" ] || fail "ksu_wait on crashing ksu_state expected rc=1 last=err, got '$b1_wait_rc'"

# B5b. handoff_ksu pre-check reads module state exactly once (err branch).
b1_pre_cnt="$WORK/pre-count"
rm -f "$b1_pre_cnt"
b1_pre_rc=$(sh -c '
    . "$1"
    ks_log="$2"
    ksu_state() { echo call >>"$ks_log"; printf "err\n"; return 0; }
    handoff_log() { :; }
    handoff_say() { :; }
    handoff_ksu android12-5.10 /bin/true >/dev/null 2>&1
    printf "rc=%d calls=%d\n" "$?" "$(wc -l <"$ks_log")"
' sh "$CORE" "$b1_pre_cnt")
[ "$b1_pre_rc" = "rc=5 calls=1" ] || fail "handoff_ksu err pre-check expected rc=5 calls=1, got '$b1_pre_rc'"

# A2. Wall-clock deadline in ksu_wait holds even when external sleep fails.
b1_t0=$(date +%s%N)
b1_sleep_res=$(sh -c '
    printf "kernelsu 0 0 - Loading 0 0\\n" >"$3"
    KSU_ATTR_CURRENT="$4"
    LOG="$2"
    . "$1"
    sleep() { return 1; }
    KSU_PROC_MODULES="$3"
    ksu_wait 5
    rc=$?
    printf "rc=%d last=%s\n" "$rc" "$KSU_LAST_STATE"
' sh "$CORE" "$WORK/b1-sleep.log" "$WORK/b1-loading-mods" "$WORK/no-such-attr")
b1_t1=$(date +%s%N)
b1_elapsed_ms=$(( (b1_t1 - b1_t0) / 1000000 ))
[ "$b1_sleep_res" = "rc=1 last=loading" ] || fail "ksu_wait failing-sleep state expected rc=1 last=loading, got '$b1_sleep_res'"
[ "$b1_elapsed_ms" -ge 450 ] || fail "ksu_wait burned budget too fast with failing sleep: ${b1_elapsed_ms}ms"

# C6a. Real restore_enforce verifies enforcing and returns 1 on unverified readback.
printf '0' >"$WORK/enf-ok"
b1_re_ok=$(KSU_ENFORCE_NODE="$WORK/enf-ok" LOG="$WORK/enf-ok.log" sh -c '. "$1"; restore_enforce test; echo "rc=$?"' sh "$CORE")
case "$b1_re_ok" in *"readback=1"*"rc=0"*) ;; *) fail "restore_enforce writable node expected readback=1 rc=0: $b1_re_ok" ;; esac
printf '0' >"$WORK/enf-ro"
chmod 444 "$WORK/enf-ro"
b1_re_bad=$(KSU_ENFORCE_NODE="$WORK/enf-ro" LOG="$WORK/enf-ro.log" sh -c '. "$1"; restore_enforce test; echo "rc=$?"' sh "$CORE")
case "$b1_re_bad" in *"readback=0"*"rc=1"*) ;; *) fail "restore_enforce read-only 0 node expected readback=0 rc=1: $b1_re_bad" ;; esac
check_contains "$WORK/enf-ro.log" "enforcing restore failed verification"

# C6b. handoff_run exit status reflects a failed enforcing restore even after ok summary.
export HARNESS_RESTORE_RC=1
rm -f "$HARNESS_KSU_ARGS" "$HARNESS_KSU_MODFILE" "$HARNESS_RESTORE_LOG" "$HARNESS_KSU_PATHS"
run_case b1_restore_fail 1 "ksu|com.resukisu.resukisu|$WORK/ksud|android12-5.10"
HARNESS_RESTORE_RC=0
[ "$RC" -eq 1 ] || fail "b1_restore_fail expected script rc=1 when restore_enforce fails, got $RC"
check_contains "$HARNESS_RESTORE_LOG" "restore_enforce handoff"

# A3a. Candidate loop is pure parameter expansion: no here-doc temp file (TMPDIR
#      and non-writable cwd stay empty), blank lines skipped, counts exact.
mkdir -p "$WORK/a3-tmp" "$WORK/a3-cwd-ro"
chmod 555 "$WORK/a3-cwd-ro"
a3_out=$(sh -c '
    cd "$2" || exit 99
    TMPDIR="$3"; export TMPDIR
    LOG="$4"
    . "$1"
    restore_enforce() { :; }
    TARGETS="ksu|p|/nonexistent-ksud-1|kmi

ksu|p|/nonexistent-ksud-2|kmi

ksu|p|/nonexistent-ksud-3|kmi"
    export TARGETS
    handoff_run
    printf "run-rc=%d\n" "$?"
' sh "$CORE" "$WORK/a3-cwd-ro" "$WORK/a3-tmp" "$WORK/a3.log" 2>&1)
chmod 755 "$WORK/a3-cwd-ro"
printf '%s\n' "$a3_out" | grep -q "HANDOFF-SUMMARY handoff=manager-not-ready targets=3" ||
    fail "A3 candidate loop expected targets=3 summary: $a3_out"
[ -z "$(ls -A "$WORK/a3-tmp")" ] || fail "A3 candidate loop wrote temp files into TMPDIR: $(ls -A "$WORK/a3-tmp")"
[ -z "$(ls -A "$WORK/a3-cwd-ro")" ] || fail "A3 candidate loop wrote temp files into cwd"

# A3b. HONOR count_probe_diff matches pipe rows identically without here-docs.
printf 'ctx|a|rc=0|u:r:x\nctx|b|rc=0|u:r:y\nctx|c|rc=0|u:r:z\n' >"$WORK/a3-pre.txt"
printf 'ctx|a|rc=0|u:r:x\nctx|b|rc=0|u:r:CHANGED\n' >"$WORK/a3-post.txt"
a3_cnt=$(sh -c '. "$1"; PATH=/nonexistent; handoff_count_probe_diff "$2" "$3" ctx' sh "$FULL" "$WORK/a3-pre.txt" "$WORK/a3-post.txt" 2>&1)
[ "$a3_cnt" = "3 2 0" ] || fail "handoff_count_probe_diff expected '3 2 0', got '$a3_cnt'"

# A4. HONOR hung-task disarm and health node reads work with no external cat on PATH.
printf '1\n' >"$WORK/a4-panic"
printf '45\n' >"$WORK/a4-timeout"
a4_out=$(sh -c '
    . "$1"
    LOG="$2"
    KSU_HUNG_TASK_PANIC_SYSCTL="$3"
    KSU_HUNG_TASK_TIMEOUT_SYSCTL="$4"
    PATH=/nonexistent
    export PATH
    handoff_hung_task_disarm
    echo "p=$(handoff_read_node "$3") t=$(handoff_read_node "$4") missing=$(handoff_read_node "$5")"
' sh "$FULL" "$WORK/a4.log" "$WORK/a4-panic" "$WORK/a4-timeout" "$WORK/a4-missing")
[ "$a4_out" = "p=0 t=120 missing=unreadable" ] || fail "A4 hung-task builtin-only disarm expected 'p=0 t=120 missing=unreadable', got '$a4_out'"

if [ "$FAILED" -eq 0 ]; then
    echo "handoff_test: all cases passed"
    exit 0
fi
exit 1
