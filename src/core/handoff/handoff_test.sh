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
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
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
    cat "$CORE" >"$script"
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
    [ "$1" = "sys.boot_completed" ] && echo 1
}
getenforce() { echo Enforcing; }
restore_enforce() {
    echo "restore_enforce $1 state=$(ksu_state)" >>"${HARNESS_RESTORE_LOG}"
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
        echo "KSU_PROC_MODULES='${HARNESS_KSU_MODFILE}'"
        echo "KSU_POST_LIVE_SETTLE_SEC='${HARNESS_KSU_SETTLE_SEC:-0}'"
        echo "KSU_LOAD_WAIT_TENTHS='${HARNESS_KSU_LOAD_WAIT_TENTHS:-150}'"
        echo "KSU_HUNG_TASK_PANIC_SYSCTL='$dir/hung_task_panic'"
        echo "KSU_HUNG_TASK_TIMEOUT_SYSCTL='$dir/hung_task_timeout_secs'"
        [ -n "${HARNESS_DEBUG_DIR:-}" ] && echo "DEBUG_DIR='$HARNESS_DEBUG_DIR'"
        printf "TARGETS='"
        for entry in "$@"; do
            printf '%s\n' "$entry"
        done
        printf "'\n"
    } >"$script.conf"
    OUTPUT="$dir/stdout.txt"
    sh "$script" >"$OUTPUT" 2>&1
    RC=$?
}

# Stub ksud: records its arguments, prints the late-load usage the interface
# probe requires, answers boot-info with HARNESS_KSU_KMI, and marks readiness
# on the real late-load only. HARNESS_KSU_NO_INTERFACE=1 models a token-only
# candidate: --help exits 1 with no usage.
ksud_stub() {
    target=$1
    cat >"$target" <<'EOF'
#!/bin/sh
echo "$@" >>"$HARNESS_KSU_ARGS"
case "$1" in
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
HARNESS_HT_PANIC_INIT=1 HARNESS_HT_TOUT_INIT=45
ksu_live_fixture
run_case hung_disarm 1 "ksu|com.resukisu.resukisu|$WORK/ksud|android12-5.10"
[ "$(cat "$WORK/hung_disarm/hung_task_panic")" = "0" ] || fail "hung_disarm: panic not set to 0"
[ "$(cat "$WORK/hung_disarm/hung_task_timeout_secs")" = "120" ] || fail "hung_disarm: timeout not raised to 120"
check_contains "$WORK/hung_disarm/core.log" "hung-task disarm: hung_task_panic before=1 wrote=1 after=0 timeout_secs before=45 wrote=1 after=120"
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
run_case forensic_ok 1 "ksu|com.resukisu.resukisu|$WORK/ksud|android12-5.10"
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
check_contains "$FX/dump-ok/features-post.txt" "feature id=4 rc=0"
check_contains "$FX/dump-ok/features-post.txt" "feature 4 = 1"
[ ! -e "$FX/dump-ok/.logcat-raw" ] || fail "forensic_ok: raw temp left"
ls "$FX/dump-ok"/.* 2>/dev/null | grep -q '\.feat-' && fail "forensic_ok: feat temp left"

# 21. Forensics record logcat failure rc/stderr rather than silent empty file.
HARNESS_LOGCAT_FAIL=1 \
DEBUG_DIR="$FX/dump-lcfail" KSU_PROC_ROOT="$FX/proc" KSU_LOGCAT_BIN="$FX/logcat.sh" \
KSU_ADB_DIR="$FX/adb" KSU_TOMBSTONE_DIR="$FX/tombs" KSU_HONOR_LOG_DB="$FX/db/log.db" \
KSU_HONOR_EVENT_DB="$FX/db/event.db" KSU_SQLITE_BIN="$FX/nonexistent-sqlite" KSU_KSUD_BIN="" KSU_KSUD_PATH="$FX/no-ksud" \
HARNESS_DEBUG_DIR="$FX/dump-lcfail" HARNESS_HISECD_PID="" \
run_case forensic_lcfail 1 "ksu|com.resukisu.resukisu|$WORK/ksud|android12-5.10"
check_contains "$FX/dump-lcfail/logcat-post.txt" "logcat_rc=1"
check_contains "$FX/dump-lcfail/logcat-post.txt" "logcat: permission denied"
check_contains "$FX/dump-lcfail/honor-events.txt" "sqlite3 not executable"
# features-post falls back to staged HK_SAVED_KSUD when KSU_KSUD_BIN is empty -> stub ran.
check_contains "$FX/dump-lcfail/features-post.txt" "feature id=4"
# Direct check with no ksud available at all exercises the unavailable branch.
unav=$(DEBUG_DIR="$FX/dump-noksud" KSU_LOGCAT_BIN="$FX/logcat.sh" KSU_KSUD_BIN="$FX/no-ksud" sh -c '
    . "$1"
    HK_SAVED_KSUD=""
    handoff_forensic_post
    cat "$DEBUG_DIR/features-post.txt"
' sh "$CORE")
echo "$unav" | grep -q 'unavailable' || fail "features-post unavailable branch not reached"

# 22. NO_INSTR=1 suppresses forensic dump (and empty DEBUG_DIR does nothing).
NO_INSTR=1 DEBUG_DIR="$FX/dump-noinstr" KSU_LOGCAT_BIN="$FX/logcat.sh" \
HARNESS_DEBUG_DIR="$FX/dump-noinstr" \
run_case forensic_noinstr 1 "ksu|com.resukisu.resukisu|$WORK/ksud|android12-5.10"
NO_INSTR=0
unset DEBUG_DIR KSU_PROC_ROOT KSU_LOGCAT_BIN KSU_ADB_DIR KSU_TOMBSTONE_DIR KSU_HONOR_LOG_DB KSU_HONOR_EVENT_DB KSU_SQLITE_BIN KSU_KSUD_BIN KSU_KSUD_PATH
[ ! -e "$FX/dump-noinstr/logcat-post.txt" ] || fail "NO_INSTR=1 wrote forensic files"

if [ "$FAILED" -eq 0 ]; then
    echo "handoff_test: all cases passed"
    exit 0
fi
exit 1
