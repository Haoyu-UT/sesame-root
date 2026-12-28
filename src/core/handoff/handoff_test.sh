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
pidof() { [ -n "${HARNESS_MAGISKD:-}" ] && echo 4242; }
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
}
handoff_magisk() { [ -n "${HARNESS_MAGISK_OK:-}" ]; }
handoff_run
EOF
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

# 14. Non-regression (OPPO/default path): when /data/local/tmp probe works,
#     never bind-mount over lmkd even when mounting would succeed.
rm -f "$HARNESS_KSU_ARGS" "$HARNESS_KSU_MODFILE" "$HARNESS_RESTORE_LOG" \
    "$HARNESS_KSU_PATHS" "$HARNESS_MOUNT_LOG"
HARNESS_MOUNT_OK=1 HARNESS_KSU_DEFEX_KILL="" HARNESS_KSU_NO_INTERFACE=""
HARNESS_KSU_LOAD_MODE=immediate
run_case no_mount_when_data_ok 1 \
    "ksu|com.resukisu.resukisu|$WORK/ksud|android12-5.10"
[ "$RC" -eq 0 ] || fail "no_mount_when_data_ok: exit $RC"
[ -e "$HARNESS_MOUNT_LOG" ] && fail "no_mount_when_data_ok: mount/umount was touched"

# 15. Samsung DEFEX model: ksud from /data/local/tmp is SIGKILLed (rc=137) even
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

# 16. Probe SIGKILLed everywhere and bind mount unavailable: do NOT report a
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

# 17. Genuine CLI refusal (rc=1 on both paths, mount available): still refused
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

if [ "$FAILED" -eq 0 ]; then
    echo "handoff_test: all cases passed"
    exit 0
fi
exit 1
