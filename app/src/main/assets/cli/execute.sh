#!/system/bin/sh
# Cut a v4 profile into the transport JSON and run the GhostLock direct chain.
set -eu
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
. "$SCRIPT_DIR/_common.sh"
ghostlock_setup

usage() {
    printf 'usage: sh %s <profile.conf>\n' "$0"
    printf 'Prompts for the run choices (route, carrier, lock source) and the\n'
    printf 'KernelSU ksud path, then runs GhostLock via libghostlock.so.\n'
}

if [ "${1:-}" = "-h" ] || [ "${1:-}" = "--help" ]; then
    usage
    exit 0
fi

PROFILE="${1:-}"
if [ -z "$PROFILE" ]; then
    printf 'Profile (.conf): '
    IFS= read -r PROFILE || PROFILE=""
fi
[ -n "$PROFILE" ] || ghostlock_die "no profile given"
[ -f "$PROFILE" ] || ghostlock_die "no such profile: $PROFILE"

TRANSPORT="$WORK/transport.json"
printf 'Resolving profile %s ...\n' "$PROFILE"
"$EXTRACT" --resolve-profile "$PROFILE" --out "$TRANSPORT" --include-dir "$ASSETS"

detect_ksud() {
    for candidate in "$WORK/ksud" /data/local/tmp/ksud; do
        if [ -x "$candidate" ]; then
            printf '%s\n' "$candidate"
            return 0
        fi
    done
    for pkg in com.resukisu.resukisu org.bakasu.bakasu com.rifsxd.ksunext me.weishu.kernelsu.pr me.weishu.kernelsu com.sukisu.ultra com.kowx712.supermanager; do
        pm_path=$(pm path "$pkg" 2>/dev/null | head -n 1 || true)
        apk=${pm_path#package:}
        [ -n "$apk" ] && [ -f "$apk" ] || continue
        if unzip -l "$apk" 2>/dev/null | grep -q 'lib/arm64-v8a/libksud.so'; then
            if unzip -p "$apk" lib/arm64-v8a/libksud.so > "$WORK/ksud" 2>/dev/null && [ -s "$WORK/ksud" ]; then
                chmod 755 "$WORK/ksud" 2>/dev/null || true
                if [ -x "$WORK/ksud" ]; then
                    printf '%s\n' "$WORK/ksud"
                    return 0
                fi
            fi
        fi
    done
    return 0
}

KSU_LOADED=0
if grep -q '^kernelsu' /proc/modules 2>/dev/null; then
    KSU_LOADED=1
fi
DETECTED_KSUD=$(detect_ksud)
DEFAULT_KSUD=${DETECTED_KSUD:-/data/local/tmp/ksud}
printf 'KernelSU ksud path [%s]: ' "$DEFAULT_KSUD"
IFS= read -r KSUD || KSUD=""
KSUD=${KSUD:-$DEFAULT_KSUD}
if [ ! -x "$KSUD" ]; then
    if [ "$KSU_LOADED" = 1 ]; then
        printf 'note: %s is not executable, but KernelSU is already loaded.\n' "$KSUD" >&2
    else
        ghostlock_die "$KSUD is not executable and KernelSU is not loaded"
    fi
fi

PKG=""
for candidate in com.resukisu.resukisu org.bakasu.bakasu com.rifsxd.ksunext me.weishu.kernelsu.pr me.weishu.kernelsu com.sukisu.ultra com.kowx712.supermanager; do
    if pm list packages 2>/dev/null | grep -qx "package:$candidate"; then
        PKG="$candidate"
        break
    fi
done
[ -n "$PKG" ] || PKG="com.resukisu.resukisu"

REL=$(uname -r)
KERNEL=$(printf '%s' "$REL" | sed -n 's/^\([0-9][0-9]*\.[0-9][0-9]*\).*/\1/p')
ANDROID=$(printf '%s' "$REL" | sed -n 's/.*\(android[0-9][0-9]*\).*/\1/p')
KMI=""
if [ -n "$KERNEL" ] && [ -n "$ANDROID" ]; then
    KMI="$ANDROID-$KERNEL"
fi
if [ -z "$KMI" ]; then
    printf 'Cannot derive the KMI from %s; enter it (e.g. android12-5.10): ' "$REL"
    IFS= read -r KMI || KMI=""
fi
[ -n "$KMI" ] || ghostlock_die "KMI is required"

STATE="$WORK/.ghostlock_anchor"
NEED_TRUST=0
if [ ! -f "$STATE" ]; then
    printf 'No anchor state file at %s.\n' "$STATE"
    printf 'If no GhostLock run has happened since the last reboot, enter "yes" to start at anchor slot 0 (otherwise reboot first): '
    IFS= read -r TRUST || TRUST=""
    case "$TRUST" in
        yes|YES|y|Y) NEED_TRUST=1 ;;
        *) ghostlock_die "refusing to start from an unconfirmed anchor state; reboot the device and run execute.sh again" ;;
    esac
fi

export GHOSTLOCK_HOME="$WORK"
export TMPDIR="$WORK"
export HOME="$WORK"
export GHOSTLOCK_KSU_LOG="$WORK/.ghostlock_ksu.log"
export GHOSTLOCK_HANDOFF_TARGETS="ksu|$PKG|$KSUD|$KMI"
unset GHOSTLOCK_ANCHOR_TRUSTED || true
if [ "$NEED_TRUST" = 1 ]; then
    export GHOSTLOCK_ANCHOR_TRUSTED=1
fi

LOG="$WORK/execute.log"
RC_FILE="$WORK/.execute_rc"
rm -f "$RC_FILE" "$LOG"
: > "$LOG"
printf 'Running GhostLock with mode=ghostlock (log: %s)\n' "$LOG"
set +e
# Follow the log file instead of piping the native's stdout: the parked root
# worker inherits stdout, so a pipe to tee would never see EOF.
tail -n +1 -f "$LOG" &
TAIL_PID=$!
"$GHOSTLOCK" --load-prebuilt-profile "$TRANSPORT" --dump-kernel-log "$WORK/debug" >> "$LOG" 2>&1 &
GHOST_PID=$!
wait "$GHOST_PID"
RC=$?
printf '%s\n' "$RC" > "$RC_FILE"
sleep 0.2
kill "$TAIL_PID" 2>/dev/null
wait "$TAIL_PID" 2>/dev/null
set -e
RC=$(cat "$RC_FILE" 2>/dev/null || true)
[ -n "$RC" ] || RC=1
if grep -q 'HANDOFF-SUMMARY handoff=ok' "$LOG" 2>/dev/null; then
    printf 'handoff: ok\n'
fi
printf 'GhostLock exited code=%s (log: %s)\n' "$RC" "$LOG"
exit "$RC"
