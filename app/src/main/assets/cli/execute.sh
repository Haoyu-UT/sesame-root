#!/system/bin/sh
# Cut a v4 profile into the transport JSON and run the GhostLock direct chain.
set -eu
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
. "$SCRIPT_DIR/_common.sh"
ghostlock_setup

usage() {
    printf 'usage: sh %s [--shell] <profile.conf>\n' "$0"
    printf 'Prompts for the run choices (route, carrier, lock source) and the\n'
    printf 'KernelSU ksud path, then runs GhostLock via libghostlock.so.\n'
    printf 'With --shell, skip the manager handoff and drop to an interactive\n'
    printf 'root shell on this terminal after the SELinux repair (SELinux stays\n'
    printf 'permissive until reboot; run on an interactive adb shell).\n'
}

SHELL_MODE=0
PROFILE=""
for arg in "$@"; do
    case "$arg" in
        -h|--help) usage; exit 0 ;;
        --shell) SHELL_MODE=1 ;;
        -*) ghostlock_die "unknown option: $arg" ;;
        *)
            [ -z "$PROFILE" ] || ghostlock_die "unexpected argument: $arg"
            PROFILE="$arg"
            ;;
    esac
done
if [ -z "$PROFILE" ]; then
    printf 'Profile (.conf): '
    IFS= read -r PROFILE || PROFILE=""
fi
[ -n "$PROFILE" ] || ghostlock_die "no profile given"
[ -f "$PROFILE" ] || ghostlock_die "no such profile: $PROFILE"
unset GHOSTLOCK_ROOT_SHELL || true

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
if [ "$SHELL_MODE" = 1 ]; then
    KSUD=${DETECTED_KSUD:-}
else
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
if [ -z "$KMI" ] && [ "$SHELL_MODE" != 1 ]; then
    printf 'Cannot derive the KMI from %s; enter it (e.g. android12-5.10): ' "$REL"
    IFS= read -r KMI || KMI=""
fi
if [ "$SHELL_MODE" != 1 ]; then
    [ -n "$KMI" ] || ghostlock_die "KMI is required"
fi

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
if [ -n "$KSUD" ] && [ -x "$KSUD" ] && [ -n "$KMI" ]; then
    export GHOSTLOCK_HANDOFF_TARGETS="ksu|$PKG|$KSUD|$KMI"
else
    export GHOSTLOCK_HANDOFF_TARGETS=""
fi
unset GHOSTLOCK_ANCHOR_TRUSTED || true
if [ "$NEED_TRUST" = 1 ]; then
    export GHOSTLOCK_ANCHOR_TRUSTED=1
fi

LOG="$WORK/execute.log"
RC_FILE="$WORK/.execute_rc"
rm -f "$RC_FILE" "$LOG"
: > "$LOG"
if [ "$SHELL_MODE" = 1 ]; then
    export GHOSTLOCK_ROOT_SHELL=1
    printf 'Root shell arm: no handoff; SELinux will stay permissive until reboot.\n'
    printf 'Shell transcript: %s/root-shell.log  Native log: %s\n' "$WORK" "$LOG"
    if [ -n "$KSUD" ]; then
        printf 'ksud: %s\n' "$KSUD"
    fi
    if [ -n "$KMI" ]; then
        printf 'Manual handoff: %s late-load --kmi %s --allow-shell\n' "${KSUD:-/path/to/ksud}" "$KMI"
    fi
    printf 'Running GhostLock root shell (log: %s)\n' "$LOG"
    set +e
    # Save the caller's terminal on fd 3 before stdout goes to the log; the
    # native relay prefers /dev/tty and falls back to this fd when no tty is
    # attached (e.g. a piped adb shell).
    GHOSTLOCK_SHELL_OUT_FD=3 "$GHOSTLOCK" --load-prebuilt-profile "$TRANSPORT" --dump-kernel-log "$WORK/debug" 3>&1 >> "$LOG" 2>&1 &
    GHOST_PID=$!
    wait "$GHOST_PID"
    RC=$?
    set -e
    printf 'GhostLock exited code=%s (log: %s)\n' "$RC" "$LOG"
    exit "$RC"
fi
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
