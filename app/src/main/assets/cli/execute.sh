#!/system/bin/sh
# Cut a v4 profile into a run document, resolve the root-manager handoff and
# run the selected backend through its --run contract.
set -eu
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
. "$SCRIPT_DIR/_common.sh"
ghostlock_setup

usage() {
    printf 'usage: sh %s [--shell] [--endgame handoff|shell] [--mode OPERATION]\n' "$0"
    printf '       %s [--clean-late-load] (handoff endgame only)\n' "$0"
    printf '       %s [--route ROUTE] [--carrier CARRIER] [--lock-source LOCK]\n' "$0"
    printf '       %s <profile.conf>\n' "$0"
    printf 'Validates the profile, cuts the selected pipeline into run.json, resolves\n'
    printf 'and stages the root-manager handoff (skipped with --shell / --endgame\n'
    printf 'shell), then runs the backend named in run.json. Unanswered profile\n'
    printf 'choices are prompted here; the same answers may be passed as flags.\n'
    printf 'With --shell (--endgame shell), drop to an interactive uid-0 shell after\n'
    printf 'the SELinux repair (SELinux stays permissive until reboot; run on an\n'
    printf 'interactive adb shell).\n'
}

MODE_SHELL=0
CLEAN_LATE_LOAD_OPT=0
ENDGAME=handoff
PROFILE=""
EXTRA_CUT=""
while [ "$#" -gt 0 ]; do
    arg="$1"
    case "$arg" in
        -h|--help) usage; exit 0 ;;
        --shell) ENDGAME=shell ;;
        --clean-late-load) CLEAN_LATE_LOAD_OPT=1 ;;
        --endgame)
            [ "$#" -ge 2 ] || ghostlock_die "--endgame needs handoff|shell"
            ENDGAME="$2"
            shift
            ;;
        --endgame=*) ENDGAME="${arg#--endgame=}" ;;
        --mode|--route|--carrier|--lock-source)
            [ "$#" -ge 2 ] || ghostlock_die "$arg needs a value"
            value="$2"
            case "$value" in
                *[[:space:]]*) ghostlock_die "$arg value contains whitespace" ;;
            esac
            EXTRA_CUT="$EXTRA_CUT $arg=$value"
            shift
            ;;
        --mode=*|--route=*|--carrier=*|--lock-source=*)
            value="${arg#*=}"
            case "$value" in
                *[[:space:]]*) ghostlock_die "$arg value contains whitespace" ;;
            esac
            EXTRA_CUT="$EXTRA_CUT $arg"
            ;;
        -*) ghostlock_die "unknown option: $arg" ;;
        *)
            [ -z "$PROFILE" ] || ghostlock_die "unexpected argument: $arg"
            PROFILE="$arg"
            ;;
    esac
    shift
done
case "$ENDGAME" in
    handoff) ;;
    shell) MODE_SHELL=1 ;;
    *) ghostlock_die "unknown endgame: $ENDGAME (handoff|shell)" ;;
esac
if [ -z "$PROFILE" ]; then
    printf 'Profile (.conf): '
    IFS= read -r PROFILE || PROFILE=""
fi
[ -n "$PROFILE" ] || ghostlock_die "no profile given"
[ -f "$PROFILE" ] || ghostlock_die "no such profile: $PROFILE"

RUN="$WORK/run.json"
LOG="$WORK/execute.log"
rm -f "$RUN" "$LOG"
: > "$LOG"

# The bundled vendor-guard helpers: staged once, passed as work.guard_assets.
GUARD_DIR="$WORK/guard-assets"
rm -rf "$GUARD_DIR"
mkdir -p "$GUARD_DIR"
for asset in "$ROOT"/assets/modules/sgpatch-*.ko "$ROOT"/assets/modules/vgo-helper-*.ko; do
    [ -f "$asset" ] || continue
    cp "$asset" "$GUARD_DIR/" 2>/dev/null || true
done
HAS_GUARD=0
for asset in "$GUARD_DIR"/*.ko; do
    if [ -f "$asset" ]; then HAS_GUARD=1; fi
done

printf 'Cutting profile %s ...\n' "$PROFILE"
# shellcheck disable=SC2086
set -- --cut-run "$PROFILE" --include-dir "$ASSETS" \
    --allow-pipeline ghostlock --allow-pipeline timer \
    --endgame "$ENDGAME" \
    --run-work-dir "$WORK" \
    --run-debug-dir "$WORK/debug" \
    --run-ksu-log "$WORK/.ghostlock_ksu.log" \
    --out "$RUN"
if [ "$HAS_GUARD" = 1 ]; then
    set -- "$@" --guard-assets "$GUARD_DIR"
fi
if [ "$CLEAN_LATE_LOAD_OPT" = 1 ] && [ "$MODE_SHELL" -eq 0 ]; then
    set -- "$@" --handoff-opt clean_late_load=true
else
    if [ "$CLEAN_LATE_LOAD_OPT" = 1 ]; then
        printf 'clean-late-load: ignored with --shell (no handoff runs in shell mode)\n'
    fi
fi
# shellcheck disable=SC2086
set -- "$@" $EXTRA_CUT
"$EXTRACT" "$@"

BACKEND=$(command grep '"backend"' "$RUN" 2>/dev/null | head -n 1 |
    sed -n 's/.*"backend"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' || true)
[ -n "$BACKEND" ] || ghostlock_die "run document names no backend: $RUN"
case "$BACKEND" in
    libghostlock.so) RUNNER="$GHOSTLOCK" ;;
    libtimer.so)
        RUNNER="$LIB/libtimer.so"
        [ -x "$RUNNER" ] || ghostlock_die "missing or non-executable $RUNNER"
        ;;
    *) ghostlock_die "run document names an unknown backend: $BACKEND" ;;
esac

write_handoff_manifest() {
    release=$(uname -r)
    manifest="$1"
    {
        printf '{"release":"%s","self_package":"com.sesame.app","packages":[' "$release"
        first=1
        for pkg in \
            me.weishu.kernelsu.pr me.weishu.kernelsu com.rifsxd.ksunext \
            com.resukisu.resukisu org.bakasu.bakasu com.kowx712.supermanager \
            com.sukisu.ultra com.topjohnwu.magisk io.github.vvb2060.magisk; do
            paths=$(pm path "$pkg" 2>/dev/null | sed -n 's/^package://p' || true)
            [ -n "$paths" ] || continue
            base=""
            old_ifs=$IFS
            IFS='
'
            for p in $paths; do
                case "$p" in
                    */base.apk) base="$p" ;;
                esac
            done
            [ -n "$base" ] || base=$(printf '%s\n' "$paths" | head -n 1)
            if [ "$first" = 1 ]; then
                first=0
            else
                printf ','
            fi
            printf '{"name":"%s","label":"%s","apk_path":"%s","split_apks":[' \
                "$pkg" "$pkg" "$base"
            split_first=1
            for p in $paths; do
                [ "$p" = "$base" ] && continue
                if [ "$split_first" = 1 ]; then
                    split_first=0
                else
                    printf ','
                fi
                printf '"%s"' "$p"
            done
            IFS=$old_ifs
            printf ']}'
        done
        printf ']}\n'
    } > "$manifest"
}

if [ "$MODE_SHELL" = 0 ]; then
    MANIFEST="$WORK/handoff-manifest.json"
    write_handoff_manifest "$MANIFEST"
    printf 'Resolving root-manager handoff ...\n'
    "$EXTRACT" --resolve-handoff "$MANIFEST" \
        --apply-run "$RUN" --stage-dir "$WORK/handoff-stage" \
        --out "$WORK/handoff.json"
fi

unset GHOSTLOCK_ANCHOR_TRUSTED || true
if [ "$BACKEND" = "libghostlock.so" ]; then
    STATE="$WORK/.ghostlock_anchor"
    if [ ! -f "$STATE" ]; then
        printf 'No anchor state file at %s.\n' "$STATE"
        printf 'If no GhostLock run has happened since the last reboot, enter "yes" to start at anchor slot 0 (otherwise reboot first): '
        IFS= read -r TRUST || TRUST=""
        case "$TRUST" in
            yes|YES|y|Y) export GHOSTLOCK_ANCHOR_TRUSTED=1 ;;
            *) ghostlock_die "refusing to start from an unconfirmed anchor state; reboot the device and run execute.sh again" ;;
        esac
    fi
fi

read_verdict() {
    sed -n 's/^GLKVERDICT 1 \([0-9][0-9]*\)[[:space:]]*$/\1/p' "$1" 2>/dev/null |
        tail -n 1 || true
}

if [ "$BACKEND" = "libghostlock.so" ]; then
    if [ "$MODE_SHELL" = 1 ]; then
        printf 'Root shell arm: no handoff; SELinux will stay permissive until reboot.\n'
        printf 'Shell transcript: %s/root-shell.log  Native log: %s\n' "$WORK" "$LOG"
        printf 'Running GhostLock root shell (log: %s)\n' "$LOG"
        set +e
        # Run in the foreground: Android sh points a background job's fd 0 at
        # /dev/null BEFORE applying 3<&0, so `&` would save /dev/null here.
        # Save the caller's stdin/stdout on fds 3 and 4 before stdout goes to
        # the log; the native relay falls back to these fds when no
        # controlling terminal is attached (piped/socket adb shell).
        GHOSTLOCK_SHELL_IN_FD=3 GHOSTLOCK_SHELL_OUT_FD=4 "$RUNNER" --run "$RUN" 3<&0 4>&1 >> "$LOG" 2>&1
        RC=$?
        set -e
    else
        printf 'Running GhostLock (log: %s)\n' "$LOG"
        set +e
        # Follow the log file instead of piping the native's stdout: the parked
        # root worker inherits stdout, so a pipe to tee would never see EOF.
        tail -n +1 -f "$LOG" &
        TAIL_PID=$!
        "$RUNNER" --run "$RUN" >> "$LOG" 2>&1 &
        GHOST_PID=$!
        wait "$GHOST_PID"
        RC=$?
        sleep 0.2
        kill "$TAIL_PID" 2>/dev/null
        wait "$TAIL_PID" 2>/dev/null
        set -e
    fi
    CODE=$(read_verdict "$LOG")
    [ -n "$CODE" ] || CODE=$RC
    if [ "$MODE_SHELL" = 0 ] && command grep -q 'HANDOFF-SUMMARY handoff=ok' "$LOG" 2>/dev/null; then
        printf 'handoff: ok\n'
    fi
    printf 'GhostLock exited code=%s (log: %s)\n' "$CODE" "$LOG"
    exit "$CODE"
fi

# libtimer.so: the tool parks on a hit and on several failures, so it never
# exits on those paths. Stream its log to the terminal, watch the verdict
# record and return without killing the parked holder.
printf 'Running timer (mode=%s, log: %s)\n' "$(sed -n 's/.*"mode"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$RUN" | head -n 1)" "$LOG"
set +e
tail -n +1 -f "$LOG" &
TAIL_PID=$!
if [ "$MODE_SHELL" = 1 ]; then
    printf 'Root shell arm (timer): no handoff; SELinux will stay permissive until reboot.\n'
    printf 'Type exit to end the session; the timer stays parked until reboot.\n'
    exec 3<&0
    # The subshell execs the timer, so $! is the timer's own process (left
    # parked after its verdict; never killed).
    ( exec "$RUNNER" --run "$RUN" 0<&3 >> "$LOG" 2>&1 ) &
else
    "$RUNNER" --run "$RUN" >> "$LOG" 2>&1 &
fi
PIPE_PID=$!
CODE=""
waited=0
while [ "$waited" -lt 6000 ]; do
    CODE=$(read_verdict "$LOG")
    [ -n "$CODE" ] && break
    if ! kill -0 "$PIPE_PID" 2>/dev/null; then
        sleep 0.2
        CODE=$(read_verdict "$LOG")
        break
    fi
    sleep 0.1
    waited=$((waited + 1))
done
sleep 0.2
kill "$TAIL_PID" 2>/dev/null || true
wait "$TAIL_PID" 2>/dev/null || true
set -e
if [ -z "$CODE" ]; then
    printf 'error: timer produced no verdict record within 600s (log: %s)\n' "$LOG" >&2
    exit 1
fi
if [ "$MODE_SHELL" = 0 ] && command grep -q 'HANDOFF-SUMMARY handoff=ok' "$LOG" 2>/dev/null; then
    printf 'handoff: ok\n'
fi
printf 'timer verdict=%s (log: %s)\n' "$CODE" "$LOG"
exit "$CODE"
