# Shared setup for the GhostLock CLI scripts (sourced, not executed).
# The APK is expected to be unzipped on an executable filesystem such as
# /data/local/tmp, preserving its lib/arm64-v8a and assets/cli layout.

ghostlock_die() {
    printf 'error: %s\n' "$*" >&2
    exit 1
}

ghostlock_setup() {
    SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
    ROOT=$(CDPATH= cd -- "$SCRIPT_DIR/../.." && pwd)
    LIB="$ROOT/lib/arm64-v8a"
    EXTRACT="$LIB/libextract.so"
    GHOSTLOCK="$LIB/libghostlock.so"
    ASSETS="$ROOT/assets/kernel_profiles"
    WORK="$ROOT/work"

    [ -d "$LIB" ] || ghostlock_die "missing $LIB (unzip the arm64-v8a APK, keeping lib/arm64-v8a and assets/cli)"
    [ -f "$EXTRACT" ] || ghostlock_die "missing $EXTRACT"
    [ -f "$GHOSTLOCK" ] || ghostlock_die "missing $GHOSTLOCK"
    for name in libghostlock.so libghostlock32.so libextract.so libtimer.so libdfprobe.so; do
        if [ -f "$LIB/$name" ]; then
            chmod 755 "$LIB/$name" 2>/dev/null || true
        fi
    done
    [ -x "$EXTRACT" ] || ghostlock_die "cannot execute $EXTRACT (unzip under /data/local/tmp, not /sdcard; the filesystem must allow exec)"
    [ -x "$GHOSTLOCK" ] || ghostlock_die "cannot execute $GHOSTLOCK (unzip under /data/local/tmp, not /sdcard; the filesystem must allow exec)"

    mkdir -p "$WORK" 2>/dev/null || ghostlock_die "cannot create work directory $WORK (unzip the APK under a writable directory such as /data/local/tmp)"
    [ -w "$WORK" ] || ghostlock_die "work directory is not writable: $WORK"
}
