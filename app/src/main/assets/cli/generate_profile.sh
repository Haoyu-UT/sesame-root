#!/system/bin/sh
# Generate a GhostLock profile interactively from a boot image / payload / OTA.
set -eu
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
. "$SCRIPT_DIR/_common.sh"
ghostlock_setup

usage() {
    printf 'usage: sh %s <boot.img|payload.bin|ota.zip|URL> [extractor options...]\n' "$0"
    printf 'The extractor prompts for the output profile path (or pass --out PATH).\n'
}

if [ "${1:-}" = "-h" ] || [ "${1:-}" = "--help" ]; then
    usage
    exit 0
fi
if [ "$#" -lt 1 ]; then
    usage >&2
    exit 2
fi

export GHOSTLOCK_HOME="$WORK"
export TMPDIR="$WORK"
export HOME="$WORK"
exec "$EXTRACT" "$@" --interactive --work-dir "$WORK" --probe-binary "$GHOSTLOCK"
