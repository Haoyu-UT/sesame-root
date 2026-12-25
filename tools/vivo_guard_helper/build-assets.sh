#!/bin/sh
# Build the bundled per-KMI vgo_helper assets.
#
#   sh build-assets.sh          build all five assets and copy into assets/
#   sh build-assets.sh --check  verify the shipped assets exist
#
# KMI list matches the sgpatch assets: android12-5.10, android13-5.15,
# android14-6.1, android15-6.6, android17-6.18.  Inputs are workspace bytes
# (gitignored): the ACK trees, test-kernel Images/configs and the prepared
# DDK 6.6 build.  Clean worktrees pinned to the target version are created
# under BUILD_ROOT so kbuild does not mix O= with an in-tree-objs tree.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
APP=$(cd "$HERE/../.." && pwd)
REPO=$(cd "$APP/../.." && pwd)
ASSETS=$APP/app/src/main/assets/modules
BUILD_ROOT=${BUILD_ROOT:-/tmp/vgo-helper-builds}
ONDK=$HOME/Android/ondk/r30.1/toolchains/llvm/prebuilt/linux-x86_64/bin
CLANG22=${CLANG22_BIN:-/usr/lib/llvm-22/bin}
CHECK=0
[ "${1:-}" = "--check" ] && CHECK=1
fail=0

KMIS="android12-5.10 android13-5.15 android14-6.1 android15-6.6 android17-6.18"

check_one() {
    co=$1
    if [ ! -s "$co" ]; then
        echo "MISSING: $co"
        fail=1
        return
    fi
    if command -v file >/dev/null 2>&1; then
        file "$co" | grep -q 'ELF 64-bit LSB.*ARM aarch64' || {
            echo "NOT aarch64 ELF: $co"; fail=1; return
        }
    fi
    echo "ok: $co ($(sha256sum "$co" | cut -d' ' -f1))"
}

if [ "$CHECK" -eq 1 ]; then
    for kmi in $KMIS; do check_one "$ASSETS/vgo-helper-$kmi.ko"; done
    [ "$fail" -eq 0 ] || exit 1
    exit 0
fi

mkdir -p "$ASSETS" "$BUILD_ROOT"

# clean_worktree <out-dir> <tree> [commit]: detached worktree at commit (default HEAD)
clean_worktree() {
    cw_out=$1
    cw_tree=$2
    cw_commit=${3:-HEAD}
    if [ ! -d "$cw_out" ]; then
        git -C "$cw_tree" worktree prune >/dev/null 2>&1 || true
        git -C "$cw_tree" worktree add --detach "$cw_out" "$cw_commit" >/dev/null 2>&1 ||
            { echo "cannot create worktree $cw_out from $cw_tree" >&2; exit 1; }
    fi
}

# 5.10: ACK 5.10.246 (tree Makefile may carry 5.10.245 upstream).
SRC510=$BUILD_ROOT/src-5.10.246
clean_worktree "$SRC510" "$REPO/external/ack-5.10.246"
sed -i 's/^SUBLEVEL = .*/SUBLEVEL = 246/' "$SRC510/Makefile"
sh "$HERE/build.sh" --config "$SRC510" \
    "$REPO/external/port/gki-246/config-5.10.246.txt" \
    -android12-9-o-gb00bae9944f9 \
    "$ASSETS/vgo-helper-android12-5.10.ko" "$ONDK"

# 5.15: ACK 5.15.197.
SRC515=$BUILD_ROOT/src-5.15.197
clean_worktree "$SRC515" "$REPO/external/android13-5.15"
sed -i 's/^SUBLEVEL = .*/SUBLEVEL = 197/' "$SRC515/Makefile"
sh "$HERE/build.sh" --config "$SRC515" \
    "$REPO/external/port/cph2613-nordce4-2026-12-08/config-5.15.197-nobtf.txt" \
    -android13-8-o-01214-gbee5b6ef6244 \
    "$ASSETS/vgo-helper-android13-5.15.ko" "$ONDK"

# 6.1: the prepared ACK 6.1.138 tree (in-tree config, exact 6.1.138 release).
sh "$HERE/build.sh" "$REPO/external/ack-6.1.138" "" \
    "$ASSETS/vgo-helper-android14-6.1.ko"

# 6.6: the prepared DDK android15-6.6 build (V2648 6.6.127 Image).
sh "$HERE/build.sh" "$REPO/external/ddk/src-extract/android15-6.6" \
    "$REPO/external/ddk/kdir-extract/android15-6.6" \
    "$ASSETS/vgo-helper-android15-6.6.ko"

# 6.18: exact 6.18.21 commit, clang 22 (see sgpatch build-assets note).
SRC618=$BUILD_ROOT/src-6.18.21
clean_worktree "$SRC618" "$REPO/external/android17-6.18" \
    30c0eaeef78d5c19f687ad8418c27b76353ab261
sh "$HERE/build.sh" --config "$SRC618" \
    "$REPO/external/port/cph2695-a5pro-2026-12-17/config-6.18.21-nobtf.txt" \
    -android17-5-o-g4db87b1471c8-4k \
    "$ASSETS/vgo-helper-android17-6.18.ko" "$CLANG22"

for kmi in $KMIS; do check_one "$ASSETS/vgo-helper-$kmi.ko"; done
[ "$fail" -eq 0 ] || exit 1
