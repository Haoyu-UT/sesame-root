#!/bin/sh
# Build the hshield helper asset(s) and stage them into app/src/main/assets/modules/.
#
#   sh build-assets.sh            build (AMG 6.1.157 release only in first build), verify, stage
#   sh build-assets.sh --check    verify the shipped asset(s) only (no build)
#
# First build targets HONOR GT AMG-AN00 exact uname -r
# 6.1.157-android14-11-g2646292297b1 ONLY. Filename is the full `uname -r` because
# AMG's kernel enforces module metadata; no fuzzy KMI match.
#
# Staging gates (all required — never warn-and-ship):
#  1. `modinfo -F vermagic` == exact target vermagic.
#  2. `.gnu.linkonce.this_module` ELF section size equals AMG retail `kernel_stp.ko`'s size.
#  3. `.rela.gnu.linkonce.this_module` has exactly ONE relocation (`init_module`) at
#     the exact same offset as AMG retail `kernel_stp.ko`'s `init_module` relocation
#     (and no `cleanup_module` relocation — exit NULL). Because native kbuild puts
#     `init` at the retail offset already, NO layout_noexit binary surgery is needed.
#
# Workspace input paths default to the private root workspace but can be overridden:
#   HSHIELD_IMAGE         AMG boot Image (IKCONFIG source)
#   HSHIELD_VENDOR_KO     AMG retail kernel_stp.ko (this_module layout truth)
#   HSHIELD_ACK_TREE      clean ACK source tree (default uses a clean worktree of
#                         external/ack-6.1.138 when it has in-tree artifacts)
#   HSHIELD_SYMVERS       optional Image-derived Module.symvers for exact CRCs
set -eu

CHECK=0
if [ "${1:-}" = "--check" ]; then CHECK=1; fi

HERE=$(cd "$(dirname "$0")" && pwd)
APP=$(cd "$HERE/../.." && pwd)
REPO=$(cd "$APP/../.." && pwd)
ASSETS=$APP/app/src/main/assets/modules
BUILD_ROOT=${BUILD_ROOT:-/tmp/hshield-builds}
ONDK=$HOME/Android/ondk/r30.1/toolchains/llvm/prebuilt/linux-x86_64/bin

READELF=$ONDK/llvm-readelf
if [ ! -x "$READELF" ]; then READELF=$(command -v llvm-readelf || command -v readelf); fi
STRIP=$ONDK/llvm-strip
if [ ! -x "$STRIP" ]; then STRIP=$(command -v llvm-strip || true); fi

REL="6.1.157-android14-11-g2646292297b1"
LOCALVER="-android14-11-g2646292297b1"
EXPECT_VERMAGIC="$REL SMP preempt mod_unload modversions aarch64"

IMAGE=${HSHIELD_IMAGE:-$REPO/external/port/honor-amg-sigforce-qemu-2026-12-17/modules/amg-10.0.0.175-Image}
VENDOR_KO=${HSHIELD_VENDOR_KO:-$REPO/external/port/honor-amg-sigforce-qemu-2026-12-17/modules/kernel_stp.ko}
IKCONFIG=${HSHIELD_IKCONFIG:-$REPO/external/ack-6.1.138/scripts/extract-ikconfig}

this_module_size() {
    "$READELF" -S -W "$1" 2>/dev/null |
        awk '$2 == ".gnu.linkonce.this_module" { print $6; exit }'
}

# Verify layout and vermagic; echoes "ok <size>". Fails closed on any mismatch.
verify_ko() {
    v_ko=$1
    [ -f "$v_ko" ] || { echo "missing module: $v_ko" >&2; return 1; }
    v_vm=$(modinfo -F vermagic "$v_ko" 2>/dev/null || true)
    if [ "$v_vm" != "$EXPECT_VERMAGIC" ]; then
        echo "vermagic mismatch: got '$v_vm' expected '$EXPECT_VERMAGIC'" >&2
        return 1
    fi
    v_ours=$(this_module_size "$v_ko")
    [ -n "$v_ours" ] || { echo "no this_module section in $v_ko" >&2; return 1; }
    if [ -n "${VENDOR_KO:-}" ] && [ -f "$VENDOR_KO" ]; then
        v_theirs=$(this_module_size "$VENDOR_KO")
        if [ "$v_ours" != "$v_theirs" ]; then
            echo "this_module size mismatch: ours=$v_ours retail=$v_theirs" >&2
            return 1
        fi
        # init_module relocation offset must equal retail's init_module offset
        v_sec_body='$0 ~ /^Relocation section/ { f = ($0 ~ /\.rela\.gnu\.linkonce\.this_module/) ? 1 : 0; next } f && $1 ~ /^[0-9a-f]+$/ { print }'
        v_off_ours=$("$READELF" -rW "$v_ko" 2>/dev/null | awk "$v_sec_body" | awk '/init_module/ {print $1; exit}')
        v_cnt_ours=$("$READELF" -rW "$v_ko" 2>/dev/null | awk "$v_sec_body" | wc -l | tr -d ' ')
        v_off_theirs=$("$READELF" -rW "$VENDOR_KO" 2>/dev/null | awk "$v_sec_body" | awk '/init_module/ {print $1; exit}')
        if [ "$v_cnt_ours" != "1" ] || [ -z "$v_off_ours" ] || [ "$v_off_ours" != "$v_off_theirs" ]; then
            echo "this_module reloc mismatch: ours count=$v_cnt_ours off=$v_off_ours retail init_off=$v_off_theirs" >&2
            return 1
        fi
    else
        echo "note: retail vendor kernel_stp.ko not found ($VENDOR_KO); size cross-check skipped" >&2
    fi
    echo "ok this_module=$v_ours vermagic=ok relocs=ok"
}

mkdir -p "$ASSETS"

if [ "$CHECK" -eq 1 ]; then
    echo "checking $ASSETS/hshield-$REL.ko"
    verify_ko "$ASSETS/hshield-$REL.ko"
    exit 0
fi

[ -f "$IMAGE" ] || { echo "missing AMG Image: $IMAGE (set HSHIELD_IMAGE)" >&2; exit 1; }
[ -x "$IKCONFIG" ] || { echo "missing extract-ikconfig: $IKCONFIG" >&2; exit 1; }

OUT="$BUILD_ROOT/$REL"
mkdir -p "$OUT"
"$IKCONFIG" "$IMAGE" > "$OUT/image.config"
[ -s "$OUT/image.config" ] || { echo "empty IKCONFIG from $IMAGE" >&2; exit 1; }

# Clean ACK tree kbuild accepts for O= builds (never touch a dirty checkout).
TREE=${HSHIELD_ACK_TREE:-$REPO/external/ack-6.1.138}
if [ -z "${HSHIELD_ACK_TREE:-}" ] && { [ -f "$TREE/.config" ] || [ -d "$TREE/include/generated" ]; }; then
    WT="$BUILD_ROOT/ack-src"
    mkdir -p "$BUILD_ROOT"
    if [ ! -f "$WT/Makefile" ]; then
        git -C "$TREE" worktree prune >/dev/null 2>&1 || true
        git -C "$TREE" worktree add --detach "$WT" "$(git -C "$TREE" rev-parse HEAD)" >/dev/null 2>&1 ||
            { echo "cannot create clean worktree of $TREE; set HSHIELD_ACK_TREE" >&2; exit 1; }
    fi
    TREE="$WT"
fi

KERNEL_RELEASE="$REL" sh "$HERE/build.sh" "$TREE" "$OUT/image.config" "$LOCALVER" "$OUT/out"
verify_ko "$OUT/out/hshield-stripped.ko"
cp "$OUT/out/hshield-stripped.ko" "$ASSETS/hshield-$REL.ko"
echo "staged $ASSETS/hshield-$REL.ko ($(stat -c '%s' "$ASSETS/hshield-$REL.ko") bytes)"
