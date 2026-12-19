#!/bin/sh
# Build every per-KMI sgpatch asset and stage it into the app.
#
#   sh build-assets.sh            build all five, verify, copy into assets/
#   sh build-assets.sh --check    verify the shipped assets only (no build)
#
# One build per KMI (android12-5.10, android13-5.15, android14-6.1, android15-6.6,
# android17-6.18): the KMI fixes the module ABI, so the tree's patch level is not a
# build axis (secureguard-patch-plan.md §15). Every build is checked before it is
# staged: `.gnu.linkonce.this_module` must equal the size in that line's retail
# guard module — the check that caught the 1024-vs-1088 config mistake.
#
# Inputs are bytes on disk in this workspace (gitignored), so this is a rebuild
# recipe, not a hermetic build:
#   external/ack-{5.10.246,6.1.138,6.6.66}              ACK source trees
#   external/android17-6.18                             6.18 tree (pinned to the
#                                                       6.18.21 commit in the row)
#   external/test-kernels/<release>/Image-<release>     target configs (IKCONFIG)
#   external/port/.../*.ko                              retail guard, layout truth
#
# The 6.1 tree in this workspace carries an in-tree build, which kbuild refuses
# to combine with O=; a detached worktree at the same commit is created under
# $BUILD_ROOT instead of cleaning the original (it holds older artifacts).
#
# Host note: no libelf headers here, so CONFIG_DEBUG_INFO_BTF is turned off in
# the 6.1 target config (the kernel's `prepare` would build resolve_btfids);
# the struct module layout is forced by the -DCONFIG_DEBUG_INFO_BTF_MODULES
# KCFLAGS build.sh already passes.
set -eu

CHECK=0
if [ "${1:-}" = "--check" ]; then CHECK=1; fi

HERE=$(cd "$(dirname "$0")" && pwd)
APP=$(cd "$HERE/../.." && pwd)
REPO=$(cd "$APP/../.." && pwd)
ASSETS=$APP/app/src/main/assets/modules
BUILD_ROOT=${BUILD_ROOT:-/tmp/sgpatch-builds}
ONDK=$HOME/Android/ondk/r30.1/toolchains/llvm/prebuilt/linux-x86_64/bin

READELF=$ONDK/llvm-readelf
if [ ! -x "$READELF" ]; then READELF=$(command -v llvm-readelf || command -v readelf); fi

IKCONFIG="$REPO/external/ack-6.6.66/scripts/extract-ikconfig"
fail=0

this_module() {
    "$READELF" -S -W "$1" 2>/dev/null |
        awk '$2 == ".gnu.linkonce.this_module" { print $6; exit }'
}

row() {
    printf '%-20s %-10s %-10s %-12s %s\n' "$1" "$2" "$3" "$4" "$5"
}

# clean_tree <label> <tree>: a tree kbuild accepts for an O= build.
clean_tree() {
    ct_label=$1
    ct_tree=$2
    if [ -f "$ct_tree/.config" ] || [ -d "$ct_tree/include/generated" ]; then
        ct_wt=$BUILD_ROOT/src-$ct_label
        if [ ! -d "$ct_wt" ]; then
            mkdir -p "$BUILD_ROOT"
            # A worktree whose directory a rebooted /tmp removed is still
            # registered; prune before adding or the add refuses.
            git -C "$ct_tree" worktree prune >/dev/null 2>&1 || true
            git -C "$ct_tree" worktree add --detach "$ct_wt" "$(git -C "$ct_tree" rev-parse HEAD)" >/dev/null 2>&1 ||
                { echo "cannot create a clean worktree of $ct_tree" >&2; exit 1; }
        fi
        echo "$ct_wt"
    else
        echo "$ct_tree"
    fi
}

# config_from_image <image> <out> [strip]: IKCONFIG out of a target Image.
config_from_image() {
    ci_img=$1
    ci_out=$2
    ci_strip=${3:-keep}
    if [ ! -f "$ci_img" ]; then echo "no Image: $ci_img" >&2; exit 1; fi
    if [ ! -x "$IKCONFIG" ]; then echo "no extract-ikconfig: $IKCONFIG" >&2; exit 1; fi
    "$IKCONFIG" "$ci_img" >"$ci_out"
    if [ ! -s "$ci_out" ]; then echo "empty config from $ci_img" >&2; exit 1; fi
    if [ "$ci_strip" = strip ]; then
        sed -i \
            -e 's/^CONFIG_DEBUG_INFO_BTF=y/# CONFIG_DEBUG_INFO_BTF is not set/' \
            -e 's/^CONFIG_DEBUG_INFO_BTF_MODULES=y/# CONFIG_DEBUG_INFO_BTF_MODULES is not set/' \
            "$ci_out"
    fi
}

# verify <kmi> <ko> <vendor-ko> [dest]: layout against the retail module; copy
# to dest when it matches. A missing vendor blob is a warning, not a failure —
# the bytes are gitignored and may not exist on another machine.
verify() {
    v_kmi=$1
    v_ko=$2
    v_vendor=$3
    v_dest=${4:-}
    v_ours=$(this_module "$v_ko")
    if [ ! -f "$v_vendor" ]; then
        row "$v_kmi" "$v_ours" "?" "warn" "no retail module to compare"
    else
        v_theirs=$(this_module "$v_vendor")
        if [ "$v_ours" = "$v_theirs" ]; then
            row "$v_kmi" "$v_ours" "$v_theirs" "ok" "$(basename "${v_dest:-$v_ko}")"
        else
            row "$v_kmi" "$v_ours" "$v_theirs" "MISMATCH" "not staged"
            fail=1
            return 1
        fi
    fi
    if [ -n "$v_dest" ]; then cp "$v_ko" "$v_dest"; fi
}

# pin_sublevel <label> <tree> <sublevel>: a detached worktree whose Makefile
# carries the target's SUBLEVEL. The ACK KMI branch can be a few patch levels
# behind the device (android13-5.15 was 5.15.194 against a 5.15.197 target);
# the base version is part of the vermagic, so pin it for a rebuild.
pin_sublevel() {
    ps_label=$1
    ps_tree=$2
    ps_sub=$3
    ps_wt=$BUILD_ROOT/src-$ps_label-pin
    if [ ! -d "$ps_wt" ]; then
        mkdir -p "$BUILD_ROOT"
        git -C "$ps_tree" worktree prune >/dev/null 2>&1 || true
        git -C "$ps_tree" worktree add --detach "$ps_wt" "$(git -C "$ps_tree" rev-parse HEAD)" >/dev/null 2>&1 ||
            { echo "cannot create a pinned worktree of $ps_tree" >&2; exit 1; }
    fi
    sed -i "s/^SUBLEVEL = .*/SUBLEVEL = $ps_sub/" "$ps_wt/Makefile"
    echo "$ps_wt"
}

# pin_commit <label> <tree> <commit>: a detached worktree at the exact target
# commit. The 6.18 KMI branch moved (6.18.24 dropped 8 pkvm_el2_module KABI
# reserves, shrinking struct module by 0x40), so HEAD is not a safe build base.
pin_commit() {
    pc_label=$1
    pc_tree=$2
    pc_commit=$3
    pc_short=$(printf '%.12s' "$pc_commit")
    pc_wt=$BUILD_ROOT/src-$pc_label-$pc_short
    if [ ! -d "$pc_wt" ]; then
        mkdir -p "$BUILD_ROOT"
        git -C "$pc_tree" worktree prune >/dev/null 2>&1 || true
        git -C "$pc_tree" worktree add --detach "$pc_wt" "$pc_commit" >/dev/null 2>&1 ||
            { echo "cannot create a pinned worktree of $pc_tree at $pc_commit" >&2; exit 1; }
    fi
    echo "$pc_wt"
}

# Clang 22 for KMIs whose kernel enables dynamic SCS (CONFIG_UNWIND_PATCH_PAC_INTO_SCS,
# 6.1/6.6/6.18): clang 21 emits the PAC CFI negation at the PACIASP address, so
# the kernel's dynamic-SCS module_finalize reads loc-4 one instruction early
# (issue #21, 2026-12-19). 5.10/5.15 lack the feature and carry no .init.eh_frame.
CLANG22_BIN=${CLANG22_BIN:-/usr/lib/llvm-22/bin}

# one <kmi> <tree> <image|-> <config> <localversion> <vendor-ko> [strip] [sublevel] [commit] [toolchain-bin]
one() {
    o_kmi=$1
    o_tree=$2
    o_img=$3
    o_cfg=$4
    o_lv=$5
    o_vendor=$6
    o_strip=${7:-keep}
    o_sub=${8:-}
    o_commit=${9:-}
    o_tc=${10:-}
    o_asset=$ASSETS/sgpatch-$o_kmi.ko

    if [ "$CHECK" -eq 1 ]; then
        if [ ! -f "$o_asset" ]; then
            row "$o_kmi" "-" "$(this_module "$o_vendor")" "MISSING" "no asset"
            fail=1
            return 0
        fi
        verify "$o_kmi" "$o_asset" "$o_vendor"
        return 0
    fi

    o_cfgfile=$o_cfg
    if [ "$o_img" != "-" ]; then
        o_cfgfile=$BUILD_ROOT/config-$o_kmi.txt
        config_from_image "$o_img" "$o_cfgfile" "$o_strip"
    fi
    if [ -n "$o_commit" ]; then
        o_src=$(pin_commit "$o_kmi" "$o_tree" "$o_commit")
    elif [ -n "$o_sub" ]; then
        o_src=$(pin_sublevel "$o_kmi" "$o_tree" "$o_sub")
    else
        o_src=$(clean_tree "$o_kmi" "$o_tree")
    fi
    echo "===== $o_kmi: building from $o_src"
    if ! TOOLCHAIN_BIN="$o_tc" sh "$HERE/build.sh" "$o_src" "$o_cfgfile" "$o_lv" "$BUILD_ROOT/$o_kmi" >"$BUILD_ROOT/$o_kmi.log" 2>&1; then
        echo "===== $o_kmi: BUILD FAILED (see $BUILD_ROOT/$o_kmi.log)" >&2
        tail -5 "$BUILD_ROOT/$o_kmi.log" | sed 's/^/    /' >&2
        fail=1
        return 0
    fi
    o_ko=$BUILD_ROOT/$o_kmi/sgpatch-stripped.ko
    if [ ! -f "$o_ko" ]; then o_ko=$BUILD_ROOT/$o_kmi/sgpatch.ko; fi
    verify "$o_kmi" "$o_ko" "$o_vendor" "$o_asset"
}

echo "kmi                  this_mod   vendor     result       asset"

one android12-5.10 \
    "$REPO/external/ack-5.10.246" - \
    "$REPO/external/port/gki-246/config-5.10.246.txt" \
    -android12-9-o-gb00bae9944f9 \
    "$REPO/external/port/ppj110-f10-guard-2026-11-27/modules/oplus_security_guard.ko"

one android13-5.15 \
    "$REPO/external/android13-5.15" - \
    "$REPO/external/port/cph2613-nordce4-2026-12-08/config-5.15.197-nobtf.txt" \
    -android13-8-o-01214-gbee5b6ef6244 \
    "$REPO/external/port/cph2613-nordce4-2026-12-08/modules/oplus_security_guard.ko" \
    keep 197

one android14-6.1 \
    "$REPO/external/ack-6.1.138" \
    "$REPO/external/test-kernels/6.1.134-android14-11-o-gd252f36df142/Image-6.1.134-android14-11-o-gd252f36df142" \
    - "" \
    "$REPO/external/port/oplus-secureguard-2026-11-22/oplus_secure_guard.ko" \
    strip "" "" "$CLANG22_BIN"

one android15-6.6 \
    "$REPO/external/ack-6.6.66" \
    "$REPO/external/test-kernels/6.6.66-android15-8-g29d86c5fc9dd-abogki428889875-4k/Image-6.6.66-android15-8-g29d86c5fc9dd-abogki428889875-4k" \
    - -android15-8-g29d86c5fc9dd-abogki428889875-4k \
    "$REPO/external/port/secureguard-patch-device-2026-11-27/modules/oplus_secure_guard_new-retail.ko" \
    keep "" "" "$CLANG22_BIN"

# 6.18 row: clang 22 (the Image's compiler), not ONDK r30.1 clang 21 — the
# 21-built asset's .init.eh_frame has DW_CFA_negate_ra_state at the PAC
# instruction, and the CPH2695 (no PAC/BTI, dynamic SCS active) Oopses in
# __pi_scs_handle_fde_frame at module load (issue #21, report 2026-12-19).
one android17-6.18 \
    "$REPO/external/android17-6.18" - \
    "$REPO/external/port/cph2695-a5pro-2026-12-17/config-6.18.21-nobtf.txt" \
    -android17-5-o-g4db87b1471c8-4k \
    "$REPO/external/port/cph2695-a5pro-2026-12-17/modules/oplus_secure_guard_new.ko" \
    keep "" 30c0eaeef78d5c19f687ad8418c27b76353ab261 "$CLANG22_BIN"

echo
sha256sum "$ASSETS"/sgpatch-*.ko 2>/dev/null || true
if [ "$fail" -ne 0 ]; then
    echo "RESULT: FAIL" >&2
    exit 1
fi
echo "RESULT: OK"
