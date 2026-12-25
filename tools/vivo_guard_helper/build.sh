#!/bin/sh
# Build vgo_helper.ko for one kernel tree.
#
#   build.sh <kernel-src> <O-dir-or-empty> <out.ko>
#       existing prepared/in-tree tree (no config rewriting)
#   build.sh --config <kernel-src> <config-file> <localversion> <out.ko> [toolchain-bin]
#       clean source tree + target Image config (olddefconfig/modules_prepare)
#
# The module imports only module core symbols (module_layout, param_ops_charp)
# and accepts the loader's empty-__versions warning, like sgpatch.  Toolchain:
# ONDK r30.1 clang in PATH unless the config mode supplies one.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
TOOLCHAIN_BIN=${TOOLCHAIN_BIN:-$HOME/Android/ondk/r30.1/toolchains/llvm/prebuilt/linux-x86_64/bin}
[ -d "$TOOLCHAIN_BIN" ] && export PATH="$TOOLCHAIN_BIN:$PATH"

if [ "${1:-}" = "--config" ]; then
    [ $# -ge 5 ] && [ $# -le 6 ] || { echo "usage: $0 --config <src> <config> <localversion> <out.ko> [toolchain-bin]" >&2; exit 2; }
    SRC=$2; CONFIG=$3; LV=$4; OUT=$5; [ $# -eq 6 ] && TOOLCHAIN_BIN=$6
    [ -d "$SRC" ] || { echo "no kernel source: $SRC" >&2; exit 2; }
    [ -f "$CONFIG" ] || { echo "no config: $CONFIG" >&2; exit 2; }
    [ -d "$TOOLCHAIN_BIN" ] && export PATH="$TOOLCHAIN_BIN:$PATH"
    mkdir -p "$(dirname "$OUT")"
    OUT=$(cd "$(dirname "$OUT")" && pwd)/$(basename "$OUT")
    WS=$(mktemp -d "${TMPDIR:-/tmp}/vgo-helper.XXXXXX")
    BO=$(mktemp -d "${TMPDIR:-/tmp}/vgo-helper-obj.XXXXXX")
    trap 'rm -rf "$WS" "$BO"' EXIT
    cp "$HERE/Makefile" "$HERE/vgo_helper.c" "$WS/"
    cp "$CONFIG" "$BO/.config"
    sed -i \
        -e 's/^CONFIG_LOCALVERSION=.*/CONFIG_LOCALVERSION=""/' \
        -e 's/^CONFIG_LOCALVERSION_AUTO=.*/# CONFIG_LOCALVERSION_AUTO is not set/' \
        -e 's/^CONFIG_MODULE_SIG_ALL=.*/# CONFIG_MODULE_SIG_ALL is not set/' \
        -e 's/^CONFIG_WERROR=.*/# CONFIG_WERROR is not set/' \
        -e 's/^CONFIG_DEBUG_INFO_BTF=y/# CONFIG_DEBUG_INFO_BTF is not set/' \
        -e 's/^CONFIG_DEBUG_INFO_BTF_MODULES=y/# CONFIG_DEBUG_INFO_BTF_MODULES is not set/' \
        "$BO/.config"
    export LOCALVERSION="$LV"
    CROSS_COMPILE=aarch64-linux-gnu-
    export CROSS_COMPILE
    make -C "$SRC" O="$BO" ARCH=arm64 LLVM=1 LLVM_IAS=1 CROSS_COMPILE="$CROSS_COMPILE" \
        PAHOLE=true olddefconfig
    make -C "$SRC" O="$BO" ARCH=arm64 LLVM=1 LLVM_IAS=1 CROSS_COMPILE="$CROSS_COMPILE" \
        PAHOLE=true modules_prepare
    KBUILD_MODPOST_WARN=1 KCFLAGS="-DCONFIG_DEBUG_INFO_BTF_MODULES" \
    make -C "$SRC" O="$BO" M="$WS" ARCH=arm64 LLVM=1 LLVM_IAS=1 \
        CROSS_COMPILE="$CROSS_COMPILE" PAHOLE=true KBUILD_MODPOST_WARN=1 \
        KCFLAGS="-DCONFIG_DEBUG_INFO_BTF_MODULES" modules
    cp "$WS/vgo_helper.ko" "$OUT"
else
    [ $# -eq 3 ] || { echo "usage: $0 <kernel-src> <O-dir-or-empty> <out.ko>" >&2; exit 2; }
    SRC=$1; ODIR=$2; OUT=$3
    [ -d "$SRC" ] || { echo "no kernel source/tree: $SRC" >&2; exit 2; }
    mkdir -p "$(dirname "$OUT")"
    OUT=$(cd "$(dirname "$OUT")" && pwd)/$(basename "$OUT")
    WS=$(mktemp -d "${TMPDIR:-/tmp}/vgo-helper.XXXXXX")
    trap 'rm -rf "$WS"' EXIT
    cp "$HERE/Makefile" "$HERE/vgo_helper.c" "$WS/"
    if [ -n "$ODIR" ]; then
        [ -f "$ODIR/Module.symvers" ] || { echo "no prepared O= build dir: $ODIR" >&2; exit 2; }
        PAHOLE=true RESOLVE_BTFIDS=true \
        make -C "$SRC" O="$ODIR" M="$WS" ARCH=arm64 LLVM=1 LLVM_IAS=1 \
            CROSS_COMPILE=aarch64-linux-gnu- PAHOLE=true RESOLVE_BTFIDS=true \
            KBUILD_MODPOST_WARN=1 modules
    else
        KCFLAGS=-DCONFIG_DEBUG_INFO_BTF_MODULES KBUILD_MODPOST_WARN=1 \
        make -C "$SRC" M="$WS" ARCH=arm64 LLVM=1 LLVM_IAS=1 \
            CROSS_COMPILE=aarch64-linux-gnu- KCFLAGS=-DCONFIG_DEBUG_INFO_BTF_MODULES \
            KBUILD_MODPOST_WARN=1 modules
    fi
    cp "$WS/vgo_helper.ko" "$OUT"
fi
STRIP="$TOOLCHAIN_BIN/llvm-strip"
if [ -x "$STRIP" ]; then "$STRIP" --strip-debug "$OUT"; fi
