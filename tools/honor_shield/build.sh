#!/bin/sh
# Build hshield.ko for one kernel Image (native kbuild, no post-link layout surgery).
#
#   sh build.sh <ack-tree> <image-config> <localversion> <outdir>
#
# <ack-tree>       ACK/common tree (git worktree or clean export, kbuild-clean)
# <image-config>   target Image's own .config (IKCONFIG)
# <localversion>   the release suffix after 6.1.157, e.g.
#                  -android14-11-g2646292297b1 (or env KERNEL_RELEASE for full string)
# <outdir>         receives hshield.ko (plus hshield-stripped.ko) and build/ tree
#
# Optional env:
#   KERNEL_RELEASE     full UTS_RELEASE, default from tree Makefile + <localversion>
#                      (e.g. 6.1.157-android14-11-g2646292297b1; passes KERNELVERSION
#                      to make so vermagic matches exactly even on a SUBLEVEL-off ACK)
#   HSHIELD_SYMVERS    path to Image-derived Module.symvers (`image.symvers`) so
#                      modpost writes exact MODVERSIONS CRCs into __versions instead
#                      of an empty table (KBUILD_EXTRA_SYMBOLS).
#   TOOLCHAIN_BIN      llvm toolchain bin dir (default ONDK r30.1).
set -eu

[ $# -eq 4 ] || { echo "usage: $0 <ack-tree> <image-config> <localversion> <outdir>" >&2; exit 2; }
TREE=$1
CONFIG=$2
LOCALVERSION_VALUE=$3
OUT=$4

[ -d "$TREE" ] || { echo "not a tree: $TREE" >&2; exit 2; }
[ -f "$CONFIG" ] || { echo "no config: $CONFIG" >&2; exit 2; }
TREE=$(cd "$TREE" && pwd)
CONFIG=$(cd "$(dirname "$CONFIG")" && pwd)/$(basename "$CONFIG")
mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd)
SRC=$(cd "$(dirname "$0")" && pwd)
BUILD="$OUT/build"
WS="$OUT/src"
mkdir -p "$BUILD" "$WS"
cp "$SRC/Makefile" "$SRC/hshield.c" "$WS/"
cp "$CONFIG" "$BUILD/.config"

sed -i \
    -e 's/^CONFIG_LOCALVERSION=.*/CONFIG_LOCALVERSION=""/' \
    -e 's/^CONFIG_LOCALVERSION_AUTO=.*/# CONFIG_LOCALVERSION_AUTO is not set/' \
    -e 's/^CONFIG_MODULE_SIG_ALL=.*/# CONFIG_MODULE_SIG_ALL is not set/' \
    -e 's/^CONFIG_MODULE_SIG_KEY=.*/CONFIG_MODULE_SIG_KEY=""/' \
    -e 's/^CONFIG_TRIM_UNUSED_KSYMS=.*/# CONFIG_TRIM_UNUSED_KSYMS is not set/' \
    -e 's/^CONFIG_DEBUG_INFO_BTF=.*/# CONFIG_DEBUG_INFO_BTF is not set/' \
    -e 's/^CONFIG_DEBUG_INFO_BTF_MODULES=.*/# CONFIG_DEBUG_INFO_BTF_MODULES is not set/' \
    -e 's/^CONFIG_WERROR=.*/# CONFIG_WERROR is not set/' \
    "$BUILD/.config"

V=$(awk '$1 == "VERSION" && $2 == "=" {print $3; exit}' "$TREE/Makefile")
P=$(awk '$1 == "PATCHLEVEL" && $2 == "=" {print $3; exit}' "$TREE/Makefile")
RELEASE="${KERNEL_RELEASE:-${V}.${P}-dummy}"
if [ -z "${KERNEL_RELEASE:-}" ]; then
    SUB=$(awk '$1 == "SUBLEVEL" && $2 == "=" {print $3; exit}' "$TREE/Makefile")
    RELEASE="${V}.${P}.${SUB}${LOCALVERSION_VALUE}"
fi

export LOCALVERSION="$LOCALVERSION_VALUE"
TOOLCHAIN_BIN=${TOOLCHAIN_BIN:-$HOME/Android/ondk/r30.1/toolchains/llvm/prebuilt/linux-x86_64/bin}
[ -d "$TOOLCHAIN_BIN" ] || { echo "no toolchain bin dir: $TOOLCHAIN_BIN" >&2; exit 2; }
export PATH="$TOOLCHAIN_BIN:$PATH"
PAHOLE_BIN="${PAHOLE:-pahole}"

export CROSS_COMPILE=aarch64-linux-gnu-
make -C "$TREE" O="$BUILD" ARCH=arm64 LLVM=1 LLVM_IAS=1 CROSS_COMPILE="$CROSS_COMPILE" \
    PAHOLE="$PAHOLE_BIN" KERNELVERSION="$RELEASE" olddefconfig >/dev/null
make -C "$TREE" O="$BUILD" ARCH=arm64 LLVM=1 LLVM_IAS=1 CROSS_COMPILE="$CROSS_COMPILE" \
    PAHOLE="$PAHOLE_BIN" KERNELVERSION="$RELEASE" modules_prepare >/dev/null

# Write exact target UTS_RELEASE into generated headers (modules_prepare already
# used KERNELVERSION, keep idempotent).
printf '%s\n' "$RELEASE" > "$BUILD/include/config/kernel.release"
printf '#define UTS_RELEASE "%s"\n' "$RELEASE" > "$BUILD/include/generated/utsrelease.h"

EXTRA_KCFLAGS="-DCONFIG_DEBUG_INFO_BTF_MODULES -Wno-default-const-init-field-unsafe"
SYMVERS_ARG=""
if [ -n "${HSHIELD_SYMVERS:-}" ]; then
    [ -f "$HSHIELD_SYMVERS" ] || { echo "no HSHIELD_SYMVERS file: $HSHIELD_SYMVERS" >&2; exit 2; }
    SYMVERS_ARG="KBUILD_EXTRA_SYMBOLS=$(cd "$(dirname "$HSHIELD_SYMVERS")" && pwd)/$(basename "$HSHIELD_SYMVERS")"
fi

# shellcheck disable=SC2086
KBUILD_MODPOST_WARN=1 KCFLAGS="$EXTRA_KCFLAGS" \
make -C "$TREE" O="$BUILD" ARCH=arm64 LLVM=1 LLVM_IAS=1 CROSS_COMPILE="$CROSS_COMPILE" \
    PAHOLE="$PAHOLE_BIN" KERNELVERSION="$RELEASE" M="$WS" $SYMVERS_ARG modules

cp "$WS/hshield.ko" "$OUT/hshield.ko"
llvm-strip --strip-debug -o "$OUT/hshield-stripped.ko" "$OUT/hshield.ko"
modinfo "$OUT/hshield-stripped.ko" | grep -E '^(filename|vermagic|name):'
