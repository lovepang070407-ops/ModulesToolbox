#!/usr/bin/env bash
set -euo pipefail
# 单独编译当前机器内核 (GKI 6.1)
docker run --rm -v "$PWD:/work" -w /work ghcr.io/ylarod/ddk-min:android14-6.1-20260313 bash -lc '
  KDIR="/opt/ddk/kdir/android14-6.1"
  CLANG_DIR="/opt/ddk/clang/clang-r487747c/bin"
  make -C "$KDIR" M=/work ARCH=arm64 LLVM=1 LLVM_IAS=1 CC="$CLANG_DIR/clang" LD="$CLANG_DIR/ld.lld" modules
  ls -lh /work/rz_sepolicy.ko
'
