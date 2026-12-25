#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
FILTER_KMI="${1:-}"

TARGETS=(
  "android12-5.10|android12-5.10-20261202|5.10.0-rs-pad-00000000000000000000000000000000000000000000000000"
  "android13-5.10|android13-5.10-20261202|5.10.0-rs-pad-00000000000000000000000000000000000000000000000000"
  "android13-5.15|android13-5.15-20261202|5.15.0-rs-pad-00000000000000000000000000000000000000000000000000"
  "android14-5.15|android14-5.15-20261202|5.15.0-rs-pad-00000000000000000000000000000000000000000000000000"
  "android14-6.1|android14-6.1-20260313|6.1.0-rs-pad-000000000000000000000000000000000000000000000000000"
  "android15-6.6|android15-6.6-20261202|6.6.0-rs-pad-000000000000000000000000000000000000000000000000000"
  "android16-6.12|android16-6.12-20261202|6.12.0-rs-pad-00000000000000000000000000000000000000000000000000"
  "android17-6.18|android17-6.18-20261202|6.18.0-rs-pad-00000000000000000000000000000000000000000000000000"
)

ASSETS_KO="$ROOT_DIR/app/src/main/assets/ko"
WORK_BASE="${WORK_BASE:-$SCRIPT_DIR/.build_matrix}"
if [ -z "$FILTER_KMI" ]; then
  rm -rf "$ASSETS_KO"
fi
mkdir -p "$ASSETS_KO" "$WORK_BASE"

BUILT=0
for item in "${TARGETS[@]}"; do
  IFS='|' read -r KMI TAG PAD_UTS <<< "$item"
  if [ -n "$FILTER_KMI" ] && [ "$KMI" != "$FILTER_KMI" ]; then
    continue
  fi
  echo ">>> 构建 $KMI (pad len=${#PAD_UTS}) ..."
  DEST="$WORK_BASE/$KMI"
  rm -rf "$DEST"
  mkdir -p "$DEST/src_se" "$DEST/src_vfs" "$ASSETS_KO/$KMI"
  cp -f "$SCRIPT_DIR/rz_sepolicy/rz_sepolicy.c" "$SCRIPT_DIR/rz_sepolicy/Makefile" "$DEST/src_se/"
  cp -f "$SCRIPT_DIR/rs_vfs/rs_vfs.c" "$SCRIPT_DIR/rs_vfs/Makefile" "$DEST/src_vfs/"

  docker run --rm -v "$DEST:/w" "ghcr.io/ylarod/ddk-min:$TAG" bash -lc "
    set -euo pipefail
    KDIR=\$(ls -d /opt/ddk/kdir/* | head -n 1)
    CLANG_BIN=\$(dirname \$(find /opt/ddk/clang -name clang -type f | head -n 1))

    printf '#define UTS_RELEASE \"%s\"\n' \"$PAD_UTS\" > \"\$KDIR/include/generated/utsrelease.h\"
    printf '%s\n' \"$PAD_UTS\" > \"\$KDIR/include/config/kernel.release\"

    for sub in src_se src_vfs; do
      make -C \"\$KDIR\" M=\"/w/\$sub\" \
        ARCH=arm64 LLVM=1 LLVM_IAS=1 \
        CC=\"\$CLANG_BIN/clang\" LD=\"\$CLANG_BIN/ld.lld\" \
        AR=\"\$CLANG_BIN/llvm-ar\" NM=\"\$CLANG_BIN/llvm-nm\" \
        OBJCOPY=\"\$CLANG_BIN/llvm-objcopy\" OBJDUMP=\"\$CLANG_BIN/llvm-objdump\" \
        STRIP=\"\$CLANG_BIN/llvm-strip\" KDIR=\"\$KDIR\" clean >/dev/null
      make -C \"\$KDIR\" M=\"/w/\$sub\" \
        ARCH=arm64 LLVM=1 LLVM_IAS=1 \
        CC=\"\$CLANG_BIN/clang\" LD=\"\$CLANG_BIN/ld.lld\" \
        AR=\"\$CLANG_BIN/llvm-ar\" NM=\"\$CLANG_BIN/llvm-nm\" \
        OBJCOPY=\"\$CLANG_BIN/llvm-objcopy\" OBJDUMP=\"\$CLANG_BIN/llvm-objdump\" \
        STRIP=\"\$CLANG_BIN/llvm-strip\" KDIR=\"\$KDIR\" modules >/dev/null
    done

    cp -f /w/src_se/rz_sepolicy.ko /w/rz_sepolicy.ko
    cp -f /w/src_vfs/rs_vfs.ko /w/rs_vfs.ko
    \"\$CLANG_BIN/llvm-strip\" --strip-debug /w/rz_sepolicy.ko /w/rs_vfs.ko
  "

  cp -f "$DEST/rz_sepolicy.ko" "$ASSETS_KO/$KMI/rz_sepolicy.ko"
  cp -f "$DEST/rs_vfs.ko" "$ASSETS_KO/$KMI/rs_vfs.ko"
  BUILT=$((BUILT + 1))
done

if [ "$BUILT" -eq 0 ]; then
  echo "ERR: 未匹配到目标 KMI: $FILTER_KMI" >&2
  exit 1
fi

echo "=== 构建完成 ==="
du -sh "$ASSETS_KO"
ls -lh "$ASSETS_KO"/*/*.ko