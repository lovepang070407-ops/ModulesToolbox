#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"
NDK="$HOME/android-sdk/ndk/27.2.12479018"
BIN="$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin"
CC="$BIN/aarch64-linux-android26-clang"
STRIP="$BIN/llvm-strip"
OUT="$ROOT_DIR/app/src/main/assets/bin"

mkdir -p "$OUT"
CFLAGS="-Oz -fPIE -pipe -Wall -Wextra -Werror -fno-asynchronous-unwind-tables -fno-unwind-tables -ffunction-sections -fdata-sections"
LDFLAGS="-pie -Wl,--gc-sections -Wl,--strip-all -Wl,--pack-dyn-relocs=android"

"$CC" $CFLAGS "$SCRIPT_DIR/rs_su.c"  $LDFLAGS -o "$OUT/rs_su"
"$CC" $CFLAGS "$SCRIPT_DIR/rs_sud.c" $LDFLAGS -o "$OUT/rs_sud"
"$STRIP" --strip-all -R .comment "$OUT/rs_su" "$OUT/rs_sud"
chmod 0755 "$OUT/rs_su" "$OUT/rs_sud"

ls -lh "$OUT/rs_su" "$OUT/rs_sud"
