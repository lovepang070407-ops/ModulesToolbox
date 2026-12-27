#!/usr/bin/env bash
# 自动拉取并编译独立 arm64-v8a 版 resetprop (Enginex0/resetprop-rs)
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="$HOME/resetprop_build_tmp"
rm -rf "$WORK"

if [ -d "/tmp/rprs_inspect/.git" ]; then
  mv /tmp/rprs_inspect "$WORK"
elif [ -d "/tmp/rprs_check/.git" ]; then
  mv /tmp/rprs_check "$WORK"
else
  git -c http.version=HTTP/1.1 -c http.postBuffer=524288000 clone --depth 1 https://github.com/Enginex0/resetprop-rs.git "$WORK" \
    || { mkdir -p "$WORK" && curl -fSL --http1.1 --retry 3 https://github.com/Enginex0/resetprop-rs/archive/refs/heads/main.tar.gz | tar -xz --strip-components=1 -C "$WORK"; }
fi

WORK_DIR="$WORK" python3 - <<'RPPY'
import os
from pathlib import Path

info = Path(os.environ["WORK_DIR"]) / "crates/resetprop/src/info.rs"
s = info.read_text()

i0 = s.index("pub(crate) fn write_value_quiet(&self, value: &str) -> Result<()> {")
i_lq = s.index("fn write_long_value_quiet(&self", i0)
old_q = "        let counter = (((serial & 0x00FFFFFF) | 1).wrapping_add(1)) & 0x00FFFFFF;\n        let new_serial = counter | ((value.len() as u32) << 24);"
new_q = "        let new_serial = (value.len() as u32) << 24;"
iq = s.index(old_q, i0)
assert iq < i_lq, "write_value_quiet anchor out of range"
s = s[:iq] + new_q + s[iq + len(old_q):]

i_lq = s.index("fn write_long_value_quiet(&self")
i_ps = s.index("pub(crate) fn write_value_quiet_preserve_serial", i_lq)
old_lq = "        let counter = (((serial & 0x00FFFFFF) | 1).wrapping_add(1)) & 0x00FFFFFF;\n        let new_serial = counter | (LONG_VALUE_SERIAL_LEN << 24) | LONG_FLAG;"
new_lq = "        let new_serial = (LONG_VALUE_SERIAL_LEN << 24) | LONG_FLAG;"
ilq = s.index(old_lq, i_lq)
assert ilq < i_ps, "write_long_value_quiet anchor out of range"
s = s[:ilq] + new_lq + s[ilq + len(old_lq):]

info.write_text(s)
print("resetprop-rs stealth zero-serial patch applied!")
RPPY

export ANDROID_HOME="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-$HOME/android-sdk}}"
NDK="${NDK:-${ANDROID_NDK_HOME:-${ANDROID_NDK_ROOT:-}}}"
if [ -z "$NDK" ] || [ ! -d "$NDK" ]; then
  if [ -d "$HOME/android-sdk/ndk/27.2.12479018" ]; then
    NDK="$HOME/android-sdk/ndk/27.2.12479018"
  elif [ -n "${ANDROID_NDK_LATEST_HOME:-}" ] && [ -d "$ANDROID_NDK_LATEST_HOME" ]; then
    NDK="$ANDROID_NDK_LATEST_HOME"
  else
    _SDK="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-$HOME/android-sdk}}"
    NDK="$(ls -d "$_SDK"/ndk/* 2>/dev/null | sort -V | tail -n 1 || true)"
  fi
fi
[ -n "$NDK" ] && [ -d "$NDK" ] || { echo "ERR: 未找到 Android NDK" >&2; exit 1; }
NDK_BIN="$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin"
STRIP="$NDK_BIN/llvm-strip"
export PATH="$NDK_BIN:$HOME/.cargo/bin:$PATH"

export CC_aarch64_linux_android="$NDK_BIN/aarch64-linux-android26-clang"
export AR_aarch64_linux_android="$NDK_BIN/llvm-ar"
export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$NDK_BIN/aarch64-linux-android26-clang"

cd "$WORK"
rustup target add aarch64-linux-android
cargo build --release --target aarch64-linux-android -p resetprop-cli

DEST="$ROOT_DIR/app/src/main/assets/bin/resetprop"
mkdir -p "$(dirname "$DEST")"
cp -f "$WORK/target/aarch64-linux-android/release/resetprop" "$DEST"
"$STRIP" --strip-all -R .comment "$DEST"
chmod 0755 "$DEST"

rm -rf "$WORK"
echo "=== resetprop 构建完成 ==="
ls -lh "$DEST"
file "$DEST" 2>/dev/null || true
