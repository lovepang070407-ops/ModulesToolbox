#!/usr/bin/env bash
# 自动拉取并编译独立 arm64-v8a 版 resetprop (Enginex0/resetprop-rs)
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="$HOME/resetprop_build_tmp"
rm -rf "$WORK"

if [ -d "/tmp/rprs_check/.git" ]; then
  mv /tmp/rprs_check "$WORK"
else
  git clone --depth 1 https://github.com/Enginex0/resetprop-rs.git "$WORK"
fi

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
