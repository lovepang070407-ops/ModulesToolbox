#!/usr/bin/env bash
# 自动下载、打补丁、编译 Standalone 版 NyaZygisk (arm64-v8a + armeabi-v7a)
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="$HOME/nyazygisk_build_tmp"
rm -rf "$WORK" && mkdir -p "$WORK"
git -c http.version=HTTP/1.1 clone --depth 1 --recurse-submodules https://github.com/HSSkyBoy/NyaZygisk.git "$WORK"

# 1. Standalone 补丁 (放行 RootImpl::None)
python3 - <<'PY'
from pathlib import Path
p = Path.home() / "nyazygisk_build_tmp/zygiskd/src/zygiskd.rs"
s = p.read_text()
old = "        | root_impl::RootImpl::Magisk => {"
new = "        | root_impl::RootImpl::Magisk\n        | root_impl::RootImpl::None => {"
assert old in s, "patch failed"
p.write_text(s.replace(old, new, 1))
print("Standalone patch applied!")
PY

# 2. 编译 arm64-v8a
export ANDROID_HOME="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-$HOME/android-sdk}}"
export PATH="$ANDROID_HOME/cmdline-tools/latest/bin:$HOME/.cargo/bin:$PATH"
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
STRIP="$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin/llvm-strip"
WORK_DIR="/data/system_de/0/.nz"
VER_BASE="$(sed -nE 's/.*\b(verName|versionName)\b[^"]*"([^"]+)".*/\2/p' "$WORK/build.gradle.kts" "$WORK/module/build.gradle.kts" 2>/dev/null | head -n 1 | tr -d '\r')"
VER_CODE=""
case "$VER_BASE" in ""|*'$'*) VER_BASE="$(git -C "$WORK" describe --tags --abbrev=0 2>/dev/null || git -C "$WORK" rev-parse --short HEAD 2>/dev/null || echo 'upstream')" ;; esac
VER="${VER_BASE}-standalone"
echo "Using upstream NyaZygisk version: $VER (code=${VER_CODE:-keep})"

COMMON_FLAGS="-Wall -Wextra -fno-rtti -fno-exceptions -fno-stack-protector -fomit-frame-pointer -Oz -flto -fvisibility=hidden -fno-unwind-tables -fno-asynchronous-unwind-tables -ffunction-sections -fdata-sections"
LD_FLAGS="-Oz -flto -Wl,--exclude-libs,ALL -Wl,--gc-sections -Wl,--icf=safe -Wl,--strip-all -Wl,--pack-dyn-relocs=android"

for spec in "arm64-v8a|aarch64-linux-android|zygisk libzygisk_ptrace.so sys_bridge" "armeabi-v7a|armv7-linux-androideabi|zygisk libzygisk_ptrace.so"; do
  IFS='|' read -r ABI TRIPLE TARGETS <<< "$spec"
  echo ">>> 构建 NyaZygisk $ABI ($TRIPLE) ..."
  rustup target add "$TRIPLE"
  (
    cd "$WORK/zygiskd"
    ANDROID_NDK_HOME="$NDK" MIN_APATCH_VERSION=10762 MIN_KSU_VERSION=10940 MAX_KSU_VERSION=50000 MIN_MAGISK_VERSION=26402 \
    ZKSU_VERSION="$VER" WORK_DIRECTORY="$WORK_DIR" \
    cargo ndk -t "$ABI" --platform 25 build --release --target-dir "$WORK/zygiskd/build_$ABI"
  )
  BDIR="$WORK/loader/build_$ABI"
  cmake -S "$WORK/loader/src" -B "$BDIR" -G Ninja \
    -DCMAKE_TOOLCHAIN_FILE="$NDK/build/cmake/android.toolchain.cmake" \
    -DANDROID_ABI="$ABI" -DANDROID_PLATFORM=android-25 -DCMAKE_BUILD_TYPE=Release \
    -DZKSU_VERSION="$VER" -DCMAKE_C_FLAGS="-std=c18 $COMMON_FLAGS" -DCMAKE_CXX_FLAGS="$COMMON_FLAGS -fvisibility-inlines-hidden" \
    -DCMAKE_SHARED_LINKER_FLAGS="$LD_FLAGS" -DCMAKE_EXE_LINKER_FLAGS="$LD_FLAGS"
  cmake --build "$BDIR" --target $TARGETS -j"$(nproc)"
done

# 3. 同步回工程 assets (arm64-v8a + armeabi-v7a)
DEST_NYA="$ROOT_DIR/app/src/main/assets/nyazygisk"
rm -rf "$DEST_NYA/lib" "$DEST_NYA/lib64" "$DEST_NYA/bin"
mkdir -p "$DEST_NYA/bin" "$DEST_NYA/lib" "$DEST_NYA/lib64"
cp -f "$WORK/zygiskd/build_arm64-v8a/aarch64-linux-android/release/zygiskd" "$DEST_NYA/bin/zygiskd64"
cp -f "$WORK/loader/build_arm64-v8a/libzygisk_ptrace.so" "$DEST_NYA/bin/zygisk-ptrace64"
cp -f "$WORK/loader/build_arm64-v8a/libzygisk.so" "$DEST_NYA/lib64/libzygisk.so"
cp -f "$WORK/loader/build_arm64-v8a/libsys_bridge.so" "$DEST_NYA/lib64/libsys_bridge.so"
cp -f "$WORK/zygiskd/build_armeabi-v7a/armv7-linux-androideabi/release/zygiskd" "$DEST_NYA/bin/zygiskd32"
cp -f "$WORK/loader/build_armeabi-v7a/libzygisk_ptrace.so" "$DEST_NYA/bin/zygisk-ptrace32"
cp -f "$WORK/loader/build_armeabi-v7a/libzygisk.so" "$DEST_NYA/lib/libzygisk.so"
if [ -f "$DEST_NYA/module.prop" ]; then
  sed -i "s/^version=.*/version=${VER}/" "$DEST_NYA/module.prop"
  [ -n "${VER_CODE:-}" ] && sed -i "s/^versionCode=.*/versionCode=${VER_CODE}/" "$DEST_NYA/module.prop"
fi

"$STRIP" --strip-all -R .comment "$DEST_NYA/bin/zygiskd64" "$DEST_NYA/bin/zygiskd32"
chmod 0755 "$DEST_NYA/bin/"*
chmod 0644 "$DEST_NYA/lib/"*.so "$DEST_NYA/lib64/"*.so
rm -rf "$WORK"
echo "NyaZygisk Standalone (arm64-v8a + armeabi-v7a) 构建完成并已同步进 assets!"
