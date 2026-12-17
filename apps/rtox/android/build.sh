#!/bin/sh
# Builds rTox's debug APK: the native library for each ABI, then the app.
#
# Usage (in shell.nix): build.sh [ABI...], by default arm64-v8a and x86_64.
#
# Everything is built in BUILD_DIR, by default ~/.cache/rtox-android.
set -eu

# AAudio can cancel echo in calls from Android 9.
API=28
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../../.." && pwd)
BUILD_DIR=${BUILD_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/rtox-android}
TOOLCHAIN=$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64

for ABI in ${*:-arm64-v8a x86_64}; do
  case $ABI in
    arm64-v8a) TARGET=aarch64-linux-android ;;
    x86_64) TARGET=x86_64-linux-android ;;
    *) echo "unknown ABI: $ABI" >&2 && exit 1 ;;
  esac
  PREFIX=$(readlink -f "$TOXCORE_ANDROID/$ABI")
  CC=$TOOLCHAIN/bin/$TARGET$API-clang
  mkdir -p "$BUILD_DIR/$ABI"
  if [ "$(cat "$BUILD_DIR/$ABI/toxcore-prefix" 2>/dev/null)" != "$PREFIX" ]; then
    # A different toxcore needs new tox-sys bindings: Cargo doesn't see new
    # headers.
    CARGO_TARGET_DIR="$BUILD_DIR/target" cargo clean --manifest-path "$ROOT/Cargo.toml" \
      --release --target "$TARGET" -p tox-sys
    echo "$PREFIX" >"$BUILD_DIR/$ABI/toxcore-prefix"
  fi
  # Target-specific Cargo environment variable prefix, e.g.
  # CARGO_TARGET_X86_64_LINUX_ANDROID_LINKER.
  CARGO_TARGET=$(echo "$TARGET" | tr a-z- A-Z_)
  env \
    "CARGO_TARGET_${CARGO_TARGET}_LINKER=$CC" \
    "CARGO_TARGET_${CARGO_TARGET}_RUSTFLAGS=-C link-arg=-Wl,-z,max-page-size=16384" \
    "CC_$TARGET=$CC" "AR_$TARGET=$TOOLCHAIN/bin/llvm-ar" \
    "BINDGEN_EXTRA_CLANG_ARGS_$TARGET=--target=$TARGET$API --sysroot=$TOOLCHAIN/sysroot -I$PREFIX/include" \
    PKG_CONFIG_ALLOW_CROSS=1 PKG_CONFIG_ALL_STATIC=1 \
    PKG_CONFIG_LIBDIR="$PREFIX/lib/pkgconfig" PKG_CONFIG_PATH="$PREFIX/lib/pkgconfig" \
    CARGO_TARGET_DIR="$BUILD_DIR/target" \
    cargo build --manifest-path "$ROOT/Cargo.toml" -p rtox --lib --release \
      --target "$TARGET" -Zbuild-std=std,panic_abort
  mkdir -p "$HERE/app/src/main/jniLibs/$ABI"
  "$TOOLCHAIN/bin/llvm-strip" -o "$HERE/app/src/main/jniLibs/$ABI/librtox.so" \
    "$BUILD_DIR/target/$TARGET/release/librtox.so"
done

# Take Blinc's Kotlin side from the Blinc that Cargo builds. Then both sides
# match.
BLINC_KOTLIN=$(cargo metadata --manifest-path "$ROOT/Cargo.toml" --format-version 1 |
  python3 -c 'import json, os, sys
packages = json.load(sys.stdin)["packages"]
manifest = next(p["manifest_path"] for p in packages if p["name"] == "blinc_platform_android")
print(os.path.join(os.path.dirname(manifest), "templates"))')
cd "$HERE"
gradle --no-daemon assembleDebug "-Pblinc.kotlin=$BLINC_KOTLIN"
