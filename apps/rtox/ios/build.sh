#!/bin/bash
# Build rTox for iOS on arm64, for the simulator and for devices. Build the
# Rust library first and the app around it after.
#
# Usage (on macOS, with Xcode and rustup): build.sh TOXCORE [PLATFORM...],
# where TOXCORE has Tox.xcframework and include/tox, and PLATFORM is
# `simulator` or `device`, by default both.
#
# The apps are build/simulator/rTox.app and build/device/rTox.ipa, next to
# this script. Both have an ad-hoc signature, which is enough for the
# simulator. Sign the device app again before you install it.
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../../.." && pwd)
TOXCORE=$(cd "$1" && pwd)
shift
PLATFORMS=("$@")
[ $# -gt 0 ] || PLATFORMS=(simulator device)
BUILD=$HERE/build
export CARGO_TARGET_DIR=$BUILD/target
# Rust, the C code of crates and Swift all build for this iOS version.
export IPHONEOS_DEPLOYMENT_TARGET=15.0

# Take Blinc's Swift side from the Blinc that Cargo builds. Then both sides
# match. All of it is in Blinc's example app.
BLINC=$(cargo metadata --manifest-path "$ROOT/Cargo.toml" --format-version 1 |
  python3 -c 'import json, os, sys
packages = json.load(sys.stdin)["packages"]
manifest = next(p["manifest_path"] for p in packages if p["name"] == "blinc_platform_ios")
print(os.path.dirname(os.path.dirname(os.path.dirname(manifest))))')
SWIFT=$BLINC/mobile/example/platforms/ios/BlincApp

for PLATFORM in "${PLATFORMS[@]}"; do
  # Set the Rust target, the Clang and Swift target, the SDK, the framework in
  # Tox.xcframework, and the Info.plist platform.
  case $PLATFORM in
    simulator) set -- aarch64-apple-ios-sim "arm64-apple-ios$IPHONEOS_DEPLOYMENT_TARGET-simulator" iphonesimulator ios-arm64-simulator iPhoneSimulator ;;
    device) set -- aarch64-apple-ios "arm64-apple-ios$IPHONEOS_DEPLOYMENT_TARGET" iphoneos ios-arm64 iPhoneOS ;;
    *) echo "unknown platform: $PLATFORM" >&2 && exit 1 ;;
  esac
  TARGET=$1
  SDK=$(xcrun --sdk "$3" --show-sdk-path)
  FRAMEWORKS=$TOXCORE/Tox.xcframework/$4
  OUT=$BUILD/$PLATFORM
  APP=$OUT/rTox.app
  rustup target add "$TARGET"

  # tox-sys finds toxcore with pkg-config.
  mkdir -p "$OUT/pkgconfig"
  cat >"$OUT/pkgconfig/toxcore.pc" <<EOF
Name: toxcore
Description: Tox
Version: 0
Cflags: -I$TOXCORE/include
Libs: -F$FRAMEWORKS -framework Tox
EOF

  # Always rebuild rTox. The list of system libraries to link comes from
  # rustc, and only while building.
  cargo clean --manifest-path "$ROOT/Cargo.toml" --release --target "$TARGET" -p rtox
  env PKG_CONFIG_ALLOW_CROSS=1 PKG_CONFIG_PATH="$OUT/pkgconfig" \
    "BINDGEN_EXTRA_CLANG_ARGS_${TARGET//-/_}=--target=$2 -isysroot $SDK" \
    cargo rustc --manifest-path "$ROOT/Cargo.toml" -p rtox --lib --release \
    --target "$TARGET" --crate-type staticlib -- --print native-static-libs 2>&1 |
    tee "$OUT/cargo.log"
  read -ra LIBS <<<"$(sed -n 's/^note: native-static-libs: //p' "$OUT/cargo.log" | tail -n 1)"

  rm -rf "$APP"
  mkdir -p "$APP/Frameworks"
  xcrun --sdk "$3" swiftc -target "$2" -sdk "$SDK" -O \
    -module-name rTox -parse-as-library \
    -import-objc-header "$SWIFT/Blinc-Bridging-Header.h" \
    "$SWIFT/AppDelegate.swift" \
    "$SWIFT/SceneDelegate.swift" \
    "$SWIFT/BlincViewController.swift" \
    "$SWIFT/BlincMetalView.swift" \
    "$SWIFT/BlincNativeBridge.swift" \
    "$BLINC/extensions/blinc_platform_ios/swift/BlincAccessibility.swift" \
    "$CARGO_TARGET_DIR/$TARGET/release/librtox.a" \
    -F "$FRAMEWORKS" "${LIBS[@]}" \
    -Xlinker -rpath -Xlinker @executable_path/Frameworks \
    -o "$APP/rTox"
  cp "$HERE/Info.plist" "$APP/"
  plutil -insert CFBundleSupportedPlatforms -json "[\"$5\"]" "$APP/Info.plist"
  plutil -insert MinimumOSVersion -string "$IPHONEOS_DEPLOYMENT_TARGET" "$APP/Info.plist"
  cp -R "$FRAMEWORKS/Tox.framework" "$APP/Frameworks/"
  # The simulator on arm64 runs only signed code. Any signature will do.
  codesign --force --sign - "$APP/Frameworks/Tox.framework"
  codesign --force --sign - "$APP"

  # Devices install apps from an IPA, a zip of the app in Payload/.
  if [ "$PLATFORM" = device ]; then
    rm -rf "$OUT/Payload" "$OUT/rTox.ipa"
    mkdir "$OUT/Payload"
    cp -R "$APP" "$OUT/Payload/"
    (cd "$OUT" && zip -qr rTox.ipa Payload)
  fi
done
