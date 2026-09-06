#!/usr/bin/env bash
# Run on macOS before pod install and after any cpp change: the podspec links its output

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="$ROOT/build/ios"
BUILD_TYPE="${BUILD_TYPE:-Release}"
# react-native's min_ios_version_supported, which the podspec declares
DEPLOYMENT_TARGET="${DEPLOYMENT_TARGET:-15.1}"
JOBS="$(sysctl -n hw.ncpu)"

LIBS=(
    libmbsx_core.a
    contrib/secp256k1/lib/libsecp256k1.a
    contrib/mbedtls/library/libmbedtls.a
    contrib/mbedtls/library/libmbedx509.a
    contrib/mbedtls/tf-psa-crypto/core/libtfpsacrypto.a
)

build_slice() {
    local name="$1" sysroot="$2" arch="$3"
    local dir="$OUT/$name"
    cmake -S "$ROOT/cpp" -B "$dir" \
        -DCMAKE_SYSTEM_NAME=iOS \
        -DCMAKE_OSX_SYSROOT="$sysroot" \
        -DCMAKE_OSX_ARCHITECTURES="$arch" \
        -DCMAKE_OSX_DEPLOYMENT_TARGET="$DEPLOYMENT_TARGET" \
        -DCMAKE_BUILD_TYPE="$BUILD_TYPE"
    cmake --build "$dir" --target mbsx_core -j "$JOBS"
    (cd "$dir" && libtool -static -o libNitroBSXCore.a "${LIBS[@]}")
}

build_slice device-arm64 iphoneos arm64
build_slice sim-arm64 iphonesimulator arm64
build_slice sim-x86_64 iphonesimulator x86_64

mkdir -p "$OUT/sim"
lipo -create -output "$OUT/sim/libNitroBSXCore.a" \
    "$OUT/sim-arm64/libNitroBSXCore.a" "$OUT/sim-x86_64/libNitroBSXCore.a"

rm -rf "$OUT/NitroBSXCore.xcframework"
xcodebuild -create-xcframework \
    -library "$OUT/device-arm64/libNitroBSXCore.a" \
    -library "$OUT/sim/libNitroBSXCore.a" \
    -output "$OUT/NitroBSXCore.xcframework"

mkdir -p "$OUT/include"
cp "$OUT/device-arm64/version.h" "$OUT/include/"
