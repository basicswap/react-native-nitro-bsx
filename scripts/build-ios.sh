#!/usr/bin/env bash
# Run on macOS before pod install and after any cpp change: the podspec links its output

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="$ROOT/build/ios"
BUILD_TYPE="${BUILD_TYPE:-Release}"
# react-native's min_ios_version_supported, which the podspec declares
DEPLOYMENT_TARGET="${DEPLOYMENT_TARGET:-15.1}"
JOBS="$(sysctl -n hw.ncpu)"

EXPORTS="$ROOT/scripts/ios_core_exports.txt"
LIBS=(
    libmbsx_core.a
    contrib/secp256k1/lib/libsecp256k1.a
    contrib/mbedtls/library/libmbedtls.a
    contrib/mbedtls/library/libmbedx509.a
    contrib/mbedtls/tf-psa-crypto/core/libtfpsacrypto.a
)

check_exports() {
    local name pattern listed
    local patterns=()
    while IFS= read -r pattern; do
        patterns+=("$pattern")
    done < <(grep -v -E '^[[:space:]]*(#|$)' "$EXPORTS")
    while read -r name; do
        listed=0
        for pattern in "${patterns[@]}"; do
            # shellcheck disable=SC2053
            if [[ $name == $pattern ]]; then
                listed=1
                break
            fi
        done
        [ "$listed" = 1 ] || { echo "$1 exports $name, which $EXPORTS doesn't list"; exit 1; }
    done < <(nm -gU "$1" | awk '{print $NF}')
}

build_slice() {
    local name="$1" sysroot="$2" arch="$3"
    local dir="$OUT/$name"
    cmake -S "$ROOT/cpp" -B "$dir" \
        -DCMAKE_SYSTEM_NAME=iOS \
        -DCMAKE_OSX_SYSROOT="$sysroot" \
        -DCMAKE_OSX_ARCHITECTURES="$arch" \
        -DCMAKE_OSX_DEPLOYMENT_TARGET="$DEPLOYMENT_TARGET" \
        -DCMAKE_BUILD_TYPE="$BUILD_TYPE" \
        -DCMAKE_C_FLAGS=-fno-common
    cmake --build "$dir" --target mbsx_core -j "$JOBS"
    # One object, global only in the names the pod uses.  -fno-common above, as ld -r
    # leaves a common symbol global whatever the list says; the platform is what
    # xcodebuild -create-xcframework reads from each slice
    local platform=ios
    [ "$sysroot" = iphoneos ] || platform=ios-simulator
    (cd "$dir" && xcrun -sdk "$sysroot" ld -r -arch "$arch" \
        -platform_version "$platform" "$DEPLOYMENT_TARGET" "$(xcrun -sdk "$sysroot" --show-sdk-version)" \
        -all_load "${LIBS[@]}" -exported_symbols_list "$EXPORTS" -o NitroBSXCore.o)
    check_exports "$dir/NitroBSXCore.o"
    (cd "$dir" && rm -f libNitroBSXCore.a && libtool -static -o libNitroBSXCore.a NitroBSXCore.o)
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
