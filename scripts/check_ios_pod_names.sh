#!/usr/bin/env bash
# Run on macOS after build-ios.sh: compiles the pod's own source for the device, with the
# podspec's header paths, and fails if the prelinked core doesn't export a bsx name it
# uses, which otherwise only an app's link shows.

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CORE="$ROOT/build/ios/device-arm64/NitroBSXCore.o"
NODE_MODULES="$ROOT/node_modules"
DEPLOYMENT_TARGET="${DEPLOYMENT_TARGET:-15.1}"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

# CocoaPods gives the pod Nitro's headers flat, as <NitroModules/...>
mkdir -p "$WORK/NitroModules"
find "$NODE_MODULES/react-native-nitro-modules/cpp" "$NODE_MODULES/react-native-nitro-modules/ios" \
    \( -name '*.h' -o -name '*.hpp' \) -exec ln -s {} "$WORK/NitroModules/" \;

xcrun -sdk iphoneos clang++ -target "arm64-apple-ios$DEPLOYMENT_TARGET" -std=c++20 -fexceptions -frtti \
    -I"$ROOT/cpp" -I"$ROOT/cpp/contrib/secp256k1/include" -I"$ROOT/build/ios/include" \
    -I"$ROOT/nitrogen/generated/shared/c++" -I"$ROOT/nitrogen/generated/ios" -I"$WORK" \
    -I"$NODE_MODULES/react-native/ReactCommon/jsi" -I"$NODE_MODULES/react-native/ReactCommon/callinvoker" \
    -I"$NODE_MODULES/react-native/ReactCommon" \
    -c "$ROOT/cpp/HybridNitroBSX.cpp" -o "$WORK/HybridNitroBSX.o"

exported=$(nm -gU "$CORE" | awk '{print $NF}')
checked=0
missing=0
while read -r name; do
    checked=$((checked + 1))
    if ! grep -qxF "$name" <<< "$exported"; then
        echo "HybridNitroBSX.cpp uses $name, which $CORE doesn't export"
        missing=1
    fi
done < <(nm -u "$WORK/HybridNitroBSX.o" | awk '{print $NF}' | grep -E '3bsx[0-9]' | sort -u)
[ "$missing" = 0 ] || exit 1
echo "The core exports all $checked bsx names HybridNitroBSX.cpp uses"
