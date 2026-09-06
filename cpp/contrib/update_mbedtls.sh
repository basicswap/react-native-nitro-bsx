#!/usr/bin/env bash
# Replaces ./mbedtls with a pruned copy of an upstream release.
#
#   ./update_mbedtls.sh [version]
#
# The release tarball is used rather than a git checkout because it inlines the
# tf-psa-crypto and framework submodules, which a plain copy cannot follow.

set -euo pipefail

VERSION="${1:-4.2.0}"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ARCHIVE="mbedtls-$VERSION.tar.bz2"
URL="https://github.com/Mbed-TLS/mbedtls/releases/download/mbedtls-$VERSION/$ARCHIVE"

# Known hashes, so a fetch that silently returns something else is caught.
declare -A SHA256=(
    [4.2.0]=2bed9d713b4668f76553b097e72b8aa30bc8f112a940d7ae228d524bbde6ffea
)

# The same for the tree the prune leaves, which the tarball hash says nothing
# about: it is what actually gets vendored.
declare -A TREE_SHA256=(
    [4.2.0]=514606ffff409439f9cb925c838229bbcc0bbf73ec08e5bdba4b3799365dfae1
)

tree_hash() {
    find . -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum | sha256sum | cut -d' ' -f1
}

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
cd "$WORK"

echo "fetching $ARCHIVE"
curl -fsSL -o "$ARCHIVE" "$URL"

if [ -n "${SHA256[$VERSION]:-}" ]; then
    echo "${SHA256[$VERSION]}  $ARCHIVE" | sha256sum -c -
else
    echo "no known hash for $VERSION, got: $(sha256sum "$ARCHIVE" | cut -d' ' -f1)" >&2
fi

tar xf "$ARCHIVE"
cd "mbedtls-$VERSION"

# doxygen stays: both CMakeLists configure_file() a doxyfile out of it whether
# or not tests and programs are built.
rm -rf 3rdparty tf-psa-crypto/configs tests programs docs scripts ChangeLog.d visualc configs ChangeLog \
    ./*.md dco.txt DartConfiguration.tcl
(cd tf-psa-crypto && rm -rf tests programs docs scripts ChangeLog.d ChangeLog \
    ./*.md dco.txt DartConfiguration.tcl)
# None of this is a build input, and .gitmodules would go on claiming submodules
# that this copy has already inlined.
for dir in . tf-psa-crypto; do
    (cd "$dir" && find . -maxdepth 1 -name '.*' ! -name . ! -name .. -exec rm -rf {} +)
done
# Read only when TF_PSA_CRYPTO_PQCP_MLDSA_ENABLED is set, which the default
# configuration leaves off, and it is over half the tree.
rm -rf tf-psa-crypto/drivers/pqcp/mldsa-native

# Of either framework only CMakeLists.txt is used, an empty placeholder its
# parent adds unconditionally.
for dir in framework tf-psa-crypto/framework; do
    (cd "$dir" && find . -mindepth 1 -maxdepth 1 ! -name CMakeLists.txt \
        ! -name LICENSE -exec rm -rf {} +)
done

# Checked before anything is removed, so a bad prune leaves the tree in place.
TREE="$(tree_hash)"
if [ -n "${TREE_SHA256[$VERSION]:-}" ]; then
    if [ "$TREE" != "${TREE_SHA256[$VERSION]}" ]; then
        echo "pruned tree hash mismatch for $VERSION" >&2
        echo "  expected ${TREE_SHA256[$VERSION]}" >&2
        echo "  got      $TREE" >&2
        exit 1
    fi
    echo "pruned tree: OK"
else
    echo "no known tree hash for $VERSION, got: $TREE" >&2
fi

rm -rf "$HERE/mbedtls"
cp -r . "$HERE/mbedtls"
echo "mbedtls $VERSION installed, $(du -sh "$HERE/mbedtls" | cut -f1)"
