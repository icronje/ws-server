#!/usr/bin/env bash
#
# Bootstrap the third-party dependencies required to build ws-server.
#
# The repository keeps third_party/ entries as symlinks into a local dependency
# prefix ($DEPS_ROOT, default ~/opt/deps). This script fetches and installs
# those dependencies into that prefix and (re)creates the symlinks.
#
# No root access is required.

set -euo pipefail

DEPS_ROOT="${DEPS_ROOT:-$HOME/opt/deps}"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

UWS_VERSION="${UWS_VERSION:-master}"
CATCH2_VERSION="${CATCH2_VERSION:-v3.7.1}"

mkdir -p "$DEPS_ROOT"

clone_or_update() {
    local url="$1" dest="$2"
    if [ -d "$dest/.git" ]; then
        git -C "$dest" fetch --depth 1 origin
        git -C "$dest" reset --hard "origin/$(git -C "$dest" rev-parse --abbrev-ref HEAD)"
    else
        git clone --depth 1 "$url" "$dest"
    fi
}

# uWebSockets (includes the uSockets submodule).
if [ ! -d "$DEPS_ROOT/uws" ]; then
    echo "==> Fetching uWebSockets"
    clone_or_update https://github.com/uNetworking/uWebSockets.git "$DEPS_ROOT/uws"
fi
if [ ! -f "$DEPS_ROOT/uws/uSockets/src/libusockets.h" ]; then
    echo "==> Initialising the uSockets submodule"
    git -C "$DEPS_ROOT/uws" submodule update --init --depth 1 uSockets
fi

# Catch2 v3 (single-header + CMake package).
if [ ! -d "$DEPS_ROOT/catch2" ]; then
    echo "==> Fetching Catch2 $CATCH2_VERSION"
    clone_or_update "https://github.com/catchorg/Catch2.git" "$DEPS_ROOT/catch2"
    git -C "$DEPS_ROOT/catch2" checkout "$CATCH2_VERSION"
fi

# zlib development headers. uWebSockets' PerMessageDeflate.h includes
# <zlib.h>, so the headers are needed even when compression is unused.
if [ ! -f "$DEPS_ROOT/zlib/include/zlib.h" ]; then
    echo "==> Installing zlib into $DEPS_ROOT/zlib"
    tmp="$(mktemp -d)"
    ( cd "$tmp" && apt-get download zlib1g-dev && dpkg-deb -x ./*.deb extracted )
    mkdir -p "$DEPS_ROOT/zlib/include" "$DEPS_ROOT/zlib/lib"
    cp "$tmp/extracted/usr/include/zlib.h" "$tmp/extracted/usr/include/zconf.h" \
       "$DEPS_ROOT/zlib/include/"
    cp "$tmp/extracted/usr/lib/"*/libz.a "$DEPS_ROOT/zlib/lib/"
    cp /usr/lib/*/libz.so.1 "$DEPS_ROOT/zlib/lib/libz.so"
    rm -rf "$tmp"
fi

echo "==> Linking third_party/ entries"
mkdir -p "$REPO_ROOT/third_party"
ln -sfn "$DEPS_ROOT/uws"     "$REPO_ROOT/third_party/uWebSockets"
ln -sfn "$DEPS_ROOT/catch2"  "$REPO_ROOT/third_party/Catch2"
ln -sfn "$DEPS_ROOT/zlib"    "$REPO_ROOT/third_party/zlib"

echo "==> Done. Configure with:"
echo "    cmake -B build -G Ninja -DCMAKE_BUILD_TYPE=Release -DCMAKE_PREFIX_PATH=$DEPS_ROOT/zlib"
