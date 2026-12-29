#!/usr/bin/env bash
#
# Configure and build ws-server.
#
# Uses vcpkg in manifest mode when VCPKG_ROOT is set, and falls back to the
# local dependency checkouts under $DEPS_ROOT otherwise.

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BUILD_DIR="${BUILD_DIR:-$REPO_ROOT/build}"
BUILD_TYPE="${BUILD_TYPE:-Release}"
GENERATOR="${GENERATOR:-Ninja}"
DEPS_ROOT="${DEPS_ROOT:-$HOME/opt/deps}"

CMAKE_BIN="${CMAKE_BIN:-cmake}"
if ! command -v "$CMAKE_BIN" >/dev/null 2>&1; then
    for candidate in "$HOME"/opt/cmake-*/bin/cmake; do
        if [ -x "$candidate" ]; then
            CMAKE_BIN="$candidate"
            break
        fi
    done
fi

CMAKE_ARGS=(
    -B "$BUILD_DIR"
    -G "$GENERATOR"
    -DCMAKE_BUILD_TYPE="$BUILD_TYPE"
)

if [ -n "${VCPKG_ROOT:-}" ]; then
    echo "==> Using vcpkg manifest mode (VCPKG_ROOT=$VCPKG_ROOT)"
    CMAKE_ARGS+=(
        -DCMAKE_TOOLCHAIN_FILE="$VCPKG_ROOT/scripts/buildsystems/vcpkg.cmake"
    )
else
    echo "==> VCPKG_ROOT is not set, falling back to local dependencies"
    CMAKE_ARGS+=(
        -DCMAKE_PREFIX_PATH="$DEPS_ROOT/zlib"
    )
fi

echo "==> Configuring: $CMAKE_BIN ${CMAKE_ARGS[*]}"
"$CMAKE_BIN" "${CMAKE_ARGS[@]}" -S "$REPO_ROOT"

echo "==> Building"
cmake --build "$BUILD_DIR" "$@"

echo "==> Done. Run the tests with:"
echo "    $BUILD_DIR/ws-server-tests"
