#!/usr/bin/env bash
# Local CI for idr-modern: configure, build, ctest.
# Usage: ./scripts/ci-modern.sh [build-dir]

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BUILD="${1:-${IDR_BUILD_DIR:-$ROOT/modern/build}}"
JOBS="${IDR_BUILD_JOBS:-$(sysctl -n hw.ncpu 2>/dev/null || nproc 2>/dev/null || echo 4)}"

echo "== idr-modern CI =="
echo "ROOT:  $ROOT"
echo "BUILD: $BUILD"

if [[ ! -f "$ROOT/bin/Idr.exe" ]]; then
  echo "WARN: $ROOT/bin/Idr.exe missing — integration tests will fail" >&2
fi
if [[ ! -f "$ROOT/syskb7.bin" ]]; then
  echo "WARN: $ROOT/syskb7.bin missing — KB tests will fail" >&2
fi

cmake -S "$ROOT/modern" -B "$BUILD" -DCMAKE_BUILD_TYPE=Release -DIDR_DISASM_BACKEND=zydis
cmake --build "$BUILD" --config Release -j"$JOBS"

export IDR_REPO_ROOT="$ROOT"
export PATH="$BUILD:$BUILD/tests:${PATH}"

cd "$BUILD"
ctest --output-on-failure

echo "== idr-modern CI OK =="
