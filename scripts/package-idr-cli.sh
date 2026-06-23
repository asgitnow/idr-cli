#!/usr/bin/env bash
# Package idr-cli + runtime deps into dist/idr-cli-<platform>-<version>.zip
# Usage: ./scripts/package-idr-cli.sh [build-dir] [--with-dis-dll]
#
# dis.dll is omitted by default (Zydis backend). Pass --with-dis-dll for
# Win32/dis.dll builds (-DIDR_DISASM_BACKEND=win32).

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BUILD="${1:-$ROOT/modern/build}"
WITH_DIS_DLL=0
if [[ "${2:-}" == "--with-dis-dll" ]]; then
  WITH_DIS_DLL=1
fi

VERSION="$(awk '/project\(idr-modern/,/\)/ { if ($1=="VERSION") { gsub(/[^0-9.]/,"",$2); print $2 } }' "$ROOT/modern/CMakeLists.txt")"
VERSION="${VERSION:-0.1.0}"
PLATFORM="$(uname -s | tr '[:upper:]' '[:lower:]')-$(uname -m)"
STAGE="$ROOT/dist/idr-cli-$PLATFORM-$VERSION"
OUT_ZIP="$ROOT/dist/idr-cli-$PLATFORM-$VERSION.zip"

CLI="$BUILD/idr-cli"
if [[ ! -x "$CLI" ]]; then
  echo "Missing $CLI — run ./scripts/ci-modern.sh first" >&2
  exit 1
fi

BACKEND="zydis"
if [[ -f "$BUILD/CMakeCache.txt" ]]; then
  if grep -q 'IDR_DISASM_BACKEND:STRING=win32' "$BUILD/CMakeCache.txt" 2>/dev/null; then
    BACKEND="win32"
  fi
fi
if [[ "$BACKEND" == "win32" ]]; then
  WITH_DIS_DLL=1
fi

rm -rf "$STAGE" "$OUT_ZIP"
mkdir -p "$STAGE"

cp "$CLI" "$STAGE/"
BRIDGE="$BUILD/libidr_modern.dylib"
if [[ ! -f "$BRIDGE" ]]; then
  BRIDGE="$BUILD/libidr_modern.so"
fi
if [[ ! -f "$BRIDGE" ]]; then
  BRIDGE="$BUILD/idr_modern.dll"
fi
if [[ ! -f "$BRIDGE" ]]; then
  BRIDGE="$BUILD/Release/idr_modern.dll"
fi
if [[ -f "$BRIDGE" ]]; then
  cp "$BRIDGE" "$STAGE/"
fi
if [[ "$WITH_DIS_DLL" -eq 1 ]]; then
  cp "$ROOT/bin/dis.dll" "$STAGE/" 2>/dev/null || echo "WARN: bin/dis.dll not copied (win32 backend)" >&2
fi
for kb in syskb2.bin syskb7.bin; do
  cp "$ROOT/$kb" "$STAGE/"
done

DIS_NOTE="Uses built-in Zydis; no dis.dll required."
if [[ "$WITH_DIS_DLL" -eq 1 ]]; then
  DIS_NOTE="Requires dis.dll in the same directory (win32 backend)."
fi

cat > "$STAGE/README.txt" <<EOF
IDR modern CLI bundle $VERSION ($PLATFORM)
Disasm backend: $BACKEND

  idr-cli analyze app.exe --version 7 --kb-dir .
  idr-cli export  app.exe --format lst --out ./out --kb-dir .

$DIS_NOTE
Docs: docs/CLI_COMMANDS.md
EOF

mkdir -p "$ROOT/dist"
(cd "$ROOT/dist" && zip -r "$(basename "$OUT_ZIP")" "$(basename "$STAGE")")

echo "Created $OUT_ZIP (backend=$BACKEND, dis.dll=$([[ $WITH_DIS_DLL -eq 1 ]] && echo yes || echo no))"
ls -lh "$OUT_ZIP"
