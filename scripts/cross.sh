#!/bin/sh
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
VERSION=${VERSION:-0.1.0}
COMMIT=${COMMIT:-unknown}
DATE=${DATE:-$(date -u +%Y-%m-%dT%H:%M:%SZ)}
LDFLAGS="-s -w -X github.com/pushshield/pushshield/internal/version.Version=$VERSION -X github.com/pushshield/pushshield/internal/version.Commit=$COMMIT -X github.com/pushshield/pushshield/internal/version.Date=$DATE"
for TARGET in win32-x64 win32-arm64 linux-x64 linux-arm64 darwin-x64 darwin-arm64; do
  case "$TARGET" in
    win32-x64) GOOS=windows; GOARCH=amd64; SUFFIX=.exe ;;
    win32-arm64) GOOS=windows; GOARCH=arm64; SUFFIX=.exe ;;
    linux-x64) GOOS=linux; GOARCH=amd64; SUFFIX= ;;
    linux-arm64) GOOS=linux; GOARCH=arm64; SUFFIX= ;;
    darwin-x64) GOOS=darwin; GOARCH=amd64; SUFFIX= ;;
    darwin-arm64) GOOS=darwin; GOARCH=arm64; SUFFIX= ;;
    *) echo "unsupported target: $TARGET" >&2; exit 2 ;;
  esac
  OUT_DIR="$ROOT/vscode-extension/engine/$TARGET"
  mkdir -p "$OUT_DIR"
  printf 'Building %s\n' "$TARGET"
  (cd "$ROOT" && CGO_ENABLED=0 GOOS="$GOOS" GOARCH="$GOARCH" go build -trimpath -ldflags "$LDFLAGS" -o "$OUT_DIR/pushshield$SUFFIX" ./cmd/pushshield)
done

# Keep the source tree's manifest in sync with the binaries just built. Without
# this the extension cannot provision an engine when launched from source
# (Extension Development Host); packaged builds regenerate their own manifest
# from the same data.
node "$ROOT/scripts/write-manifest.mjs" "$VERSION" "$ROOT/vscode-extension/engine/manifest.json" \
  win32-x64 win32-arm64 linux-x64 linux-arm64 darwin-x64 darwin-arm64
