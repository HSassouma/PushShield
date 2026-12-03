#!/bin/sh
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"
VERSION=${VERSION:-0.1.0-dev}
COMMIT=${COMMIT:-unknown}
DATE=${DATE:-unknown}
OUT="$ROOT/bin/pushshield"
if [ "$(go env GOOS)" = windows ]; then
  OUT="$OUT.exe"
fi
mkdir -p "$ROOT/bin"
LDFLAGS="-s -w -X github.com/pushshield/pushshield/internal/version.Version=$VERSION -X github.com/pushshield/pushshield/internal/version.Commit=$COMMIT -X github.com/pushshield/pushshield/internal/version.Date=$DATE"
CGO_ENABLED=0 go build -trimpath -ldflags "$LDFLAGS" -o "$OUT" ./cmd/pushshield
