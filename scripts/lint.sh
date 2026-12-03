#!/bin/sh
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"
GOFILES=$(find cmd internal -type f -name '*.go' -print)
UNFORMATTED=$(gofmt -l $GOFILES)
if [ -n "$UNFORMATTED" ]; then
  printf 'Go files need gofmt:\n%s\n' "$UNFORMATTED" >&2
  exit 1
fi
go vet ./...
npm --prefix vscode-extension run check-types
if command -v staticcheck >/dev/null 2>&1; then
  staticcheck ./...
fi
