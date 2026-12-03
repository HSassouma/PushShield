#!/bin/sh
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"
go test ./...
go vet ./...
npm --prefix vscode-extension run check-types
