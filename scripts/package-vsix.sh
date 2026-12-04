#!/bin/sh
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
EXT="$ROOT/vscode-extension"
cd "$EXT"
VERSION=${VERSION:-$(node -p "require('./package.json').version")}
COMMIT=${COMMIT:-unknown}
DATE=${DATE:-$(date -u +%Y-%m-%dT%H:%M:%SZ)}
OUT="$ROOT/dist/release"
mkdir -p "$OUT"
VERSION="$VERSION" COMMIT="$COMMIT" DATE="$DATE" "$ROOT/scripts/cross.sh"
# Start from a clean bundle so a stale development source map can never ship.
rm -rf "$EXT/dist"
npm run package

STAGE_ROOT=$(mktemp -d "${TMPDIR:-/tmp}/pushshield-vsix.XXXXXX")
trap 'rm -rf "$STAGE_ROOT"' EXIT HUP INT TERM
VSCE="$EXT/node_modules/.bin/vsce"
if [ ! -x "$VSCE" ]; then
  echo "VS Code packaging CLI is missing; run npm ci in vscode-extension first." >&2
  exit 1
fi

copy_common() {
  DEST=$1
  mkdir -p "$DEST"
  cp "$EXT/package.json" "$EXT/README.md" "$EXT/CHANGELOG.md" "$EXT/icon.png" "$ROOT/LICENSE" "$DEST/"
  cp -R "$EXT/dist" "$DEST/"
  mkdir -p "$DEST/engine"
  # The bundle is already built by `npm run package`; the staging copy has no
  # node_modules, so vsce must not try to run the prepublish hook again.
  node -e '
    const fs = require("fs");
    const file = process.argv[1];
    const pkg = JSON.parse(fs.readFileSync(file, "utf8"));
    if (pkg.scripts) delete pkg.scripts["vscode:prepublish"];
    fs.writeFileSync(file, JSON.stringify(pkg, null, 2) + "\n");
  ' "$DEST/package.json"
}

for TARGET in win32-x64 win32-arm64 linux-x64 linux-arm64 darwin-x64 darwin-arm64; do
  STAGE="$STAGE_ROOT/$TARGET"
  copy_common "$STAGE"
  NAME=pushshield
  case "$TARGET" in win32-*) NAME=pushshield.exe ;; esac
  mkdir -p "$STAGE/engine/$TARGET"
  cp "$EXT/engine/$TARGET/$NAME" "$STAGE/engine/$TARGET/$NAME"
  node "$ROOT/scripts/write-manifest.mjs" "$VERSION" "$STAGE/engine/manifest.json" "$TARGET"
  (cd "$STAGE" && "$VSCE" package --target "$TARGET" --no-dependencies --allow-missing-repository --out "$OUT/PushShield-$VERSION-$TARGET.vsix")
done

STAGE="$STAGE_ROOT/universal"
copy_common "$STAGE"
TARGETS="win32-x64 win32-arm64 linux-x64 linux-arm64 darwin-x64 darwin-arm64"
for TARGET in $TARGETS; do
  NAME=pushshield
  case "$TARGET" in win32-*) NAME=pushshield.exe ;; esac
  mkdir -p "$STAGE/engine/$TARGET"
  cp "$EXT/engine/$TARGET/$NAME" "$STAGE/engine/$TARGET/$NAME"
done
node "$ROOT/scripts/write-manifest.mjs" "$VERSION" "$STAGE/engine/manifest.json" $TARGETS
(cd "$STAGE" && "$VSCE" package --no-dependencies --allow-missing-repository --out "$OUT/PushShield-$VERSION-universal.vsix")

(
  cd "$OUT"
  node -e '
    const { createHash } = require("crypto");
    const { readFileSync, readdirSync, writeFileSync } = require("fs");
    const files = readdirSync(".").filter((f) => f.startsWith("PushShield-") && f.endsWith(".vsix")).sort();
    const lines = files.map((f) => createHash("sha256").update(readFileSync(f)).digest("hex") + " *" + f);
    writeFileSync("SHA256SUMS", lines.join("\n") + "\n");
  '
)
printf 'VSIX packages and checksums written to %s\n' "$OUT"
