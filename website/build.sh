#!/usr/bin/env sh
set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
REPO_ROOT=$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)
OUT_DIR="${1:-$SCRIPT_DIR/_site}"

rm -rf "$OUT_DIR"
mkdir -p "$OUT_DIR/assets/screenshots"

cp "$SCRIPT_DIR/index.html" "$OUT_DIR/index.html"
cp "$SCRIPT_DIR/styles.css" "$OUT_DIR/styles.css"
cp "$SCRIPT_DIR/i18n.js" "$OUT_DIR/i18n.js"
cp "$SCRIPT_DIR/app.js" "$OUT_DIR/app.js"

cp "$REPO_ROOT/assets/icons/icon.svg" "$OUT_DIR/assets/icon.svg"
cp "$REPO_ROOT/assets/screenshots/dashboard-dark.png" "$OUT_DIR/assets/screenshots/dashboard-dark.png"
cp "$REPO_ROOT/assets/screenshots/dashboard-light.png" "$OUT_DIR/assets/screenshots/dashboard-light.png"

: > "$OUT_DIR/.nojekyll"

for required in \
  "$OUT_DIR/index.html" \
  "$OUT_DIR/styles.css" \
  "$OUT_DIR/i18n.js" \
  "$OUT_DIR/app.js" \
  "$OUT_DIR/assets/icon.svg" \
  "$OUT_DIR/assets/screenshots/dashboard-dark.png" \
  "$OUT_DIR/assets/screenshots/dashboard-light.png" \
  "$OUT_DIR/.nojekyll"; do
  if [ ! -e "$required" ]; then
    echo "Error: missing staged file $required" >&2
    exit 1
  fi
done

echo "Staged GitHub Pages site at $OUT_DIR"
