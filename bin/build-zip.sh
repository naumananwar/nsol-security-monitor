#!/usr/bin/env bash
# Builds an installable release ZIP in ./dist using .distignore.
# Usage: bin/build-zip.sh
set -euo pipefail
cd "$(dirname "$0")/.."
SLUG="nsol-security-monitor"
VERSION="$(sed -n 's/^ \* Version: *//p' nsol-security-monitor.php | tr -d '[:space:]')"
npm run build
rm -rf dist && mkdir -p "dist/$SLUG"
rsync -a --exclude-from=.distignore ./ "dist/$SLUG/"
# assets/src (TypeScript sources) is intentionally shipped: wp.org guideline 4
# requires human-readable source for compiled code.
( cd dist && zip -qr "$SLUG-$VERSION.zip" "$SLUG" )
echo "Built dist/$SLUG-$VERSION.zip"
