#!/usr/bin/env bash
# يوحّد أسماء الملفات: «Mo IPTV Checker-macos.zip» -> «Mo_IPTV_Checker_v8.2-macos.zip»
set -euo pipefail
src="$1"; dst="$2"
mkdir -p "$dst"
for f in "$src"/*; do
  b=$(basename "$f" | sed 's/ /_/g; s/^Mo_IPTV_Checker/Mo_IPTV_Checker_'"$GITHUB_REF_NAME"'/')
  cp "$f" "$dst/$b"
done
