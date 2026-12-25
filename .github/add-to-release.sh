#!/usr/bin/env bash
# يضيف ملفات إلى إصدار منشور ويدمج بصماتها في SHA256SUMS.txt
# البصمات تُرفع قبل الملفات: الأداة لا تعرض التحديث إلا بعد ظهور الملف، فتجد بصمته جاهزة
set -euo pipefail
dir="$1"; tag="$GITHUB_REF_NAME"
gh release download "$tag" --pattern SHA256SUMS.txt --output old.txt --clobber
(cd "$dir" && sha256sum *) > new.txt
awk 'NR==FNR { seen[$2]; next } !($2 in seen)' new.txt old.txt > SHA256SUMS.txt
cat new.txt >> SHA256SUMS.txt
cat SHA256SUMS.txt
gh release upload "$tag" SHA256SUMS.txt --clobber
gh release upload "$tag" "$dir"/* --clobber
