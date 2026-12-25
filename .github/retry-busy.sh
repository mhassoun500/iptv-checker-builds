#!/usr/bin/env bash
# يعيد البناء الذي أُلغي لأن أجهزة GitHub مزدحمة. أي فشل آخر (خطأ حقيقي) لا يُعاد.
set -euo pipefail
api="repos/$GH_REPO"
for n in $(seq 1 "${TRIES:-8}"); do
  bad=$(gh api "$api/actions/runs/$RUN/jobs?per_page=100" --jq '.jobs[] | select(.conclusion=="failure" or .conclusion=="cancelled") | .id')
  [ -n "$bad" ] || { echo "nothing to retry"; exit 0; }
  for j in $bad; do
    msg=$(gh api "$api/check-runs/$j/annotations" --jq '.[].message')
    if ! grep -q "not acquired by Runner" <<< "$msg"; then echo "job $j is a real failure - not retried"; exit 0; fi
  done
  echo "try $n: runner was busy, starting again"
  sleep "${PAUSE:-120}"
  gh run rerun "$RUN" --failed
  sleep "${STEP:-45}"
  while :; do
    st=$(gh api "$api/actions/runs/$RUN" --jq '.status + " " + (.conclusion // "")')
    case "$st" in completed*) break ;; esac
    sleep "${STEP:-45}"
  done
  echo "result: $st"
  [ "$st" != "completed success" ] || exit 0
done
echo "still busy after all tries"
exit 1
