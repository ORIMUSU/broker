#!/usr/bin/env bash
# Regenerate the two checksum lists from the working tree, sorted with LC_ALL=C:
#   SHA256SUMS.dist  the files the npm package ships (package.json "files"), without SHA256SUMS and SHA256SUMS.dist
#   SHA256SUMS       every file git tracks, SHA256SUMS.dist included and SHA256SUMS itself excluded
#   bash packaging/update-sums.sh          rewrite both
#   bash packaging/update-sums.sh --check  exit 1 if either does not list exactly those files with their current content
# Run it as the last step before the release commit (commit both with it); packaging/build-source-archive.sh refuses a
# commit whose SHA256SUMS does not match the archive's own content.
set -euo pipefail
cd "$(dirname "$0")/.."
[ -f SHA256SUMS.dist ] || : > SHA256SUMS.dist
git ls-files --error-unmatch SHA256SUMS.dist >/dev/null 2>&1 || { echo "SHA256SUMS.dist is not tracked." >&2; echo "Next step: run git add SHA256SUMS.dist, then run this again." >&2; exit 1; }
DIST=$(git ls-files | node packaging/dist-sums.mjs)
if [ "${1:-}" = --check ]; then
  if [ "$DIST" != "$(cat SHA256SUMS.dist)" ]; then echo "SHA256SUMS.dist: does not match the shipped files." >&2; echo "Next step: run bash packaging/update-sums.sh and commit both lists." >&2; exit 1; fi
  echo "SHA256SUMS.dist: OK ($(printf '%s\n' "$DIST" | wc -l) files)"
else
  printf '%s\n' "$DIST" > SHA256SUMS.dist
  echo "SHA256SUMS.dist: $(wc -l < SHA256SUMS.dist) files"
fi
NEW=$(git ls-files | grep -vx SHA256SUMS | LC_ALL=C sort | while IFS= read -r f; do sha256sum -- "$f"; done)
if [ "${1:-}" = --check ]; then
  if [ "$NEW" = "$(cat SHA256SUMS)" ]; then echo "SHA256SUMS: OK ($(printf '%s\n' "$NEW" | wc -l) files)"; exit 0; fi
  echo "SHA256SUMS: does not match the tracked files." >&2; echo "Next step: run bash packaging/update-sums.sh and commit SHA256SUMS." >&2; exit 1
fi
printf '%s\n' "$NEW" > SHA256SUMS.new && mv SHA256SUMS.new SHA256SUMS
echo "SHA256SUMS: $(wc -l < SHA256SUMS) files"
