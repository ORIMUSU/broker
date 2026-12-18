#!/usr/bin/env bash
# Regenerate SHA256SUMS from the working tree: one line per file git tracks (SHA256SUMS itself excluded), sorted with LC_ALL=C.
#   bash packaging/update-sums.sh          rewrite SHA256SUMS
#   bash packaging/update-sums.sh --check  exit 1 if SHA256SUMS does not list exactly the tracked files with their current content
# Run it as the last step before the release commit (commit SHA256SUMS with it); packaging/build-source-archive.sh refuses a
# commit whose SHA256SUMS does not match the archive's own content.
set -euo pipefail
cd "$(dirname "$0")/.."
NEW=$(git ls-files | grep -vx SHA256SUMS | LC_ALL=C sort | while IFS= read -r f; do sha256sum -- "$f"; done)
if [ "${1:-}" = --check ]; then
  if [ "$NEW" = "$(cat SHA256SUMS)" ]; then echo "SHA256SUMS: OK ($(printf '%s\n' "$NEW" | wc -l) files)"; exit 0; fi
  echo "SHA256SUMS: does not match the tracked files." >&2; echo "Next step: run bash packaging/update-sums.sh and commit SHA256SUMS." >&2; exit 1
fi
printf '%s\n' "$NEW" > SHA256SUMS.new && mv SHA256SUMS.new SHA256SUMS
echo "SHA256SUMS: $(wc -l < SHA256SUMS) files"
