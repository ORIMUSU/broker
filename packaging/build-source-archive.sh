#!/usr/bin/env bash
# Build the source archive (git archive of one commit, tests included) and check it from a fresh extract.
#   bash packaging/build-source-archive.sh <commit> <outdir>      (outdir: a directory you own; never /tmp)
# Writes <outdir>/<name>-<version>.tar.gz and .sha256 (name and version from that commit's package.json). The archive is refused
# (exit 1, and removed) unless its own SHA256SUMS lists exactly the files in the archive and every listed sha256 matches.
set -euo pipefail
[ $# -eq 2 ] || { echo "usage: bash packaging/build-source-archive.sh <commit> <outdir>" >&2; exit 2; }
CALLER=$(pwd); cd "$(dirname "$0")/.."
OUT=$2; case $OUT in /*) ;; *) OUT=$CALLER/$OUT;; esac
case $(readlink -m "$OUT") in /tmp|/tmp/*|/var/tmp|/var/tmp/*|/dev/shm|/dev/shm/*) echo "build-source-archive: refusing a shared temp directory as outdir: $OUT" >&2; exit 2;; esac
C=$(git rev-parse --verify "$1^{commit}")
PJ=$(git show "$C:package.json")
NAME=$(printf '%s' "$PJ" | node -e 'let s="";process.stdin.on("data",(d)=>s+=d).on("end",()=>console.log(JSON.parse(s).name))')
VERSION=$(printf '%s' "$PJ" | node -e 'let s="";process.stdin.on("data",(d)=>s+=d).on("end",()=>console.log(JSON.parse(s).version))')
N=$NAME-$VERSION
mkdir -p "$OUT"
git archive --format=tar.gz --prefix="$N/" "$C" -o "$OUT/$N.tar.gz"
X=$(mktemp -d "$OUT/.check.XXXXXX")
fail(){ rm -rf "$X"; rm -f "$OUT/$N.tar.gz"; echo "FAIL $*" >&2; exit 1; }
tar xzf "$OUT/$N.tar.gz" -C "$X"
[ -f "$X/$N/SHA256SUMS" ] || fail "the archive has no SHA256SUMS"
( cd "$X/$N" && sha256sum -c --quiet --strict SHA256SUMS ) || fail "SHA256SUMS in the archive does not match its content (run packaging/update-sums.sh and commit)"
( cd "$X/$N" && awk '{print $2}' SHA256SUMS | LC_ALL=C sort > "$X/listed.txt" && find . ! -type d ! -name SHA256SUMS | sed 's|^\./||' | LC_ALL=C sort > "$X/present.txt" )
diff -q "$X/listed.txt" "$X/present.txt" >/dev/null || fail "SHA256SUMS does not list exactly the files in the archive: $(diff "$X/listed.txt" "$X/present.txt" | head -5 | tr '\n' ' ')"
FILES=$(wc -l < "$X/present.txt"); rm -rf "$X"
( cd "$OUT" && sha256sum "$N.tar.gz" > "$N.tar.gz.sha256" )
echo "source archive OK: $OUT/$N.tar.gz ($FILES files + SHA256SUMS, all listed and matching)"; cat "$OUT/$N.tar.gz.sha256"
