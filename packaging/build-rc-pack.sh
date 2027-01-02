#!/usr/bin/env bash
# Build the RC tarball of THIS repository (the Linux Broker pack + MCP shell; zero dependencies) and verify it offline.
#   bash packaging/build-rc-pack.sh [outdir]     (default outdir: <repo>/.tmp-run/rc-preview; never /tmp)
# 1. stage exactly the files package.json "files" selects, write a SHA256SUMS that lists exactly those files, npm pack (offline,
#    --ignore-scripts, private npm cache inside outdir) -> <outdir>/<name>-<version>.tgz + .sha256
# 2. offline verification from a fresh extract: plain `sha256sum -c SHA256SUMS` (no --ignore-missing) and every shipped file listed,
#    0 broken relative links in the shipped Markdown, 0 internal paths / internal names in any shipped file, the CLI entry points,
#    and both one-command demos (no network, no sudo); then `npm test` of the extracted package (it runs both demos there) with 0 residue.
#    The shipped package.json drops the repository-only scripts (test:core, test:mcp, pack:rc: the tarball has no test/ or packaging/).
#    Exit 0 = all passed; any failure exits 1.
# This does not build the ground-immune-guard CLI tarball (that one ships on GitHub Releases; packaging/build-preview.sh rebuilds it from
# the historical preview.1 base tarball, which is not stored in this repository).
set -euo pipefail
CALLER=$(pwd)
cd "$(dirname "$0")/.."
REPO=$(pwd)
OUT=${1:-$REPO/.tmp-run/rc-preview}
case $OUT in /*) ;; *) OUT=$CALLER/$OUT;; esac
case $(readlink -m "$OUT") in /tmp|/tmp/*|/var/tmp|/var/tmp/*|/dev/shm|/dev/shm/*) echo "build-rc-pack: refusing a shared temp directory as outdir: $OUT" >&2; echo "Next step: pass a directory you own, e.g. $REPO/.tmp-run/rc-preview" >&2; exit 2;; esac
command -v npm >/dev/null || { echo "build-rc-pack: npm not found." >&2; echo "Next step: install Node.js 22.15+ (it includes npm), then run again." >&2; exit 2; }
fail(){ echo "FAIL $*"; exit 1; }
rm -rf "$OUT"; mkdir -p "$OUT"; chmod 700 "$OUT"
export TMPDIR="$OUT" npm_config_cache="$OUT/.npm-cache" npm_config_userconfig="$OUT/.npmrc" npm_config_update_notifier=false npm_config_fund=false npm_config_audit=false npm_config_offline=true
: > "$OUT/.npmrc"
# ---- 1. stage + self-contained SHA256SUMS + pack
S="$OUT/stage"; mkdir -p "$S"
npm pack --dry-run --json --ignore-scripts > "$OUT/files.json"
node -e 'const j=JSON.parse(require("fs").readFileSync(process.argv[1],"utf8"));for(const f of j[0].files)if(f.path!=="SHA256SUMS")console.log(f.path);' "$OUT/files.json" > "$OUT/files.txt"
while IFS= read -r f; do mkdir -p "$S/$(dirname "$f")"; cp -p "$f" "$S/$f"; done < "$OUT/files.txt"
# the shipped package.json: repository-only scripts removed, npm test = the two demos (written before SHA256SUMS, so it is covered)
node -e 'const fs=require("fs");const p=process.argv[1];const j=JSON.parse(fs.readFileSync(p,"utf8"));for(const k of ["test:core","test:mcp","pack:rc"])delete j.scripts[k];j.scripts.test="node examples/loopback-demo.mjs && node examples/mcp-loopback-demo.mjs";fs.writeFileSync(p,JSON.stringify(j,null,2)+"\n");' "$S/package.json"
# SHA256SUMS.dist is rewritten for the staged content (package.json changed above) before SHA256SUMS covers it
( cd "$S" && LC_ALL=C sort "$OUT/files.txt" | grep -vx SHA256SUMS.dist | while IFS= read -r f; do sha256sum "$f"; done > SHA256SUMS.dist )
( cd "$S" && LC_ALL=C sort "$OUT/files.txt" | while IFS= read -r f; do sha256sum "$f"; done > SHA256SUMS )
VERSION=$(node -p 'JSON.parse(require("fs").readFileSync("package.json","utf8")).version')
# The MCP shell version (SERVER_VERSION in src/mcp/tool-table.mjs) is intentionally frozen at 0.4.0-rc1 so the tool-table pin
# does not change (docs/VERSIONING.md). guard-mcp and mcp-shell-admin report it followed by $VERSION; guard, guard-metrics and guard-approve-mcp report $VERSION.
MCP_VERSION=$(node -p 'require("fs").readFileSync("src/mcp/tool-table.mjs","utf8").split("SERVER_VERSION=")[1].split(String.fromCharCode(39))[1]')
NAME=$(node -p 'JSON.parse(require("fs").readFileSync("package.json","utf8")).name')
( cd "$S" && npm pack --ignore-scripts --pack-destination "$OUT" >/dev/null )
TGZ="$OUT/$NAME-$VERSION.tgz"
[ -f "$TGZ" ] || fail "npm pack did not produce $TGZ"
( cd "$OUT" && sha256sum "$(basename "$TGZ")" > "$(basename "$TGZ").sha256" )
echo "packed: $TGZ ($(wc -l < "$OUT/files.txt") files + SHA256SUMS)"; cat "$TGZ.sha256"
# ---- 2. offline verification from a clean extract
X="$OUT/extract"; mkdir -p "$X"; tar xzf "$TGZ" -C "$X"; P="$X/package"; chmod -R go-w "$P"
( cd "$P" && sha256sum -c --quiet SHA256SUMS ) || fail "extracted files do not match SHA256SUMS (plain sha256sum -c)"
( cd "$P" && find . -type f ! -name SHA256SUMS | sed 's|^\./||' | LC_ALL=C sort > "$OUT/extracted.txt" && awk '{print $2}' SHA256SUMS | LC_ALL=C sort | diff -q - "$OUT/extracted.txt" >/dev/null ) || fail "SHA256SUMS does not list exactly the shipped files"
echo "ok   sha256sum -c SHA256SUMS: $(wc -l < "$P/SHA256SUMS") files OK, no missing, none unlisted"
( cd "$P" && sha256sum -c --quiet SHA256SUMS.dist && awk '{print $2}' SHA256SUMS.dist | LC_ALL=C sort | diff -q - <(grep -vx SHA256SUMS.dist "$OUT/extracted.txt") >/dev/null ) || fail "SHA256SUMS.dist does not list exactly the shipped files"
echo "ok   sha256sum -c SHA256SUMS.dist: $(wc -l < "$P/SHA256SUMS.dist") files OK, no missing, none unlisted"
node - "$P" <<'NODE' || fail "broken relative links in the shipped Markdown"
const fs=require('fs'),path=require('path');const root=process.argv[2];let n=0,bad=0;
const walk=(d)=>fs.readdirSync(d,{withFileTypes:true}).flatMap((e)=>e.isDirectory()?walk(path.join(d,e.name)):[path.join(d,e.name)]);
for(const f of walk(root).filter((x)=>x.endsWith('.md'))){const s=fs.readFileSync(f,'utf8').replace(/```[\s\S]*?```/g,'');
  for(const m of s.matchAll(/\]\(([^)\s]+)\)/g)){const t=m[1];if(/^(https?:|mailto:|#)/.test(t))continue;n++;const p=path.resolve(path.dirname(f),decodeURI(t.split('#')[0]));
    if(!p.startsWith(root+path.sep)||!fs.existsSync(p)){bad++;console.log('BROKEN '+path.relative(root,f)+' -> '+t);}}}
console.log(`ok   relative links in the shipped Markdown: ${n} checked, ${bad} broken`);process.exit(bad?1:0);
NODE
node - "$P" <<'NODE' || fail "internal paths or internal names in the shipped files"
// every shipped file (text or not) is scanned for paths of the build machine and for internal team / process names; any hit fails
const fs=require('fs'),path=require('path');const root=process.argv[2];
const walk=(d)=>fs.readdirSync(d,{withFileTypes:true}).flatMap((e)=>e.isDirectory()?walk(path.join(d,e.name)):[path.join(d,e.name)]);
const PATS=[/\/workspace\//,/\/home\/box\b/,/\/Users\/[A-Za-z]/,/\/root\//];   // build-machine paths
PATS.push(/DEC-GUAR[D]-/,/OUTBOUND-GATE-SPE[C]/,/da-review-log[s]/,/\/scratc[h]\//);   // references to internal design records and review scratch files (written with a character class so this file does not match itself)
PATS.push(/\b[Rr]ound \d/,/\bREVIEW [A-Z]\d/,/\b[Pp]lan [A-D]\b/,/\u00c2\u00a7/,/\bS4-\d/,/\bT-M8-/,/\/\/ ?[A-Z]{1,2}\d?:[A-Z][A-Z_]{2,}\b/);
PATS.push(/\b[Pp]lan-[A-D]\b/,/\bDA-D\d/,/\bDA C-\d/,/\bC-\d:/,/\bT-S\d/);   // more internal notation: hyphenated plan labels, design-review item labels, test-scenario labels (the regular expressions above do not match their own source text)   // internal review notation in comments and docs (round N, REVIEW C1, plan A, section signs (the UTF-8 bytes of the section sign, as the scan reads files as latin1), work-package labels, X:CODE tags)
// extra private names (one regular expression per line) from a file kept outside the repository: RC_PACK_DENYLIST=/abs/file
const DL=process.env.RC_PACK_DENYLIST;if(DL){for(const l of fs.readFileSync(DL,'utf8').split('\n').map((x)=>x.trim()))if(l&&!l.startsWith('#'))PATS.push(new RegExp(l));}
let files=0,bad=0,skipped=0;   // binary files (images) are skipped: their bytes can match a short pattern by chance
for(const f of walk(root)){const buf=fs.readFileSync(f);if(/\.(gif|png|jpe?g|webp|ico|tgz|gz)$/i.test(f)||buf.includes(0)){skipped++;continue;}files++;const s=buf.toString('latin1');s.split('\n').forEach((l,i)=>{for(const p of PATS)if(p.test(l)){bad++;if(bad<=30)console.log('INTERNAL '+path.relative(root,f)+':'+(i+1)+' '+p);}});}
console.log(`ok   internal-path / internal-name scan (${DL?'with':'without'} a private denylist): ${files} text files (${skipped} binary skipped), ${PATS.length} patterns, ${bad} hits`);process.exit(bad?1:0);
NODE
for f in bin/guard.mjs src/cli/guard-cli.mjs src/mcp/prod-host.mjs src/anchor/sink.mjs src/mcp/gate-anchor.mjs src/anchor/policy.mjs src/anchor/witness.mjs src/actuators/git-push-commits.mjs src/actuators/git-common.mjs src/actuators/api-endpoint.mjs tools/guard-anchor.mjs tools/guard-charter.mjs bin/guard-mcp.mjs bin/mcp-shell-admin.mjs tools/mcp-pin.mjs tools/guard-metrics.mjs tools/guard-approve-mcp.mjs src/mcp/approval-receiver.mjs examples/actuator-config/git.push.json.example examples/mcp-loopback-demo.mjs examples/loopback-demo.mjs examples/guard-mcp.config.json.example src/mcp/tool-table.mjs src/actuators/mcp-call.mjs src/mcp/gate-core.mjs src/mcp/upstream-client.mjs src/mcp/generic-gate.mjs src/cli/guard-mcp-cli.mjs examples/actuator-config/mcp.call.json.example docs/MCP-QUICKSTART.md docs/assets CONTRIBUTING.md presets/github-pr-guard.json presets/outbound-allowlist.json presets/refund-cap.json docs/PRESETS.md strict-check.json deploy/docker/Dockerfile deploy/docker/docker-compose.strict.yml deploy/docker/.env.example deploy/systemd/orimusu-broker.service CODE_OF_CONDUCT.md package.json; do [ -e "$P/$f" ] || fail "missing in tarball: $f"; done; echo "ok   tarball has the entry points, docs, images and community files"
for f in .tmp-run before .git test tools/run-tests.mjs tools/bench-stageA.mjs tools/check-platform-compat.mjs tools/generate-supply-chain.mjs tools/guard-live-e2e.mjs tools/live-e2e-brief.mjs; do [ ! -e "$P/$f" ] || fail "tarball contains $f"; done; echo "ok   no work files, tests or git data in the tarball"
node - "$P" <<'NODE' || fail "shipped package.json scripts / bins"
const fs=require('fs'),path=require('path');const root=process.argv[2];const j=JSON.parse(fs.readFileSync(path.join(root,'package.json'),'utf8'));let bad=0;
for(const k of ['test:core','test:mcp','pack:rc'])if(k in j.scripts){bad++;console.log('REPO-ONLY SCRIPT '+k);}
if(j.scripts.test!=='node examples/loopback-demo.mjs && node examples/mcp-loopback-demo.mjs'){bad++;console.log('npm test is not the two demos');}
for(const [n,p] of Object.entries(j.bin)){const f=path.join(root,p);if(!/^(bin|tools)\/[A-Za-z0-9._-]+\.mjs$/.test(p)||!fs.existsSync(f)||!(fs.statSync(f).mode&0o111)){bad++;console.log('BIN '+n+' '+p);}}
for(const d of ['bin','tools'])for(const n of fs.readdirSync(path.join(root,d))){const f=path.join(root,d,n);if(fs.readFileSync(f).subarray(0,2).toString()==='#!'&&!(fs.statSync(f).mode&0o111)){bad++;console.log('NOT EXECUTABLE '+d+'/'+n);}}
console.log(`ok   shipped package.json: no repository-only scripts, npm test = both demos, ${Object.keys(j.bin).length} bins under bin/ or tools/ and executable, every shebang script executable`);process.exit(bad?1:0);
NODE
cli(){ local want=$1; shift; ( cd "$P" && node bin/guard-mcp.mjs "$@" >"$OUT/cli.out" 2>"$OUT/cli.err" ); local rc=$?; [ "$rc" = "$want" ] || fail "guard-mcp $* -> rc $rc (want $want)"; }
set +e
cli 0 --help; grep -q '^usage: guard-mcp' "$OUT/cli.out" || fail "--help text"
cli 0 --version; grep -qxF "immune-guard-mcp $MCP_VERSION (package $VERSION)" "$OUT/cli.out" || fail "--version text (want the frozen MCP shell version $MCP_VERSION, docs/VERSIONING.md)"
cli 2; [ "$(head -n 1 "$OUT/cli.err")" = LAUNCH_USAGE ] && grep -q -- '--explain LAUNCH_USAGE' "$OUT/cli.err" || fail "no-argument text"
cli 0 --explain LAUNCH_USAGE; cli 0 --explain launch_usage; cli 2 --explain NO_SUCH_CODE
set -e
echo "ok   guard-mcp --help / --version (rc 0), no argument (rc 2, LAUNCH_USAGE + hint), --explain known / lowercase (rc 0), unknown (rc 2)"
gd(){ local want=$1; shift; ( cd "$P" && node bin/guard.mjs "$@" >"$OUT/gd.out" 2>"$OUT/gd.err" ); local rc=$?; [ "$rc" = "$want" ] || fail "guard $* -> rc $rc (want $want)"; }
set +e
gd 0 --help; grep -q '^guard <command>' "$OUT/gd.out" && grep -q 'guard try' "$OUT/gd.out" || fail "guard --help text"
gd 0 --version; grep -q "^guard $VERSION$" "$OUT/gd.out" || fail "guard --version text"
gd 2 frobnicate; grep -q '^Next step: ' "$OUT/gd.err" || fail "guard unknown-command text"
GW="$OUT/gw"; rm -rf "$GW"
gd 0 init --dir "$GW"; grep -q 'does NOT isolate credentials' "$OUT/gd.out" || fail "guard init: light-profile boundary notice"
gd 0 try --dir "$GW" --yes; grep -q 'journal check: OK' "$OUT/gd.out" && grep -q 'EXECUTED' "$OUT/gd.out" || fail "guard try from the tarball"
gd 0 doctor --dir "$GW"; grep -q '^result: OK' "$OUT/gd.out" || fail "guard doctor from the tarball"
gd 0 anchor verify --dir "$GW"
gd 0 mcp cards --dir "$GW"; grep -q '^no cards' "$OUT/gd.out" || fail "guard mcp cards from the tarball"
gd 2 mcp wrap-config; grep -q 'GUARD_USAGE' "$OUT/gd.err" || fail "guard mcp wrap-config without --config"
gd 0 up --dir "$GW"; GPID=$(cat "$GW/run/broker.pid"); gd 0 down --dir "$GW"; [ ! -e "/proc/$GPID" ] || fail "guard down left the Broker running"
[ -x "$P/bin/guard.mjs" ] || fail "bin/guard.mjs is not executable in the tarball"
rm -rf "$GW"
set -e
echo "ok   guard --help / --version (rc 0), unknown command (rc 2 + next step); init -> try -> doctor -> anchor verify -> mcp cards / wrap-config usage -> up -> down from the tarball; 0 processes left"
gm(){ local want=$1; shift; ( cd "$P" && node tools/guard-metrics.mjs "$@" >"$OUT/gm.out" 2>"$OUT/gm.err" ); local rc=$?; [ "$rc" = "$want" ] || fail "guard-metrics $* -> rc $rc (want $want)"; }
set +e
gm 0 --help; grep -q '^usage: guard-metrics' "$OUT/gm.out" || fail "guard-metrics --help text"
gm 0 --version; grep -q "^guard-metrics $VERSION$" "$OUT/gm.out" || fail "guard-metrics --version text"
gm 2; grep -q '^Next step: ' "$OUT/gm.err" || fail "guard-metrics no-argument text"
gm 2 --bogus; gm 2 "$OUT/no-such-journal.jsonl"
[ -x "$P/tools/guard-metrics.mjs" ] || fail "tools/guard-metrics.mjs is not executable in the tarball"
set -e
echo "ok   guard-metrics --help / --version (rc 0), no argument / unknown option / missing input (rc 2 + next step), executable"
ap(){ local want=$1; shift; ( cd "$P" && node tools/guard-approve-mcp.mjs "$@" >"$OUT/ap.out" 2>"$OUT/ap.err" ); local rc=$?; [ "$rc" = "$want" ] || fail "guard-approve-mcp $* -> rc $rc (want $want)"; }
set +e
ap 0 --help; grep -q '^usage: guard-approve-mcp' "$OUT/ap.out" || fail "guard-approve-mcp --help text"
ap 0 --version; grep -q "^guard-approve-mcp $VERSION$" "$OUT/ap.out" || fail "guard-approve-mcp --version text"
ap 2; grep -q '^Next step: ' "$OUT/ap.err" || fail "guard-approve-mcp no-argument text"
ap 2 --bogus; ap 2 list; ap 2 list --socket relative.sock
[ -x "$P/tools/guard-approve-mcp.mjs" ] || fail "tools/guard-approve-mcp.mjs is not executable in the tarball"
set -e
echo "ok   guard-approve-mcp --help / --version (rc 0), no argument / unknown option / missing or relative --socket (rc 2 + next step), executable"
ad(){ local want=$1; shift; ( cd "$P" && node bin/mcp-shell-admin.mjs "$@" >"$OUT/ad.out" 2>"$OUT/ad.err" ); local rc=$?; [ "$rc" = "$want" ] || fail "mcp-shell-admin $* -> rc $rc (want $want)"; }
set +e
ad 0 --help; grep -q '^usage: mcp-shell-admin' "$OUT/ad.out" || fail "mcp-shell-admin --help text"
ad 0 --version; grep -qxF "mcp-shell-admin $MCP_VERSION (package $VERSION)" "$OUT/ad.out" || fail "mcp-shell-admin --version text (want the frozen MCP shell version $MCP_VERSION, docs/VERSIONING.md)"
ad 2; [ "$(cat "$OUT/ad.err")" = ADMIN_USAGE ] || fail "mcp-shell-admin no-argument contract"
( cd "$P" && IMMUNE_MCP_HINTS=1 node bin/mcp-shell-admin.mjs >"$OUT/ad.out" 2>"$OUT/ad.err" ); grep -q '^next step: run mcp-shell-admin --help' "$OUT/ad.err" || fail "mcp-shell-admin hint"
cli 0 --explain M8_RECEIVER_JOURNAL_FAILED; grep -q 'section 11' "$OUT/cli.out" || fail "--explain M8_RECEIVER_* does not point to section 11"
set -e
echo "ok   mcp-shell-admin --help / --version (rc 0), no argument (rc 2, ADMIN_USAGE; hint with IMMUNE_MCP_HINTS=1); --explain M8_RECEIVER_* -> section 11"
W3=$(cd "$P" && find . -iname '*prod-window*' -o -iname '*window-3*' -o -iname '*window3*' -o -iname 'GO-PROD*' | wc -l)
[ "$W3" = 0 ] || fail "the tarball contains $W3 production-window file(s)"
echo "ok   0 production-window files in the tarball"
( cd "$P" && find . | LC_ALL=C sort ) > "$OUT/tree-before.txt"
( cd "$P" && node examples/mcp-loopback-demo.mjs > "$OUT/mcp-demo.out" 2>&1 ) || fail "mcp-loopback-demo (see $OUT/mcp-demo.out)"
[ ! -e "$P/.tmp-run" ] || fail "mcp-loopback-demo left $P/.tmp-run behind"
echo "ok   mcp-loopback-demo from the tarball: $(tail -n 1 "$OUT/mcp-demo.out"); no .tmp-run left"
( cd "$P" && node examples/loopback-demo.mjs > "$OUT/loopback-demo.out" 2>&1 ) || fail "loopback-demo (see $OUT/loopback-demo.out)"
[ ! -e "$P/.guard-demo" ] || fail "loopback-demo left .guard-demo behind"
echo "ok   loopback-demo from the tarball: $(tail -n 1 "$OUT/loopback-demo.out")"
( cd "$P" && find . | LC_ALL=C sort ) > "$OUT/tree-after.txt"
diff "$OUT/tree-before.txt" "$OUT/tree-after.txt" > "$OUT/residue.txt" || fail "the demos changed the extracted package: $(head -3 "$OUT/residue.txt" | tr '\n' ' ')"
echo "ok   0 residue in the extracted package"
( cd "$P" && npm test > "$OUT/npm-test.out" 2>&1 ) || fail "npm test in the extracted package (see $OUT/npm-test.out)"
grep -q 'PASS' "$OUT/npm-test.out" || fail "npm test printed no PASS"
[ ! -e "$P/.tmp-run" ] && [ ! -e "$P/.guard-demo" ] && [ ! -e "$P/node_modules" ] || fail "npm test left a work directory behind"
( cd "$P" && find . | LC_ALL=C sort ) > "$OUT/tree-after-npm-test.txt"
diff "$OUT/tree-before.txt" "$OUT/tree-after-npm-test.txt" > "$OUT/residue-npm-test.txt" || fail "npm test changed the extracted package: $(head -3 "$OUT/residue-npm-test.txt" | tr '\n' ' ')"
( cd "$P" && sha256sum -c --quiet SHA256SUMS ) || fail "SHA256SUMS no longer matches after npm test"
echo "ok   npm test in the extracted package: PASS ($(grep -c PASS "$OUT/npm-test.out") PASS lines), 0 residue, SHA256SUMS still OK"
echo "RC PACK OK: $TGZ"
