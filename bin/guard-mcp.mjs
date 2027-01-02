#!/usr/bin/env node
// IMMUNE Guard MCP shell — launcher. Usage: guard-mcp <config-path> | guard-mcp --explain <CODE> | guard-mcp --help | guard-mcp --version
// Production wiring (src/mcp/launcher-prod.mjs, no options): config -> guard_host_uids -> owner-clear verifier set-up -> Guard wiring
// (config guard_wiring -> root-owned, pinned s4 checkout + host module; none -> HOST_WIRING_NOT_IMPLEMENTED) -> single-instance lock -> block store
// -> nonce store + cross-check -> the s4 Guard (production mode only) -> pinned tool table -> Guard host -> block gate -> MCP server -> stdio.
// Fail-closed: a refusal writes ONE code line to stderr, nothing to stdout, and exits 2; every wiring refusal happens before the lock or a store is touched.
// Human help: when stderr is a terminal (or IMMUNE_MCP_HINTS=1) a refusal is followed by "cause:" and "next step:" lines (fixed text per code,
// never a path or a value from the config); `guard-mcp --explain <CODE>` prints them for any code. A launch with no argument, or with an
// unknown option, always adds one explanation line after the code line (there is no config yet, so nothing can be echoed).
import {hintFor,isKnownCode,knownCodeList} from '../src/mcp/hints.mjs';
import {SERVER_NAME,SERVER_VERSION} from '../src/mcp/tool-table.mjs';
import {checkSupportedOs} from '../src/platform.mjs';
import {readFileSync} from 'node:fs';
const argv=process.argv.slice(2);
const USAGE=`usage: guard-mcp <absolute path of the config file>
       guard-mcp --explain <CODE>   print the cause and the next step for a refusal code (case-insensitive)
       guard-mcp --help | -h        this text
       guard-mcp --version | -v     print the shell version and the package version
The MCP client starts guard-mcp as a stdio server; see docs/MCP-QUICKSTART.md for client and config examples.
Try it first without any setup: node examples/mcp-loopback-demo.mjs
`;
const a0=argv[0];
if(argv.length===1&&(a0==='--help'||a0==='-h')){process.stdout.write(USAGE);process.exit(0);}
if(argv.length===1&&(a0==='--version'||a0==='-v')){const pkgVersion=JSON.parse(readFileSync(new URL('../package.json',import.meta.url),'utf8')).version;process.stdout.write(`${SERVER_NAME} ${SERVER_VERSION} (package ${pkgVersion})\n`);process.exit(0);}
if(a0==='--explain'){
  const code=typeof argv[1]==='string'?argv[1].trim().toUpperCase():'';
  if(argv.length!==2||!code){process.stderr.write('usage: guard-mcp --explain <CODE>\n'+(argv.length===1?`known codes: ${knownCodeList().join(', ')}\nexample: guard-mcp --explain LAUNCH_USAGE (all codes: docs/MCP-QUICKSTART.md, section 8 "Errors and fixes")\n`:''));process.exit(2);}
  if(!isKnownCode(code)){process.stderr.write(`unknown code: ${/^[A-Z0-9_]{1,64}$/.test(code)?code:'(not a code)'}\nknown codes: ${knownCodeList().join(', ')}\nsee docs/MCP-QUICKSTART.md, section 8 "Errors and fixes"\n`);process.exit(2);}
  const h=hintFor(code);process.stdout.write(`${code}\ncause: ${h.cause}\nnext step: ${h.next}\n`);process.exit(0);}
{const os=checkSupportedOs();if(!os.ok){process.stderr.write(os.code+'\n'+os.next+'\n');process.exit(2);}}
if(argv.length===0||(argv.length===1&&a0.startsWith('-'))){
  process.stderr.write(`LAUNCH_USAGE\n${argv.length===0?'no config path given':'unknown option'}: guard-mcp needs the absolute path of its config file; run "guard-mcp --help" or "guard-mcp --explain LAUNCH_USAGE"\n`);process.exit(2);}
{const [a,b]=process.versions.node.split('.').map(Number);if(a<22||(a===22&&b<15)){process.stderr.write('STARTUP_NODE_TOO_OLD\n');
  if(process.stderr.isTTY||process.env.IMMUNE_MCP_HINTS==='1'){const h=hintFor('STARTUP_NODE_TOO_OLD');process.stderr.write(`cause: ${h.cause}\nnext step: ${h.next}\n`);}process.exit(2);}}
const human=process.stderr.isTTY||process.env.IMMUNE_MCP_HINTS==='1';
if(human){const w=process.stderr.write.bind(process.stderr);let first=true;
  process.stderr.write=(chunk,...r)=>{const ok=w(chunk,...r);const s=String(chunk);
    if(first&&/^[A-Z][A-Z0-9_]{0,63}\n$/.test(s)){first=false;const h=hintFor(s.trim());if(h)w(`cause: ${h.cause}\nnext step: ${h.next}\n`);}return ok;};}
const {runShell}=await import('../src/mcp/launcher-prod.mjs');
await runShell(argv);
