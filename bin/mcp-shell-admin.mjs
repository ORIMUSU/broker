#!/usr/bin/env node
// IMMUNE Guard MCP shell — admin command (manual only). Usage:
//   mcp-shell-admin release-stale-lock <config-path> | mcp-shell-admin store-usage <config-path>
//   mcp-shell-admin owner-clear <config-path> <statement-file> <signature-file>
//   mcp-shell-admin --help | -h | --version | -v      (exit 0)
// Production wiring: the loader (root-owned signer files and all), the production release / usage / owner clear (real uid, rootUid 0, real clock, real /proc,
// real ssh-keygen). Writes the result and exits with its rc (failure: one code line on stderr, empty stdout, rc 2).
// Human help: when stderr is a terminal (or IMMUNE_MCP_HINTS=1) a refusal code line is followed by "cause:" and "next step:" lines
// (fixed text per code, never a path or a value); the one-line machine contract is unchanged otherwise.
import {runAdmin} from '../src/mcp/admin.mjs';
import {runOwnerClear,readInputFile} from '../src/mcp/admin-clear.mjs';
import {loadConfigForStartup} from '../src/mcp/config.mjs';
import {releaseStaleLock} from '../src/mcp/lock-admin-prod.mjs';
import {storeUsage} from '../src/mcp/store-usage-prod.mjs';
import {ownerClear} from '../src/mcp/owner-clear-prod.mjs';
import {hintFor} from '../src/mcp/hints.mjs';
import {SERVER_VERSION} from '../src/mcp/tool-table.mjs';
import {readFileSync} from 'node:fs';
const USAGE=`usage: mcp-shell-admin <command> <arguments>   (manual admin commands of the guard-mcp shell; paths are absolute)

  release-stale-lock <config-path>     remove the single-instance lock left by a crashed shell (refused while the shell runs)
  store-usage <config-path>            print the block store's event count and cap (writes nothing)
  owner-clear <config-path> <statement-file> <signature-file>
                                       clear a blocked re-request with the owner's signed IMMUNE-CLEAR-v1 statement
  -h, --help                           this text
  -v, --version                        print the shell version and the package version

A refusal prints one code line on stderr and exits 2; "guard-mcp --explain <CODE>" prints its cause and next step.
See docs/MCP-QUICKSTART.md, sections 6 "Config file" and 8 "Errors and fixes".
`;
const argv=process.argv.slice(2);
if(argv.length===1&&(argv[0]==='--help'||argv[0]==='-h')){process.stdout.write(USAGE);process.exit(0);}
if(argv.length===1&&(argv[0]==='--version'||argv[0]==='-v')){const pkgVersion=JSON.parse(readFileSync(new URL('../package.json',import.meta.url),'utf8')).version;process.stdout.write(`mcp-shell-admin ${SERVER_VERSION} (package ${pkgVersion})\n`);process.exit(0);}
const r=argv[0]==='owner-clear'
  ?await runOwnerClear(argv,{load:loadConfigForStartup,readInput:readInputFile,clear:ownerClear})
  :runAdmin(argv,{load:loadConfigForStartup,release:releaseStaleLock,usage:storeUsage});
if(r.stdout)process.stdout.write(r.stdout);if(r.stderr)process.stderr.write(r.stderr);
if(r.rc!==0&&(process.stderr.isTTY||process.env.IMMUNE_MCP_HINTS==='1')&&typeof r.stderr==='string'&&/^[A-Z][A-Z0-9_]{0,63}\n$/.test(r.stderr)){
  const h=hintFor(r.stderr.trim());if(h)process.stderr.write(`cause: ${h.cause}\nnext step: ${h.next}\n`);}
process.exitCode=r.rc;
