#!/usr/bin/env node
// Test runner: every test/*.test.mjs, every test/conformance/**/*.test.mjs and every test/mcp/*.test.mjs (the MCP shell), through node --test.
//   node tools/run-tests.mjs [--concurrency N (1..2, default 1)] [--suite all|core|mcp (default all)] [extra node --test args]
//   (npm test runs the same command in the repository; the release tarball ships no tests and its npm test runs the two demos)
// Output goes to the terminal only. Exit code = node --test's.
import {readdirSync,existsSync,statSync,mkdirSync,accessSync,realpathSync,constants} from 'node:fs';
import {join,resolve,dirname,relative} from 'node:path';
import {fileURLToPath} from 'node:url';
import {spawnSync} from 'node:child_process';
const ROOT=resolve(dirname(fileURLToPath(import.meta.url)),'..');
const args=process.argv.slice(2);let conc=1;
const i=args.indexOf('--concurrency');if(i>=0){conc=Number(args[i+1]);args.splice(i,2);}
if(!Number.isInteger(conc)||conc<1||conc>2){console.error('run-tests: --concurrency must be 1 or 2. Next step: pass --concurrency 1 or 2.');process.exit(2);}
let suite='all';const si=args.indexOf('--suite');if(si>=0){suite=args[si+1];args.splice(si,2);}
if(!['all','core','mcp','http','remote','deploy','presets','matrix'].includes(suite)){console.error('run-tests: --suite must be all, core, mcp, http, remote, deploy, presets or matrix. Next step: pass one of them.');process.exit(2);}
const [maj,min]=process.versions.node.split('.').map(Number);
if(maj<22||(maj===22&&min<15)){console.error(`run-tests: Node ${process.versions.node} is too old: the Broker and the MCP shell need Node >= 22.15. Next step: install Node 22.15 or newer (node --version) and run again.`);process.exit(2);}
const walk=(d)=>existsSync(d)?readdirSync(d).sort().flatMap((n)=>{const p=join(d,n);return statSync(p).isDirectory()?walk(p):n.endsWith('.test.mjs')?[p]:[];}):[];
const top=(d)=>existsSync(d)?readdirSync(d).filter((n)=>n.endsWith('.test.mjs')).sort().map((n)=>join(d,n)):[];
const core=[...top(join(ROOT,'test')),...walk(join(ROOT,'test','conformance'))];const mcp=top(join(ROOT,'test','mcp'));const http=top(join(ROOT,'test','http'));const remote=top(join(ROOT,'test','remote'));const deploy=top(join(ROOT,'test','deploy'));const presets=top(join(ROOT,'test','presets'));const matrix=top(join(ROOT,'test','matrix'));
const files=suite==='core'?core:suite==='mcp'?mcp:suite==='http'?http:suite==='remote'?remote:suite==='deploy'?deploy:suite==='presets'?presets:suite==='matrix'?matrix:[...core,...mcp,...http,...remote,...deploy,...presets,...matrix];
if(!files.length){console.error('run-tests: no test files here. The test suite ships in the source repository only, not in the release tarball.\nNext step: in an extracted tarball run npm test (it runs both demos), or run this from a clone of the repository.');process.exit(2);}
// test scratch lives in <checkout>/.tmp-run (never /tmp; ignored by git). The runner sets TMPDIR to it itself (rc8) and stops when it cannot:
// the directory must exist (or be created), be writable, and really be inside the checkout (not a symlink that leaves it).
const TMP=join(ROOT,'.tmp-run');
try{mkdirSync(TMP,{recursive:true});accessSync(TMP,constants.W_OK);
  const inside=realpathSync(TMP),want=join(realpathSync(ROOT),'.tmp-run');if(inside!==want)throw Error('it resolves to '+inside+', outside the checkout');}
catch(e){console.error('run-tests: cannot use '+TMP+' as TMPDIR ('+(e&&e.message?e.message:e)+'). Next step: make .tmp-run in the checkout a real writable directory (not a symlink out of it) and run again.');process.exit(2);}
const r=spawnSync(process.execPath,['--test',`--test-concurrency=${conc}`,...args,...files.map((f)=>relative(ROOT,f))],{cwd:ROOT,stdio:'inherit',env:{...process.env,TMPDIR:TMP}});
process.exit(r.status??1);
