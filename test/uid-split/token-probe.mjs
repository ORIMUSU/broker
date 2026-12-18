#!/usr/bin/env node
// Test harness only (S4 uid split, existing users). Runs the git.push actuator's resolveTarget() from CODE_ROOT with an https
// config whose token_path is OVERRIDDEN per case by this harness (the product has no default token path; nothing in src/ changes).
// The ref asked for is NOT in the configured refs, so a token that passes every file check ends at GIT_UNKNOWN_REF: no git
// process is started and nothing is sent (resolveTarget reads the token file in conf() before the ref check, and runs
// ls-remote only after it). Prints one JSON line per case: {case, uid, code}. Never prints a token, a path's content, or a URL.
//   node token-probe.mjs <abs code root> <abs work dir (need not exist)> <case>=<abs token path> ...
import {isAbsolute,join} from 'node:path';
import {pathToFileURL} from 'node:url';
const [root,work,...cases]=process.argv.slice(2);
const usage=()=>{process.stderr.write('usage: token-probe.mjs <abs code root> <abs work> name=/abs/token ...\n');process.exit(2);};
if(!root||!isAbsolute(root)||!work||!isAbsolute(work)||!cases.length)usage();
const {resolveTarget}=await import(pathToFileURL(join(root,'src/actuators/git-push.mjs')).href);
const HOST='127.0.0.1:9',REPO='own/repo.git';
for(const c of cases){const i=c.indexOf('=');if(i<1||!isAbsolute(c.slice(i+1)))usage();
  const cfg={remote:`https://${HOST}/${REPO}`,allow_host:HOST,allow_repo:REPO,token_path:c.slice(i+1),work,refs:['refs/heads/trial']};
  let code;try{const r=await resolveTarget({request_id:'0'.repeat(32),op_kind:'git.push',agent:'agent:probe',args:{ref:'refs/heads/not-configured',path:'notes/probe.txt',content:'probe'}},{config:cfg});
    code=r&&r.ok===true?'RESOLVED_UNEXPECTED':String(r&&r.code);}catch(e){code='THREW';}
  process.stdout.write(JSON.stringify({case:c.slice(0,i),uid:process.getuid(),code})+'\n');}
