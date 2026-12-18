// Conformance fixture for git.push_commits (test side only). Counterparty = a local bare repository (receive.denyNonFastForwards)
// with one initial commit on refs/heads/trial. An agent-side clone makes one commit per text (notes/<hash>.txt, fixed dates) on the
// current remote tip and hands it over as a git bundle; the same text on the same repository gives the same args (memoised), so a
// request asked again names the same new tip. preview(text) resolves to the card text the Broker builds for those args right now.
// Behaviours via the actuator's test_only fault seam: 'error_created' (pushed, answer lost), 'hang_created' (pushed, no answer).
// records = commits on the ref after the initial one. tamper() = the ref is reset to the initial commit. stop() = the repository goes away.
import {mkdtempSync,chmodSync,writeFileSync,mkdirSync,renameSync,readFileSync} from 'node:fs';
import {spawnSync} from 'node:child_process';
import {join,dirname} from 'node:path';
import {createHash} from 'node:crypto';
import {brokerWith} from './github.release.mjs';
import * as act from '../../src/actuators/git-push-commits.mjs';
const REF='refs/heads/trial';const h=(t)=>createHash('sha256').update(t).digest('hex').slice(0,12);
export const ENV={PATH:'/usr/bin:/bin',HOME:'/nonexistent',GIT_CONFIG_NOSYSTEM:'1',GIT_CONFIG_GLOBAL:'/dev/null',GIT_AUTHOR_NAME:'t',GIT_AUTHOR_EMAIL:'t@t.invalid',GIT_COMMITTER_NAME:'t',GIT_COMMITTER_EMAIL:'t@t.invalid',
  GIT_AUTHOR_DATE:'2026-01-01T00:00:00Z',GIT_COMMITTER_DATE:'2026-01-01T00:00:00Z'};
export const git=(args,o={})=>{const r=spawnSync('/usr/bin/git',args,{env:ENV,input:o.input,encoding:o.buffer?undefined:'utf8',cwd:o.cwd??'/'});if(r.status!==0)throw Error('git '+args.join(' ')+': '+r.stderr);return o.buffer?r.stdout:r.stdout.trim();};
const g=(dir,args,input)=>git(['--git-dir='+dir,...args],{input});
/** an agent-side clone of bare: commit(files, msg, {onto}) -> sha on a local branch; bundle(sha, base|null) -> base64 */
export function agentClone(bare,dir){git(['clone','-q','--no-tags',bare,dir]);
  const run=(args,o)=>git(['-C',dir,...args],o);
  return {dir,run,
    fetch:()=>run(['fetch','-q','origin']),
    tip:(ref)=>{try{return run(['rev-parse','--verify','--quiet','refs/remotes/origin/'+ref.replace(/^refs\/heads\//,'')]);}catch{return null;}},
    commit(files,msg,{onto}={}){if(onto)run(['checkout','-q','--detach',onto]);
      for(const [p,c] of Object.entries(files)){const f=join(dir,p);mkdirSync(dirname(f),{recursive:true});writeFileSync(f,c);run(['add','--',p]);}
      run(['commit','-q','--allow-empty','-m',msg]);return run(['rev-parse','HEAD']);},
    bundle(sha,base){const name='refs/heads/b-'+sha.slice(0,12);run(['update-ref',name,sha]);const f=join(dir,'..',h(dir+sha)+'.bundle');
      run(['bundle','create','-q',f,name,...(base?['^'+base]:[])]);return readFileSync(f).toString('base64');}};
}
export const fact={name:'chars',limit:500};
export const target={kind:'git_ref',id:'git-commits:'+REF};
let cur=null;   // the counterparty the harness made last (each test starts its own)
export const args=(text)=>{if(!cur)throw Error('no counterparty');const m=cur.memo.get(text);if(m)return m;
  cur.agent.fetch();const tip=cur.agent.tip(REF);
  const sha=cur.agent.commit({['notes/'+h(text)+'.txt']:text+'\n'},'note '+h(text),{onto:tip});
  const a={ref:REF,new_sha:sha,bundle:cur.agent.bundle(sha,tip)};cur.memo.set(text,a);return a;};
export const argsOtherTarget=(text)=>({...args(text),ref:'refs/heads/other'});
export const preview=async(text)=>{const rt=await act.resolveTarget({request_id:'preview',op_kind:'git.push_commits',agent:'agent:c1',args:args(text)},{config:cur.cfg});return rt.ok?rt.plan.body.content:'';};
function repo(base,behaviours){const d=mkdtempSync(join(base,'fxc-'));chmodSync(d,0o700);const bare=join(d,'remote.git');
  git(['init','-q','--bare',bare]);g(bare,['config','receive.denyNonFastForwards','true']);
  const blob=g(bare,['hash-object','-w','--stdin'],'trial\n');const tree=g(bare,['mktree'],'100644 blob '+blob+'\tREADME\n');
  const first=g(bare,['commit-tree',tree,'-m','initial']);g(bare,['update-ref',REF,first]);
  const fault=join(d,'faults.json');writeFileSync(fault,JSON.stringify(behaviours),{mode:0o600});
  const cfg={bare,work:join(d,'broker-work.git'),refs:[REF],test_only:true,test_fault_file:fault};
  const records=()=>{try{return Number(g(bare,['rev-list','--count',REF]))-1;}catch{return 0;}};
  cur={cfg,memo:new Map(),agent:agentClone(bare,join(d,'agent'))};
  return {cfg,records,stop:()=>{try{renameSync(bare,bare+'.stopped');}catch{}},tamper:async()=>{try{g(bare,['update-ref',REF,first]);return true;}catch{return false;}}};}
export async function counterparty(base,behaviours=['ok']){const r=repo(base,behaviours);return {ctxFor:()=>({config:r.cfg}),records:r.records,canary:'no-secret-in-local-git',stop:r.stop,tamper:r.tamper};}
export async function brokerCounterparty(base,behaviours=['ok']){const r=repo(base,behaviours);return {dir:brokerWith(base,'git.push_commits',r.cfg),records:r.records,canary:r.cfg.bare,stop:r.stop};}
