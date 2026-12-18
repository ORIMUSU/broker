// guard journal policy: the policy changes the Broker journaled (delegations file, Broker settings at start, grants issued and revoked),
// with the chain check of the whole journal first. Read only. Times are shown with this machine's UTC offset.
import {existsSync,readFileSync} from 'node:fs';
import {join} from 'node:path';
import {spawnSync} from 'node:child_process';
import {isoLocal} from './guard-mcp-cards.mjs';
const TYPES=new Set(['policy-change','grant','grant-revoke']);
const short=(h)=>typeof h==='string'?h.slice(0,16):'none';
const vis=(s)=>String(s??'').replace(/[\u0000-\u001f\u007f-\u009f\u2028\u2029\u202a-\u202e\u2066-\u2069]/g,'?').slice(0,200);
const who=(a)=>a&&typeof a==='object'?'uid '+(a.uid??'?')+(a.user?' ('+vis(a.user)+')':'')+(a.cli?' via '+vis(a.cli):''):'uid ? (not recorded)';
const when=(x)=>{const t=Date.parse(x.at);return Number.isFinite(t)?isoLocal(new Date(t)):'?';};
const del=(sign,x)=>{const r=x.record??{};return '    '+sign+' '+short(x.delegation_sha)+'  '+vis(r.op_kind)+'  '+vis(r.agent)+'  '+vis(r.target&&(r.target.id??r.target.id_pattern))+'  approval '+vis(r.approval)+'  expires '+vis(r.expires_at);};
export function lines(x){const at=when(x);const out=[];
  if(x.type==='policy-change'&&x.what==='delegations'){out.push(at+'  seq '+x.seq+'  delegations '+short(x.before_sha256)+' -> '+short(x.after_sha256)+'  ('+vis(x.status)+')  file owner '+who(x.actor)+(x.file&&x.file.mtime?'  file modified '+isoLocal(new Date(x.file.mtime)):''));
    for(const a of x.added??[])out.push(del('+',a));for(const r of x.removed??[])out.push(del('-',r));if(!(x.added??[]).length&&!(x.removed??[]).length)out.push('    (no delegation added or removed)');}
  else if(x.type==='policy-change'&&x.what==='broker-settings'){out.push(at+'  seq '+x.seq+'  Broker settings at start, by '+who(x.actor));
    const ch=x.changed&&typeof x.changed==='object'?Object.entries(x.changed):[];for(const [k,v] of ch)out.push('    ~ '+vis(k)+'  '+short(v&&v.before)+' -> '+short(v&&v.after));if(!ch.length)out.push('    (first record)');}
  else if(x.type==='grant')out.push(at+'  seq '+x.seq+'  grant issued '+vis(x.grant_id)+'  '+vis(x.op_kind)+' on '+vis(x.target_pattern)+'  for '+vis(x.agent)+'  '+x.max_uses+' uses until '+vis(x.expires_at)+'  by '+who(x.actor));
  else if(x.type==='grant-revoke')out.push(at+'  seq '+x.seq+'  grant revoked '+vis(x.grant_id)+'  by '+who(x.actor));
  return out;}
export function journalPolicy(v,{fail,say,wsDir,readWorkspace,paths,ROOT}){
  const d=wsDir(v);readWorkspace(d);const P=paths(d);const f=join(P.broker,'actuator-journal.jsonl');
  if(!existsSync(f))fail('GUARD_JOURNAL_MISSING','the Broker has not written its journal yet ('+f+'); start it with guard up --dir '+d);
  const r=spawnSync(process.execPath,[join(ROOT,'tools','guard-anchor.mjs'),'verify','--journal',f,'--key',join(P.broker,'evidence-hmac.key'),'--json'],{encoding:'utf8'});
  let o=null;try{o=JSON.parse(r.stdout);}catch{}
  const chain=o?{ok:o.ok===true,code:o.ok===true?null:(o.code??'JOURNAL_CHECK_FAILED'),lines:o.lines??null}:{ok:false,code:'JOURNAL_CHECK_FAILED',lines:null};
  let rows=[];try{rows=readFileSync(f,'utf8').split('\n').filter(Boolean).map((l)=>{try{return JSON.parse(l);}catch{return null;}}).filter((x)=>x&&TYPES.has(x.type));}catch{fail('GUARD_JOURNAL_UNREADABLE','run this as the Broker\'s user (the journal is private to it): '+f);}
  if(v.json){say(JSON.stringify({at:isoLocal(),journal:f,chain,changes:rows.map(({mac,...x})=>x)}));return chain.ok?0:1;}
  say(isoLocal()+'  policy changes journaled by the Broker ('+f+')');
  say(chain.ok?'journal chain and anchor: OK ('+chain.lines+' lines); every line below is covered by it':'journal chain check FAILED ('+chain.code+'): the lines below cannot be trusted');
  if(!rows.length)say('no policy changes journaled yet');for(const x of rows)for(const l of lines(x))say(l);
  say('who: the OS user and program this machine saw (for a delegations file edit, the file owner), not a person');
  return chain.ok?0:1;}
