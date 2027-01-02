// guard journal policy: the policy changes the Broker journaled (delegations file, Broker settings at start, grants issued and revoked),
// with the chain check of the whole journal first. Read only. Times are shown with this machine's UTC offset.
import {existsSync,lstatSync,readFileSync} from 'node:fs';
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

/** guard journal gate: verify the HMAC journal that the MCP gate and the HTTP surface share. Read only. */
export async function journalGate(v,{fail,say,wsDir}){
  const [{gatePaths},{inspectGateHmacJournal}]=await Promise.all([import('../mcp/generic-gate.mjs'),import('../mcp/gate-hmac-journal.mjs')]);
  const d=wsDir(v);const P=gatePaths(d);
  if(!existsSync(P.g))fail('GUARD_JOURNAL_MISSING','there is no MCP gate in '+d+' (guard mcp wrap-config makes one)');
  const {unfinished,present,...chain}=inspectGateHmacJournal(P);
  if(v.json){say(JSON.stringify({at:isoLocal(),journal:P.hmacJournal,present,chain,unfinished}));return chain.ok?0:1;}
  say('gate journal '+P.hmacJournal);
  if(!present){say('none yet (the MCP gate and guard http-serve write it)');return 0;}
  if(!chain.ok){say('journal check FAILED ('+chain.code+(chain.bad_seq?' at entry '+chain.bad_seq:'')+'): keep the file as it is for review; run this as the user that runs the gate');return 1;}
  say('HMAC chain: OK ('+chain.count+' entries'+(chain.sealed_segments?', '+chain.sealed_segments+' sealed segment(s) included':'')+')');
  for(const u of unfinished)say('  no recorded outcome for entry '+u.seq+' ('+vis(u.at)+', '+vis(u.server)+'/'+vis(u.tool)+(u.card_id?', card '+vis(u.card_id):'')+'): still running, or interrupted after it may have run');
  return 0;}

/** the 'gate journal' row of guard doctor (light and strict); no row without a gate journal.
 *  separateUsers: in the strict layout the checker may be another user than the gate's, who then cannot read the journal. */
export async function doctorGateJournal(d,add,{separateUsers=false,uid=process.getuid(),lstat=lstatSync}={}){
  const g=join(d,'mcp-gate');let st;try{st=lstat(g);}catch(e){if(e&&e.code==='ENOENT')return;st=null;}
  if(separateUsers&&st&&st.uid!==uid){add('WARN','gate journal','not checked: '+g+' belongs to uid '+st.uid,'run guard journal gate --dir '+d+' as uid '+st.uid);return;}
  const [{gatePaths},{inspectGateHmacJournal}]=await Promise.all([import('../mcp/generic-gate.mjs'),import('../mcp/gate-hmac-journal.mjs')]);
  const r=inspectGateHmacJournal(gatePaths(d));
  if(r.present)add(!r.ok?'FAIL':r.unfinished.length?'WARN':'PASS','gate journal',r.ok?'HMAC chain OK ('+r.count+' entries)'+(r.unfinished.length?'; '+r.unfinished.length+' execution(s) without a recorded outcome':''):r.code+(r.bad_seq?' at entry '+r.bad_seq:''),'run guard journal gate --dir '+d+(r.ok?' for the entries':' as the user that runs the gate'));}

export const BUNDLE_USAGE='guard evidence export [--dir DIR] --out BUNDLE [--only JOURNAL,...] [--key FILE] [--json]\nguard evidence verify --from BUNDLE --pubkey FILE [--json]';
/** guard evidence export|verify: a redacted, owner-signed copy of the workspace journals */
export async function evidenceCmd(rest,{fail,say,wsDir}){
  const sub=rest[0],s={type:'string'},f={type:'boolean'};
  const O={export:{dir:s,out:s,only:s,key:s,json:f},verify:{from:s,pubkey:s,json:f}};
  if(!Object.hasOwn(O,sub??''))fail('GUARD_USAGE',BUNDLE_USAGE);
  const {parseArgs}=await import('node:util');
  let v;try{v=parseArgs({args:rest.slice(1),allowPositionals:false,options:O[sub]}).values;}catch(e){fail('GUARD_USAGE',String(e.message).split('\n')[0]+'\n'+BUNDLE_USAGE);}
  if(sub==='export'?!v.out:!v.from||!v.pubkey)fail('GUARD_USAGE',BUNDLE_USAGE);
  const dir=sub==='export'?wsDir(v):null;
  const m=await import('../security/evidence-bundle.mjs');
  let r;try{r=sub==='export'?await m.exportEvidenceBundle({dir,out:v.out,key:v.key??null,only:v.only===undefined?null:v.only.split(',')}):m.verifyEvidenceBundle({from:v.from,pubkey:v.pubkey});}
  catch(e){const c=e?.code;
    if(typeof c==='string'&&c.startsWith('BACKUP_'))fail('EVIDENCE_'+c.slice(7),e.detail||e.message);
    if(c==='ENOENT'||c==='ENOTDIR'||c==='EACCES')fail('EVIDENCE_PATH_BAD',e.path??e.message);
    if(typeof c==='string'&&/^(EVIDENCE_|MCP_|KILL_SWITCH_|ACTUATOR_|IDENTITY_)/.test(c))fail(c,e.detail||e.message||c);
    throw e;}
  if(v.json){say(JSON.stringify(r));return 0;}
  say(sub==='export'?'evidence bundle written to '+r.bundle+' ('+r.redacted+' values redacted; no journal keys)':'evidence bundle OK: signed at '+r.created_at);
  for(const j of r.journals)say('  '+j.journal+'  '+j.rows+' rows, '+j.redacted+' redacted');
  return 0;}
