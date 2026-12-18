// IMMUNE Guard: owner-side approval commands of the "guard" CLI (bin/guard.mjs), all against the workspace Broker's owner-only operations.
//   guard approve [--dir DIR] --list [--json]          the owner cards the Broker holds (operation, target, risk, expiry, escaped preview)
//   guard approve [--dir DIR] <card-id>                sign that card's statement with the owner key and approve it
//   guard approve [--dir DIR] --batch ID,ID,...        ONE signature over a batch statement (same operation kind, at most 10, no high risk)
//   guard approve [--dir DIR] --deny <card-id>         refuse the card (the same content is then refused for good)
//   guard approve [--dir DIR] --interactive | -i       one card after the other: [a]pprove / [d]eny / [s]kip / [q]uit (works with piped input)
//   guard grant issue --op KIND --target PATTERN --uses N [--ttl 2h] [--per-window SECONDS:MAX] [--max-bytes N] [--agent ID] [--dir DIR]
//   guard grant list [--json] | guard grant revoke <grant-id>
// Signing uses the workspace owner key with ssh-keygen (never handed to an agent). Nothing here prints a signature, a nonce or a key.
// Text that came from an agent (targets, previews) is shown with hidden and direction-changing characters as visible escapes.
import {spawnSync} from 'node:child_process';
import {connect} from 'node:net';
import {readFileSync,existsSync} from 'node:fs';
import {join} from 'node:path';
import {randomBytes,createHash} from 'node:crypto';
import {createInterface} from 'node:readline';
import {reviewText} from '../mcp/gate-core.mjs';
import {buildBatchStatement,BATCH_MAX,ACTUATE_MAGIC} from '../actuate-approval.mjs';
import {buildGrantStatement,parseGrantStatement,GRANT_NS,GRANT_HIGH_RISK_OPS,grantTargetProtected} from '../grant.mjs';
import {AXES} from '../actuators/index.mjs';
const sha=(b)=>createHash('sha256').update(b).digest('hex');
export const TARGET_KINDS=Object.freeze({'git.push':'git_ref','git.push_commits':'git_ref','slack.post':'slack_channel','discord.post':'discord_dest','github.release':'github_repo',
  'github.pr_create':'github_repo','http.request':'http_endpoint','mail.send':'mail_recipient','file.write':'broker_dir','file.move':'broker_dir','file.delete':'broker_dir'});
/** one line of agent-supplied text, as the owner must see it: hidden characters escaped, newlines and tabs visible, capped */
export const visible=(s,n=200)=>{const t=reviewText(String(s??'')).replace(/\n/g,'\\n').replace(/\t/g,'\\t');return t.length>n?t.slice(0,n)+'…':t;};
/** risk of a card as the Broker judges it (widening / unknown kind, money or external deletion, protected git ref) */
export function cardRisk(op,target){const ax=Object.hasOwn(AXES,op)?AXES[op]:null;return !ax||ax.widens_authority!==false||GRANT_HIGH_RISK_OPS.has(op)||grantTargetProtected(op,target,undefined)?'high':'normal';}
function expiresOf(statement){try{const s=String(statement);if(!s.startsWith(ACTUATE_MAGIC))return null;const j=JSON.parse(s.slice(ACTUATE_MAGIC.length));return typeof j.expires_at==='string'?j.expires_at:null;}catch{return null;}}
export function renderCard(c,i,n){
  const L=[(n?'['+(i+1)+'/'+n+'] ':'')+'card '+visible(c.request_id,64)+'  '+visible(c.op_kind,40)+'  risk '+cardRisk(c.op_kind,c.target_id)+(c.expired?'  EXPIRED':''),
    '  target   '+visible(c.target_id),'  expires  '+visible(expiresOf(c.statement)??'-',40)];
  if(c.facts&&typeof c.facts==='object')L.push('  facts    '+visible(Object.entries(c.facts).map(([k,v])=>k+'='+v).join(' '),160));
  if(typeof c.preview==='string')L.push('  preview  '+visible(c.preview,400));
  return L.join('\n')+'\n';
}
/** one request to the Broker socket, one answer */
export function brokerAsk(sock,msg,timeoutMs=60000){
  return new Promise((resolve)=>{let buf='';let done=false;const end=(v)=>{if(done)return;done=true;try{s.destroy();}catch{}resolve(v);};
    const s=connect(sock);s.setTimeout(timeoutMs,()=>end({ok:false,error:'BROKER_TIMEOUT'}));
    s.on('error',(e)=>end({ok:false,error:'BROKER_UNREACHABLE'}));
    s.on('connect',()=>s.write(JSON.stringify({id:1,...msg})+'\n'));
    s.on('data',(d)=>{buf+=d.toString('utf8');const i=buf.indexOf('\n');if(i>=0){let v;try{v=JSON.parse(buf.slice(0,i));}catch{v={ok:false,error:'BROKER_ANSWER_BAD'};}end(v);}});
    s.on('close',()=>end({ok:false,error:'BROKER_CLOSED'}));});
}
/** ssh-keygen -Y sign over bytes with the owner key in namespace ns -> signature text | null */
export function sshSign(key,ns,bytes){const r=spawnSync('/usr/bin/ssh-keygen',['-Y','sign','-f',key,'-n',ns,'-q'],{input:Buffer.from(bytes),stdio:['pipe','pipe','pipe'],timeout:30000});
  return r.status===0&&r.stdout&&r.stdout.length?r.stdout.toString('utf8'):null;}
const codeOf=(r)=>{const c=r&&(r.error??(Array.isArray(r.reasons)?r.reasons[0]:null));return typeof c==='string'&&/^[A-Z][A-Z0-9_]{0,63}$/.test(c)?c:'BROKER_ANSWER_BAD';};
/** approve one card -> {ok, code?} */
export async function approveOne({ask,sign,ns},card){const sig=sign(Buffer.from(card.statement,'utf8'),ns);if(!sig)return {ok:false,code:'SIGN_FAILED'};
  const r=await ask({op:'actuate_approve',request_id:card.request_id,sig});return r&&r.ok===true&&r.approved===true?{ok:true}:{ok:false,code:codeOf(r)};}
/** batch approval: builds the same batch statement the Broker builds from its own cards, signs it once -> {ok, code?, count?} */
export async function approveBatchOf({ask,sign,ns},ids){
  if(!ids.length)return {ok:false,code:'BATCH_EMPTY'};if(ids.length>BATCH_MAX)return {ok:false,code:'BATCH_TOO_LARGE'};if(new Set(ids).size!==ids.length)return {ok:false,code:'BATCH_DUPLICATE'};
  const p=await ask({op:'actuate_pending'});if(!p||p.ok!==true||!Array.isArray(p.cards))return {ok:false,code:codeOf(p)};
  const cards=ids.map((id)=>p.cards.find((c)=>c.request_id===id));if(cards.some((c)=>!c||typeof c.statement!=='string'))return {ok:false,code:'BATCH_CARD_NOT_PENDING'};
  const op=cards[0].op_kind;if(cards.some((c)=>c.op_kind!==op))return {ok:false,code:'BATCH_MIXED_OPS'};
  if(cards.some((c)=>cardRisk(c.op_kind,c.target_id)!=='normal'))return {ok:false,code:'BATCH_HIGH_RISK'};
  const bytes=buildBatchStatement({op_kind:op,cards:cards.map((c)=>({request_id:c.request_id,statement_sha256:sha(Buffer.from(c.statement,'utf8'))}))});
  const sig=sign(bytes,ns);if(!sig)return {ok:false,code:'SIGN_FAILED'};
  const r=await ask({op:'actuate_approve_batch',request_ids:ids,sig});
  return r&&r.ok===true&&r.approved===true?{ok:true,count:r.count}:{ok:false,code:codeOf(r)};
}
/** the interactive loop. input: a readable stream (a terminal or piped lines). Returns {approved, denied, skipped, failed, quit} */
export async function interactive({ask,sign,ns,input,out}){
  const tally={approved:0,denied:0,skipped:0,failed:0,quit:false};
  const p=await ask({op:'actuate_pending'});if(!p||p.ok!==true||!Array.isArray(p.cards)){out('guard approve: the Broker did not list its cards ('+codeOf(p)+').\n');tally.failed++;return tally;}
  const cards=p.cards.filter((c)=>c&&typeof c.request_id==='string'&&typeof c.statement==='string');
  if(!cards.length){out('no cards waiting\n');return tally;}
  const rl=createInterface({input,terminal:false});const it=rl[Symbol.asyncIterator]();
  try{
    outer:for(const [i,c] of cards.entries()){
      out(renderCard(c,i,cards.length));
      for(let tries=0;;tries++){
        out('[a]pprove / [d]eny / [s]kip / [q]uit: ');
        const nx=await it.next();if(nx.done){out('\nend of input: stopping (nothing else was decided)\n');tally.quit=true;break outer;}
        const a=String(nx.value).trim().toLowerCase();
        if(a==='a'||a==='approve'){if(c.expired){out('  expired: not approved (the agent must ask again)\n');tally.failed++;break;}
          const r=await approveOne({ask,sign,ns},c);if(r.ok){out('  approved\n');tally.approved++;}else{out('  not approved ('+r.code+')\n');tally.failed++;}break;}
        if(a==='d'||a==='deny'){const r=await ask({op:'actuate_reject',request_id:c.request_id});if(r&&r.ok===true&&r.rejected===true){out('  denied\n');tally.denied++;}else{out('  not denied ('+codeOf(r)+')\n');tally.failed++;}break;}
        if(a==='s'||a==='skip'||a===''){out('  skipped\n');tally.skipped++;break;}
        if(a==='q'||a==='quit'){out('  quit\n');tally.quit=true;break outer;}
        if(tries>=2){out('  skipped (no valid answer)\n');tally.skipped++;break;}
        out('  answer a, d, s or q\n');
      }
    }
  }finally{rl.close();}
  out('approved '+tally.approved+', denied '+tally.denied+', skipped '+tally.skipped+(tally.failed?', failed '+tally.failed:'')+'\n');
  return tally;
}
// ---------------------------------------------------------------- grants
const TTL_RE=/^([1-9][0-9]{0,4})(m|h|d)$/;
export function ttlMs(s){const m=TTL_RE.exec(String(s??''));if(!m)return null;const n=Number(m[1])*({m:60000,h:3600000,d:86400000}[m[2]]);return n<=7*86400000?n:null;}
/** the grant statement for the issue options (pure; the clock is passed in) -> {ok:true,text} | {ok:false,code,next} */
export function grantStatementFor(o,{now,fingerprint,agent}){
  const bad=(code,next)=>({ok:false,code,next});
  if(typeof o.op!=='string'||!Object.hasOwn(AXES,o.op))return bad('GUARD_USAGE','--op must be an operation kind (for example git.push_commits)');
  if(AXES[o.op].widens_authority!==false||GRANT_HIGH_RISK_OPS.has(o.op))return bad('GRANT_FORBIDDEN_OP','this operation kind can never be granted; approve each card instead');
  const tk=o['target-kind']??TARGET_KINDS[o.op];if(typeof tk!=='string')return bad('GUARD_USAGE','pass --target-kind for this operation kind');
  const uses=Number(o.uses);if(!Number.isInteger(uses)||uses<1||uses>1000)return bad('GUARD_USAGE','--uses must be 1..1000');
  const ttl=ttlMs(o.ttl??'2h');if(ttl===null)return bad('GUARD_USAGE','--ttl must be like 30m, 2h or 3d (at most 7d)');
  let per;if(o['per-window']!==undefined){const m=/^([0-9]{2,5}):([0-9]{1,4})$/.exec(o['per-window']);if(!m)return bad('GUARD_USAGE','--per-window must be SECONDS:MAX (for example 3600:10)');per={window_s:Number(m[1]),max:Number(m[2])};}
  let mb;if(o['max-bytes']!==undefined){mb=Number(o['max-bytes']);if(!Number.isInteger(mb)||mb<1)return bad('GUARD_USAGE','--max-bytes must be a positive integer');}
  const f={grant_id:randomBytes(16).toString('hex'),agent:o.agent??agent,op_kind:o.op,target_kind:tk,target_pattern:o.target,max_uses:uses,
    issued_at:new Date(now).toISOString(),expires_at:new Date(now+ttl).toISOString(),issuer_fingerprint:fingerprint,...(per?{per_window:per}:{}),...(mb!==undefined?{max_bytes:mb}:{})};
  const text=buildGrantStatement(f).toString('utf8');const p=parseGrantStatement(text);
  if(!p.ok)return bad(p.code,'check --target (an exact target or a pattern with *), --per-window and --max-bytes');
  return {ok:true,text,grant:f};
}
// ---------------------------------------------------------------- command entry points (called from src/cli/guard-cli.mjs)
function workspaceCtx(d,{readWorkspace,paths,fail}){const w=readWorkspace(d);const P=paths(d);
  let mode='test';try{const c=JSON.parse(readFileSync(join(P.broker,'guard-broker.json'),'utf8'));if(c&&c.approval&&c.approval.mode==='prod')mode='prod';}catch{}
  if(!existsSync(P.sock))fail('GUARD_BROKER_DOWN','start the Broker first: guard up --dir '+d);
  return {w,P,ns:mode==='prod'?'immune-guard-approve-v1':'immune-guard-test-v1',ask:(m)=>brokerAsk(P.sock,m)};}
// guard approve lists the Broker's own cards (operations sent straight to the Broker). Cards that come from an MCP client wait in other
// places, so an empty list always says where to look next.
export function otherQueues(d,P){return 'This lists the Broker\'s own cards only. Where other cards wait:\n'+
  '  - from an MCP client through guard-mcp (the guard init client config):  node tools/guard-approve-mcp.mjs list --socket '+join(P.run,'approve.sock')+'\n'+
  '  - from the generic MCP gate (guard mcp serve):                          node bin/guard.mjs mcp cards --dir '+d;}
export async function approveCmd(v,positionals,deps){const {fail,say}=deps;const d=deps.wsDir(v);const X=workspaceCtx(d,deps);
  const key=v.key??X.w.owner_key;const sign=(b,ns)=>sshSign(key,ns,b);const io={ask:X.ask,sign,ns:X.ns};
  if(v.interactive){const t=await interactive({...io,input:deps.stdin??process.stdin,out:(s)=>process.stdout.write(s)});
    if(!t.failed&&!t.approved&&!t.denied&&!t.skipped&&!t.quit)say(otherQueues(d,X.P));return t.failed?1:0;}
  if(v.list){const p=await X.ask({op:'actuate_pending'});if(!p||p.ok!==true)fail('GUARD_BROKER_REFUSED','the Broker answered '+codeOf(p)+' (guard approve runs as the Broker\'s own user)');
    const cards=(p.cards??[]).filter((c)=>c&&typeof c.request_id==='string');
    if(v.json){say(JSON.stringify({cards:cards.map((c)=>({request_id:c.request_id,op_kind:c.op_kind,target:visible(c.target_id),risk:cardRisk(c.op_kind,c.target_id),expires_at:expiresOf(c.statement),expired:!!c.expired}))}));return 0;}
    if(!cards.length){say('no cards waiting');say(otherQueues(d,X.P));}for(const [i,c] of cards.entries())process.stdout.write(renderCard(c,i,cards.length));return 0;}
  if(v.deny!==undefined){const r=await X.ask({op:'actuate_reject',request_id:v.deny});if(r&&r.ok===true&&r.rejected){say('denied');return 0;}say('not denied ('+codeOf(r)+')');return 1;}
  const ids=v.batch!==undefined?String(v.batch).split(',').map((s)=>s.trim()).filter(Boolean):positionals;
  if(!ids.length)fail('GUARD_USAGE','guard approve --list shows the cards; then guard approve <card-id>, --batch ID,ID or --interactive');
  if(ids.length>1||v.batch!==undefined){const r=await approveBatchOf(io,ids);if(r.ok){say('approved '+r.count+' cards with one signature');return 0;}say('not approved ('+r.code+'); nothing was approved');return 1;}
  const p=await X.ask({op:'actuate_pending'});const c=p&&Array.isArray(p.cards)?p.cards.find((x)=>x.request_id===ids[0]):null;
  if(!c)fail('GUARD_CARD_NOT_PENDING','guard approve --list shows the cards waiting');
  process.stdout.write(renderCard(c,0,0));const r=await approveOne(io,c);if(r.ok){say('approved');return 0;}say('not approved ('+r.code+')');return 1;}
import {isoLocal} from './guard-mcp-cards.mjs';
const tsNow=()=>isoLocal();
export async function grantCmd(sub,v,positionals,deps){const {fail,say}=deps;const d=deps.wsDir(v);const X=workspaceCtx(d,deps);
  if(sub==='list'){const r=await X.ask({op:'actuate_grant_list'});if(!r||r.ok!==true)fail('GUARD_BROKER_REFUSED','the Broker answered '+codeOf(r));
    if(v.json){say(JSON.stringify({grants:r.grants.map((g)=>({...g,target_pattern:visible(g.target_pattern)}))}));return 0;}
    say(tsNow()+'  grants registered with the Broker');if(!r.grants.length)say('no grants');for(const g of r.grants)say(g.grant_id+'  '+g.op_kind+'  '+visible(g.target_pattern)+'  '+g.uses+'/'+g.max_uses+' used  '+g.state+'  expires '+g.expires_at);return 0;}
  if(sub==='revoke'){const id=positionals[0];if(!id)fail('GUARD_USAGE','guard grant revoke <grant-id> (guard grant list shows them)');
    const r=await X.ask({op:'actuate_grant_revoke',grant_id:id,cli:'guard grant revoke'});if(r&&r.ok===true&&r.revoked){say(tsNow()+'  revoked grant '+id);return 0;}say(tsNow()+'  not revoked ('+codeOf(r)+')');return 1;}
  if(sub!=='issue')fail('GUARD_USAGE','guard grant issue | list | revoke');
  if(typeof v.target!=='string')fail('GUARD_USAGE','--target is required (for example git-commits:refs/heads/feature/*)');
  const key=v.key??X.w.owner_key;let fp=X.w.owner_fingerprint;
  const g=grantStatementFor(v,{now:Date.now(),fingerprint:fp,agent:X.w.agent});if(!g.ok)fail(g.code,g.next);
  const sig=sshSign(key,GRANT_NS,Buffer.from(g.text,'utf8'));if(!sig)fail('GUARD_SIGN_FAILED','check the owner key (a passphrase prompt needs a terminal)');
  const r=await X.ask({op:'actuate_grant_add',statement:g.text,sig,cli:'guard grant issue'});
  if(r&&r.ok===true&&r.registered){
    // --json: one line a script can read (the id the agent passes as grant_id, on an MCP shell tool or straight to the Broker)
    if(v.json){say(JSON.stringify({ok:true,at:tsNow(),grant_id:g.grant.grant_id,agent:g.grant.agent,op_kind:g.grant.op_kind,target_pattern:g.grant.target_pattern,max_uses:g.grant.max_uses,expires_at:g.grant.expires_at}));return 0;}
    say(tsNow()+'  grant issued '+g.grant.grant_id+': '+g.grant.op_kind+' on '+visible(g.grant.target_pattern)+' for '+g.grant.agent+', '+g.grant.max_uses+' uses until '+g.grant.expires_at);
    say('grant_id '+g.grant.grant_id);
    say('the agent names it as grant_id: on the MCP shell tools that take one (git_push, git_push_commits, mail_send, discord_post, http_request, github_release, slack_post), or in a request sent straight to the Broker socket. A call the grant does not cover is refused, not turned into a card');
    say('guard grant revoke '+g.grant.grant_id+' ends it');return 0;}
  if(v.json){say(JSON.stringify({ok:false,at:tsNow(),code:codeOf(r)}));return 1;}
  say(tsNow()+'  not registered ('+codeOf(r)+')');return 1;}
