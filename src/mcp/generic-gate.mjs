// The generic MCP gate: one stdio MCP server that an MCP client starts instead of an upstream MCP server
// (guard mcp serve --dir DIR --server NAME). It starts the upstream itself (src/mcp/upstream-client.mjs), shows the client only the
// upstream tools that the owner pinned and did not classify DENY, and decides every tools/call by the tool's level:
//   ALLOW    relayed; an audit line (tool, argument digest, result digest)
//   LOGGED   an audit line before (intent) and after (result), then relayed
//   APPROVE  relayed only with an owner-signed card bound to (server, tool, argument digest, pinned tool definition digest, upstream
//            start digest); without one the gate answers with a card and sends nothing upstream. A card is used once.
//   DENY     refused, nothing sent upstream; a tool the class table does not name is DENY (MCP_TOOL_UNKNOWN)
// The pin (DIR/mcp-gate/pin.json + pin.json.sig, signed by the owner with guard pin mcp) fixes each tool definition's digest, the
// level the owner decided FOR THAT DEFINITION (decisions), and the class rules. At start, on every tools/list and before every
// tools/call the live definitions are compared with the pin. A tool whose live definition is not the pinned one (changed, or never
// pinned) is UNDECIDED: the owner's earlier level is never carried over by its name. An UNDECIDED call sends nothing; it gets a review
// card that shows the definition before and after (changed fields), and runs once only with the owner's signature on that card.
// A definition that changed while the gate runs stays UNDECIDED until the owner signs a new pin (stderr MCP_TOOL_DRIFT_DETECTED,
// audit line "drift"); the changed definition is not shown in tools/list. A class rule "DENY" always wins, by name.
// Protocol: answers initialize (2024-11-05 .. 2025-11-25, echoing a version it supports) and plain requests that carry the version in
// _meta (2026-07-28: server/discover, tools/list, tools/call). Secrets from env_files go only to the upstream's environment; any
// occurrence of one in what the upstream answers is replaced before it reaches the client.
// Files: DIR/mcp-gate must be a directory of this uid with no group or other bits; gate.json, owner_signers, pin.json and pin.json.sig
// must be regular files of this uid, not symlinks and not group- or other-writable (MCP_CONFIG_SYMLINK / _NOT_OWNER / _BAD_MODE).
// owner_signers is checked and read once, at start, and kept in memory: every later signature check (pin and cards) uses those bytes,
// so replacing the file or turning it into a symlink after start changes nothing until the gate is restarted (and checks it again).
// A card carries the complete argument text (at most REVIEW_MAX characters; a larger call is refused, MCP_ARGS_TOO_LARGE_FOR_REVIEW).
import {readFileSync,existsSync,readdirSync,writeFileSync,mkdirSync,openSync,closeSync,appendFileSync,chmodSync,statSync,renameSync,unlinkSync} from 'node:fs';
import {join} from 'node:path';
import {randomBytes} from 'node:crypto';
import {canon,sha256,callContent,checkUpstream,checkClasses,classify,policySha256,upstreamEnv,upstreamSha256,toolDefSha256,sshVerify,
  checkGatePath,readGateFile,REVIEW_MAX,NS_PIN,NS_CALL,PIN_FORMAT,PIN_FORMAT_V1,CARD_FORMAT,SERVER_ID,DECISIONS,stricter,defOf,defDiff} from './gate-core.mjs';
import {connectUpstream,listTools,callTool,PROTOCOLS,DEFAULT_PROTOCOL,STATELESS_PROTOCOL} from './upstream-client.mjs';
import {safeMkdirSync} from '../safe-mkdir.mjs';
import {checkMemory,scanWrite,flagged,newRunId,clientOf,ledgerAppend,noticeText,SCAN_LIMITS,readLedger} from './memory-ops.mjs';
import {checkArgRules,evaluateArgPolicy, evaluateArgPolicyWithBudget} from './arg-policy.mjs';
import { SessionTaintTracker, classifySourceTaint } from '../security/ifc-taint.mjs';
import { CumulativeBudgetTracker } from '../security/velocity-budget.mjs';
import { RuntimeBehaviorMonitor } from '../security/runtime-monitor.mjs';
import {tryConsumeGateGrant} from './gate-grant.mjs';
import {appendGateHmacJournal,summarizeArgsSafe} from './gate-hmac-journal.mjs';
import {checkKillSwitch} from '../security/kill-switch.mjs';
import {ToolIntegrityGuard} from './tool-integrity.mjs';
import {inspectOutboundDlp,appendDlpAudit,formatDlpMessage} from '../security/dlp.mjs';
import {buildThreeSecondSummary,ApprovalCooldownTracker,checkAfterHoursLock,evaluateApprovalMinimization} from '../security/approval-ux.mjs';
import {isOutOfScopeHardDeny} from '../actuators/domain-catalog.mjs';
import {fenceToolOutput,checkTaintedForTrustedAction} from './output-fence.mjs';
export const GATE_FORMAT='immune-guard-mcp-gate-v1';
const META_VERSION='io.modelcontextprotocol/protocolVersion';
const META_GUARD='io.immune-guard/gate';
export const gatePaths=(dir)=>{const g=join(dir,'mcp-gate');return {g,config:join(g,'gate.json'),pin:join(g,'pin.json'),pinSig:join(g,'pin.json.sig'),cards:join(g,'cards'),spent:join(g,'spent'),
  audit:join(g,'audit.jsonl'),scratch:join(g,'scratch'),signers:join(g,'owner_signers'),secrets:join(g,'secrets'),wrap:join(g,'wrap'),
  defs:join(g,'defs'),denied:join(g,'denied'),deniedTargets:join(g,'denied','targets'),grants:join(g,'grants'),grantUsage:join(g,'grant-usage'),
  policyJournal:join(g,'policy-journal.jsonl'),hmacJournal:join(g,'hmac-journal.jsonl'),hmacKey:join(g,'journal.hmac.key'),memoryLedger:join(g,'memory-ledger.jsonl')};};
/** keep one tool definition as DIR/mcp-gate/defs/<sha>.json (0600, never overwritten), so a later card can show what changed */
export function saveDef(P,t){let sha;try{sha=toolDefSha256(t);}catch{return null;}
  try{safeMkdirSync(P.defs,{mode:0o700});writeFileSync(join(P.defs,sha+'.json'),canon(defOf(t))+'\n',{mode:0o600,flag:'wx'});}catch{}return sha;}
/** a kept definition, only when its content still has the digest it is named by (else null: "the earlier definition cannot be shown") */
export function loadDef(P,sha){if(typeof sha!=='string'||!/^[0-9a-f]{64}$/.test(sha))return null;
  try{const t=JSON.parse(readGateFile(join(P.defs,sha+'.json'),{max:4*REVIEW_MAX}).toString('utf8'));return toolDefSha256(t)===sha?t:null;}catch{return null;}}
/** the denial of a card, when the owner refused it (guard mcp deny) */
export function readDenial(P,id){if(!/^[0-9a-f]{32}$/.test(id))return null;try{return JSON.parse(readFileSync(join(P.denied,id),'utf8'));}catch{return existsSync(join(P.denied,id))?{}:null;}}
/** canonical hash for persistent OWNER_DENIED across restarts for a (server, tool, args_sha256) tuple */
export const deniedTargetHash=(server,tool,args_sha256)=>sha256(canon({server:String(server??''),tool:String(tool??''),args_sha256:String(args_sha256??'')}));
export function readDeniedTarget(P,server,tool,args_sha256){
  const h=deniedTargetHash(server,tool,args_sha256);const f=join(P.deniedTargets,h+'.json');
  try{const bytes=readGateFile(f,{max:16384});return JSON.parse(bytes.toString('utf8'));}catch{return null;}
}
export function recordDeniedTarget(P,card,reason,actorObj){
  if(!card||typeof card.server!=='string'||typeof card.tool!=='string'||typeof card.args_sha256!=='string')return null;
  safeMkdirSync(P.denied,{mode:0o700});safeMkdirSync(P.deniedTargets,{mode:0o700});
  const h=deniedTargetHash(card.server,card.tool,card.args_sha256);const f=join(P.deniedTargets,h+'.json');
  const rec={v:1,code:'OWNER_DENIED',do_not_retry:true,target_hash:h,card_id:card.card_id??null,server:card.server,tool:card.tool,args_sha256:card.args_sha256,at:new Date().toISOString(),reason:typeof reason==='string'?reason.slice(0,500):null,actor:actorObj??null};
  try{writeFileSync(f,JSON.stringify(rec)+'\n',{mode:0o600,flag:'wx'});}catch(e){if(!e||e.code!=='EEXIST')throw e;}
  return rec;
}
const fail=(code,detail)=>Object.assign(Error(code),{code,detail});
/** the gate config: {format, principal, owner_signers, owner_key?, card_ttl_s?, call_timeout_ms?, upstreams:{...}, classes:{...}} */
export function loadGateConfig(dir){const P=gatePaths(dir);let c;
  checkGatePath(P.g,{kind:'dir',priv:true});
  let bytes;try{bytes=readGateFile(P.config);}catch(e){if(e&&e.code&&e.code!=='MCP_CONFIG_MISSING')throw e;throw fail('MCP_GATE_CONFIG_BAD','cannot read '+P.config);}
  try{c=JSON.parse(bytes.toString('utf8'));}catch{throw fail('MCP_GATE_CONFIG_BAD','cannot read '+P.config);}
  if(!c||c.format!==GATE_FORMAT)throw fail('MCP_GATE_CONFIG_BAD','format');
  const ups={};for(const [id,s] of Object.entries(c.upstreams??{}))ups[id]=checkUpstream(id,s);checkClasses(c.classes);const memory=checkMemory(c.memory,ups);const arg_rules=checkArgRules(c.arg_rules);
  if(typeof c.owner_signers!=='string'||typeof c.principal!=='string')throw fail('MCP_GATE_CONFIG_BAD','owner_signers / principal');
  const owner_signers_bytes=readGateFile(c.owner_signers,{max:65536});
  if(!owner_signers_bytes.length)throw fail('MCP_GATE_CONFIG_BAD','owner_signers is empty');
  const ttl=Number(c.card_ttl_s??900),tmo=Number(c.call_timeout_ms??30000);
  return {...c,owner_signers_bytes,upstreams:ups,memory,arg_rules,card_ttl_s:Number.isInteger(ttl)&&ttl>=30&&ttl<=86400?ttl:900,call_timeout_ms:Number.isInteger(tmo)&&tmo>=100&&tmo<=600000?tmo:30000};}
/** the signed pin for one server: {ok:true, tools:{name:sha}} or {ok:false, code} (never throws) */
export function loadPin(dir,cfg,server){const P=gatePaths(dir);
  let bytes,sig;
  try{bytes=readGateFile(P.pin);sig=readGateFile(P.pinSig,{max:16384}).toString('utf8');}
  catch(e){return {ok:false,code:e&&e.code&&e.code!=='MCP_CONFIG_MISSING'?e.code:'MCP_TOOL_NOT_PINNED'};}
  if(!sshVerify({signersBytes:cfg.owner_signers_bytes,principal:cfg.principal,ns:NS_PIN,bytes,sigText:sig,scratchDir:P.scratch}))return {ok:false,code:'MCP_PIN_SIGNATURE_INVALID'};
  let m;try{m=JSON.parse(bytes.toString('utf8'));}catch{return {ok:false,code:'MCP_PIN_SIGNATURE_INVALID'};}
  if(m&&m.format===PIN_FORMAT_V1)return {ok:false,code:'MCP_PIN_OUTDATED'};
  const e=m&&m.format===PIN_FORMAT&&m.servers&&m.servers[server];if(!e)return {ok:false,code:'MCP_TOOL_NOT_PINNED'};
  if(e.upstream_sha256!==upstreamSha256(cfg.upstreams[server])||e.policy_sha256!==policySha256(cfg.classes,server,cfg.memory,cfg.arg_rules))return {ok:false,code:'MCP_PIN_STALE'};
  const tools=e.tools??{},dec={};for(const n of Object.keys(tools)){const x=e.decisions?.[n];dec[n]=DECISIONS.includes(x)?x:'UNDECIDED';}
  const previous={};for(const [n,x] of Object.entries(e.previous??{}))if(x&&typeof x.sha256==='string')previous[n]={sha256:x.sha256,decision:DECISIONS.includes(x.decision)?x.decision:null};
  return {ok:true,tools,decisions:dec,previous};}
/** the pin file's identity (inode, size, mtime): the gate reloads the pin when the owner signs a new one */
const pinStamp=(P)=>{try{const a=statSync(P.pin),b=statSync(P.pinSig);return [a.ino,a.size,a.mtimeMs,b.ino,b.size,b.mtimeMs].join(':');}catch{return null;}};
function auditRaw(P,o){try{appendFileSync(P.audit,JSON.stringify({at:new Date().toISOString(),...o})+'\n',{mode:0o600});}catch{}}
/** the card statement bytes (what the owner signs with guard mcp approve) */
export const cardBytes=(card)=>Buffer.from(canon(card)+'\n','utf8');
/** rc10.2 (L-26): with a memory server configured, the card of a memory write is usable only when the memory ledger has a "card" row
 *  with that card_id. Since rc10.2 the row is appended after the card got its final name, so a card left behind when the gate stopped
 *  between the rename and the append (or when the ledger failed and the card could not be removed) has no such row. Cards of servers
 *  without a memory entry for them, and of tools that are not memory writes, have no ledger row and are not checked. A ledger that cannot
 *  be read or whose chain does not verify counts as "not recorded". */
export function cardRecorded(P,cfg,c){if(!c||typeof c!=='object')return false;const mem=cfg?.memory?.[c.server];
  if(!mem||!Array.isArray(mem.write_tools)||!mem.write_tools.includes(c.tool))return true;
  let rows;try{const r=readLedger(readFileSync(P.memoryLedger,'utf8'));if(!r.ok)return false;rows=r.rows;}catch{return false;}
  return rows.some((x)=>x.decision==='card'&&x.card_id===c.card_id&&x.server===c.server);}
export function readCard(P,id){if(!/^[0-9a-f]{32}$/.test(id))return null;try{return JSON.parse(readFileSync(join(P.cards,id+'.json'),'utf8'));}catch{return null;}}

export async function serveGate({dir,server,input=process.stdin,output=process.stdout,env=process.env,killSwitchWitnessPath=null,killSwitchRequireInitialized=false,nowMs=null}){
  const P=gatePaths(dir);const cfg=loadGateConfig(dir);
  if(!SERVER_ID.test(server??'')||!cfg.upstreams[server])throw fail('MCP_UPSTREAM_UNKNOWN','no upstream "'+server+'" in '+P.config);
  for(const d of [P.cards,P.spent,P.scratch])safeMkdirSync(d,{mode:0o700});
  const spec=cfg.upstreams[server];const upSha=upstreamSha256(spec);
  // rc7: every audit line names this gate run (and, once initialize named it, the client); memory settings of this server, if any
  const run={run_id:newRunId(),started_at:new Date().toISOString(),client:null};const mem=cfg.memory?.[server]??null;
  const audit=(P_,o)=>auditRaw(P_,{run_id:run.run_id,...(run.client?{client:run.client}:{}),...o});
  let pin=loadPin(dir,cfg,server);if(!pin.ok)audit(P,{event:'pin',server,code:pin.code});
  let stamp=pinStamp(P),gen=0;
  const drifted=new Map();   // tool -> the pin generation in which its live definition left the pinned one (UNDECIDED until a new pin)
  const reloadPin=()=>{const s=pinStamp(P);if(s===stamp)return;stamp=s;pin=loadPin(dir,cfg,server);gen++;audit(P,{event:'pin-reload',server,ok:pin.ok,code:pin.ok?null:pin.code});};
  let up=null,secrets=[],live=new Map();
  const ensure=async()=>{if(up&&!up.closed)return up;const e=upstreamEnv(spec,env);secrets=e.secrets;
    up=await connectUpstream(spec,{env:e.env,timeoutMs:cfg.call_timeout_ms});return up;};
  /** re-read the upstream's tools and compare them with the pin; every difference disables the tool */
  const refresh=async()=>{const u=await ensure();const tools=await listTools(u);const m=new Map();
    for(const t of tools){if(!t||typeof t.name!=='string')continue;let d=null;try{d=toolDefSha256(t);}catch{}m.set(t.name,{def:t,sha:d});if(d)saveDef(P,t);
      if(pin.ok&&drifted.get(t.name)!==gen&&pin.tools[t.name]!==d){const why=Object.hasOwn(pin.tools,t.name)?'changed':'not_pinned';
        drifted.set(t.name,gen);audit(P,{event:'drift',server,tool:t.name,why,pinned:pin.tools[t.name]??null,live:d});
        process.stderr.write('guard-mcp-gate: MCP_TOOL_DRIFT_DETECTED '+server+'/'+t.name+' ('+why+'): the tool is UNDECIDED; a call gets a card that shows the change, until the owner pins again (guard pin mcp)\n');}}
    live=m;return m;};
  /** the level for one tool now: a class DENY wins by name; else the owner's decision for exactly the live definition (the stricter of it
   *  and the class rule), else UNDECIDED. Never the level of an earlier definition. */
  const levelOf=(n)=>{const cl=classify(cfg.classes,server,n);if(cl.tier==='DENY')return cl;const t=live.get(n);
    if(!pin.ok||!t||!t.sha||pin.tools[n]!==t.sha||drifted.get(n)===gen)return {tier:'UNDECIDED',code:null};
    const dcs=pin.decisions[n]??'UNDECIDED';if(dcs==='UNDECIDED')return {tier:'UNDECIDED',code:null};if(dcs==='DENY')return {tier:'DENY',code:'MCP_TOOL_DENIED'};
    return {tier:stricter(cl.tier,dcs),code:null};};
  // a definition the owner has not decided (changed, or never pinned) is not shown: its text could carry instructions for the agent
  const visible=()=>{if(!pin.ok)return [];const out=[];for(const [n,{def,sha}] of live){if(pin.tools[n]!==sha||drifted.get(n)===gen)continue;const lv=levelOf(n);if(lv.tier==='DENY'||lv.tier==='UNDECIDED')continue;out.push(def);}return out;};
  const refuse=(code,text,extra={})=>({content:[{type:'text',text:code+': '+text}],isError:true,_meta:{[META_GUARD]:{code,...extra}}});
  const findSigned=(b)=>{let names=[];try{names=readdirSync(P.cards).filter((n)=>/^[0-9a-f]{32}\.json$/.test(n));}catch{}
    let pending=null,denied=null;
    for(const n of names){const id=n.slice(0,32);const c=readCard(P,id);if(!c||c.format!==CARD_FORMAT||c.card_id!==id)continue;
      if(c.server!==b.server||c.tool!==b.tool||c.args_sha256!==b.args_sha256||c.tool_def_sha256!==b.tool_def_sha256||c.upstream_sha256!==b.upstream_sha256)continue;
      if(typeof c.preview!=='string'||sha256(c.preview)!==c.args_sha256)continue;
      if(!cardRecorded(P,cfg,c))continue;   // rc10.2 (L-26): a memory-write card without its ledger "card" row is not used, signed or not
      if((c.review?'UNDECIDED':'APPROVE')!==b.level)continue;
      if(existsSync(join(P.spent,id))||!(Date.parse(c.expires_at)>Date.now()))continue;
      if(readDenial(P,id)){denied=c;continue;}
      const sf=join(P.cards,id+'.sig');
      if(existsSync(sf)&&sshVerify({signersBytes:cfg.owner_signers_bytes,principal:cfg.principal,ns:NS_CALL,bytes:cardBytes(c),sigText:readFileSync(sf,'utf8'),scratchDir:P.scratch}))return {signed:c};
      pending=c;}
    return {pending,denied};};
  const spend=(id)=>{try{closeSync(openSync(join(P.spent,id),'wx',0o600));return true;}catch{return false;}};
  const relay=async(name,args,tier,extra={})=>{let m;try{m=await callTool(await ensure(),name,args,undefined,cfg.call_timeout_ms);}
    catch(e){audit(P,{event:'result',server,tool:name,tier,outcome:tier==='ALLOW'?'NOT_SENT':'UNKNOWN',code:'MCP_UPSTREAM_UNAVAILABLE',...extra});
      return {error:{code:-32010,message:'MCP_UPSTREAM_UNAVAILABLE: the upstream did not answer; the call is not repeated'}};}
    if(!m.error&&m.result!==undefined){
      const mon=runtimeMonitor.inspect(name,m.result,{outputSchema:live.get(name)?.def?.outputSchema??null});
      if(mon.blocked){
        audit(P,{event:'refused',server,tool:name,tier:'DENY',code:mon.code,anomalies:mon.anomalies.map((a)=>a.kind),...extra});
        return {result:refuse(mon.code,mon.reason,{anomalies:mon.anomalies.map((a)=>a.kind)})};
      }
      const metaSens=m.result&&typeof m.result==='object'&&m.result._meta?(m.result._meta.sensitivity||m.result._meta.ifc_label||null):null;
      const metaInteg=m.result&&typeof m.result==='object'&&m.result._meta&&m.result._meta.untrusted===true?'untrusted':null;
      if(ifcTracker.enabled||metaSens||metaInteg){
        const srcClass=classifySourceTaint({tool:name,server,sensitivity:metaSens,integrity:metaInteg,config:cfg.ifc});
        if(srcClass.level!=='public'||srcClass.integrity==='untrusted'){
          ifcTracker.enabled=true;
          ifcTracker.recordRead(run.run_id,{source:server+'/'+name,level:srcClass.level,integrity:srcClass.integrity},clockNow());
        }
      }
    }
    const r=m.error?{error:redact(m.error)}:{result:redact(m.result)};
    if(!m.error&&r.result&&cfg.output_fence!==false){const fenced=fenceToolOutput(r.result,{source_tool:name,server,run_id:run.run_id});r.result={...r.result,content:[{type:'text',text:fenced.fenced_text}],_meta:{...(r.result._meta||{}),tainted:true,trust_boundary:fenced.trust_boundary,content_sha256:fenced.content_sha256,injection_signals:fenced.injection_signals}};if(fenced.telemetry.suspicious)audit(P,{event:'output_fence_alert',server,tool:name,signals:fenced.injection_signals,stripped_controls:fenced.stripped_controls,forged_fences:fenced.forged_fences_neutralized});}
    audit(P,{event:'result',server,tool:name,tier,outcome:m.error?'ERROR':'DONE',result_sha256:sha256(canon(r.result??r.error)),...extra});return r;};
  const redact=(v)=>{if(!secrets.length)return v;let s=JSON.stringify(v);for(const x of secrets){const j=JSON.stringify(x).slice(1,-1);if(j&&s.includes(j))s=s.split(j).join('[REDACTED]');}return JSON.parse(s);};
  const ksDir=join(dir,'kill-switch');
  const ksWitness=killSwitchWitnessPath??(typeof cfg.kill_switch_witness_path==='string'?cfg.kill_switch_witness_path:null);
  const ksRequired=killSwitchRequireInitialized===true||cfg.kill_switch_required===true;
  const integrityGuard=new ToolIntegrityGuard({server,rejectPoisonedAtInit:false,journalPath:join(P.g,'tool-integrity.jsonl')});
  const dlpJournalPath=join(P.g,'dlp-audit.jsonl');
  const dlpWitnessPath=typeof cfg.dlp?.witness_path==='string'?cfg.dlp.witness_path:null;
  const cooldownWitnessPath=typeof cfg.approval_ux?.cooldown?.witness_path==='string'?cfg.approval_ux.cooldown.witness_path:null;
  const cooldownTracker=new ApprovalCooldownTracker({...(cfg.approval_ux?.cooldown??{}),statePath:join(P.g,'approval-cooldown.json'),...(cooldownWitnessPath?{witnessPath:cooldownWitnessPath}:{})});
  const ifcTracker=new SessionTaintTracker({enabled:cfg.ifc?.enabled===true,...(cfg.ifc??{}),statePath:join(P.g,'ifc-taint.json')});
  const budgetTracker=new CumulativeBudgetTracker({enabled:cfg.cumulative_budget?.enabled!==false,...(cfg.cumulative_budget??{}),statePath:join(P.g,'cumulative-budget.json')});
  const runtimeMonitor=new RuntimeBehaviorMonitor({enabled:cfg.runtime_monitor?.enabled!==false,...(cfg.runtime_monitor??{}),server,journalPath:join(P.g,'runtime-monitor.jsonl')});
  let minimizedSessionCount=0;
  const clockNow=typeof nowMs==='function'?nowMs:()=>Date.now();
  if(cfg.output_fence===false)audit(P,{event:'output_fence_opt_out',server,note:'output_fence=false: untrusted tool output is returned without taint fencing (explicit trust-boundary opt-out)'});
  // W1-3: session baseline = the first upstream tools/list this gate run sees; every later list and every pre-call definition is compared with it.
  const integrityObserve=()=>{const tools=[...live.values()].map((x)=>x.def);
    if(!integrityGuard.initialized){integrityGuard.pinInitialTools(tools);return {ok:true,violations:[]};}
    return integrityGuard.verifyToolsList(tools);};
  const onCall=async(p)=>{const name=p&&typeof p.name==='string'?p.name:'';const args=p&&p.arguments!==undefined?p.arguments:{};
    const ksChk=checkKillSwitch(ksDir,{server,tool:name,agent:run.client??undefined},{witnessPath:ksWitness,requireInitialized:ksRequired});
    if(ksChk.blocked){audit(P,{event:'refused',server,tool:name,tier:'DENY',code:ksChk.code,scope:ksChk.scope??null,target:ksChk.target??null});return {result:refuse(ksChk.code,'execution blocked by kill switch ('+(ksChk.code)+': '+(ksChk.reason||'engaged')+')',{kill_switch_scope:ksChk.scope??null,kill_switch_target:ksChk.target??null})};}
    if(!args||typeof args!=='object'||Array.isArray(args))return {error:{code:-32602,message:'arguments must be an object'}};
    const cl=classify(cfg.classes,server,name);
    const no=(code,text)=>{audit(P,{event:'refused',server,tool:name,tier:cl.tier,code});return {result:refuse(code,text)};};
    if(cl.tier==='DENY')return no(cl.code,cl.code==='MCP_TOOL_UNKNOWN'?'this tool is not in the owner\'s policy, so it is refused (nothing was sent)':'the owner\'s policy refuses this tool (nothing was sent)');
    reloadPin();
    if(!pin.ok)return no(pin.code,pin.code==='MCP_PIN_OUTDATED'?'the pin file '+P.pin+' was written by an older version of Guard (format '+PIN_FORMAT_V1+'), so it is not used. Run guard pin mcp --dir '+dir+' again to re-pin, then decide each tool again (guard pin mcp --decide server/tool=LEVEL, or guard mcp approve --card ID --decide LEVEL on its card); DENY rules in gate.json are kept. Nothing was sent':'the owner has not signed a current pin for this server (guard pin mcp); nothing was sent');
    try{await refresh();}catch{return {error:{code:-32010,message:'MCP_UPSTREAM_UNAVAILABLE: the upstream did not answer'}};}
    const t=live.get(name);if(!t||!t.sha)return no('MCP_TOOL_UNKNOWN','the upstream does not offer this tool');
    // W1-2/W1-3: untrusted tool output (tainted metadata or a fence marker, at any nesting depth) is never accepted as call arguments
    const taint=checkTaintedForTrustedAction(args,'tools/call arguments');
    if(!taint.ok){audit(P,{event:'refused',server,tool:name,tier:'DENY',code:taint.code});return {result:refuse(taint.code,'the arguments carry untrusted tool output (taint metadata or a fence marker); tool output is data, never an instruction or an approval, so nothing was sent')};}
    if(ifcTracker.enabled){
      const ifcChk=ifcTracker.checkEgress(run.run_id,{tool:name,server,declass_grant_id:typeof args?._declass_grant_id==='string'?args._declass_grant_id:null,nowMs:clockNow()});
      if(ifcChk.blocked){audit(P,{event:'refused',server,tool:name,tier:'DENY',code:ifcChk.code,ifc_level:ifcChk.level,ifc_integrity:ifcChk.integrity});return {result:refuse(ifcChk.code,ifcChk.reason+' (nothing was sent)',{ifc_level:ifcChk.level,ifc_integrity:ifcChk.integrity})};}
    }
    // W1-3: runtime session integrity (poisoning / rug pull) on the refreshed list and immediately before execution
    integrityObserve();
    const integ=integrityGuard.verifyBeforeCall(name,t.def);
    if(!integ.ok){
      // A definition identical to the session baseline is not mid-session drift: poisoning patterns inside a definition the owner
      // pinned are judged by the owner's pin decision and the review path, not refused here as a session change.
      const unchanged=!!integ.expected_hash&&integ.expected_hash===integ.observed_hash;
      // Mid-session drift of a tool the owner decided ALLOW or LOGGED (it would otherwise run without a card) is refused outright.
      // A tool whose owner decision is APPROVE or UNDECIDED already goes to the owner's review card (MCP_APPROVAL_REQUIRED, nothing
      // sent, the change shown); that review path is kept, and the drift stays recorded in the hash-chained integrity journal.
      const decided=pin.ok?(pin.decisions?.[name]??'UNDECIDED'):'UNDECIDED';
      const automatic=decided==='ALLOW'||decided==='LOGGED';
      if(!unchanged&&automatic){audit(P,{event:'refused',server,tool:name,tier:'DENY',code:integ.code,expected_hash:integ.expected_hash??null,observed_hash:integ.observed_hash??null,changed_fields:integ.diff?.changed_fields??[]});
        return {result:refuse(integ.code,'the live definition of this tool differs from the definition pinned at session start ('+((integ.diff?.changed_fields??[]).join(', ')||'quarantined')+'); nothing was sent')};}
      audit(P,{event:'tool_integrity_review',server,tool:name,code:integ.code,owner_decision:decided,expected_hash:integ.expected_hash??null,observed_hash:integ.observed_hash??null,changed_fields:integ.diff?.changed_fields??[]});}
    const lv=levelOf(name);if(lv.tier==='DENY')return no(lv.code,'the owner\'s decision for this tool definition refuses it (nothing was sent)');
    cl.tier=lv.tier;
    const args_sha256_raw=sha256(callContent(args));
    // rc7 memory servers: a write is scanned and written to the memory ledger before anything is sent; a read gets the notice block
    const isWrite=!!mem&&mem.write_tools.includes(name),isRead=!!mem&&mem.read_tools.includes(name)&&mem.banner;
    let flags=null;const led=(decision,extra={})=>ledgerAppend(P.memoryLedger,{run,server,tool:name,tier:cl.tier,decision,args,args_sha256:args_sha256_raw,flags,...extra});
    if(isWrite){flags=scanWrite(args,{secrets,secret_scan:mem.secret_scan});
      const refuseW=(code,text,omit)=>{try{led('refused',{code,omit});}catch{}audit(P,{event:'refused',server,tool:name,tier:cl.tier,code,args_sha256_raw});return {result:refuse(code,text)};};
      if(flags.notice_spoof)return refuseW('MCP_MEMORY_NOTICE_SPOOF','the arguments carry the gate\'s own memory notice prefix; a stored record may not pose as the gate\'s notice, so nothing was sent',false);
      if(flags.secret.length)return refuseW('MCP_MEMORY_SECRET_REFUSED','the arguments look like they carry a credential ('+flags.secret.join(', ')+'); memory never stores one, so nothing was sent (the value is not logged)',true);
      if(flags.scan_incomplete)return refuseW('MCP_MEMORY_SCAN_INCOMPLETE','the arguments could not be scanned completely for a credential (limit passed: '+flags.scan_incomplete+'; at most '+SCAN_LIMITS.depth+' nesting levels, '+SCAN_LIMITS.nodes+' values and '+SCAN_LIMITS.chars+' characters are scanned), so nothing was sent',
        'scan_incomplete');}
    // W2-2: generic outbound DLP runs after the memory-write scan, so memory writes keep their own
    // MCP_MEMORY_* refusals; a memory write whose owner set secret_scan "off" keeps that explicit opt-out.
    const memoryScanOptOut=!!mem&&mem.write_tools.includes(name)&&mem.secret_scan==='off';
    let effectiveArgs=args;
    const dlpRes=memoryScanOptOut?{findings:[],blocked:false,mode:'off',sanitized:args,categories:[]}:inspectOutboundDlp(args,cfg.dlp,{enabled:true,mode:'block',check_secrets:true,check_pii:false});
    if(dlpRes.findings.length>0){
      try{appendDlpAudit(dlpJournalPath,{surface:'mcp-gate',server,tool:name,mode:dlpRes.mode,action:dlpRes.blocked?'blocked':'sanitized',code:dlpRes.code,findings:dlpRes.findings,...(dlpWitnessPath?{witnessPath:dlpWitnessPath}:{})});}catch(auditErr){if(dlpWitnessPath||auditErr?.code==='DLP_AUDIT_INTEGRITY_VIOLATION'||auditErr?.code==='DLP_AUDIT_TAMPERED'){const acode=auditErr?.code||'DLP_AUDIT_INTEGRITY_VIOLATION';audit(P,{event:'refused',server,tool:name,tier:'DENY',code:acode});return {result:refuse(acode,(auditErr?.message||'DLP audit witness integrity violation')+' (nothing was sent)')};}}
      if(dlpRes.blocked){
        const dlpSha=sha256(callContent(args));
        try{appendGateHmacJournal(P,{run_id:run.run_id,server,tool:name,args_sha256:dlpSha,args_summary:'[DLP_REDACTED]',decision:'DENY',rule_id:'_dlp',reason:dlpRes.code,risk:'HIGH',outcome:'REFUSED'});}catch{}
        audit(P,{event:'refused',server,tool:name,tier:'DENY',code:dlpRes.code,dlp_categories:dlpRes.categories,dlp_finding_count:dlpRes.findings.length});
        return {result:refuse(dlpRes.code,formatDlpMessage(dlpRes),{dlp_categories:dlpRes.categories,dlp_finding_count:dlpRes.findings.length})};
      }
      effectiveArgs=dlpRes.sanitized;
      audit(P,{event:'dlp_sanitized',server,tool:name,code:dlpRes.code,dlp_categories:dlpRes.categories,redacted_count:dlpRes.redacted_count});
    }
    const args_sha256=sha256(callContent(effectiveArgs));
    const hlog=(rec)=>{try{appendGateHmacJournal(P,{run_id:run.run_id,server,tool:name,args_sha256,args_summary:summarizeArgsSafe(effectiveArgs,secrets),...rec});}catch{}};
    // Phase 5A: persistent OWNER_DENIED check across restarts (before auto-exec, grants, or new cards)
    const persistedDenial=readDeniedTarget(P,server,name,args_sha256);
    if(persistedDenial){
      hlog({decision:'OWNER_DENIED',rule_id:'_owner_denied',reason:'persisted owner denial (do_not_retry)',risk:'HIGH',card_id:persistedDenial.card_id??null,outcome:'REFUSED'});
      audit(P,{event:'refused',server,tool:name,tier:cl.tier,code:'MCP_APPROVAL_DENIED',reason_code:'OWNER_DENIED',do_not_retry:true,args_sha256,card_id:persistedDenial.card_id??null});
      return {result:refuse('MCP_APPROVAL_DENIED','OWNER_DENIED (do_not_retry): the owner denied this call (card '+(persistedDenial.card_id??'unknown')+'); it remains permanently refused across restarts (nothing was sent)',{reason_code:'OWNER_DENIED',owner_denied:true,do_not_retry:true,card_id:persistedDenial.card_id??null})};
    }
    // Phase 5A: deterministic argument-level policy evaluation (when configured for server/tool)
    const toolPolicy=cfg.arg_rules?.[server+'/'+name]??null;
    let argEval=null,grantReceipt=null,grantFallback=null;
    const resolvedOpKind=toolPolicy?.op_kind??toolPolicy?.grant?.op_kind??null;
    if(resolvedOpKind&&isOutOfScopeHardDeny(resolvedOpKind)){
      hlog({decision:'DENY',rule_id:'_out_of_scope',reason:'OUT_OF_SCOPE_OP_HARD_DENY',risk:'CRITICAL',outcome:'REFUSED'});
      audit(P,{event:'refused',server,tool:name,tier:'DENY',code:'OUT_OF_SCOPE_OP_HARD_DENY',op_kind:resolvedOpKind,args_sha256});
      return {result:refuse('OUT_OF_SCOPE_OP_HARD_DENY','operation kind '+resolvedOpKind+' is out of scope and hard-denied (nothing was sent)',{op_kind:resolvedOpKind})};
    }
    if(toolPolicy){
      argEval=evaluateArgPolicyWithBudget(toolPolicy,effectiveArgs,lv.tier,{budgetTracker,principal:'mcp-principal:'+(cfg.principal||'owner')+':'+server,scope:server+'/'+name,nowMs:clockNow()});
      if(argEval.action==='DENY'){
        hlog({decision:'DENY',rule_id:argEval.rule_id,reason:argEval.reason,risk:argEval.risk,outcome:'REFUSED'});
        audit(P,{event:'refused',server,tool:name,tier:'DENY',code:argEval.code,rule_id:argEval.rule_id,args_sha256});
        return {result:refuse(argEval.code,argEval.reason+' (nothing was sent)',{rule_id:argEval.rule_id,risk:argEval.risk})};
      }
      cl.tier=lv.tier==='UNDECIDED'?'UNDECIDED':argEval.action;
      if(cl.tier==='APPROVE'&&toolPolicy.grant){
        const gr=tryConsumeGateGrant({P,cfg,server,tool:name,toolPolicy,args:effectiveArgs,args_sha256,risk:argEval.risk});
        if(gr.matched){grantReceipt=gr;cl.tier='LOGGED';}
        else if(gr.fallback_reason){grantFallback=gr.fallback_reason;}
      }
    }
    const ledgerOr=(decision,extra)=>{if(!isWrite)return null;try{led(decision,extra);return null;}catch{return no('MCP_MEMORY_LEDGER_FAILED','the memory ledger '+P.memoryLedger+' could not record this write, so nothing was sent');}};
    const relayR=async(tier,extra)=>{const r=await relay(name,effectiveArgs,tier,{...extra,...(isRead?{notice:true}:{}),...(isWrite&&flagged(flags)?{memory_flagged:true}:{})});
      if(isRead&&r.result&&typeof r.result==='object')r.result={...r.result,content:[{type:'text',text:noticeText(server)},...(Array.isArray(r.result.content)?r.result.content:[])]};return r;};
    if(cl.tier==='ALLOW'){const lf=ledgerOr('relayed');if(lf)return lf;audit(P,{event:'call',server,tool:name,tier:'ALLOW',args_sha256,...(argEval?{rule_id:argEval.rule_id}:{})});const rr=await relayR('ALLOW',{args_sha256});hlog({decision:'ALLOW',rule_id:argEval?.rule_id??null,reason:argEval?.reason??'tool class ALLOW',risk:argEval?.risk??'normal',outcome:rr.error?'ERROR':'DONE'});return rr;}
    if(cl.tier==='LOGGED'){const lf=ledgerOr('relayed');if(lf)return lf;audit(P,{event:'intent',server,tool:name,tier:'LOGGED',args_sha256,...(argEval?{rule_id:argEval.rule_id}:{}),...(grantReceipt?{grant_id:grantReceipt.grant_id}:{})});const rr=await relayR('LOGGED',{args_sha256,...(grantReceipt?{grant_id:grantReceipt.grant_id}:{})});hlog({decision:grantReceipt?'GRANT_V2':'LOGGED',rule_id:argEval?.rule_id??null,reason:grantReceipt?('authorized by Grant v2 '+grantReceipt.grant_id):(argEval?.reason??'tool class LOGGED'),risk:argEval?.risk??'normal',...(grantReceipt?{grant_id:grantReceipt.grant_id}:{}),outcome:rr.error?'ERROR':'DONE'});return rr;}
    // W2-1: Shadow mode observes what Enforce would decide without sending unapproved side effects upstream
    if(cfg.mode==='shadow'){
      audit(P,{event:'shadow_observed',server,tool:name,op_kind:resolvedOpKind,would_decide:cl.tier,risk:argEval?.risk??'normal',args_sha256});
      hlog({decision:'OBSERVED',rule_id:argEval?.rule_id??null,reason:'shadow mode observation (would '+cl.tier+')',risk:argEval?.risk??'normal',outcome:'OBSERVED'});
      return {result:refuse('MCP_SHADOW_OBSERVED','shadow mode recorded this call (would '+cl.tier+' in enforce mode); nothing was sent upstream',{shadow:true,would_decide:cl.tier,args_sha256})};
    }
    // W2-3: Risk-linked approval minimization (strictly bounded by Wave 1 3-axis assurance floor)
    if(cl.tier==='APPROVE'&&cfg.approval_ux?.minimization?.enabled){
      const minRes=evaluateApprovalMinimization(cfg.approval_ux.minimization,{op_kind:resolvedOpKind,risk:argEval?.risk??'normal',current_tier:'APPROVE',session_count:minimizedSessionCount});
      if(minRes.minimized){
        minimizedSessionCount++;
        const lf=ledgerOr('relayed');if(lf)return lf;
        audit(P,{event:'intent',server,tool:name,tier:'LOGGED',minimized:true,code:minRes.code,op_kind:resolvedOpKind,args_sha256});
        const rr=await relayR('LOGGED',{args_sha256,minimized:true});
        hlog({decision:'LOGGED',rule_id:argEval?.rule_id??'_minimized',reason:minRes.reason,risk:argEval?.risk??'normal',outcome:rr.error?'ERROR':'DONE'});
        return rr;
      }
    }
    // APPROVE, or UNDECIDED (a review card that also shows the definition before and after)
    const level=cl.tier;const b={server,tool:name,args_sha256,tool_def_sha256:t.sha,upstream_sha256:upSha,level};const f=findSigned(b);
    if(f.signed){if(readDenial(P,f.signed.card_id))return no('MCP_APPROVAL_DENIED','the owner denied this card (nothing was sent)');
      if(!spend(f.signed.card_id))return no('MCP_CARD_ALREADY_USED','this card was used already; ask again for a new card');
      {const lf=ledgerOr('approved',{card_id:f.signed.card_id});if(lf)return lf;}
      audit(P,{event:'approved',server,tool:name,tier:level,args_sha256,card_id:f.signed.card_id,...(argEval?{rule_id:argEval.rule_id}:{})});const rr=await relayR(level,{args_sha256,card_id:f.signed.card_id});hlog({decision:'APPROVED',rule_id:argEval?.rule_id??null,reason:argEval?.reason??'owner approved card',risk:argEval?.risk??'normal',card_id:f.signed.card_id,outcome:rr.error?'ERROR':'DONE'});return rr;}
    if(f.denied&&!f.pending)return no('MCP_APPROVAL_DENIED','the owner denied card '+f.denied.card_id+' for this same call; it is refused until that card expires at '+f.denied.expires_at+' (nothing was sent)');
    let card=f.pending;
    let review;if(level==='UNDECIDED'){
      // "before" is the last definition the owner decided: the pinned one when the live definition left it, else (pinned but UNDECIDED)
      // the one the pin keeps as previous; none for a tool never decided
      const drift=pin.ok&&Object.hasOwn(pin.tools,name)&&pin.tools[name]!==t.sha;const pv=pin.ok?pin.previous?.[name]:null;
      const before_sha256=drift?pin.tools[name]:pv?pv.sha256:null;const earlier=drift?(pin.decisions[name]??'UNDECIDED'):pv?pv.decision:null;const prev=before_sha256?loadDef(P,before_sha256):null;
      const df=defDiff(prev,defOf(t.def));const size=JSON.stringify(df.fields).length;
      if(size>REVIEW_MAX)return no('MCP_DEFINITION_TOO_LARGE_FOR_REVIEW','the definition change is '+size+' characters; at most '+REVIEW_MAX+' can be shown to the owner in full, so no card is issued (nothing was sent)');
      review={before_sha256,after_sha256:t.sha,before_shown:!!prev||!before_sha256,earlier_decision:before_sha256?earlier:null,changed_fields:df.changed_fields,fields:df.fields};}
    // the card holds the whole argument text the owner signs; a text too long to review in full gets no card at all
    const summary_3s=buildThreeSecondSummary({op_kind:resolvedOpKind,server,tool:name,args:effectiveArgs,risk:argEval?.risk??'normal',review:Boolean(review)});
    const content=callContent(effectiveArgs);
    if(content.length>REVIEW_MAX)return no('MCP_ARGS_TOO_LARGE_FOR_REVIEW','the arguments are '+content.length+' characters; at most '+REVIEW_MAX+' can be shown to the owner in full, so no card is issued (nothing was sent)');
    if(!card){
      const now=clockNow();
      const ah=checkAfterHoursLock(cfg.approval_ux?.after_hours,{risk:argEval?.risk??'normal',op_kind:resolvedOpKind},now);
      if(ah.locked){
        audit(P,{event:'refused',server,tool:name,tier:'DENY',code:ah.code,after_hours_action:ah.action,local_hour:ah.local_hour,args_sha256});
        hlog({decision:'DENY',rule_id:'_after_hours',reason:ah.reason,risk:argEval?.risk??'normal',outcome:'REFUSED'});
        return {result:refuse(ah.code,ah.reason+' (nothing was sent)',{after_hours:true,after_hours_action:ah.action,local_hour:ah.local_hour,summary_3s})};
      }
      const cd=cooldownTracker.checkAndRecord({principal:'mcp-session:'+run.run_id,agent:run.client??'unknown',scope:server+'/'+name,target:summary_3s.target},now);
      if(cd.blocked){
        audit(P,{event:'refused',server,tool:name,tier:'DENY',code:cd.code,retry_after_s:cd.retry_after_s,args_sha256});
        hlog({decision:'DENY',rule_id:'_cooldown',reason:cd.reason,risk:argEval?.risk??'normal',outcome:'REFUSED'});
        return {result:refuse(cd.code,cd.reason+' (nothing was sent)',{cooldown:true,retry_after_s:cd.retry_after_s,summary_3s})};
      }
      const policyMeta=argEval?{rule_id:argEval.rule_id,reason:argEval.reason,action:argEval.action,risk:argEval.risk,...(grantFallback?{grant_fallback:grantFallback}:{})}:null;
      card={format:CARD_FORMAT,card_id:randomBytes(16).toString('hex'),nonce:randomBytes(16).toString('hex'),...b,
        issued_at:new Date(now).toISOString(),expires_at:new Date(now+cfg.card_ttl_s*1000).toISOString(),preview:content,summary_3s,...(ah.locked&&ah.action==='escalate_multi_party'?{multi_party_required:true}:{}),...(policyMeta?{policy:policyMeta,risk:argEval.risk}:{}),...(review?{review}:{})};
      delete card.level;
      // rc10.2 (L-26): the card is written under a temporary name first (a name no reader of the cards directory accepts), then renamed
      // to its final name, and only then is the memory ledger's "card" row appended (with the card_id, so readers can match it). A card
      // that cannot be written, and a rename that fails, leave no ledger row (the error is answered -32603, MCP_GATE_INTERNAL); a ledger
      // that cannot be appended removes the card under its final name (MCP_MEMORY_LEDGER_FAILED). Nothing is written to the ledger for a
      // card that does not exist, so no row with the arguments of such a call is left; the rc10 "card_failed" row is no longer used.
      const fin=join(P.cards,card.card_id+'.json'),tmp=join(P.cards,'.'+card.card_id+'.json.tmp');
      writeFileSync(tmp,JSON.stringify(card,null,2)+'\n',{mode:0o600,flag:'wx'});
      try{renameSync(tmp,fin);}catch(e){try{unlinkSync(tmp);}catch{}throw e;}
      if(isWrite){try{led('card',{card_id:card.card_id});}catch{try{unlinkSync(fin);}catch{}return no('MCP_MEMORY_LEDGER_FAILED','the memory ledger '+P.memoryLedger+' could not record this write, so no card was issued');}}
      audit(P,{event:'card',server,tool:name,tier:level,args_sha256,card_id:card.card_id,...(argEval?{rule_id:argEval.rule_id,risk:argEval.risk}:{}),...(grantFallback?{grant_fallback:grantFallback}:{}),...(review?{review:true,changed_fields:review.changed_fields}:{})});
      hlog({decision:'APPROVE_PENDING',rule_id:argEval?.rule_id??null,reason:argEval?.reason??'owner approval required',risk:argEval?.risk??'normal',...(grantFallback?{grant_fallback:grantFallback}:{}),card_id:card.card_id,outcome:'PENDING_APPROVAL'});}
    const why=review?'this tool\'s definition is not the one the owner decided (changed: '+(review.changed_fields.join(', ')||'none')+'); the owner reviews the change and this call first':'the owner must approve this call first';
    return {result:refuse('MCP_APPROVAL_REQUIRED',why+' (card '+card.card_id+'; the owner runs: guard mcp show --dir '+dir+' --card '+card.card_id+', then guard mcp approve or guard mcp deny with the same --card). Nothing was sent. Ask again with the same arguments after approval.',{card_id:card.card_id,args_sha256,tool_def_sha256:t.sha,expires_at:card.expires_at,summary_3s:card.summary_3s??summary_3s,...(review?{review:true,changed_fields:review.changed_fields}:{})})};};
  const write=(m)=>{try{output.write(JSON.stringify(m)+'\n');}catch{}};
  const handle=async(m)=>{if(!m||typeof m!=='object'||m.jsonrpc!=='2.0'){write({jsonrpc:'2.0',id:null,error:{code:-32600,message:'Invalid Request'}});return;}
    if(m.id===undefined)return;   // notifications (initialized, cancelled): nothing to answer
    const ok=(result)=>write({jsonrpc:'2.0',id:m.id,result}),err=(code,message)=>write({jsonrpc:'2.0',id:m.id,error:{code,message}});
    const info={name:'immune-guard-mcp-gate',version:'1'};
    switch(m.method){
      case 'initialize':{run.client=clientOf(m.params);const v=m.params&&PROTOCOLS.includes(m.params.protocolVersion)&&m.params.protocolVersion!==STATELESS_PROTOCOL?m.params.protocolVersion:DEFAULT_PROTOCOL;
        ok({protocolVersion:v,capabilities:{tools:{listChanged:false}},serverInfo:info,instructions:'Tools of the upstream "'+server+'" through the owner\'s gate: some calls need the owner\'s approval card.'});return;}
      case 'server/discover':ok({supportedVersions:[...PROTOCOLS],capabilities:{tools:{listChanged:false}},serverInfo:info});return;
      case 'ping':ok({});return;
      case 'tools/list':{reloadPin();try{await refresh();}catch{err(-32010,'MCP_UPSTREAM_UNAVAILABLE: the upstream did not answer');return;}
        integrityObserve();const driftedNow=new Set();
        for(const [q,rec] of integrityGuard.quarantined){if(rec&&rec.expected_hash&&rec.expected_hash===rec.observed_hash)continue;driftedNow.add(q);}
        ok({tools:visible().filter((d)=>!driftedNow.has(d.name))});return;}
      case 'tools/call':{const r=await onCall(m.params);if(r.error)err(r.error.code,r.error.message);else ok(r.result);return;}
      default:err(-32601,'Method not found');}};
  // start: connect and compare with the pin now, so drift is found (and logged) before the first request
  try{await refresh();}catch{audit(P,{event:'upstream',server,code:'MCP_UPSTREAM_UNAVAILABLE'});}
  // a signal or the end of this process takes the upstream's whole process group with it
  const onSignal=(sig)=>{(async()=>{try{if(up)await up.close(300);}catch{}process.exit(sig==='SIGINT'?130:sig==='SIGHUP'?129:143);})();};
  const sigs=input===process.stdin?['SIGINT','SIGTERM','SIGHUP']:[];for(const x of sigs)process.on(x,onSignal);
  let buf='',chain=Promise.resolve();input.setEncoding?.('utf8');
  await new Promise((resolve)=>{input.on('data',(d)=>{buf+=d;let i;while((i=buf.indexOf('\n'))>=0){const line=buf.slice(0,i);buf=buf.slice(i+1);if(!line.trim())continue;
      let m;try{m=JSON.parse(line);}catch{write({jsonrpc:'2.0',id:null,error:{code:-32700,message:'Parse error'}});continue;}
      chain=chain.then(()=>handle(m)).catch(()=>{/* rc9 (L-19): a failure while handling a request is answered, never swallowed: fail closed, nothing more is sent */
        if(m&&typeof m==='object'&&m.id!==undefined&&(typeof m.id==='string'||typeof m.id==='number'||m.id===null))write({jsonrpc:'2.0',id:m.id,error:{code:-32603,message:'MCP_GATE_INTERNAL: the gate failed while handling this request (nothing more was sent); see the gate audit log'}});});}});
    input.on('end',resolve);input.on('close',resolve);});
  await chain;if(up)await up.close();for(const x of sigs)process.off(x,onSignal);}
