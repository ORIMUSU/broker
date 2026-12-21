#!/usr/bin/env node
// guard-approve-mcp: the owner's side of the trusted approval receiver (src/mcp/approval-receiver.mjs). Zero dependencies.
// The owner lists the cards the MCP shell is holding, reads the exact statement, and approves one card with a signature made by the
// owner's own SSH key (never given to the agent), or denies it. Nothing here goes through the MCP client.
// Exit: 0 ok (approve: executed), 1 the receiver refused or the operation was not executed, 2 usage error.
// Never prints a signature, a key, a nonce or a token. The statement (what the owner approves) is shown only by `show` (or `s` in `watch`).
import {readFileSync,writeFileSync,readdirSync,openSync,writeSync,closeSync,existsSync,lstatSync,accessSync,constants as FC} from 'node:fs';
import {connect} from 'node:net';
import {spawnSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {join,dirname,isAbsolute,resolve} from 'node:path';
import {fileURLToPath} from 'node:url';
import {checkSupportedOs} from '../src/platform.mjs';
import {gatePaths,loadGateConfig,cardBytes,readCard,cardRecorded,readDenial} from '../src/mcp/generic-gate.mjs';
import {sshSign,reviewText,REVIEW_MAX,NS_CALL} from '../src/mcp/gate-core.mjs';
import {ts as mcpTs,actor as mcpActor,journal as mcpJournal,showCard as showGateCard,cardState as gateCardState} from '../src/cli/guard-mcp-cards.mjs';
import {safeMkdirSync} from '../src/safe-mkdir.mjs';
import {
  WHAT_CARD_LIMIT,
  WHAT_TRUNC_HINT,
  whatForWatch,
  highRiskConfirmToken,
  isHighRiskGateCard,
  formatLocalExpiry,
  formatBrokerApprovalCard,
  formatGateApprovalCard,
  formatTerminalWatchCard,
  formatTerminalCardDetails,
} from '../src/approval-card-format.mjs';
export { WHAT_CARD_LIMIT, WHAT_TRUNC_HINT, whatForWatch, highRiskConfirmToken, isHighRiskGateCard };
const HERE=dirname(fileURLToPath(import.meta.url));
const VERSION=(()=>{try{return JSON.parse(readFileSync(join(HERE,'..','package.json'),'utf8')).version;}catch{return 'unknown';}})();
const NS_DEFAULT='immune-guard-approve-v1';
// The SSH namespace the receiver's verifier checks. A light workspace made by "guard init" verifies the owner's signature with its own
// signer file (owner/allowed_signers, namespace immune-guard-test-v1); a production deployment uses immune-guard-approve-v1.
// approveNamespace() reads it from the workspace (--dir, or the workspace that holds --socket as run/approve.sock) so the owner never has
// to guess --ns; an explicit --ns that differs from the workspace's is refused before anything is signed.
export function workspaceOf(o){const cands=[];if(o.dir)cands.push(o.dir);if(o.socket)cands.push(dirname(dirname(o.socket)));
  for(const d of cands){try{const w=JSON.parse(readFileSync(join(d,'guard.json'),'utf8'));if(w&&w.format==='immune-guard-workspace-v1')return {dir:d,w};}catch{}}
  return null;}
export function workspaceNamespace(ws){if(!ws||ws.w.profile!=='light')return null;
  try{const m=/namespaces="([a-z0-9][a-z0-9.,-]{0,200})"/.exec(readFileSync(join(ws.dir,'owner','allowed_signers'),'utf8'));if(m)return m[1].split(',')[0];}catch{}
  return 'immune-guard-test-v1';}
/** {ns, source} or {error:'APPROVE_NS_MISMATCH', expected, given} */
export function approveNamespace(o){const ws=workspaceOf(o);const expected=workspaceNamespace(ws);
  if(o.ns!==undefined){if(expected&&o.ns!==expected)return {error:'APPROVE_NS_MISMATCH',expected,given:o.ns};return {ns:o.ns,source:'--ns'};}
  if(expected)return {ns:expected,source:'workspace '+ws.dir};
  return {ns:NS_DEFAULT,source:'default'};}
const USAGE=`usage: guard-approve-mcp <command> [options]

Owner tool for the guard-mcp approval receiver (the "approval_receiver" socket in the guard-mcp config).

  watch   (--dir WORKSPACE | --socket S --key KEY) [--socket S] [--key KEY] [--ns NS]
                                                  interactive approval watch mode (requires a TTY on stdin):
                                                  wait calmly for approval requests and handle each with
                                                  y (approve), n (reject), s (show full statement), q (quit);
                                                  high-risk operations require typing "approve <short-id>"
  list    --socket S [--json]                     the cards waiting for you: pending id, operation, target, expiry
  show    --socket S --pending-id P [--out FILE]  the exact statement of one card (FILE: created 0600, never overwritten)
  approve --socket S --pending-id P --key KEY --confirm TARGET [--ns NS] [--dir WORKSPACE]
                                                  sign the card's statement with your SSH key and approve it;
                                                  --confirm must repeat the card's target exactly
  approve --socket S --pending-id P --statement FILE --sig-file SIG
                                                  approve with a signature made elsewhere (for example immune-approve.py sign)
                                                  over FILE, which must be the card's exact statement
  deny    --socket S --pending-id P               withdraw the card; nothing runs
  -h, --help                                      this text
  -v, --version                                   the version

The SSH signature namespace defaults to immune-guard-approve-v1, except for a light workspace made by "guard init" (taken from --dir, or from
--socket when it is DIR/run/approve.sock), where the workspace's own namespace (immune-guard-test-v1) is read from owner/allowed_signers.
An --ns that differs from the workspace's is refused before anything is signed (APPROVE_NS_MISMATCH). Exit 0 = ok (approve: executed), 1 = refused or not executed, 2 = usage error.`;
class UsageError extends Error{}
const die=(msg,next)=>{throw new UsageError(`guard-approve-mcp: ${msg}\nNext step: ${next}`);};
const FLAGS={'--dir':1,'--socket':1,'--pending-id':1,'--key':1,'--confirm':1,'--ns':1,'--statement':1,'--sig-file':1,'--out':1,'--json':0};
export function parseArgs(argv){
  const o={cmd:null,help:false,version:false,json:false};
  for(let i=0;i<argv.length;i++){const a=argv[i];
    if(a==='-h'||a==='--help'){o.help=true;continue;}
    if(a==='-v'||a==='--version'){o.version=true;continue;}
    if(Object.hasOwn(FLAGS,a)){if(FLAGS[a]===0){o.json=true;continue;}const v=argv[++i];if(typeof v!=='string'||v.length===0||v.startsWith('--'))die(`${a} needs a value.`,'run guard-approve-mcp --help.');
      const k=a.slice(2).replace(/-/g,'_');if(o[k]!==undefined)die(`${a} given twice.`,'give each option once.');o[k]=v;continue;}
    if(a.startsWith('-'))die(`unknown option ${JSON.stringify(a.slice(0,40))}.`,'run guard-approve-mcp --help for the options.');
    if(o.cmd!==null)die(`unexpected argument ${JSON.stringify(a.slice(0,40))}.`,'run guard-approve-mcp --help.');
    o.cmd=a;}
  if(o.help||o.version)return o;
  if(o.cmd===null)die('no command given.','run guard-approve-mcp watch --dir <workspace> or guard-approve-mcp list --socket <path> (guard-approve-mcp --help).');
  if(!['watch','list','show','approve','deny'].includes(o.cmd))die(`unknown command ${JSON.stringify(o.cmd.slice(0,40))}.`,'use watch, list, show, approve or deny (guard-approve-mcp --help).');
  if(o.cmd==='watch'){
    if(o.pending_id!==undefined||o.confirm!==undefined||o.statement!==undefined||o.sig_file!==undefined||o.out!==undefined||o.json)die('watch only accepts --dir, --socket, --key, and --ns.','see guard-approve-mcp --help.');
    if(!o.socket&&!o.dir)die('watch requires --dir <workspace> or --socket <path>.','pass --dir <workspace>, or --socket <path> --key <owner-key>.');
    if(!o.socket&&o.dir)o.socket=join(resolve(o.dir),'run','approve.sock');
    if(!isAbsolute(o.socket))die('--socket must be an absolute path.','pass the absolute socket path.');
    if(!o.key){
      const ws=workspaceOf({dir:o.dir?resolve(o.dir):undefined,socket:o.socket});
      if(ws&&typeof ws.w.owner_key==='string'&&ws.w.owner_key)o.key=ws.w.owner_key;
      else if(o.dir){const gk=gateOwnerKeyOf(resolve(o.dir));o.key=gk||join(resolve(o.dir),'owner','owner_ed25519');}
      else{const inf=inferOwnerKey(o.socket,o.dir);if(inf!=='<owner-key>')o.key=inf;}
    }
    if(!o.key)die('watch requires --key <owner-key> (or --dir <workspace>).','pass --key with the path to your owner SSH private key.');
    if(o.ns!==undefined&&!/^[a-z0-9][a-z0-9.-]{0,63}$/.test(o.ns))die('--ns is not a namespace.','leave --ns out for the default.');
    return o;
  }
  if(!o.socket)die('--socket is required.','pass the approval_receiver.socket_path from the guard-mcp config.');
  if(!isAbsolute(o.socket))die('--socket must be an absolute path.','pass the absolute socket path.');
  if(o.cmd!=='list'&&!/^p_[0-9a-f]{32}$/.test(o.pending_id??''))die('--pending-id must be a pending id (p_ and 32 hex digits).','copy it from guard-approve-mcp list.');
  if(o.cmd==='approve'){
    const viaKey=o.key!==undefined,viaSig=o.sig_file!==undefined||o.statement!==undefined;
    if(viaKey===viaSig)die('approve needs either --key with --confirm, or --statement with --sig-file.','see guard-approve-mcp --help.');
    if(viaKey&&!o.confirm)die('--key needs --confirm <target>.','repeat the target shown by guard-approve-mcp list.');
    if(viaSig&&(!o.sig_file||!o.statement))die('--statement and --sig-file go together.','pass both.');
    if(o.ns!==undefined&&!/^[a-z0-9][a-z0-9.-]{0,63}$/.test(o.ns))die('--ns is not a namespace.','leave --ns out for the default.');
  }
  return o;
}
export function askReceiver(socket,msg,timeoutMs=60000){
  return new Promise((resolve)=>{let buf='';let done=false;const end=(v)=>{if(done)return;done=true;try{s.destroy();}catch{}resolve(v);};
    const s=connect(socket);s.setTimeout(timeoutMs,()=>end({ok:false,code:'RECEIVER_TIMEOUT'}));
    s.on('error',(e)=>end({ok:false,code:'RECEIVER_UNREACHABLE',errno:e&&e.code}));
    s.on('connect',()=>s.write(JSON.stringify(msg)+'\n'));
    s.on('data',(d)=>{buf+=d.toString('utf8');const i=buf.indexOf('\n');if(i>=0){let v;try{v=JSON.parse(buf.slice(0,i));}catch{v={ok:false,code:'RECEIVER_ANSWER_BAD'};}end(v);}});
    s.on('close',()=>end({ok:false,code:'RECEIVER_CLOSED'}));});
}
const sha=(b)=>createHash('sha256').update(b).digest('hex');
// one message for "the receiver did not answer", whichever command hit it (list, show, approve, deny)
const NO_ANSWER=new Set(['RECEIVER_UNREACHABLE','RECEIVER_TIMEOUT','RECEIVER_CLOSED','RECEIVER_ANSWER_BAD']);
const noAnswer=(io,code)=>io.err(`guard-approve-mcp: the receiver did not answer (${code}).\nNext step: check that guard-mcp is running with approval_receiver and that --socket is its socket_path.\n`);
const oneLine=(s,n=160)=>String(s).replace(/[\u0000-\u001f\u007f-\u009f\u2028\u2029]/g,' ').slice(0,n);
export function validateOwnerKey(keyPath){
  if(typeof keyPath!=='string'||!keyPath)return {ok:false,code:'GUARD_KEY_UNREADABLE',msg:'owner key path is missing',next:'pass --key <path> or --dir <workspace>.'};
  let st;
  try{st=lstatSync(keyPath);}catch(e){return {ok:false,code:'GUARD_KEY_UNREADABLE',msg:'cannot stat owner key ('+(e&&e.code||'error')+')',next:'check that the owner SSH private key exists and is readable.'};}
  if(!st.isFile())return {ok:false,code:'GUARD_KEY_UNREADABLE',msg:'owner key must be a regular file (not a symlink or directory)',next:'pass the regular private key file (for example owner/owner_ed25519).'};
  if((st.mode&0o077)!==0)return {ok:false,code:'GUARD_KEY_BAD_MODE',msg:'owner key permissions are too open (mode 0'+(st.mode&0o777).toString(8)+'); group/other access must be 0 (0600 or 0400)',next:'run chmod 0600 on the owner private key file and try again.'};
  try{accessSync(keyPath,FC.R_OK);}catch(e){return {ok:false,code:'GUARD_KEY_UNREADABLE',msg:'owner key is not readable ('+(e&&e.code||'error')+')',next:'check file ownership and permissions (0600).'};}
  return {ok:true};
}
export function parseCardDetails(statement,opKind){
  const out={summary:'',what:'',amount:null,risk:'normal',reversible:null,riskNote:'Review target and details carefully before approving.'};
  try{
    const j=JSON.parse(statement.slice(statement.indexOf('\n')+1));
    const pv=typeof j?.preview?.text==='string'?j.preview.text:'';
    const cf=j?.preview_obj?.core_fields&&typeof j.preview_obj.core_fields==='object'?j.preview_obj.core_fields:null;
    out.summary=oneLine(pv);
    out.summary_full=pv;
    const lines=pv.split('\n');
    const kv={};
    for(const ln of lines){const idx=ln.indexOf(':');if(idx>0){const k=ln.slice(0,idx).trim();const v=ln.slice(idx+1).trim();if(!Object.hasOwn(kv,k))kv[k]=v;}}
    if(typeof j?.preview_obj?.adapter_note==='string'&&j.preview_obj.adapter_note){out.what=oneLine(j.preview_obj.adapter_note,160);out.what_full=j.preview_obj.adapter_note;}
    else if(kv.note){out.what=oneLine(kv.note,160);out.what_full=kv.note;}
    else if(pv){out.what=oneLine(pv,160);out.what_full=pv;}
    if(cf&&cf.amount!==undefined&&cf.unit){out.amount=oneLine(cf.amount+' '+cf.unit+(cf.exponent?' (10^-'+cf.exponent+')':''),80);}
    else if(kv.amount)out.amount=oneLine(kv.amount,80);
    else if(j?.refund&&typeof j.refund==='object'&&j.refund.amount_minor!==undefined){out.amount=oneLine(j.refund.amount_minor+' '+(j.refund.currency??''),80);}
    else{const m=/\b(\d+)\s+([A-Za-z]{3})\b/.exec(pv);if(m)out.amount=oneLine(m[1]+' '+m[2].toUpperCase(),80);}
    const rc=(cf&&typeof cf.risk_class==='string'?cf.risk_class:null)||kv.risk_class||(opKind==='payment.refund'||opKind==='stripetest.refund'?'money':opKind==='resource.delete'||opKind==='objstore.delete'||opKind==='file.delete'?'delete':'');
    const rev=(cf&&typeof cf.reversible==='boolean'?cf.reversible:null)??(kv.reversible==='false'?false:kv.reversible==='true'?true:(rc==='money'||rc==='delete'?false:null));
    out.reversible=rev;
    if(rev===false||rc==='money'||rc==='delete'||rc==='high'||rc==='critical'){
      out.risk='HIGH';
      out.riskNote=rc==='money'?'IRREVERSIBLE money operation — funds move immediately and cannot be undone.'
        :rc==='delete'?'IRREVERSIBLE delete operation — deleted data may not be recoverable.'
        :'IRREVERSIBLE / HIGH-RISK operation — cannot be undone once executed.';
    }else if(rev===true){
      out.risk='normal';
      out.riskNote='Reversible operation — verify target and parameters before approving.';
    }
  }catch{}
  return out;
}
export function isHighRiskWatchCard(card,details){
  return Boolean((details&&details.risk==='HIGH')||(card&&card.recent_target_rejection===true));
}
function inferOwnerKey(socketPath,dir){
  const ws=workspaceOf({socket:socketPath,dir});
  const cands=[];
  if(ws)cands.push(join(ws.dir,'owner','owner_ed25519'));
  if(socketPath){
    cands.push(join(dirname(dirname(socketPath)),'owner','owner_ed25519'));
    cands.push(join(dirname(socketPath),'owner','owner_ed25519'));
  }
  for(const p of cands){try{if(existsSync(p))return p;}catch{}}
  return '<owner-key>';
}
function formatExpiry(expiresAt,nowMs=Date.now()){return formatLocalExpiry(expiresAt,nowMs);}
function formatApprovalCard(row,socketPath,dir,nowMs=Date.now()){
  const badge=row.badge||(row.risk==='HIGH'?(row.reversible===false?'[HIGH RISK · IRREVERSIBLE]':'[HIGH RISK]'):(row.reversible===true?'[NORMAL · REVERSIBLE]':'[NORMAL]'));
  const keyPath=inferOwnerKey(socketPath,dir);
  const lines=[
    '=== ORIMUSU Broker Approval Request ===',
    '  Pending ID   : '+row.pending_id,
    '  Action       : '+oneLine(row.op_kind,40)+'  '+badge,
    '  Target       : '+oneLine(row.target,120),
    ...(row.amount?['  Amount/Scope : '+row.amount]:[]),
    '  What happens : '+(row.what||row.summary||'(see node tools/guard-approve-mcp.mjs show)'),
    '  Risk & Impact: '+(row.risk_note||row.riskNote||'Review carefully before approving.'),
    ...(row.recent_target_rejection?['  Warning      : A similar request on this target was recently rejected — verify this is not an automated retry.']:[]),
    '  Expires      : '+formatExpiry(row.expires_at,nowMs),
    '  To APPROVE   : node tools/guard-approve-mcp.mjs approve --socket '+oneLine(socketPath,120)+' --pending-id '+row.pending_id+' --key '+oneLine(keyPath,160)+' --confirm '+oneLine(row.target,120),
    '  To REJECT    : node tools/guard-approve-mcp.mjs deny --socket '+oneLine(socketPath,120)+' --pending-id '+row.pending_id,
  ];
  return lines.join('\n')+'\n';
}
function gateOwnerKeyOf(dir){
  try{const cfg=loadGateConfig(dir);if(cfg&&typeof cfg.owner_key==='string'&&cfg.owner_key)return cfg.owner_key;}catch{}
  return null;
}
export function hasRecentGateTargetRejection(P,card,nowMs){
  try{
    if(!existsSync(P.denied))return false;
    for(const f of readdirSync(P.denied)){
      if(!/^[0-9a-f]{32}$/.test(f)||f===card.card_id)continue;
      const d=readDenial(P,f);
      if(!d)continue;
      const prev=readCard(P,f);
      if(!prev||prev.server!==card.server||prev.tool!==card.tool)continue;
      const atMs=Date.parse(d.at);
      const expMs=Date.parse(prev.expires_at);
      if((Number.isFinite(expMs)&&expMs>nowMs)||(Number.isFinite(atMs)&&nowMs-atMs<86400000))return true;
    }
  }catch{}
  return false;
}
function formatGateWatchCard(card,{recentRejection},nowMs=Date.now()){
  const view=formatGateApprovalCard(card,{recentRejection,cardSha256:sha(cardBytes(card)),nowMs});
  return formatTerminalWatchCard(view);
}
function findNextGateCard(gateDir,handledGateIds,nowMs,io,gateState){
  if(!gateDir)return {active:false,card:null};
  const P=gatePaths(gateDir);
  if(!existsSync(P.config))return {active:false,card:null};
  let cfg;
  try{cfg=loadGateConfig(gateDir);}catch(e){
    if(!gateState.errReported){gateState.errReported=true;io.err('guard-approve-mcp: skipping mcp-gate ('+(e&&e.code||'MCP_GATE_CONFIG_BAD')+'): '+oneLine(e&&e.detail||e&&e.message||'invalid gate config',160)+'\n');}
    return {active:false,card:null};
  }
  gateState.errReported=false;
  if(!existsSync(P.cards))return {active:true,cfg,P,card:null};
  let files=[];
  try{files=readdirSync(P.cards).filter((x)=>/^[0-9a-f]{32}\.json$/.test(x)).sort();}catch{return {active:true,cfg,P,card:null};}
  for(const f of files){
    const id=f.slice(0,32);
    if(handledGateIds.has(id))continue;
    const c=readCard(P,id);
    if(!c)continue;
    if(gateCardState(P,c)!=='waiting')continue;
    if(!cardRecorded(P,cfg,c))continue;
    if(c.review&&(typeof c.review!=='object'||c.review.after_sha256!==c.tool_def_sha256)){
      io.err('guard-approve-mcp: skipping [mcp-gate] card '+id+' whose review digest does not match.\n');
      handledGateIds.add(id);continue;
    }
    if(typeof c.preview!=='string'||c.preview.length>REVIEW_MAX||sha(Buffer.from(c.preview,'utf8'))!==c.args_sha256){
      io.err('guard-approve-mcp: skipping [mcp-gate] card '+id+' whose argument digest does not match.\n');
      handledGateIds.add(id);continue;
    }
    if(isCardExpired(c,nowMs)){handledGateIds.add(id);continue;}
    const recentRejection=hasRecentGateTargetRejection(P,c,nowMs);
    return {active:true,cfg,P,card:c,recentRejection};
  }
  return {active:true,cfg,P,card:null};
}
function approveGateCard(P,card,key,io,nowMs){
  if(readDenial(P,card.card_id)){io.out('[expired] Gate card '+card.card_id+' was already denied.\n');return true;}
  if(existsSync(join(P.spent,card.card_id))){io.out('[expired] Gate card '+card.card_id+' was already used.\n');return true;}
  if(existsSync(join(P.cards,card.card_id+'.sig'))){io.out('[expired] Gate card '+card.card_id+' was already signed.\n');return true;}
  if(isCardExpired(card,nowMs)){io.out('[expired] Gate card '+card.card_id+' expired before signing; nothing was approved.\n');return true;}
  let sig;
  try{sig=sshSign(key,NS_CALL,cardBytes(card));}catch{
    io.err('guard-approve-mcp: ssh-keygen could not sign [mcp-gate] card with that key; nothing was approved.\nNext step: check --key (a private key you can read) and ssh-keygen at /usr/bin/ssh-keygen.\n');
    return false;
  }
  try{
    mcpJournal(P,{event:'card-approve',actor:mcpActor('guard approve --watch'),card_id:card.card_id,tool:card.server+'/'+card.tool,args_sha256:card.args_sha256,tool_def_sha256:card.tool_def_sha256,review:!!card.review},(code,msg)=>{throw new Error(code+': '+msg);});
  }catch(e){
    io.err('guard-approve-mcp: cannot record [mcp-gate] approval in policy journal ('+oneLine(e&&e.message||'error',140)+'); nothing was signed.\n');
    return false;
  }
  try{writeFileSync(join(P.cards,card.card_id+'.sig'),sig,{mode:0o600,flag:'wx'});}catch(e){
    if(e&&e.code==='EEXIST'){io.out('[expired] Gate card '+card.card_id+' was already signed.\n');return true;}
    io.err('guard-approve-mcp: cannot write [mcp-gate] signature ('+oneLine(e&&e.code||'error',64)+').\n');
    return false;
  }
  io.out('approved [mcp-gate] card '+card.card_id+' ('+oneLine(reviewText(card.server)+'/'+reviewText(card.tool),80)+'): signature written; the agent can now retry the call (single-use).\n');
  return true;
}
function denyGateCard(P,card,io,nowMs){
  if(readDenial(P,card.card_id)){io.out('[expired] Gate card '+card.card_id+' was already denied.\n');return true;}
  if(existsSync(join(P.spent,card.card_id))){io.out('[expired] Gate card '+card.card_id+' was already used.\n');return true;}
  if(isCardExpired(card,nowMs)){io.out('[expired] Gate card '+card.card_id+' already expired.\n');return true;}
  try{
    safeMkdirSync(P.denied,{mode:0o700});
    writeFileSync(join(P.denied,card.card_id),JSON.stringify({card_id:card.card_id,at:mcpTs(),reason:'denied via interactive watch',actor:mcpActor('guard approve --watch')})+'\n',{mode:0o600,flag:'wx'});
  }catch(e){
    if(e&&e.code==='EEXIST'){io.out('[expired] Gate card '+card.card_id+' was already denied.\n');return true;}
    io.err('guard-approve-mcp: cannot record [mcp-gate] denial ('+oneLine(e&&e.code||'error',64)+').\n');
    return false;
  }
  try{
    mcpJournal(P,{event:'card-deny',actor:mcpActor('guard approve --watch'),card_id:card.card_id,tool:card.server+'/'+card.tool,args_sha256:card.args_sha256,reason:'denied via interactive watch'},(code,msg)=>{throw new Error(code+': '+msg);});
  }catch(e){
    io.err('guard-approve-mcp: denial written, but policy journal append failed ('+oneLine(e&&e.message||'error',140)+').\n');
  }
  io.out('denied [mcp-gate] card '+card.card_id+' ('+oneLine(reviewText(card.server)+'/'+reviewText(card.tool),80)+'): human rejection recorded; identical retries are now blocked until '+card.expires_at+'.\n');
  return true;
}
function formatWatchCard(card,nowMs=Date.now()){
  const view=formatBrokerApprovalCard(card,{nowMs});
  return formatTerminalWatchCard(view);
}
async function findCard(o,io){const r=await askReceiver(o.socket,{v:1,op:'list'});
  if(!r||r.ok!==true||!Array.isArray(r.cards)){noAnswer(io,oneLine(r?.code??'RECEIVER_ANSWER_BAD',64));return null;}
  const c=r.cards.find((x)=>x.pending_id===o.pending_id);
  if(!c){io.err('guard-approve-mcp: no card with that pending id is waiting.\nNext step: run guard-approve-mcp list; the card may be approved, denied or expired.\n');return null;}
  if(typeof c.statement!=='string'||sha(Buffer.from(c.statement))!==c.statement_sha256){io.err('guard-approve-mcp: the receiver sent a statement that does not match its hash; nothing was approved.\nNext step: do not approve; check the guard-mcp host.\n');return null;}
  return c;}
export function signStatementWithKey(keyPath,ns,statement){
  const r=spawnSync('/usr/bin/ssh-keygen',['-Y','sign','-f',keyPath,'-n',ns,'-q'],{input:Buffer.from(statement),stdio:['pipe','pipe','pipe'],timeout:30000});
  if(r.status!==0||!r.stdout||!r.stdout.length)return null;
  return r.stdout.toString('utf8');
}
function report(io,r){
  if(r&&r.ok===true&&r.status==='executed'){io.out('executed\n');return 0;}
  if(r&&r.ok===true&&r.status==='started'){io.out('started\n');return 0;}
  if(r&&r.ok===true&&r.status==='withdrawn'){io.out('withdrawn: human rejection recorded; identical retries are now blocked\n');return 0;}
  if(!r||(r.ok!==true&&NO_ANSWER.has(r.code))){noAnswer(io,r?oneLine(r.code,64):'RECEIVER_ANSWER_BAD');return 1;}
  const code=r&&typeof r.code==='string'?oneLine(r.code,64):r&&r.ok===true?String(r.status).toUpperCase():'RECEIVER_ANSWER_BAD';
  io.err(`guard-approve-mcp: not executed (${code}).\nNext step: run guard-approve-mcp list; a refused or used card cannot be approved again, the agent must ask again.\n`);return 1;}
const EXPIRED_CODES=new Set(['UNKNOWN_PENDING_ID','EXPIRED','CARD_EXPIRED']);
export function isCardExpired(c,nowMs){
  const ms=Date.parse(c&&c.expires_at);
  return Number.isFinite(ms)&&ms<=nowMs;
}
/**
 * Interactive approval watch loop.
 * Fails closed unless isTTY === true (never bypassable via CLI flags or env vars).
 * Tests may pass injectable { stdin, out, err, isTTY, pollMs, now, platform, attachSignals } directly.
 */
export async function runWatchLoop({
  socket,
  key,
  dir,
  gateDir,
  ns,
  stdin=process.stdin,
  out,
  err,
  stdout,
  stderr,
  isTTY,
  pollMs=350,
  now=Date.now,
  platform=process.platform,
  attachSignals=true,
}={}){
  const writeOut=typeof out==='function'?out:(s)=>(stdout??process.stdout).write(s);
  const writeErr=typeof err==='function'?err:(s)=>(stderr??process.stderr).write(s);
  const io={out:writeOut,err:writeErr};

  const os=checkSupportedOs(platform);
  if(!os.ok){io.err(os.code+': '+os.next+'\n');return 2;}

  if(isTTY!==true){
    io.err('guard-approve-mcp: GUARD_TTY_REQUIRED: interactive approval watch mode requires an interactive terminal (TTY) on stdin; piped or non-interactive input is refused (fail closed).\nNext step: run this command directly in an interactive terminal (do not pipe stdin into it).\n');
    return 2;
  }

  const effectiveGateDir=gateDir!==undefined?gateDir:(dir?resolve(dir):null);
  const hasSocket=typeof socket==='string'&&socket.length>0;
  if(!hasSocket&&!effectiveGateDir){
    io.err('guard-approve-mcp: --dir or --socket is required.\nNext step: pass --dir <workspace> or --socket <absolute-path>.\n');
    return 2;
  }
  if(hasSocket&&!isAbsolute(socket)){
    io.err('guard-approve-mcp: --socket must be an absolute path.\nNext step: pass --dir <workspace> or --socket <absolute-path>.\n');
    return 2;
  }

  const kv=validateOwnerKey(key);
  if(!kv.ok){
    io.err(`guard-approve-mcp: ${kv.code}: ${kv.msg}.\nNext step: ${kv.next}\n`);
    return 2;
  }

  const nsr=hasSocket?approveNamespace({socket,dir,ns}):{ns:NS_DEFAULT,source:'default'};
  if(nsr.error){
    io.err(`guard-approve-mcp: ${nsr.error}: this workspace verifies approvals in the SSH namespace ${nsr.expected}, not ${oneLine(nsr.given,64)}; refusing to start watch mode.\nNext step: leave --ns out (it is taken from the workspace) or pass --ns ${nsr.expected}.\n`);
    return 1;
  }

  const basePoll=Math.max(50,Math.min(5000,Number(pollMs)||350));
  const handledIds=new Set();
  const handledGateIds=new Set();
  const gateState={errReported:false};
  const lines=[];
  let buf='';
  let eof=false;
  let stopped=false;
  let waiter=null;
  const activeTimers=new Set();

  const wake=()=>{if(waiter){const fn=waiter;waiter=null;fn();}};
  const sleep=(ms)=>new Promise((res)=>{
    if(stopped){res();return;}
    const t=setTimeout(()=>{activeTimers.delete(t);if(waiter===onWake)waiter=null;res();},ms);
    const onWake=()=>{clearTimeout(t);activeTimers.delete(t);res();};
    activeTimers.add(t);
    waiter=onWake;
  });

  const onData=(chunk)=>{
    buf+=typeof chunk==='string'?chunk:chunk.toString('utf8');
    let idx;
    while((idx=buf.indexOf('\n'))>=0){
      const ln=buf.slice(0,idx).replace(/\r$/,'');
      buf=buf.slice(idx+1);
      lines.push(ln);
    }
    if(lines.length>0)wake();
  };
  const onEnd=()=>{
    if(buf.length>0){lines.push(buf.replace(/\r$/,''));buf='';}
    eof=true;
    wake();
  };
  const onSig=()=>{
    stopped=true;
    wake();
  };

  stdin.on('data',onData);
  stdin.on('end',onEnd);
  stdin.on('close',onEnd);
  if(typeof stdin.resume==='function')stdin.resume();
  if(attachSignals){
    process.on('SIGINT',onSig);
    process.on('SIGTERM',onSig);
  }

  const nextLineOrTick=(ms)=>{
    if(lines.length>0)return Promise.resolve({kind:'line',value:lines.shift()});
    if(stopped)return Promise.resolve({kind:'stop'});
    if(eof)return Promise.resolve({kind:'eof'});
    return new Promise((res)=>{
      const t=setTimeout(()=>{activeTimers.delete(t);if(waiter===onWake)waiter=null;res({kind:'tick'});},ms);
      const onWake=()=>{
        clearTimeout(t);activeTimers.delete(t);
        if(lines.length>0)res({kind:'line',value:lines.shift()});
        else if(stopped)res({kind:'stop'});
        else if(eof)res({kind:'eof'});
        else res({kind:'tick'});
      };
      activeTimers.add(t);
      waiter=onWake;
    });
  };

  let state='init';
  try{
    const watched=[];
    if(hasSocket)watched.push(`socket: ${oneLine(socket,160)}, namespace: ${nsr.ns}`);
    if(effectiveGateDir)watched.push(`mcp-gate: ${oneLine(join(effectiveGateDir,'mcp-gate'),160)}`);
    io.out(`ORIMUSU Broker approval watch started (${watched.join('; ')}).\n`);

    while(!stopped){
      // Drain any quit typed while waiting
      while(lines.length>0){
        const peek=lines.shift().trim();
        if(peek==='q'||peek==='Q'||peek==='quit'){
          io.out('Exiting approval watch.\n');
          return 0;
        }
      }
      if(eof)return 0;

      // 1. Poll Broker MCP approval receiver (if configured)
      let brokerConnected=false;
      let nextCard=null;
      if(hasSocket){
        const r=await askReceiver(socket,{v:1,op:'list'},5000);
        if(stopped)break;
        if(r&&r.ok===true&&Array.isArray(r.cards)){
          brokerConnected=true;
          for(const c of r.cards){
            if(!c||typeof c.pending_id!=='string'||handledIds.has(c.pending_id))continue;
            if(typeof c.statement!=='string'||sha(Buffer.from(c.statement))!==c.statement_sha256){
              io.err(`guard-approve-mcp: skipping card ${oneLine(c.pending_id,64)} whose statement hash does not match.\n`);
              handledIds.add(c.pending_id);
              continue;
            }
            if(isCardExpired(c,now())){
              io.out(`[expired] Pending request ${c.pending_id} (${oneLine(c.op_kind,40)} -> ${oneLine(c.target,80)}) already expired.\n`);
              handledIds.add(c.pending_id);
              continue;
            }
            nextCard=c;
            break;
          }
        }
      }

      // 2. Poll Generic MCP gate cards (guard mcp serve) if no broker card is queued right now
      let gateRes={active:false,card:null};
      if(!nextCard&&effectiveGateDir){
        gateRes=findNextGateCard(effectiveGateDir,handledGateIds,now(),io,gateState);
      }

      if(!nextCard&&!gateRes.card){
        if(!brokerConnected&&!gateRes.active){
          if(state!=='waiting_disconnected'){
            state='waiting_disconnected';
            io.out('Waiting for guard-mcp approval receiver or mcp-gate cards... (press q + Enter or Ctrl+C to quit)\n');
          }
          await sleep(Math.min(basePoll*2,1000));
        }else{
          if(state!=='waiting_empty'){
            state='waiting_empty';
            io.out('Waiting for approval requests... (press q + Enter or Ctrl+C to quit)\n');
          }
          await sleep(basePoll);
        }
        continue;
      }

      // 3A. Handle Broker MCP card
      if(nextCard){
        state='prompting';
        const view=formatBrokerApprovalCard(nextCard,{nowMs:now()});
        const highRisk=view.highRisk;
        const confirmToken=highRiskConfirmToken(nextCard.pending_id);
        const promptText=highRisk
          ?`HIGH RISK — type "${confirmToken}" to approve, [n] reject, [s] show, [q] quit > `
          :'[y] approve  [n] reject  [s] show full statement  [q] quit > ';

        io.out(formatTerminalWatchCard(view));
        io.out(promptText);

        let cardDone=false;
        while(!cardDone&&!stopped){
          const ev=await nextLineOrTick(Math.max(100,Math.min(basePoll,500)));
          if(ev.kind==='stop')break;
          if(ev.kind==='eof'){io.out('\nExiting approval watch.\n');return 0;}
          if(ev.kind==='tick'){
            if(isCardExpired(nextCard,now())){
              io.out(`\n[expired] Pending request ${nextCard.pending_id} expired; returning to wait.\n`);
              handledIds.add(nextCard.pending_id);
              cardDone=true;
              break;
            }
            const chk=await askReceiver(socket,{v:1,op:'list'},3000);
            if(chk&&chk.ok===true&&Array.isArray(chk.cards)&&!chk.cards.some((x)=>x&&x.pending_id===nextCard.pending_id)){
              io.out(`\n[expired] Pending request ${nextCard.pending_id} is no longer waiting (expired or already resolved).\n`);
              handledIds.add(nextCard.pending_id);
              cardDone=true;
              break;
            }
            continue;
          }

          const ans=ev.value.trim();
          if(ans==='q'||ans==='Q'||ans==='quit'){
            io.out('Exiting approval watch.\n');
            return 0;
          }
          if(ans==='s'||ans==='S'){
            io.out('--- Details & Full Statement ---\n'+formatTerminalCardDetails(view)+nextCard.statement+(nextCard.statement.endsWith('\n')?'':'\n')+'--- End Statement ---\n');
            io.out(promptText);
            continue;
          }
          if(ans==='n'||ans==='N'){
            const rr=await askReceiver(socket,{v:1,op:'deny',pending_id:nextCard.pending_id});
            if(rr&&rr.ok!==true&&EXPIRED_CODES.has(rr.code)){
              io.out(`[expired] Pending request ${nextCard.pending_id} is no longer waiting (${rr.code}).\n`);
            }else{
              report(io,rr);
            }
            handledIds.add(nextCard.pending_id);
            cardDone=true;
            break;
          }

          let wantApprove=false;
          if(highRisk){
            if(ans===confirmToken){
              wantApprove=true;
            }else if(ans==='y'||ans==='Y'||ans==='yes'||ans==='YES'){
              io.out(`Refused: bare "${ans}" cannot approve a HIGH RISK operation. Type "${confirmToken}" to confirm, "n" to reject, "s" to show, or "q" to quit.\n`);
              io.out(promptText);
              continue;
            }else{
              io.out(`Unrecognized input. Type "${confirmToken}" to approve, "n" to reject, "s" to show full statement, or "q" to quit.\n`);
              io.out(promptText);
              continue;
            }
          }else{
            if(ans==='y'||ans==='Y'){
              wantApprove=true;
            }else{
              io.out('Unrecognized input. Type "y" to approve, "n" to reject, "s" to show full statement, or "q" to quit.\n');
              io.out(promptText);
              continue;
            }
          }

          if(wantApprove){
            if(isCardExpired(nextCard,now())){
              io.out(`[expired] Pending request ${nextCard.pending_id} expired before signing; nothing was executed.\n`);
              handledIds.add(nextCard.pending_id);
              cardDone=true;
              break;
            }
            const sig=signStatementWithKey(key,nsr.ns,nextCard.statement);
            if(!sig){
              io.err('guard-approve-mcp: ssh-keygen could not sign with that key; nothing was approved.\nNext step: check --key (a private key you can read) and ssh-keygen at /usr/bin/ssh-keygen.\n');
              io.out(promptText);
              continue;
            }
            const rr=await askReceiver(socket,{v:1,op:'approve',pending_id:nextCard.pending_id,op_kind:nextCard.op_kind,target:nextCard.target,statement_sha256:nextCard.statement_sha256,sig});
            if(rr&&rr.ok!==true&&EXPIRED_CODES.has(rr.code)){
              io.out(`[expired] Pending request ${nextCard.pending_id} expired or was already resolved (${rr.code}); nothing was executed.\n`);
            }else{
              report(io,rr);
            }
            handledIds.add(nextCard.pending_id);
            cardDone=true;
            break;
          }
        }
        state='init';
        continue;
      }

      // 3B. Handle Generic MCP Gate card (guard mcp serve)
      state='prompting';
      const {P:gateP,card:gCard,recentRejection}=gateRes;
      const gView=formatGateApprovalCard(gCard,{recentRejection,cardSha256:sha(cardBytes(gCard)),nowMs:now()});
      const highRisk=gView.highRisk;
      const confirmToken=highRiskConfirmToken(gCard.card_id);
      const promptText=highRisk
        ?`HIGH RISK — type "${confirmToken}" to approve, [n] reject, [s] show, [q] quit > `
        :'[y] approve  [n] reject  [s] show full card  [q] quit > ';

      io.out(formatTerminalWatchCard(gView));
      io.out(promptText);

      let cardDone=false;
      while(!cardDone&&!stopped){
        const ev=await nextLineOrTick(Math.max(100,Math.min(basePoll,500)));
        if(ev.kind==='stop')break;
        if(ev.kind==='eof'){io.out('\nExiting approval watch.\n');return 0;}
        if(ev.kind==='tick'){
          if(isCardExpired(gCard,now())||gateCardState(gateP,gCard)!=='waiting'){
            io.out(`\n[expired] Pending gate card ${gCard.card_id} is no longer waiting (expired or already resolved).\n`);
            handledGateIds.add(gCard.card_id);
            cardDone=true;
            break;
          }
          continue;
        }

        const ans=ev.value.trim();
        if(ans==='q'||ans==='Q'||ans==='quit'){
          io.out('Exiting approval watch.\n');
          return 0;
        }
        if(ans==='s'||ans==='S'){
          io.out('--- Details & Full Gate Card ---\n'+formatTerminalCardDetails(gView));
          showGateCard(gateP,gCard,(ln)=>io.out(ln+'\n'));
          io.out('--- End Gate Card ---\n');
          io.out(promptText);
          continue;
        }
        if(ans==='n'||ans==='N'){
          const ok=denyGateCard(gateP,gCard,io,now());
          if(ok){handledGateIds.add(gCard.card_id);cardDone=true;break;}
          io.out(promptText);
          continue;
        }

        let wantApprove=false;
        if(highRisk){
          if(ans===confirmToken){
            wantApprove=true;
          }else if(ans==='y'||ans==='Y'||ans==='yes'||ans==='YES'){
            io.out(`Refused: bare "${ans}" cannot approve a HIGH RISK operation. Type "${confirmToken}" to confirm, "n" to reject, "s" to show, or "q" to quit.\n`);
            io.out(promptText);
            continue;
          }else{
            io.out(`Unrecognized input. Type "${confirmToken}" to approve, "n" to reject, "s" to show full card, or "q" to quit.\n`);
            io.out(promptText);
            continue;
          }
        }else{
          if(ans==='y'||ans==='Y'){
            wantApprove=true;
          }else{
            io.out('Unrecognized input. Type "y" to approve, "n" to reject, "s" to show full card, or "q" to quit.\n');
            io.out(promptText);
            continue;
          }
        }

        if(wantApprove){
          const ok=approveGateCard(gateP,gCard,key,io,now());
          if(ok){handledGateIds.add(gCard.card_id);cardDone=true;break;}
          io.out(promptText);
          continue;
        }
      }
      state='init';
    }
    io.out('Exiting approval watch.\n');
    return 0;
  }finally{
    for(const t of activeTimers)clearTimeout(t);
    activeTimers.clear();
    stdin.off('data',onData);
    stdin.off('end',onEnd);
    stdin.off('close',onEnd);
    if(typeof stdin.pause==='function')stdin.pause();
    if(attachSignals){
      process.off('SIGINT',onSig);
      process.off('SIGTERM',onSig);
    }
  }
}
export async function main(argv,io){
  let o;try{o=parseArgs(argv);}catch(e){if(e instanceof UsageError){io.err(e.message+'\n');return 2;}throw e;}
  if(o.help){io.out(USAGE+'\n');return 0;}
  if(o.version){io.out(`guard-approve-mcp ${VERSION}\n`);return 0;}
  const os=checkSupportedOs();if(!os.ok){io.err(os.code+': '+os.next+'\n');return 2;}
  if(o.cmd==='watch'){
    return await runWatchLoop({
      socket:o.socket,
      key:o.key,
      dir:o.dir?resolve(o.dir):undefined,
      gateDir:o.dir?resolve(o.dir):undefined,
      ns:o.ns,
      stdin:process.stdin,
      out:io.out,
      err:io.err,
      isTTY:Boolean(process.stdin.isTTY),
    });
  }
  if(o.cmd==='list'){const r=await askReceiver(o.socket,{v:1,op:'list'});
    if(!r||r.ok!==true||!Array.isArray(r.cards)){noAnswer(io,oneLine(r?.code??'RECEIVER_ANSWER_BAD',64));return 1;}
    const rows=r.cards.map((c)=>{
      const d=parseCardDetails(c.statement??'',c.op_kind);
      return {pending_id:c.pending_id,op_kind:c.op_kind,target:c.target,expires_at:c.expires_at,statement_sha256:c.statement_sha256,summary:d.summary,risk:d.risk,reversible:d.reversible,...(d.amount?{amount:d.amount}:{}),what:d.what,risk_note:d.riskNote,...(c.recent_target_rejection===true?{recent_target_rejection:true}:{})};
    });
    if(o.json)io.out(JSON.stringify({cards:rows})+'\n');
    else{if(!rows.length)io.out('no cards waiting\n');for(const x of rows)io.out(formatApprovalCard(x,o.socket,o.dir));}
    return 0;}
  if(o.cmd==='deny')return report(io,await askReceiver(o.socket,{v:1,op:'deny',pending_id:o.pending_id}));
  const c=await findCard(o,io);if(!c)return 1;
  if(o.cmd==='show'){
    if(o.out){let fd;try{fd=openSync(o.out,FC.O_WRONLY|FC.O_CREAT|FC.O_EXCL|FC.O_NOFOLLOW,0o600);}catch(e){io.err(`guard-approve-mcp: cannot create ${oneLine(o.out,200)} (${e&&e.code||'error'}).\nNext step: pass a new file path in a directory you own.\n`);return 2;}
      try{writeSync(fd,c.statement);}finally{closeSync(fd);}io.out(`statement_sha256=${c.statement_sha256}\n`);}
    else io.out(c.statement+(c.statement.endsWith('\n')?'':'\n'));
    return 0;}
  // approve
  let sig;let usedNs=null;
  if(o.key){
    if(o.confirm!==c.target){io.err('guard-approve-mcp: --confirm does not match the card\'s target; nothing was signed.\nNext step: repeat the target exactly as guard-approve-mcp list shows it.\n');return 1;}
    const nsr=approveNamespace(o);
    if(nsr.error){io.err(`guard-approve-mcp: ${nsr.error}: this workspace verifies approvals in the SSH namespace ${nsr.expected}, not ${oneLine(nsr.given,64)}; nothing was signed and the card is still waiting.\nNext step: leave --ns out (it is taken from the workspace) or pass --ns ${nsr.expected}.\n`);return 1;}
    usedNs=nsr;
    sig=signStatementWithKey(o.key,nsr.ns,c.statement);
    if(!sig){io.err('guard-approve-mcp: ssh-keygen could not sign with that key; nothing was approved.\nNext step: check --key (a private key you can read) and ssh-keygen at /usr/bin/ssh-keygen.\n');return 1;}
  }else{
    let st,sg;try{st=readFileSync(o.statement);sg=readFileSync(o.sig_file,'utf8');}catch(e){io.err(`guard-approve-mcp: cannot read --statement or --sig-file (${e&&e.code||'error'}).\nNext step: check both paths.\n`);return 2;}
    if(sha(st)!==c.statement_sha256){io.err('guard-approve-mcp: --statement is not this card\'s statement; nothing was approved.\nNext step: run guard-approve-mcp show --out for this pending id, sign that file, then approve.\n');return 1;}
    sig=sg;
  }
  const rr=await askReceiver(o.socket,{v:1,op:'approve',pending_id:c.pending_id,op_kind:c.op_kind,target:c.target,statement_sha256:c.statement_sha256,sig});
  const rc=report(io,rr);
  // a refused signature made in the default namespace, with no workspace to read it from, is most often a namespace mismatch
  if(rc!==0&&!o.key&&rr&&!NO_ANSWER.has(rr.code)){const w=approveNamespace({...o,ns:undefined});const ns=w.ns??NS_DEFAULT;
    io.err(`Possible cause: a signature from --sig-file must be made in the SSH namespace the receiver verifies${w.source==='default'?' (the default '+ns+', or immune-guard-test-v1 for a light workspace made by guard init; pass --dir WORKSPACE to have it named)':' (this workspace: '+ns+')'}: ssh-keygen -Y sign -n ${ns} -f KEY STATEMENT.\n`);}
  if(rc!==0&&usedNs&&usedNs.source==='default'&&rr&&!NO_ANSWER.has(rr.code))io.err(`Possible cause: the signature was made in the SSH namespace ${NS_DEFAULT} (the default). If the receiver verifies another namespace (a light workspace made by guard init verifies immune-guard-test-v1), pass --dir WORKSPACE or --ns NAMESPACE next time.\n`);
  return rc;
}
if(import.meta.url===`file://${process.argv[1]}`||process.argv[1]&&fileURLToPath(import.meta.url)===process.argv[1]){
  const rc=await main(process.argv.slice(2),{out:(s)=>process.stdout.write(s),err:(s)=>process.stderr.write(s)});process.exitCode=rc;
}
