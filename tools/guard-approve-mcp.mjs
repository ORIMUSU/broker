#!/usr/bin/env node
// guard-approve-mcp: the owner's side of the trusted approval receiver (src/mcp/approval-receiver.mjs). Zero dependencies.
// The owner lists the cards the MCP shell is holding, reads the exact statement, and approves one card with a signature made by the
// owner's own SSH key (never given to the agent), or denies it. Nothing here goes through the MCP client.
// Exit: 0 ok (approve: executed), 1 the receiver refused or the operation was not executed, 2 usage error.
// Never prints a signature, a key, a nonce or a token. The statement (what the owner approves) is shown only by `show`.
import {readFileSync,openSync,writeSync,closeSync,existsSync,constants as FC} from 'node:fs';
import {connect} from 'node:net';
import {spawnSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {join,dirname,isAbsolute} from 'node:path';
import {fileURLToPath} from 'node:url';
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
const USAGE=`usage: guard-approve-mcp <command> --socket <path> [options]

Owner tool for the guard-mcp approval receiver (the "approval_receiver" socket in the guard-mcp config).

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

--ns: the SSH namespace to sign in. Without it, a workspace made by guard init (--dir, or the workspace whose run/approve.sock is
--socket) gives its own namespace (a light workspace: immune-guard-test-v1); otherwise ${NS_DEFAULT}.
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
  if(o.cmd===null)die('no command given.','run guard-approve-mcp list --socket <path> (guard-approve-mcp --help).');
  if(!['list','show','approve','deny'].includes(o.cmd))die(`unknown command ${JSON.stringify(o.cmd.slice(0,40))}.`,'use list, show, approve or deny (guard-approve-mcp --help).');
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
function ask(socket,msg,timeoutMs=60000){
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
function summary(statement){try{const j=JSON.parse(statement.slice(statement.indexOf('\n')+1));return oneLine(j?.preview?.text??'');}catch{return '';}}
async function findCard(o,io){const r=await ask(o.socket,{v:1,op:'list'});
  if(!r||r.ok!==true||!Array.isArray(r.cards)){noAnswer(io,oneLine(r?.code??'RECEIVER_ANSWER_BAD',64));return null;}
  const c=r.cards.find((x)=>x.pending_id===o.pending_id);
  if(!c){io.err('guard-approve-mcp: no card with that pending id is waiting.\nNext step: run guard-approve-mcp list; the card may be approved, denied or expired.\n');return null;}
  if(typeof c.statement!=='string'||sha(Buffer.from(c.statement))!==c.statement_sha256){io.err('guard-approve-mcp: the receiver sent a statement that does not match its hash; nothing was approved.\nNext step: do not approve; check the guard-mcp host.\n');return null;}
  return c;}
function report(io,r){
  if(r&&r.ok===true&&r.status==='executed'){io.out('executed\n');return 0;}
  if(r&&r.ok===true&&r.status==='withdrawn'){io.out('withdrawn\n');return 0;}
  if(!r||(r.ok!==true&&NO_ANSWER.has(r.code))){noAnswer(io,r?oneLine(r.code,64):'RECEIVER_ANSWER_BAD');return 1;}
  const code=r&&typeof r.code==='string'?oneLine(r.code,64):r&&r.ok===true?String(r.status).toUpperCase():'RECEIVER_ANSWER_BAD';
  io.err(`guard-approve-mcp: not executed (${code}).\nNext step: run guard-approve-mcp list; a refused or used card cannot be approved again, the agent must ask again.\n`);return 1;}
export async function main(argv,io){
  let o;try{o=parseArgs(argv);}catch(e){if(e instanceof UsageError){io.err(e.message+'\n');return 2;}throw e;}
  if(o.help){io.out(USAGE+'\n');return 0;}
  if(o.version){io.out(`guard-approve-mcp ${VERSION}\n`);return 0;}
  if(o.cmd==='list'){const r=await ask(o.socket,{v:1,op:'list'});
    if(!r||r.ok!==true||!Array.isArray(r.cards)){noAnswer(io,oneLine(r?.code??'RECEIVER_ANSWER_BAD',64));return 1;}
    const rows=r.cards.map((c)=>({pending_id:c.pending_id,op_kind:c.op_kind,target:c.target,expires_at:c.expires_at,statement_sha256:c.statement_sha256,summary:summary(c.statement??'')}));
    if(o.json)io.out(JSON.stringify({cards:rows})+'\n');
    else{if(!rows.length)io.out('no cards waiting\n');for(const x of rows)io.out(`${x.pending_id}  ${oneLine(x.op_kind,40)}  ${oneLine(x.target,80)}  expires ${oneLine(x.expires_at,40)}\n  ${x.summary}\n`);}
    return 0;}
  if(o.cmd==='deny')return report(io,await ask(o.socket,{v:1,op:'deny',pending_id:o.pending_id}));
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
    const r=spawnSync('/usr/bin/ssh-keygen',['-Y','sign','-f',o.key,'-n',nsr.ns,'-q'],{input:Buffer.from(c.statement),stdio:['pipe','pipe','pipe'],timeout:30000});
    if(r.status!==0||!r.stdout||!r.stdout.length){io.err('guard-approve-mcp: ssh-keygen could not sign with that key; nothing was approved.\nNext step: check --key (a private key you can read) and ssh-keygen at /usr/bin/ssh-keygen.\n');return 1;}
    sig=r.stdout.toString('utf8');
  }else{
    let st,sg;try{st=readFileSync(o.statement);sg=readFileSync(o.sig_file,'utf8');}catch(e){io.err(`guard-approve-mcp: cannot read --statement or --sig-file (${e&&e.code||'error'}).\nNext step: check both paths.\n`);return 2;}
    if(sha(st)!==c.statement_sha256){io.err('guard-approve-mcp: --statement is not this card\'s statement; nothing was approved.\nNext step: run guard-approve-mcp show --out for this pending id, sign that file, then approve.\n');return 1;}
    sig=sg;
  }
  const rr=await ask(o.socket,{v:1,op:'approve',pending_id:c.pending_id,op_kind:c.op_kind,target:c.target,statement_sha256:c.statement_sha256,sig});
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
