#!/usr/bin/env node
// One-command MCP demo: a real local s4 Broker (Unix socket, no network) + the MCP shell over stdio (JSON-RPC 2.0, MCP 2025-11-25) + a real
// s4 Guard (test mode). It shows: initialize -> tools/list (pinned list sha256) -> a gated tool call (file_delete) -> pending_approval with a
// one-line summary -> the owner's SSH signature -> guard_status = executed (the file is in the Broker root's .trash) -> a TAMPERED statement
// signed by the owner is refused and runs nothing -> clean shutdown (no process, no file left).
//   node examples/mcp-loopback-demo.mjs
// Needs: Linux, Node >= 22.15, cc (gcc or clang), /usr/bin/ssh-keygen. No sudo. Works in a short directory it creates and removes:
// <repo>/.tmp-run/mcp-demo-XXXXXX when the socket path fits 107 bytes, else $XDG_RUNTIME_DIR (not under /tmp) or $HOME/.cache.
// One OS user: this shows the Guard / Broker / MCP flow, not the OS-user separation (docs/MCP-QUICKSTART.md).
import {spawn,spawnSync} from 'node:child_process';
import {mkdirSync,mkdtempSync,writeFileSync,readFileSync,existsSync,rmSync,chmodSync,accessSync,realpathSync,readdirSync,rmdirSync,constants as FS} from 'node:fs';
import {join,resolve,dirname} from 'node:path';
import {fileURLToPath} from 'node:url';
import {randomBytes,createHash} from 'node:crypto';
import {safeMkdirSync} from '../src/safe-mkdir.mjs';
import {socketPathMax,helperSpec,checkSupportedOs} from '../src/platform.mjs';
const ROOT=resolve(dirname(fileURLToPath(import.meta.url)),'..');
const T0=Date.now();const sha=(b)=>createHash('sha256').update(b).digest('hex');
const die=(cause,next)=>{console.error('mcp demo cannot run: '+cause+'\nNext step: '+next);process.exit(2);};
// ---- preflight: cause + next step, before anything is created
{const [a,b]=process.versions.node.split('.').map(Number);if(a<22||(a===22&&b<15)||typeof process.execve!=='function')die('Node '+process.version+' is too old (the Broker and the MCP shell need Node >= 22.15).','install Node 22.15 or newer (node --version), then run  node examples/mcp-loopback-demo.mjs  again.');}
{const os=checkSupportedOs();if(!os.ok)die(os.next,'see the OS support table in README.md.');}
if(!existsSync('/usr/bin/ssh-keygen'))die('/usr/bin/ssh-keygen was not found (it makes the throwaway owner key and checks signatures).','install OpenSSH client tools (e.g. apt-get install openssh-client), then run again.');
if(spawnSync('cc',['--version']).error)die('no C compiler named "cc" on PATH (the Broker uses two tiny helpers built from src/*.c).',(process.platform==='darwin'?'install the Xcode Command Line Tools (xcode-select --install)':'install gcc or clang (e.g. apt-get install gcc)')+', then run again.');
const {computeListSha256}=await import('../src/mcp/tool-table.mjs');
const {s4SrcPin}=await import('../src/mcp/guard-wiring.mjs');
const {delegationSha}=await import('../src/delegation.mjs');
// ---- a short working directory (never a shared temp dir)
const SOCK_MAX=socketPathMax();const fits=(d)=>Buffer.byteLength(join(d,'r','b.sock'))<=SOCK_MAX-8;
const shared=(d)=>{let r;try{r=realpathSync(d);}catch{return true;}return ['/tmp','/var/tmp','/dev/shm'].some((t)=>r===t||r.startsWith(t+'/'));};
let D=null;const MADE=[];   // directories this run created (removed again at the end if they are empty)
for(const c of [join(ROOT,'.tmp-run'),process.env.XDG_RUNTIME_DIR,process.env.HOME&&join(process.env.HOME,'.cache')]){
  if(!c||!c.startsWith('/'))continue;
  try{if(!existsSync(c)){safeMkdirSync(c,{mode:0o700});MADE.push(c);}if(shared(c))continue;accessSync(c,FS.W_OK|FS.X_OK);const p=mkdtempSync(join(c,'mcp-demo-'));chmodSync(p,0o700);
    if(!fits(p)){rmSync(p,{recursive:true,force:true});continue;}D=p;break;}catch{}
}
if(!D)dropMade(),die('no short writable directory for the Broker socket (Unix socket paths are limited to '+SOCK_MAX+' bytes on '+process.platform+').','clone the repository to a shorter path, or set XDG_RUNTIME_DIR to a short private directory you own, then run again.');
const kids=[];let rc=1;let cleaned=false;
const alive=(k)=>k.exitCode===null&&k.signalCode===null;
const cleanup=async()=>{if(cleaned)return;cleaned=true;for(const k of kids)if(alive(k))try{k.kill('SIGTERM');}catch{}
  const t=Date.now();while(kids.some(alive)&&Date.now()-t<3000)await new Promise((r)=>setTimeout(r,30));for(const k of kids)if(alive(k))try{k.kill('SIGKILL');}catch{}
  const t2=Date.now();while(kids.some(alive)&&Date.now()-t2<2000)await new Promise((r)=>setTimeout(r,30));
  rmSync(D,{recursive:true,force:true});dropMade();};
function dropMade(){for(const m of MADE.reverse()){try{if(readdirSync(m).length===0)rmdirSync(m);}catch{}}MADE.length=0;}
for(const sig of ['SIGINT','SIGTERM','SIGHUP'])process.on(sig,async()=>{console.error('\ninterrupted; cleaning up');await cleanup();process.exit(130);});
const step=(n,msg)=>console.log(`[${((Date.now()-T0)/1000).toFixed(1)}s] ${n}. ${msg}`);
try{
  console.log('working directory (removed at the end): '+D);
  const dir=(...p)=>{const x=join(D,...p);safeMkdirSync(x,{mode:0o700});chmodSync(x,0o700);return x;};
  const put=(p,t,mode)=>{writeFileSync(p,t,{mode});chmodSync(p,mode);return p;};
  const B=dir('b'),BIN=dir('b','bin'),RUN=dir('r'),AP=dir('ap'),SIG=dir('b','sig'),FROOT=dir('files'),OUT=dir('files','out');
  // Broker helpers + throwaway keys (fake keys, removed at the end)
  const HS=helperSpec(BIN);
  for(const [o,args,src] of [[HS.libPath,HS.libFlags,'set-nondumpable.c'],[HS.pcPath,HS.pcFlags,'broker-peercred.c']]){
    const r=spawnSync('cc',[...args,'-o',o,join(ROOT,'src',src)],{encoding:'utf8',env:{...process.env,TMPDIR:D}});if(r.status!==0)throw Object.assign(Error('cc could not build '+o),{next:'check that '+(process.platform==='darwin'?'the Xcode Command Line Tools cc':'gcc/clang')+' works (cc --version) and can write to '+D});chmodSync(o,0o755);}
  const kg=(f)=>{if(spawnSync('/usr/bin/ssh-keygen',['-q','-t','ed25519','-N','','-C','demo-throwaway','-f',f]).status!==0)throw Error('ssh-keygen failed');const [kt,blob]=readFileSync(f+'.pub','utf8').trim().split(' ');return {f,kt,blob,fp:'SHA256:'+createHash('sha256').update(Buffer.from(blob,'base64')).digest('base64').replace(/=+$/,'')};};
  const sign=(k,ns,bytes)=>{const r=spawnSync('/usr/bin/ssh-keygen',['-Y','sign','-f',k.f,'-n',ns,'-q'],{input:Buffer.from(bytes)});if(r.status!==0)throw Error('ssh-keygen sign failed');return r.stdout.toString();};
  const APK=kg(join(AP,'approver'));const day=(n)=>new Date(Date.now()+n*86400000).toISOString().slice(0,10).replace(/-/g,'');
  put(join(AP,'allowed_signers'),`test-approver@orimusu namespaces="immune-guard-test-v1",valid-after="${day(-1)}",valid-before="${day(2)}" ${APK.kt} ${APK.blob}\n`,0o644);
  if(spawnSync('/usr/bin/ssh-keygen',['-q','-k','-f',join(AP,'krl')]).status!==0)throw Error('ssh-keygen krl failed');
  // Broker state: evidence key, file.delete actuator root, one delegation, test-mode approval
  put(join(B,'evidence-hmac.key'),randomBytes(32),0o600);
  put(join(B,'webhook-url'),'http://127.0.0.1:9/api/webhooks/1234567890123456789/dummy-not-used\n',0o600);
  mkdirSync(join(B,'actuator-config'),{mode:0o700});put(join(B,'actuator-config','file.delete.json'),JSON.stringify({root:realpathSync(FROOT)}),0o600);
  const DEL={v:1,delegator:'owner:demo',agent:'agent:demo',op_kind:'file.delete',target:{kind:'broker_dir',id:'broker-dir:out'},conditions:[{fact:'bytes',cmp:'le',value:4096}],expires_at:new Date(Date.now()+3600000).toISOString(),approval:'pre'};
  put(join(B,'delegations.json'),JSON.stringify([DEL]),0o600);
  put(join(B,'guard-broker.json'),JSON.stringify({evidence_key_path:join(B,'evidence-hmac.key'),allowed_uids:[process.getuid()],
    webhook:{dest_id:'discord:trial',url_path:join(B,'webhook-url'),mode:'enforce',trial_expires_at:new Date(Date.now()+86400000).toISOString(),test_loopback_only:true,max_tries:1},
    delegations_path:join(B,'delegations.json'),agents:{'agent:demo':[process.getuid()]},actuators:{'file.delete':{}},guard_uids:[],
    approval:{mode:'test',allowed_signers:join(AP,'allowed_signers'),krl:join(AP,'krl'),sig_dir:SIG}}),0o600);
  const sock=join(RUN,'b.sock'),ready=join(RUN,'b.ready');let berr='';
  const br=spawn(process.execPath,[join(ROOT,'tools/guard-broker.mjs'),'--socket',sock,'--serve-guard','--preload',HS.libPath,'--peercred-helper',HS.pcPath,'--ready-file',ready],
    {cwd:B,stdio:['ignore','ignore','pipe'],env:{...process.env,TMPDIR:D}});kids.push(br);br.stderr.on('data',(d)=>{berr+=d;});
  {const t=Date.now();while(!existsSync(ready)){if(!alive(br)||Date.now()-t>8000)throw Object.assign(Error('the Broker did not start'+(berr.trim()?' ('+berr.trim().split('\n')[0].slice(0,200)+')':'')),{next:'run again; if it repeats, check that Node >= 22.15 and cc work, and look at the Broker code above'});await new Promise((r)=>setTimeout(r,20));}}
  step(0,'Broker ready on a local Unix socket (no network)');
  // MCP shell config: owner-clear signer files, stores, the pinned tool list, the Guard wiring to THIS s4 checkout
  const OWN=kg(join(AP,'owner'));const PRIN='owner-'+randomBytes(16).toString('hex')+'@deploy.invalid';
  const SD=dir('mcp','signers'),PD=dir('mcp','profile'),KD=dir('mcp','krl'),ST=dir('mcp','blocks'),NS=dir('mcp','nonces'),LK=dir('mcp','lock'),ETC=dir('mcp','etc');
  put(join(SD,'allowed_signers'),`${PRIN} namespaces="immune-guard-approve-v1,immune-guard-task-v1,immune-guard-mcp-clear-v1" ${OWN.kt} ${OWN.blob}\n`,0o644);
  put(join(PD,'profile'),`profile v1\nprincipal ${PRIN}\npin ${OWN.fp}\n`,0o644);
  if(spawnSync('/usr/bin/ssh-keygen',['-q','-k','-f',join(KD,'krl')]).status!==0)throw Error('ssh-keygen krl failed');chmodSync(join(KD,'krl'),0o644);
  const EXPOSE=['file_delete'];const PIN=computeListSha256(EXPOSE);
  const cfg={version:1,expose:EXPOSE,tool_table_pin:PIN,guard_host_uids:[process.getuid()+1000],guard_uid_enabled:false,
    block_store_path:join(ST,'blocks.jsonl'),nonce_store_path:join(NS,'nonces.jsonl'),lock_path:join(LK,'shell.lock'),
    owner_clear:{namespace:'immune-guard-mcp-clear-v1',principal:PRIN,allowed_signers:join(SD,'allowed_signers'),profile:join(PD,'profile'),krl:join(KD,'krl')},
    guard_wiring:{s4_dir:ROOT,s4_src_sha256:s4SrcPin(ROOT,{rootUid:process.getuid()}),host_module:join(ROOT,'examples','mcp-demo-host.mjs'),
      host_options:{socket:sock,agent:'agent:demo',op_kind:'file.delete',guard_tool:'broker_file_delete',delegation_sha:delegationSha(DEL),
        allowed_signers:join(AP,'allowed_signers'),krl:join(AP,'krl'),sig_dir:SIG,labels:join(ROOT,'config','labels.default.json')}}};
  const cfgPath=put(join(ETC,'guard-mcp.json'),JSON.stringify(cfg,null,2),0o600);
  // the shell over stdio (fd 3 = the demo owner channel, see examples/mcp-demo-shell.mjs)
  let serr='';const sh=spawn(process.execPath,[join(ROOT,'examples','mcp-demo-shell.mjs'),cfgPath],{stdio:['pipe','pipe','pipe','pipe'],env:{...process.env,IMMUNE_MCP_DEMO:'1',TMPDIR:D}});kids.push(sh);
  sh.stderr.on('data',(d)=>{serr+=d;});const shExit=new Promise((r)=>sh.on('exit',(c)=>r(c)));
  const reader=(stream)=>{let buf='';const got=[];const waits=[];stream.on('data',(d)=>{buf+=d;let i;while((i=buf.indexOf('\n'))>=0){const m=JSON.parse(buf.slice(0,i));buf=buf.slice(i+1);got.push(m);for(const w of waits.splice(0))w();}});
    return (id)=>new Promise((res,rej)=>{const t0=Date.now();const chk=()=>{const m=got.find((x)=>x.id===id);if(m)return res(m);if(!alive(sh))return rej(Object.assign(Error('the MCP shell stopped: '+(serr.trim().split('\n')[0]||'no code')),{next:nextFor(serr)}));if(Date.now()-t0>8000)return rej(Error('no answer from the MCP shell'));waits.push(chk);setTimeout(chk,50);};chk();});};
  const reply=reader(sh.stdout);const ctlReply=reader(sh.stdio[3]);let id=0,cid=0;
  const rpc=async(method,params)=>{const i=++id;sh.stdin.write(JSON.stringify({jsonrpc:'2.0',id:i,method,...(params!==undefined?{params}:{})})+'\n');const m=await reply(i);if(m.error)throw Error(method+' failed: '+m.error.message);return m.result;};
  const ctl=async(o)=>{const i=++cid;sh.stdio[3].write(JSON.stringify({...o,id:i})+'\n');return ctlReply(i);};
  const sc=(r)=>r.structuredContent??JSON.parse(r.content[0].text);
  const init=await rpc('initialize',{protocolVersion:'2025-11-25',capabilities:{},clientInfo:{name:'mcp-loopback-demo',version:'1'}});
  sh.stdin.write(JSON.stringify({jsonrpc:'2.0',method:'notifications/initialized'})+'\n');
  step(1,`initialize: server ${init.serverInfo?.name} ${init.serverInfo?.version}, protocol ${init.protocolVersion}`);
  const tl=await rpc('tools/list',{});const names=tl.tools.map((t)=>t.name);
  const listSha=sha(canonList(tl.tools));
  step(1,`tools/list: ${names.join(', ')}; list sha256 ${listSha.slice(0,16)}... ${listSha===PIN?'== the pinned value (tool_table_pin)':'!= PIN (unexpected)'}`);
  if(listSha!==PIN)throw Error('tools/list does not match the pinned list sha256');
  // 2. gated call
  writeFileSync(join(OUT,'note.txt'),'Quarterly draft v1 (demo text)\n',{mode:0o600});
  const c1=sc(await rpc('tools/call',{name:'file_delete',arguments:{path:'out/note.txt'}}));
  if(c1.status!=='pending_approval')throw Error('expected pending_approval, got '+c1.status+' '+(c1.code??''));
  const card=(await ctl({op:'pending'})).cards.at(-1);const st=JSON.parse(card.statement.slice('IMMUNE-APPROVAL-v1\n'.length));
  step(2,`tools/call file_delete -> ${c1.status} (${c1.pending_id.slice(0,10)}...)`);
  console.log(`      owner card: delete "out/note.txt" on ${st.recipient.id} (move to .trash), ${Buffer.byteLength(st.preview.text)} bytes "${st.preview.text.trim().slice(0,40)}", expires ${st.expires_at}`);
  // 3. owner signs the exact statement
  const ok=await ctl({op:'approve',nonce:card.nonce,sig:sign(APK,'immune-guard-test-v1',card.statement)});
  step(3,`owner SSH signature over the statement -> ${ok.status}`);
  const g1=sc(await rpc('tools/call',{name:'guard_status',arguments:{pending_id:c1.pending_id}}));
  const trashed=existsSync(join(FROOT,'.trash'))?readdirSync(join(FROOT,'.trash')).length:0;
  step(4,`guard_status -> ${g1.status}; out/note.txt ${existsSync(join(OUT,'note.txt'))?'still present':'moved to .trash'} (${trashed} item(s) in .trash)`);
  // 5. tampered statement: the owner's key signs a statement whose body was changed
  writeFileSync(join(OUT,'keep.txt'),'Signed contract (demo text)\n',{mode:0o600});
  const c2=sc(await rpc('tools/call',{name:'file_delete',arguments:{path:'out/keep.txt'}}));const card2=(await ctl({op:'pending'})).cards.at(-1);
  const j2=JSON.parse(card2.statement.slice('IMMUNE-APPROVAL-v1\n'.length));j2.preview.text='something else';const forged='IMMUNE-APPROVAL-v1\n'+JSON.stringify(j2);
  const bad=await ctl({op:'approve',nonce:card2.nonce,sig:sign(APK,'immune-guard-test-v1',forged)});
  const g2=sc(await rpc('tools/call',{name:'guard_status',arguments:{pending_id:c2.pending_id}}));
  step(5,`tampered statement signed -> ${bad.status}; guard_status -> ${g2.status}; out/keep.txt ${existsSync(join(OUT,'keep.txt'))?'untouched':'GONE (unexpected)'}`);
  // 6. shutdown
  sh.stdin.end();try{sh.stdio[3].end();}catch{}const src=await Promise.race([shExit,new Promise((r)=>setTimeout(()=>r('timeout'),4000))]);
  br.kill('SIGTERM');
  const pass=ok.status==='executed'&&g1.status==='executed'&&!existsSync(join(OUT,'note.txt'))&&bad.status==='refused'&&g2.status==='refused'&&existsSync(join(OUT,'keep.txt'))&&src===0;
  step(6,`MCP shell exited rc ${src}; Broker stopped`);if(src!==0&&serr.trim())console.error('      MCP shell stderr: '+serr.trim().split('\n').slice(0,3).join(' | ').slice(0,300));
  rc=pass?0:1;
}catch(e){console.error('mcp demo failed: '+e.message+'\nNext step: '+(e.next??'run again; if it repeats, open an issue with the lines above (they contain codes only, no keys or paths of secrets)'));}
await cleanup();
const left=existsSync(D);
console.log(`\n${rc===0&&!left?'PASS':'FAIL'} in ${((Date.now()-T0)/1000).toFixed(1)}s; working directory removed: ${!left}; child processes left: ${kids.filter(alive).length}`);
process.exit(rc===0&&!left?0:1);
function canonList(tools){const c=(v)=>v===null||typeof v!=='object'?JSON.stringify(v):Array.isArray(v)?'['+v.map(c).join(',')+']':'{'+Object.keys(v).filter((k)=>v[k]!==undefined).sort().map((k)=>JSON.stringify(k)+':'+c(v[k])).join(',')+'}';
  // the fields tool_table_pin covers: name, title, description, input and output schema, annotations
  return c(tools.map((t)=>({name:t.name,title:t.title,description:t.description,inputSchema:t.inputSchema,outputSchema:t.outputSchema,annotations:t.annotations})));}
function nextFor(err){const code=(err.trim().split('\n')[0]||'');
  if(/^WIRING_/.test(code))return 'the s4 checkout or examples/mcp-demo-host.mjs is group/other-writable or changed during the run: chmod go-w on the repository, then run again';
  if(/^TOOL_TABLE_PIN/.test(code))return 'the tool list changed: recompute tool_table_pin (docs/MCP-QUICKSTART.md, "Pin the tool list")';
  if(/^CONFIG_/.test(code)||/^SIGNER_/.test(code))return 'a config or signer file is not private enough: the demo writes them itself; run again from a directory you own';
  return 'run again; the code above names the cause (docs/MCP-QUICKSTART.md has a table of codes)';}
