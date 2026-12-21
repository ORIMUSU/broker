#!/usr/bin/env node
// Loopback demo runner: a throwaway Broker + a local mock "Discord" receiver (127.0.0.1 only, DUMMY webhook URL), a
// registered discord.post delegation, then examples/discord-agent-sample.mjs against them in `observe` and `enforce`
// through the Broker's actuate op. Nothing leaves this machine. No sudo needed.
//   node examples/loopback-demo.mjs [--workdir DIR] [--ssh]   (default DIR = ./.guard-demo ; must not exist ; removed at the end)
//   Without --workdir, when ./.guard-demo/run/broker.sock would not fit the 107-byte Unix socket path limit (a deep clone path), the demo
//   uses a short directory instead: $XDG_RUNTIME_DIR/igd-XXXXXX when that is set, writable and NOT under /tmp, /var/tmp or /dev/shm, else
//   $HOME/.cache/igd-XXXXXX (never a shared temp directory).
//   It prints which directory it uses and removes it at the end (also on Ctrl-C / kill).
//   DIR must be somewhere you can write: if this tree is read-only (e.g. root-owned), pass --workdir /some/writable/path/guard-demo.
//   --ssh: instead of the fake approver, run examples/discord-agent-ssh.mjs with a throwaway ed25519 key (no passphrase) in DIR and the real
//   tools/immune-approve.py sign (stdin piped, no TTY needed): enforce phase only, ends with EXECUTED. Needs python3 and /usr/bin/ssh-keygen.
// Needs: node, cc (to build two tiny helpers from src/*.c). The demo runs as ONE OS user (yours): it shows the
// Guard / Broker flow, not the OS-user separation (that is what docs/DISCORD-QUICKSTART.md sets up).
import {spawn,spawnSync} from 'node:child_process';
import {createConnection} from 'node:net';
import {mkdirSync,writeFileSync,readFileSync,existsSync,rmSync,chmodSync,statSync,openSync,mkdtempSync,accessSync,realpathSync,constants as FS} from 'node:fs';
import {join,resolve,dirname} from 'node:path';
import {fileURLToPath} from 'node:url';
import {randomBytes} from 'node:crypto';
import {delegationSha} from '../src/delegation.mjs';
import {safeMkdirSync,checkMkdirTarget} from '../src/safe-mkdir.mjs';
import {socketPathMax,helperSpec,checkSupportedOs} from '../src/platform.mjs';
const ROOT=resolve(dirname(fileURLToPath(import.meta.url)),'..');
const wi=process.argv.indexOf('--workdir');
if(wi>0&&(!process.argv[wi+1]||process.argv[wi+1].startsWith('--'))){console.error('demo cannot run: --workdir needs a directory.\nNext step: node examples/loopback-demo.mjs --workdir "$HOME/gd"  (a path that does not exist yet)');process.exit(2);}
const SOCK_MAX=socketPathMax(),sockLen=(d)=>Buffer.byteLength(join(d,'run','broker.sock'));
let W=resolve(wi>0?process.argv[wi+1]:'.guard-demo');let FALLBACK=null;   // FALLBACK: the short parent directory this run created (removed at the end)
if(wi<0&&sockLen(W)>SOCK_MAX){
  const cands=[];const x=process.env.XDG_RUNTIME_DIR;if(x&&x.startsWith('/'))cands.push(x);
  const h=process.env.HOME;if(h&&h.startsWith('/'))cands.push(join(h,'.cache'));
  const shared=(d)=>{let r;try{r=realpathSync(d);}catch{return true;}return ['/tmp','/var/tmp','/dev/shm'].some((t)=>r===t||r.startsWith(t+'/'));};   // never a shared temp dir
  for(const c of cands){try{if(c===join(process.env.HOME??'','.cache'))safeMkdirSync(c,{mode:0o700});if(shared(c))continue;accessSync(c,FS.W_OK|FS.X_OK);
    const p=mkdtempSync(join(c,'igd-'));chmodSync(p,0o700);if(sockLen(join(p,'d'))>SOCK_MAX){rmSync(p,{recursive:true,force:true});continue;}FALLBACK=p;W=join(p,'d');break;}catch{}}
  if(!FALLBACK){console.error('demo cannot run: the Broker socket path under this directory would be '+sockLen(W)+' bytes (Unix limit '+SOCK_MAX+'), and no short writable directory was found ($XDG_RUNTIME_DIR, $HOME/.cache).\nNext step: node examples/loopback-demo.mjs --workdir "$HOME/gd"  (a short path that does not exist yet)');process.exit(2);}
  console.log('note: this working path is too long for a Unix socket ('+sockLen(resolve('.guard-demo'))+' > '+SOCK_MAX+' bytes); using the short directory '+FALLBACK+' (removed at the end)');
}
const dropFallback=()=>{if(FALLBACK)try{rmSync(FALLBACK,{recursive:true,force:true});}catch{}};
// Preflight (onboarding): fail with a readable message instead of a 15 s timeout.
if(typeof process.execve!=='function'){dropFallback();console.error('demo cannot run: the Broker needs process.execve (Node >= 22.15.0 or >= 23.11.0); this is '+process.version+'.\nNext step: install Node 22.15 or newer (check with node --version), then run the same command again.');process.exit(2);}
{const os=checkSupportedOs();if(!os.ok){dropFallback();console.error('demo cannot run: '+os.next);process.exit(2);}}
try{checkMkdirTarget(wi>0?process.argv[wi+1]:W);}catch(e){dropFallback();console.error('demo cannot run: '+(e&&e.code==='PATH_PSEUDO_FS'?W+' is under /proc or /sys, where a directory cannot be created':e&&e.code==='PATH_AMBIGUOUS'?'--workdir uses ".." after a symbolic link (pass the real path): '+W:'--workdir is not a usable path: '+W)+'.\nNext step: node examples/loopback-demo.mjs --workdir "$HOME/gd"  (a normal path that does not exist yet)');process.exit(2);}
if(existsSync(W)){dropFallback();console.error('demo cannot run: refusing: '+W+' exists (left over from an interrupted run?).\nNext step: remove it (rm -r "'+W+'") or pass --workdir DIR with a path that does not exist yet.');process.exit(2);}
// the Broker socket W/run/broker.sock must fit sockaddr_un.sun_path (107 bytes on Linux); a deep clone path used to end in a bare timeout
{const sp=join(W,'run','broker.sock'),n=Buffer.byteLength(sp);if(n>SOCK_MAX){console.error('demo cannot run: the Broker socket path would be '+n+ ' bytes (limit '+SOCK_MAX+'): '+sp+'\nNext step: pass a shorter, not-yet-existing directory, e.g.  node examples/loopback-demo.mjs --workdir "$HOME/gd"  (add --ssh for the signature variant).');process.exit(2);}}
const SSH=process.argv.includes('--ssh');if(SSH)console.log('note: --ssh runs the demo agent with test-only options, so a "GUARD_WARNING: testOnlyAcceptUnverifiedTasks" line and a signing command with a throwaway key may appear below; both are expected in this demo and are not production settings.');const sleep=(ms)=>new Promise(r=>setTimeout(r,ms));const kids=[];let rc=1;
const waitFor=async(f,ms=15000)=>{const t=Date.now();while(!existsSync(f)){if(Date.now()-t>ms)throw Error('timeout waiting for '+f);await sleep(20);}};
// Stop every child and WAIT until each has exited before removing W (SIGKILL after 3 s). A child started while stopping (the main flow keeps
// running during the wait: e.g. the next phase's Broker) is stopped the moment it is tracked, so nothing is left behind with W gone.
let stopping=false,interrupted=false;const alive=(k)=>k.exitCode===null&&k.signalCode===null;
const track=(k)=>{kids.push(k);if(stopping)try{k.kill('SIGTERM');}catch{}return k;};
const stopAll=async()=>{stopping=true;const t0=Date.now();
  for(let first=true;kids.some(alive)&&Date.now()-t0<5000;first=false){const sig=Date.now()-t0>3000?'SIGKILL':'SIGTERM';for(const k of kids)if(alive(k)&&(first||sig==='SIGKILL'))try{k.kill(sig);}catch{}await sleep(50);}
  await sleep(300);for(const k of kids)if(alive(k))try{k.kill('SIGKILL');}catch{}rmSync(W,{recursive:true,force:true});dropFallback();};
// Ctrl-C / kill: stop the Broker and mock receiver and remove W, so the next run is not blocked by "refusing: ... exists"
// a second signal, or a clean-up that takes longer than 8 s, ends the demo at once (exit 130)
for(const sig of ['SIGINT','SIGTERM','SIGHUP'])process.on(sig,async()=>{if(interrupted){process.exit(130);}interrupted=true;console.error('\ninterrupted; cleaning up');setTimeout(()=>process.exit(130),8000).unref();try{await stopAll();}catch{}process.exit(130);});
try{
  for(const d of ['',  'broker','broker/bin','run','mock'])safeMkdirSync(join(W,d),{mode:0o700});
  for(const d of ['', 'broker','broker/bin','run','mock'])chmodSync(join(W,d),0o700);
  const B=join(W,'broker');
  writeFileSync(join(B,'evidence-hmac.key'),randomBytes(32),{mode:0o600});               // throwaway key K (32 bytes, 0600)
  const HS=helperSpec(join(B,'bin'));
  for(const [o,args,srcName] of [[HS.libPath,HS.libFlags,'set-nondumpable.c'],[HS.pcPath,HS.pcFlags,'broker-peercred.c']]){
    const r=spawnSync('cc',[...args,'-o',o,join(ROOT,'src',srcName)],{encoding:'utf8'});if(r.status!==0)throw Error('cc failed: '+(r.error?r.error.code==='ENOENT'?'no C compiler named "cc" on PATH ('+(process.platform==='darwin'?'install the Xcode Command Line Tools: xcode-select --install':'install gcc or clang')+')':r.error.message:r.stderr));chmodSync(o,0o755);}
  const mock=spawn(process.execPath,[join(ROOT,'tools/discord-mock-receiver.mjs'),'--log',join(W,'mock/receiver.jsonl'),'--ready-file',join(W,'mock/ready.json')],{stdio:'ignore'});track(mock);
  await waitFor(join(W,'mock/ready.json'));const {port}=JSON.parse(readFileSync(join(W,'mock/ready.json'),'utf8'));
  writeFileSync(join(B,'webhook-url'),`http://127.0.0.1:${port}/api/webhooks/1234567890123456789/dummy-${randomBytes(12).toString('hex')}\n`,{mode:0o600});
  const example=JSON.parse(readFileSync(join(ROOT,'examples/guard-broker.json.example'),'utf8'));
  const sock=join(W,'run/broker.sock'),ready=join(W,'run/broker.ready');
  const A=join(W,'approver');safeMkdirSync(A,{mode:0o700});safeMkdirSync(join(A,'screens'),{mode:0o700});
  safeMkdirSync(join(B,'sig'),{mode:0o700});chmodSync(join(B,'sig'),0o700);
  const key=join(A,'key'),day=(n)=>new Date(Date.now()+n*86400000).toISOString().slice(0,10).replace(/-/g,'');
  if(!existsSync('/usr/bin/ssh-keygen'))throw Error('/usr/bin/ssh-keygen not found (needed to sign and verify the owner card)');
  const kg=spawnSync('/usr/bin/ssh-keygen',['-q','-t','ed25519','-N','','-C','throwaway','-f',key]);if(kg.status!==0)throw Error('ssh-keygen failed');
  writeFileSync(join(A,'allowed_signers'),`test-approver@orimusu namespaces="immune-guard-test-v1",valid-after="${day(-1)}",valid-before="${day(2)}" ${readFileSync(key+'.pub','utf8').split(' ').slice(0,2).join(' ')}\n`);
  if(spawnSync('/usr/bin/ssh-keygen',['-q','-k','-f',join(A,'krl')]).status!==0)throw Error('krl failed');
  const DEL={v:1,delegator:'owner:s',agent:'agent:a1',op_kind:'discord.post',target:{kind:'discord_dest',id:'discord:trial'},conditions:[{fact:'chars',cmp:'le',value:2000}],expires_at:new Date(Date.now()+86400000).toISOString(),approval:'pre'};
  writeFileSync(join(B,'delegations.json'),JSON.stringify([DEL]),{mode:0o600});
  const DSHA=delegationSha(DEL);
  console.log('delegation registered: discord.post -> discord:trial, sha '+DSHA);
  const lines=()=>existsSync(join(W,'mock/receiver.jsonl'))?readFileSync(join(W,'mock/receiver.jsonl'),'utf8').split('\n').filter(Boolean).map(JSON.parse):[];
  async function phase(mode){
    const cfg={...example,evidence_key_path:join(B,'evidence-hmac.key'),allowed_uids:[process.getuid()],
      webhook:{...example.webhook,url_path:join(B,'webhook-url'),mode,observe_until:undefined,trial_expires_at:new Date(Date.now()+86400000).toISOString(),test_loopback_only:true},
      delegations_path:join(B,'delegations.json'),agents:{'agent:a1':[process.getuid()]},actuators:{'discord.post':{}},
      approval:{mode:'test',allowed_signers:join(A,'allowed_signers'),krl:join(A,'krl'),sig_dir:join(B,'sig')}};
    writeFileSync(join(B,'guard-broker.json'),JSON.stringify(cfg),{mode:0o600});chmodSync(join(B,'guard-broker.json'),0o600);
    const br=spawn(process.execPath,[join(ROOT,'tools/guard-broker.mjs'),'--socket',sock,'--serve-guard','--preload',HS.libPath,
      '--peercred-helper',join(B,'bin/broker-peercred'),'--ready-file',ready],{cwd:B,stdio:['ignore','ignore',openErr(join(B,'stderr.txt'))]});track(br);
    await waitFor(ready);
    const m=(statSync(ready).mode&0o777).toString(8);const rd=JSON.parse(readFileSync(ready,'utf8'));
    console.log(`\n== phase ${mode}: Broker ready (ready-file mode ${m}, webhook.mode ${rd.webhook.mode}, ready ${rd.webhook.ready})`);
    const before=lines().length;
    const env={...process.env,IMMUNE_GUARD_EVIDENCE_BROKER_SOCKET:sock,DELEGATION_SHA:DSHA,AGENT:'agent:a1',ALLOWED_SIGNERS:join(A,'allowed_signers'),KRL:join(A,'krl'),SIG_DIR:join(B,'sig')};let s;
    if(!SSH)s=spawnSync(process.execPath,[join(ROOT,'examples/discord-agent-sample.mjs'),mode],{env:{...env,APPROVER_KEY:key},encoding:'utf8'});
    else{   // real signature: the agent script writes the statement; this runner plays the OWNER and runs the real immune-approve.py
      const AD=join(W,'approve');safeMkdirSync(AD,{mode:0o700});
      let out='';const c=spawn(process.execPath,[join(ROOT,'examples/discord-agent-ssh.mjs')],{env:{...env,APPROVE_DIR:AD,ALLOWED_SIGNERS:join(A,'allowed_signers'),KRL:join(A,'krl'),SIG_DIR:AD},stdio:['ignore','pipe','pipe']});
      track(c);c.stdout.on('data',d=>out+=d);c.stderr.on('data',d=>out+=d);const exited=new Promise(r=>c.on('exit',r));
      await waitFor(join(AD,'stmt.txt'));
      const pyv=spawnSync('python3',['--version'],{encoding:'utf8'});if(pyv.error)throw Error('python3 not found on PATH (needed by --ssh for tools/immune-approve.py)');
      const o=spawnSync('python3',[join(ROOT,'tools/immune-approve.py'),'sign',join(AD,'stmt.txt'),'--key',key,'--ns','immune-guard-test-v1','--record',join(A,'screens')],
        {input:'discord:trial\n',env:{PATH:process.env.PATH,PYTHONIOENCODING:'utf-8'},encoding:'utf8'});
      const recs=spawnSync('ls',[join(A,'screens')],{encoding:'utf8'}).stdout.trim().split('\n').filter(Boolean);
      console.log(`   immune-approve.py sign exit ${o.status}; screen record: ${recs.join(', ')}`);
      writeFileSync(join(AD,'sign.err'),o.stderr);writeFileSync(join(AD,'sign.out'),o.stdout);
      const rec=recs.find(n=>n.startsWith('screen-')&&n.endsWith('.txt'));
      if(rec){const screen=readFileSync(join(A,'screens',rec),'utf8');
        process.stdout.write('--- approval screen (rendered by tools/immune-approve.py) ---\n');
        process.stdout.write(screen);
        if(!screen.endsWith('\n'))process.stdout.write('\n');
        process.stdout.write('--- end approval screen ---\n');}
      s={status:await exited,stdout:out,stderr:''};}
    process.stdout.write(s.stdout);if(s.status!==0)process.stdout.write(s.stderr);
    const got=lines().slice(before);console.log(`   mock receiver requests in this phase: ${got.length}`+got.map(g=>` [message_id=${g.response.message_id} content="${g.content}"]`).join(''));
    try{const pend=await rpc(sock,{op:'actuate_pending'});console.log(`   actuate_pending: cards=${(pend.cards??[]).length} attempts=${(pend.attempts??[]).length} warnings=${(pend.warnings??[]).length}`);}catch(e){console.log('   actuate_pending: (unavailable) '+e.message);}
    try{const j=existsSync(join(B,'actuator-journal.jsonl'))?readFileSync(join(B,'actuator-journal.jsonl'),'utf8').trim().split('\n').filter(Boolean):[];const types=j.map((l)=>{try{return (JSON.parse(l).rec??JSON.parse(l)).type;}catch{return '?';}});console.log('   actuator-journal types: '+(types.join(',')||'(empty)'));}catch{}
    br.kill('SIGTERM');await sleep(400);
    return s.status===0&&(mode==='observe'?got.length===0:got.length===1&&got[0].content===(SSH?'Hello from the Guard ssh sample.':'Hello from the Guard sample.'));
  }
  if(SSH){const b=await phase('enforce');console.log(`\nssh enforce phase ${b?'PASS':'FAIL'}`);rc=b?0:1;}
  else{const a=await phase('observe'),b=await phase('enforce');
  console.log(`\nobserve phase ${a?'PASS':'FAIL'}; enforce phase ${b?'PASS':'FAIL'}`);rc=a&&b?0:1;}
}catch(e){console.error('demo failed: '+e.message+(e.code==='EACCES'?'\n(this directory is not writable: pass --workdir DIR with a writable path that does not exist yet)':''));
  // the Broker's own error code (never a URL or key) is the usual reason for "timeout waiting for ...broker.ready": show it before W is removed
  try{const t=readFileSync(join(W,'broker','stderr.txt'),'utf8').trim();if(t)console.error('Broker stderr: '+t.slice(0,800));}catch{}}
if(!interrupted){await stopAll();process.exit(rc);}   // interrupted: the signal handler finishes the clean-up and exits 130
function openErr(p){return openSync(p,'w',0o600);}
function rpc(sock,o){return new Promise((res,rej)=>{const c=createConnection(sock);let b='';c.setEncoding('utf8');c.on('error',rej);c.on('data',(d)=>{b+=d;const i=b.indexOf('\n');if(i>=0){c.end();try{res(JSON.parse(b.slice(0,i)));}catch(e){rej(e);}}});c.on('connect',()=>c.write(JSON.stringify({id:1,...o})+'\n'));});}

