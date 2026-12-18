// test-only: a LOOPBACK git smart-HTTP server over HTTPS (127.0.0.1 only) for the git.push https mode.
// node:https in front of git-http-backend (CGI). A throwaway self-signed certificate is made with openssl INSIDE the caller's
// temp dir (never a real key; never outside the test dir). Basic auth: no Authorization -> 401 + WWW-Authenticate; the password
// must equal the canary token given to the fake (compared in memory, never logged or written). It only COUNTS:
//   requests, conns (TCP connections accepted), unauth (401 without a header), authOk, authBad, pushes (authorized POST .../git-receive-pack), authSeen (any
//   Authorization header at all -- a credential reached this host).
// mode 'redirect': every request gets 301 to `redirectTo` (a different host:port) -- used to prove a redirect never carries the
// credential to another host.
// startFake() runs the server in a CHILD process (fork + IPC), so the server never shares an event loop with the code under test
// (a synchronous step there could not stall it). The token reaches the child over the IPC channel only (not argv / env);
// the child exits when the IPC channel closes (its parent died or stopped it).
import {createServer} from 'node:https';
import {spawn,spawnSync,fork} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {mkdirSync,readFileSync,chmodSync} from 'node:fs';
import {join} from 'node:path';
import {timingSafeEqual} from 'node:crypto';
const GENV={PATH:'/usr/bin:/bin',HOME:'/nonexistent',GIT_CONFIG_NOSYSTEM:'1',GIT_CONFIG_GLOBAL:'/dev/null',LC_ALL:'C'};
/** a throwaway self-signed cert for 127.0.0.1 in dir (0700); returns {key,cert,caFile} */
export function makeCert(dir){mkdirSync(dir,{recursive:true,mode:0o700});chmodSync(dir,0o700);const key=join(dir,'fake.key'),cert=join(dir,'fake.crt');
  const r=spawnSync('openssl',['req','-x509','-newkey','ec','-pkeyopt','ec_paramgen_curve:P-256','-nodes','-days','1','-subj','/CN=127.0.0.1',
    '-addext','subjectAltName=IP:127.0.0.1','-keyout',key,'-out',cert],{env:{PATH:'/usr/bin:/bin',HOME:dir,RANDFILE:join(dir,'.rnd')},encoding:'utf8'});
  if(r.status!==0)throw Error('openssl failed');chmodSync(key,0o600);return {key:readFileSync(key),cert:readFileSync(cert),caFile:cert,keyFile:key};}
/** start the fake. root = GIT_PROJECT_ROOT (contains owner/repo.git bare repos); token = the canary the fake accepts */
export async function gitHttpsFake({root,cert,token,mode='serve',redirectTo=null}){
  const n={requests:0,unauth:0,authOk:0,authBad:0,pushes:0,authSeen:0,cgi:0,conns:0};const socks=new Set();const kids=new Set();
  const want=Buffer.from(String(token));
  const srv=createServer({key:cert.key,cert:cert.cert},(req,res)=>{n.requests++;
    const cs=[];req.on('data',(c)=>cs.push(c));req.on('end',()=>{const body=Buffer.concat(cs);
      const ah=req.headers.authorization;if(ah)n.authSeen++;
      if(mode==='redirect'){res.writeHead(301,{location:redirectTo+req.url});res.end();return;}
      if(!ah){n.unauth++;res.writeHead(401,{'www-authenticate':'Basic realm="fake"'});res.end();return;}
      let ok=false;const m=/^Basic ([A-Za-z0-9+/=]+)$/.exec(ah);
      if(m){const dec=Buffer.from(m[1],'base64');const i=dec.indexOf(0x3a);const pw=i>=0?dec.subarray(i+1):Buffer.alloc(0);ok=pw.length===want.length&&timingSafeEqual(pw,want);}
      if(!ok){n.authBad++;res.writeHead(401,{'www-authenticate':'Basic realm="fake"'});res.end();return;}
      n.authOk++;const u=new URL(req.url,'https://127.0.0.1');
      if(req.method==='POST'&&u.pathname.endsWith('/git-receive-pack'))n.pushes++;
      const env={...GENV,GIT_PROJECT_ROOT:root,GIT_HTTP_EXPORT_ALL:'1',REQUEST_METHOD:req.method,PATH_INFO:decodeURIComponent(u.pathname),
        QUERY_STRING:u.search.replace(/^\?/,''),REMOTE_USER:'fake-user',REMOTE_ADDR:'127.0.0.1',CONTENT_TYPE:req.headers['content-type']??'',
        CONTENT_LENGTH:String(body.length),...(req.headers['content-encoding']?{HTTP_CONTENT_ENCODING:req.headers['content-encoding']}:{}),
        ...(req.headers['git-protocol']?{GIT_PROTOCOL:req.headers['git-protocol']}:{})};
      n.cgi++;const c=spawn('/usr/lib/git-core/git-http-backend',[],{env,stdio:['pipe','pipe','ignore']});kids.add(c);
      const out=[];c.stdout.on('data',(d)=>out.push(d));c.stdin.on('error',()=>{});c.stdin.end(body);
      c.on('close',()=>{kids.delete(c);const o=Buffer.concat(out);let sep=o.indexOf('\r\n\r\n'),sl=4;if(sep<0){sep=o.indexOf('\n\n');sl=2;}
        if(sep<0){res.writeHead(500);res.end();return;}
        const hs=o.subarray(0,sep).toString('latin1').split(/\r?\n/);let status=200;const headers={};
        for(const l of hs){const k=l.indexOf(':');if(k<0)continue;const name=l.slice(0,k).trim(),v=l.slice(k+1).trim();
          if(name.toLowerCase()==='status')status=parseInt(v,10)||500;else headers[name]=v;}
        res.writeHead(status,headers);res.end(o.subarray(sep+sl));});});});
  srv.on('connection',(s)=>{n.conns++;socks.add(s);s.on('close',()=>socks.delete(s));});   // conns = TCP connections accepted (before TLS / HTTP)
  await new Promise((r)=>srv.listen(0,'127.0.0.1',r));
  const port=srv.address().port;
  return {port,host:'127.0.0.1:'+port,n,stop:()=>new Promise((r)=>{for(const k of kids)try{k.kill('SIGKILL');}catch{}for(const s of socks)s.destroy();srv.close(()=>r());})};}
/** the fake in a child process: {port,host,stats():Promise<n>,stop():Promise} */
export function startFake({root,caFile,keyFile,token,mode='serve',redirectTo=null}){return new Promise((resolve,reject)=>{
  const c=fork(fileURLToPath(import.meta.url),['--child'],{stdio:['ignore','ignore','inherit','ipc'],env:{PATH:'/usr/bin:/bin'}});
  let waiting=null;const exited=new Promise((r)=>c.on('exit',()=>r()));
  c.on('message',(m)=>{if(m&&m.port){resolve({port:m.port,host:'127.0.0.1:'+m.port,pid:c.pid,
      stats:()=>new Promise((r)=>{waiting=r;c.send({stats:1});}),
      stop:async()=>{try{c.disconnect();}catch{}await Promise.race([exited,new Promise((r)=>setTimeout(r,3000))]);if(c.exitCode===null&&c.signalCode===null)try{c.kill('SIGKILL');}catch{}}});}
    else if(m&&m.n&&waiting){const w=waiting;waiting=null;w(m.n);}});
  c.on('error',reject);c.send({root,caFile,keyFile,token,mode,redirectTo});});}
if(process.argv[2]==='--child'&&process.send){
  process.once('message',async(o)=>{const f=await gitHttpsFake({root:o.root,cert:{key:readFileSync(o.keyFile),cert:readFileSync(o.caFile)},token:o.token,mode:o.mode,redirectTo:o.redirectTo});
    process.on('message',(m)=>{if(m&&m.stats)process.send({n:{...f.n}});});
    process.on('disconnect',async()=>{await f.stop();process.exit(0);});
    process.send({port:f.port});});}
