// actuator: file.write / file.move / file.delete inside ONE Broker-owned directory (loopback, no network). Runs inside the Broker,
// under the Broker's uid; the agent only names paths relative to that directory. Three operation kinds, one registry line each.
//
// Config (owner side, never agent input): ctx.config, or <Broker state dir>/actuator-config/<op_kind>.json when the Broker config
// gives none: {root:"/abs/dir" (exists, a directory of this uid, no group/other bits), test_only?:true, test_fault_file?:"/abs"}.
// Target: "broker-dir:<first path segment>" (a delegation scopes a top-level folder). Paths: relative, NFC, no "", ".", "..",
// no segment starting with "." (reserved: .receipts, .trash, temp files), no NUL / backslash, every parent a real directory inside
// the root (no symlink anywhere), the file itself never a symlink.
// Hash binding (declared here, signed and re-checked by the common layer): real paths, the pre-execution sha256 of what is
// overwritten / moved / deleted, content sha256 / bytes / mode. execute() checks the pre-execution sha256 AGAIN right before the
// irreversible step (rename / link) and answers NOT_SENT TARGET_CHANGED when it moved.
// delete never destroys: the file is moved into <root>/.trash/<attempt> (owner can restore). Nothing here journals.
import {unsent,builtin} from './unsent.mjs';
import {createHash} from 'node:crypto';
import {readFileSync,writeFileSync,lstatSync,fstatSync,realpathSync,openSync,writeSync,fsyncSync,closeSync,renameSync,linkSync,unlinkSync,mkdirSync,chmodSync,constants as C} from 'node:fs';
import {actuatorConfig} from './config.mjs';
import {join,isAbsolute,relative,sep} from 'node:path';
const sha=(b)=>createHash('sha256').update(b).digest('hex');
const canon=(o)=>JSON.stringify(o,Object.keys(o).sort());
const MODE=0o600,MAX_BYTES=1024*1024;
function conf(ctx,kind){
  let c=ctx&&ctx.config&&typeof ctx.config==='object'&&typeof ctx.config.root==='string'?ctx.config:null;
  if(!c){c=actuatorConfig(kind,null);if(!c)return null;}
  if(!c||typeof c.root!=='string'||!isAbsolute(c.root))return null;
  let st,real;try{st=lstatSync(c.root);real=realpathSync(c.root);}catch{return null;}
  if(!st.isDirectory()||st.uid!==process.getuid()||(st.mode&0o077)!==0||real!==c.root)return null;
  return {root:real,test_only:c.test_only===true,fault:c.test_only===true&&typeof c.test_fault_file==='string'?c.test_fault_file:null};
}
function relOk(p){
  if(typeof p!=='string'||!p.length||p.length>512||p.normalize('NFC')!==p||p.includes('\0')||p.includes('\\')||isAbsolute(p))return null;
  const seg=p.split('/');if(seg.some((s)=>!s||s==='.'||s==='..'||s.startsWith('.')||Buffer.byteLength(s)>255))return null;return seg;
}
/** -> {real, parent, top, exists, pre_sha256, bytes} or {code} ; every parent must be a real directory inside root */
function locate(cfg,p){
  const seg=relOk(p);if(!seg)return {code:'FILE_PATH_BAD'};
  let dir=cfg.root;for(const s of seg.slice(0,-1)){dir=join(dir,s);let st;try{st=lstatSync(dir);}catch{return {code:'FILE_PARENT_MISSING'};}
    if(st.isSymbolicLink()||!st.isDirectory())return {code:'FILE_PATH_SYMLINK'};}
  try{if(realpathSync(dir)!==dir)return {code:'FILE_PATH_SYMLINK'};}catch{return {code:'FILE_PARENT_MISSING'};}
  const real=join(dir,seg.at(-1));let st=null;try{st=lstatSync(real);}catch{}
  if(st&&(st.isSymbolicLink()||!st.isFile()))return {code:st.isSymbolicLink()?'FILE_PATH_SYMLINK':'FILE_NOT_REGULAR'};
  if(st&&st.size>MAX_BYTES)return {code:'FILE_TOO_LARGE'};
  const buf=st?readFileSync(real):null;
  return {real,parent:dir,top:seg[0],exists:!!st,buf,pre_sha256:buf?sha(buf):null};
}
const preNow=(real)=>{let st=null;try{st=lstatSync(real);}catch{return null;}if(st.isSymbolicLink()||!st.isFile())return 'NOT_A_FILE';return sha(readFileSync(real));};
/** Wave 3 (L5-03): Re-verify every parent directory component from cfg.root to targetReal using O_DIRECTORY|O_NOFOLLOW + lstat/fstat inode parity + realpath check to close symlink-swap TOCTOU inside execute(). */
function verifyParentChainNoFollow(root,targetReal){
  if(typeof root!=='string'||typeof targetReal!=='string')return {ok:false,code:'FILE_SYMLINK_TOCTOU_DETECTED'};
  let rst,rreal,rfd;
  try{
    rst=lstatSync(root);rreal=realpathSync(root);
    if(rst.isSymbolicLink()||!rst.isDirectory()||rst.uid!==process.getuid()||(rst.mode&0o077)!==0||rreal!==root)return {ok:false,code:'FILE_SYMLINK_TOCTOU_DETECTED'};
    rfd=openSync(root,C.O_RDONLY|C.O_DIRECTORY|(C.O_NOFOLLOW||0));
    const rfst=fstatSync(rfd);
    if(rfst.ino!==rst.ino||rfst.dev!==rst.dev)return {ok:false,code:'FILE_SYMLINK_TOCTOU_DETECTED'};
  }catch{return {ok:false,code:'FILE_SYMLINK_TOCTOU_DETECTED'};}finally{if(rfd!==undefined){try{closeSync(rfd);}catch{}}}
  const rel=relative(root,targetReal);
  if(!rel||rel.startsWith('..')||isAbsolute(rel))return {ok:false,code:'FILE_SYMLINK_TOCTOU_DETECTED'};
  const seg=rel.split(sep);
  let dir=root;
  for(const s of seg.slice(0,-1)){
    dir=join(dir,s);
    let st,fd;
    try{
      st=lstatSync(dir);
      if(st.isSymbolicLink()||!st.isDirectory())return {ok:false,code:'FILE_SYMLINK_TOCTOU_DETECTED'};
      fd=openSync(dir,C.O_RDONLY|C.O_DIRECTORY|(C.O_NOFOLLOW||0));
      const fst=fstatSync(fd);
      if(fst.ino!==st.ino||fst.dev!==st.dev)return {ok:false,code:'FILE_SYMLINK_TOCTOU_DETECTED'};
      if(realpathSync(dir)!==dir)return {ok:false,code:'FILE_SYMLINK_TOCTOU_DETECTED'};
    }catch{return {ok:false,code:'FILE_SYMLINK_TOCTOU_DETECTED'};}finally{if(fd!==undefined){try{closeSync(fd);}catch{}}}
  }
  try{
    const tst=lstatSync(targetReal);
    if(tst.isSymbolicLink()||!tst.isFile())return {ok:false,code:'FILE_SYMLINK_TOCTOU_DETECTED'};
  }catch(e){if(!e||e.code!=='ENOENT')return {ok:false,code:'FILE_SYMLINK_TOCTOU_DETECTED'};}
  return {ok:true};
}
function fsyncDir(d){let fd;try{fd=openSync(d,C.O_RDONLY|C.O_DIRECTORY);fsyncSync(fd);}catch{}finally{if(fd!==undefined)closeSync(fd);}}
function ensureDir(d){try{mkdirSync(d,{mode:0o700});chmodSync(d,0o700);}catch(e){if(e.code!=='EEXIST')throw e;}}   // chmod: the Broker runs with umask 0177
/** owner-config test seam (test_only): the next scripted behaviour; 'error_created' = the change is made, the answer is lost;
 *  'hang_created' = the change is made, no answer ever (the conformance suite SIGKILLs the Broker there) */
function nextFault(cfg){if(!cfg.fault)return null;try{const a=JSON.parse(readFileSync(cfg.fault,'utf8'));const b=a.shift()??null;writeFileSync(cfg.fault,JSON.stringify(a),{mode:0o600});return b;}catch{return null;}}
function receipt(cfg,key,obj){ensureDir(join(cfg.root,'.receipts'));const f=join(cfg.root,'.receipts',key+'.json');
  const fd=openSync(f,C.O_WRONLY|C.O_CREAT|C.O_EXCL|C.O_NOFOLLOW,MODE);try{writeSync(fd,JSON.stringify(obj));fsyncSync(fd);}finally{closeSync(fd);}fsyncDir(join(cfg.root,'.receipts'));}
function readReceipt(cfg,ref){if(typeof ref!=='string'||!/^[0-9a-f]{16,64}$/.test(ref))return null;try{return JSON.parse(readFileSync(join(cfg.root,'.receipts',ref+'.json'),'utf8'));}catch{return null;}}
const txt=(b)=>{const s=b.toString('utf8');return Buffer.from(s,'utf8').equals(b)?s:null;};
const notReady={ok:false,code:'FILE_ROOT_NOT_READY'};
const unreachable={reachable:false,found:false,observed:{}};
const mk=(op,extra)=>Object.freeze({meta:Object.freeze({op_kind:op,tool:op.replace('.','_'),target_kind:'broker_dir',exit:'EXIT-WORK-WRITE',target_ns:Object.freeze(['broker-dir:']),...extra}),...PARTS[op]});
const PARTS={
'file.write':{
  resolveTarget(req,ctx){const cfg=conf(ctx,'file.write');if(!cfg)return notReady;const a=req.args&&typeof req.args==='object'?req.args:{};
    if(typeof a.content!=='string')return {ok:false,code:'FILE_CONTENT_BAD'};const L=locate(cfg,a.path);if(L.code)return {ok:false,code:L.code};
    const body=Buffer.from(a.content,'utf8');if(body.length>MAX_BYTES)return {ok:false,code:'FILE_TOO_LARGE'};const csha=sha(body);
    return {ok:true,plan:{target_kind:'broker_dir',target_id:'broker-dir:'+L.top,facts:{bytes:body.length,overwrite:L.exists?1:0},body:{content:a.content,path:a.path},
      body_digest:sha(canon({op:'write',path:a.path,content_sha256:csha,mode:'0600'})),deny_key:sha(canon({op:'write',path:a.path,content_sha256:csha})),
      bind:{root:cfg.root,real_path:L.real,pre_sha256:L.pre_sha256,content_sha256:csha,bytes:body.length,mode:'0600'}}};},
  async execute(plan,key,ctx){const cfg=conf(ctx,'file.write');if(!cfg)return unsent({outcome:'NOT_SENT',record_ref:null,claims:{},code:'FILE_ROOT_NOT_READY'});
    const b=plan.bind,real=b.real_path,body=Buffer.from(plan.body.content,'utf8');
    if(!verifyParentChainNoFollow(cfg.root,real).ok)return unsent({outcome:'NOT_SENT',record_ref:null,claims:{},code:'FILE_SYMLINK_TOCTOU_DETECTED'});
    const tmp=join(real,'..','.'+key.slice(0,16)+'.tmp');
    try{receipt(cfg,key,{op:'file.write',real_path:real,content_sha256:b.content_sha256});
      const fd=openSync(tmp,C.O_WRONLY|C.O_CREAT|C.O_EXCL|C.O_NOFOLLOW,MODE);try{writeSync(fd,body);fsyncSync(fd);}finally{closeSync(fd);}}
    catch{try{unlinkSync(tmp);}catch{}return unsent({outcome:'NOT_SENT',record_ref:null,claims:{},code:'FILE_WRITE_FAILED'});}
    if(!verifyParentChainNoFollow(cfg.root,real).ok){try{unlinkSync(tmp);}catch{}return unsent({outcome:'NOT_SENT',record_ref:null,claims:{},code:'FILE_SYMLINK_TOCTOU_DETECTED'});}
    if(preNow(real)!==b.pre_sha256){try{unlinkSync(tmp);}catch{}return unsent({outcome:'NOT_SENT',record_ref:null,claims:{},code:'TARGET_CHANGED'});}   // last check before the rename
    renameSync(tmp,real);fsyncDir(join(real,'..'));   // a throw from here on = UNKNOWN (common layer)
    {const f=nextFault(cfg);if(f==='error_created')return {outcome:'UNKNOWN',record_ref:null,claims:{},code:'FILE_ANSWER_LOST'};if(f==='hang_created')return new Promise(()=>{});}
    return {outcome:'DELIVERED',record_ref:key,claims:{content_sha256:b.content_sha256,mode:'0600'}};},
  async verify(rc,ctx){const cfg=conf(ctx,'file.write');if(!cfg)return unreachable;const r=readReceipt(cfg,rc&&rc.record_ref);if(!r)return {reachable:true,found:false,observed:{}};
    let st;try{st=lstatSync(r.real_path);}catch{return {reachable:true,found:false,observed:{}};}if(!st.isFile())return {reachable:true,found:false,observed:{}};
    return {reachable:true,found:true,observed:{content_sha256:sha(readFileSync(r.real_path)),mode:(st.mode&0o777).toString(8).padStart(4,'0')}};}},
'file.move':{
  resolveTarget(req,ctx){const cfg=conf(ctx,'file.move');if(!cfg)return notReady;const a=req.args&&typeof req.args==='object'?req.args:{};
    const F=locate(cfg,a.from);if(F.code)return {ok:false,code:F.code};const T=locate(cfg,a.to);if(T.code)return {ok:false,code:T.code};
    if(F.top!==T.top)return {ok:false,code:'FILE_MOVE_ACROSS_TARGETS'};
    // the same move asked again after it happened (source gone, destination holds it): same operation identity (digest), so a held
    // UNKNOWN / used approval / denial is recognised; execute() refuses it (to_absent no longer true -> NOT_SENT TARGET_CHANGED)
    const done=!F.exists&&T.exists;if(!F.exists&&!done)return {ok:false,code:'FILE_NOT_FOUND'};if(T.exists&&!done)return {ok:false,code:'FILE_EXISTS'};
    const S=done?T:F;const content=txt(S.buf);if(content===null)return {ok:false,code:'FILE_NOT_TEXT'};F.pre_sha256=S.pre_sha256;F.buf=S.buf;
    return {ok:true,plan:{target_kind:'broker_dir',target_id:'broker-dir:'+F.top,facts:{bytes:F.buf.length},body:{content,from:a.from,to:a.to},   // body.content = what is moved
      body_digest:sha(canon({op:'move',from:a.from,to:a.to,content_sha256:F.pre_sha256})),deny_key:sha(canon({op:'move',from:a.from,to:a.to,content_sha256:F.pre_sha256})),
      bind:{root:cfg.root,from_real:F.real,to_real:T.real,pre_sha256:F.pre_sha256,to_absent:!done}}};},
  async execute(plan,key,ctx){const cfg=conf(ctx,'file.move');if(!cfg)return unsent({outcome:'NOT_SENT',record_ref:null,claims:{},code:'FILE_ROOT_NOT_READY'});const b=plan.bind;
    if(!verifyParentChainNoFollow(cfg.root,b.from_real).ok||!verifyParentChainNoFollow(cfg.root,b.to_real).ok)return unsent({outcome:'NOT_SENT',record_ref:null,claims:{},code:'FILE_SYMLINK_TOCTOU_DETECTED'});
    try{receipt(cfg,key,{op:'file.move',from_real:b.from_real,to_real:b.to_real});}catch{return unsent({outcome:'NOT_SENT',record_ref:null,claims:{},code:'FILE_WRITE_FAILED'});}
    if(b.to_absent!==true||preNow(b.from_real)!==b.pre_sha256||preNow(b.to_real)!==null)return unsent({outcome:'NOT_SENT',record_ref:null,claims:{},code:'TARGET_CHANGED'});
    try{linkSync(b.from_real,b.to_real);}catch{return unsent({outcome:'NOT_SENT',record_ref:null,claims:{},code:'TARGET_CHANGED'});}   // link never overwrites
    unlinkSync(b.from_real);fsyncDir(join(b.to_real,'..'));fsyncDir(join(b.from_real,'..'));
    {const f=nextFault(cfg);if(f==='error_created')return {outcome:'UNKNOWN',record_ref:null,claims:{},code:'FILE_ANSWER_LOST'};if(f==='hang_created')return new Promise(()=>{});}
    return {outcome:'DELIVERED',record_ref:key,claims:{content_sha256:b.pre_sha256,from_absent:true}};},
  async verify(rc,ctx){const cfg=conf(ctx,'file.move');if(!cfg)return unreachable;const r=readReceipt(cfg,rc&&rc.record_ref);if(!r)return {reachable:true,found:false,observed:{}};
    const to=preNow(r.to_real);if(!to||to==='NOT_A_FILE')return {reachable:true,found:false,observed:{}};
    return {reachable:true,found:true,observed:{content_sha256:to,from_absent:preNow(r.from_real)===null}};}},
'file.delete':{
  resolveTarget(req,ctx){const cfg=conf(ctx,'file.delete');if(!cfg)return notReady;const a=req.args&&typeof req.args==='object'?req.args:{};
    const L=locate(cfg,a.path);if(L.code)return {ok:false,code:L.code};if(!L.exists)return {ok:false,code:'FILE_NOT_FOUND'};
    const content=txt(L.buf);if(content===null)return {ok:false,code:'FILE_NOT_TEXT'};
    return {ok:true,plan:{target_kind:'broker_dir',target_id:'broker-dir:'+L.top,facts:{bytes:L.buf.length},body:{content,path:a.path},   // body.content = what is deleted
      body_digest:sha(canon({op:'delete',path:a.path,content_sha256:L.pre_sha256})),deny_key:sha(canon({op:'delete',path:a.path,content_sha256:L.pre_sha256})),
      bind:{root:cfg.root,real_path:L.real,pre_sha256:L.pre_sha256}}};},
  async execute(plan,key,ctx){const cfg=conf(ctx,'file.delete');if(!cfg)return unsent({outcome:'NOT_SENT',record_ref:null,claims:{},code:'FILE_ROOT_NOT_READY'});const b=plan.bind;
    if(!verifyParentChainNoFollow(cfg.root,b.real_path).ok)return unsent({outcome:'NOT_SENT',record_ref:null,claims:{},code:'FILE_SYMLINK_TOCTOU_DETECTED'});
    const trashDir=join(cfg.root,'.trash');
    const trash=join(trashDir,key);
    // Wave 3 [M-W3-1]: Reject .trash symlink swap BEFORE ensureDir and BEFORE linkSync
    try{const tst=lstatSync(trashDir);if(tst.isSymbolicLink()||!tst.isDirectory())return unsent({outcome:'NOT_SENT',record_ref:null,claims:{},code:'FILE_SYMLINK_TOCTOU_DETECTED'});}catch(e){if(!e||e.code!=='ENOENT')return unsent({outcome:'NOT_SENT',record_ref:null,claims:{},code:'FILE_SYMLINK_TOCTOU_DETECTED'});}
    try{ensureDir(trashDir);receipt(cfg,key,{op:'file.delete',real_path:b.real_path,trash});}catch{return unsent({outcome:'NOT_SENT',record_ref:null,claims:{},code:'FILE_WRITE_FAILED'});}
    if(!verifyParentChainNoFollow(cfg.root,trash).ok)return unsent({outcome:'NOT_SENT',record_ref:null,claims:{},code:'FILE_SYMLINK_TOCTOU_DETECTED'});
    if(!verifyParentChainNoFollow(cfg.root,b.real_path).ok)return unsent({outcome:'NOT_SENT',record_ref:null,claims:{},code:'FILE_SYMLINK_TOCTOU_DETECTED'});
    if(preNow(b.real_path)!==b.pre_sha256)return unsent({outcome:'NOT_SENT',record_ref:null,claims:{},code:'TARGET_CHANGED'});
    try{linkSync(b.real_path,trash);}catch{return unsent({outcome:'NOT_SENT',record_ref:null,claims:{},code:'FILE_WRITE_FAILED'});}
    if(sha(readFileSync(trash))!==b.pre_sha256){unlinkSync(trash);return unsent({outcome:'NOT_SENT',record_ref:null,claims:{},code:'TARGET_CHANGED'});}
    unlinkSync(b.real_path);fsyncDir(join(b.real_path,'..'));fsyncDir(join(cfg.root,'.trash'));
    {const f=nextFault(cfg);if(f==='error_created')return {outcome:'UNKNOWN',record_ref:null,claims:{},code:'FILE_ANSWER_LOST'};if(f==='hang_created')return new Promise(()=>{});}
    return {outcome:'DELIVERED',record_ref:key,claims:{absent:true,kept_sha256:b.pre_sha256}};},
  async verify(rc,ctx){const cfg=conf(ctx,'file.delete');if(!cfg)return unreachable;const r=readReceipt(cfg,rc&&rc.record_ref);if(!r)return {reachable:true,found:false,observed:{}};
    const kept=preNow(r.trash);return {reachable:true,found:true,observed:{absent:preNow(r.real_path)===null,kept_sha256:kept&&kept!=='NOT_A_FILE'?kept:null}};}},
};
export const write=mk('file.write',{control:['path'],destructive:false,reversible:false,widens_authority:false});
export const move=mk('file.move',{control:['from','to'],destructive:true,reversible:true,widens_authority:false});
export const remove=mk('file.delete',{control:['path'],destructive:true,reversible:true,widens_authority:false});
for(const a of [write,move,remove])builtin(a.meta.op_kind,a.execute);
