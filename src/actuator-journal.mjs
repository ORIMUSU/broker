// common actuator: the write-ahead journal shared by every actuator (moved out of src/webhook-broker.mjs, same bytes on
// disk). Broker workdir file, 0600, owned by the Broker uid, append-only, HMAC-chained under the Broker key K (domain per
// journal), every line fsync'd before the caller goes on. What a line MEANS is the caller's: it passes apply(st, rec) and
// afterLoad(st). Codes only in errors; nothing secret is written (callers pass codes, refs, HMACs).
//
// TAIL ANCHOR, opt-in per journal (spec.anchor; the actuator journal uses it): a second file
// <journal>.anchor, OUTSIDE the journal, holds {v, journal, seq, last_mac, ...spec.anchorStats(st)} + mac = HMAC(K, anchor domain,
// canonical body). It is rewritten after EVERY journal line (the line is fsync'd first), atomically: a temp file in the same
// directory (O_EXCL|O_NOFOLLOW, 0600), fsync, rename over the anchor, fsync the directory. A failed anchor write latches the
// journal dead (like a failed line write). At open, after the chain check:
//   anchor missing + journal non-empty                         -> codes.missing   (fail closed)
//   anchor missing + journal absent or empty                   -> bootstrap: allowed ONLY as the first-ever state; the seq-0 anchor is
//                                                                 written before the journal is used (deleting BOTH files returns here:
//                                                                 see the memo, revision)
//   anchor unreadable / wrong form / wrong owner, mode / bad mac -> codes.bad
//   journal shorter than the anchor (lines cut from the end)   -> codes.truncated
//   the line at anchor.seq is not anchor.last_mac, or the stats differ at the same seq -> codes.diverged
//   journal more than ONE line ahead of the anchor             -> codes.behind (one line ahead = a crash between the line's fsync
//                                                                 and the anchor rename; the anchor is then rewritten)
// checkAnchor() is the same decision for a receiver (src/actuate-record-verify.mjs).
// This per-line anchor file is Tier 1 of the anchor sinks (src/anchor/): createLocalAnchorSink reads and writes the same bytes; an
// external (Tier 2) sink holds copies of the same body somewhere this process cannot rewrite (src/anchor/policy.mjs).
import {lstatSync,openSync,fstatSync,writeSync,fsyncSync,readFileSync,existsSync,renameSync,closeSync,unlinkSync,constants as FS} from 'node:fs';
import {dirname,basename,join} from 'node:path';
import {randomBytes} from 'node:crypto';
const fail=(code)=>{const e=Error(code);e.code=code;return e;};
const ZERO='0'.repeat(64);
export const anchorPathOf=(file)=>file+'.anchor';
const anchorText=(body,hmac,domain)=>JSON.stringify({...body,mac:hmac(canonLine(body),domain)})+'\n';
/** parse + MAC-check anchor text; returns the body or null */
export function parseAnchor(text,hmac,domain){
  if(typeof text!=='string'||text.length>4096||!text.endsWith('\n')||text.indexOf('\n')!==text.length-1)return null;
  let o;try{o=JSON.parse(text);}catch{return null;}
  if(!o||typeof o!=='object'||Array.isArray(o))return null;
  const {mac,...body}=o;
  if(body.v!==1||!Number.isInteger(body.seq)||body.seq<0||typeof body.last_mac!=='string'||!/^[0-9a-f]{64}$/.test(body.last_mac))return null;
  if(body.seq===0&&body.last_mac!==ZERO)return null;
  let want;try{want=hmac(canonLine(body),domain);}catch{return null;}
  return typeof mac==='string'&&mac===want?body:null;
}
/** the open-time decision. macs[i] = mac of line seq i+1; stats = the journal's own recomputed stats at its end */
export function checkAnchor(anchor,macs,stats,codes){
  const n=macs.length;
  if(anchor===undefined)return n===0?{ok:true,bootstrap:true}:{ok:false,code:codes.missing};
  if(anchor===null)return {ok:false,code:codes.bad};
  if(n<anchor.seq)return {ok:false,code:codes.truncated};
  if((anchor.seq===0?ZERO:macs[anchor.seq-1])!==anchor.last_mac)return {ok:false,code:codes.diverged};
  if(n>anchor.seq+1)return {ok:false,code:codes.behind};
  if(n===anchor.seq){const {v,journal,seq,last_mac,...a}=anchor;if(canonLine(a)!==canonLine(stats??{}))return {ok:false,code:codes.diverged};}
  return {ok:true,rewrite:n===anchor.seq+1};
}
/** the anchor body of an open journal state (what the tail anchor file and every anchor sink hold, before the mac) */
export function anchorBodyOf(st){return anchorBody(st);}
/** the exact anchor file text for a body: canonical body + mac (the bytes every Tier 1 anchor file holds) */
export function anchorTextOf(body,hmac,domain){return anchorText(body,hmac,domain);}
function anchorBody(st){return {v:1,journal:basename(st.file),seq:st.seq,last_mac:st.prev,...(st.spec.anchorStats?st.spec.anchorStats(st):{})};}
function writeAnchor(st,hmac){
  const a=st.spec.anchor;
  writeAnchorFile(anchorPathOf(st.file),anchorText(anchorBody(st),hmac,a.domain));
}
/** atomic replace of an anchor file with text: temp file in the same directory (O_EXCL|O_NOFOLLOW, 0600), fsync, rename, fsync the directory */
export function writeAnchorFile(file,text){
  const dir=dirname(file);
  const tmp=join(dir,'.'+basename(file)+'.tmp-'+process.pid+'-'+randomBytes(6).toString('hex'));
  let fd=null;
  try{fd=openSync(tmp,FS.O_WRONLY|FS.O_CREAT|FS.O_EXCL|FS.O_NOFOLLOW,0o600);writeSync(fd,text);fsyncSync(fd);closeSync(fd);fd=null;
    renameSync(tmp,file);
    const dfd=openSync(dir,FS.O_RDONLY|(FS.O_DIRECTORY??0));try{fsyncSync(dfd);}finally{closeSync(dfd);}}
  catch(e){if(fd!==null)try{closeSync(fd);}catch{}try{unlinkSync(tmp);}catch{}throw e;}
}
/** read the anchor file: undefined = absent, null = present but not acceptable, else the body */
function readAnchor(st,hmac){return readAnchorFile(anchorPathOf(st.file),hmac,st.spec.anchor.domain);}
/** read an anchor file directly (same rules as at open): undefined = absent, null = present but not acceptable, else the body */
export function readAnchorFile(file,hmac,domain){
  let l;try{l=lstatSync(file);}catch(e){return e&&e.code==='ENOENT'?undefined:null;}
  const uid=typeof process.getuid==='function'?process.getuid():null;
  if(l.isSymbolicLink()||!l.isFile()||(l.mode&0o077)||(uid!==null&&l.uid!==uid)||l.size>4096)return null;
  let text;try{text=readFileSync(file,'utf8');}catch{return null;}
  return parseAnchor(text,hmac,domain);
}
export function canonLine(o){return JSON.stringify(Object.keys(o).sort().reduce((a,k)=>(a[k]=o[k],a),{}));}
/**
 * @param {string} file
 * @param {(raw:string,domain:string)=>string} hmac
 * @param {{domain:string,badCode:string,writeCode:string,init:()=>object,apply:(st:object,rec:object)=>void,afterLoad?:(st:object)=>void}} spec
 */
export function openJournal(file,hmac,spec){
  const st={ok:true,code:null,prev:'0'.repeat(64),seq:0,fd:null,spec,file,...spec.init()};
  const bad=(code=spec.badCode)=>{st.ok=false;st.code=code;return st;};
  const macs=[];
  if(existsSync(file)){
    let l;try{l=lstatSync(file);}catch{l=null;}
    const uid=typeof process.getuid==='function'?process.getuid():null;
    if(!l||l.isSymbolicLink()||!l.isFile()||(l.mode&0o077)||(uid!==null&&l.uid!==uid))return bad();
    const lines=readFileSync(file,'utf8').split('\n').filter(Boolean);
    for(const ln of lines){
      let o;try{o=JSON.parse(ln);}catch{return bad();}
      const {mac,...rest}=o;
      if(rest.prev!==st.prev||rest.seq!==st.seq+1||hmac(st.prev+'\u0000'+canonLine(rest),spec.domain)!==mac)return bad();
      st.prev=mac;st.seq=rest.seq;macs.push(mac);spec.apply(st,rest);
    }
  }
  st.macsAtOpen=macs;   // the chain as read at open (an external anchor is compared against it)
  // the tail anchor (stats compared BEFORE afterLoad, which only changes in-memory outcomes)
  let anchorAct=null;
  if(spec.anchor){
    const ac=checkAnchor(readAnchor(st,hmac),macs,spec.anchorStats?spec.anchorStats(st):{},spec.anchor.codes);
    if(!ac.ok)return bad(ac.code);
    anchorAct=ac.bootstrap||ac.rewrite?'write':null;
  }
  if(existsSync(file))spec.afterLoad?.(st);
  try{st.fd=openSync(file,FS.O_WRONLY|FS.O_APPEND|FS.O_CREAT|FS.O_NOFOLLOW,0o600);const s=fstatSync(st.fd);if(!s.isFile()||(s.mode&0o077)){st.ok=false;st.code=spec.badCode;}}
  catch{st.ok=false;st.code=spec.badCode;}
  if(st.ok&&anchorAct==='write'){try{writeAnchor(st,hmac);}catch{st.ok=false;st.code=spec.writeCode;}}
  return st;
}
export function journalWrite(st,hmac,rec){
  if(!st.ok||st.fd===null)throw fail(st.code??st.spec.badCode);
  const rest={...rec,seq:st.seq+1,prev:st.prev,at:new Date().toISOString()};
  const mac=hmac(st.prev+'\u0000'+canonLine(rest),st.spec.domain);
  try{writeSync(st.fd,JSON.stringify({...rest,mac})+'\n');fsyncSync(st.fd);}catch{st.ok=false;st.code=st.spec.writeCode;throw fail(st.code);}
  st.prev=mac;st.seq=rest.seq;st.spec.apply(st,rest);
  // the line is durable; now the anchor. If this fails the journal is latched dead (the line stays: one line ahead of
  // the anchor is what a restart accepts and re-anchors)
  if(st.spec.anchor){try{writeAnchor(st,hmac);}catch{st.ok=false;st.code=st.spec.writeCode;throw fail(st.code);}}
}
