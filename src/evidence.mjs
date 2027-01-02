// Hash-chained evidence log. Rows carry ids, fingerprints, labels and reason codes ONLY (EXIT-LOG, T-X4).
// Any string field longer than 200 chars or any field named content/body/text/subject is refused (fail closed).
import {canon,sha256} from './canon.mjs';
import {openSync,readSync,writeSync,fsyncSync,closeSync,fstatSync,lstatSync,fchmodSync,constants as FS} from 'node:fs';
import {createHash} from 'node:crypto';
import {dirname} from 'node:path';
const FORBIDDEN=new Set(['content','body','text','subject','title','preview','statement']);
function check(v,depth=0){
  if(depth>6)throw Error('EVIDENCE_TOO_DEEP');
  if(typeof v==='string'){if(v.length>200)throw Error('EVIDENCE_CONTENT_REFUSED');return;}
  if(v&&typeof v==='object')for(const [k,x] of Object.entries(v)){if(FORBIDDEN.has(k))throw Error('EVIDENCE_CONTENT_REFUSED');check(x,depth+1);}
}
export function createEvidence(rows=[],persist=null){
  const log=[...rows];let head=log.at(-1)?.hash??null;
  return {
    append(type,fields={}){check(fields);const row={seq:log.length,type,...fields,prev:head};row.hash=sha256(canon(row));if(persist)persist(row);log.push(row);head=row.hash;return row;},
    verify(){let h=null;for(const [i,r] of log.entries()){if(!r||typeof r!=='object'||Array.isArray(r))return false;const {hash,...rest}=r;   // 11/24: a non-object row (crash debris) is a broken chain, not a TypeError
      if(rest.prev!==h||rest.seq!==i||sha256(canon(rest))!==hash)return false;h=hash;}return true;},
    rows:()=>log.map(r=>({...r})),
    head:()=>head
  };
}

/**
 * Chain-head anchor (11/24, optional host API). The rows alone cannot show that their last rows were cut off at a row boundary
 * (the shorter chain verifies). A host that wants that detected keeps the anchor OUTSIDE the log (another file / store /
 * device) — evidenceAnchor(evidence) = {rows: row count, head: hash of the last row (null when empty)} — and passes it to
 * createGuard({evidenceAnchor}). createGuard then fails closed:
 *   BAD_EVIDENCE_ANCHOR       — not {rows: integer >= 0, head: 64-hex | null, allowLonger?: boolean}, or rows / head disagree on emptiness
 *   EVIDENCE_ANCHOR_MISMATCH  — the log has fewer rows than the anchor, or the row at the anchor position is not the anchored head,
 *                               or (default) the log is longer than the anchor
 * allowLonger:true accepts rows written after the anchor (a host that updates the anchor after the row: a crash between the
 * two leaves the log one row ahead) as long as the anchored row is on the chain. Without an anchor nothing changes.
 */
export function evidenceAnchor(ev){const r=ev.rows();return {rows:r.length,head:r.at(-1)?.hash??null};}
export function checkEvidenceAnchor(rows,a){
  const bad=()=>{const e=Error('BAD_EVIDENCE_ANCHOR');e.code='BAD_EVIDENCE_ANCHOR';return e;};
  if(!a||typeof a!=='object'||Array.isArray(a)||!Number.isInteger(a.rows)||a.rows<0)throw bad();
  if(!(a.head===null||(typeof a.head==='string'&&/^[0-9a-f]{64}$/.test(a.head))))throw bad();
  if((a.rows===0)!==(a.head===null))throw bad();
  if(a.allowLonger!==undefined&&typeof a.allowLonger!=='boolean')throw bad();
  for(const k of Object.keys(a))if(!['rows','head','allowLonger'].includes(k))throw bad();
  const mis=()=>{const e=Error('EVIDENCE_ANCHOR_MISMATCH');e.code='EVIDENCE_ANCHOR_MISMATCH';return e;};
  if(rows.length<a.rows||(!a.allowLonger&&rows.length!==a.rows))throw mis();
  if(a.rows>0&&rows[a.rows-1].hash!==a.head)throw mis();
}

// Durable copy of the evidence of successive Guards: one append-only file whose lines carry the same seq/prev/hash chain
// over {seq,at,row,prev}. Each row is a row of one Guard's own chain, which starts again at seq 0 with every start.
// The Guard is given only the rows of its own run, so earlier runs are kept but not replayed into its decisions.
export const EVIDENCE_FILE='guard-evidence.jsonl';
export const EVIDENCE_FILE_MAX=64*1024*1024;
const EVIDENCE_RESERVE=2*1024*1024;
const LINE_KEYS='at,prev,row,seq';
const coded=(code)=>Object.assign(Error(code),{code});
const plain=(x)=>!!x&&typeof x==='object'&&!Array.isArray(x);
/** checks a whole evidence file -> {seq,head}; throws STARTUP_EVIDENCE_* */
export function verifyEvidenceFile(buf){
  let seq=0,head=null,inner=-1,innerHead=null;
  if(buf.length&&buf[buf.length-1]!==0x0a)throw coded('STARTUP_EVIDENCE_CHAIN_BAD');
  let at=0;
  while(at<buf.length){
    const end=buf.indexOf(0x0a,at);const text=buf.toString('utf8',at,end);at=end+1;
    let o;try{o=JSON.parse(text);}catch{throw coded('STARTUP_EVIDENCE_CHAIN_BAD');}
    if(!plain(o)||canon(o)!==text)throw coded('STARTUP_EVIDENCE_CHAIN_BAD');
    const {hash,...rest}=o;
    if(Object.keys(rest).sort().join(',')!==LINE_KEYS||rest.seq!==seq||rest.prev!==head||typeof rest.at!=='string'||sha256(canon(rest))!==hash)throw coded('STARTUP_EVIDENCE_CHAIN_BAD');
    if(!plain(rest.row))throw coded('STARTUP_EVIDENCE_CHAIN_BAD');
    const {hash:ih,...ir}=rest.row;
    if(ir.seq===0){inner=-1;innerHead=null;}
    if(ir.seq!==inner+1||ir.prev!==innerHead||sha256(canon(ir))!==ih)throw coded('STARTUP_EVIDENCE_CHAIN_BAD');
    inner=ir.seq;innerHead=ih;seq++;head=hash;
  }
  return {seq,head};
}
function readFd(fd,size){const b=Buffer.alloc(size);let n=0;while(n<size){const k=readSync(fd,b,n,size-n,n);if(k<=0)break;n+=k;}return n===size?b:null;}
/** opens path as this run's evidence; the caller holds the single-instance lock of the directory */
export function openEvidenceFile(path){
  const uid=process.getuid(),now=Date.now,max=EVIDENCE_FILE_MAX;
  const bad=()=>coded('STARTUP_EVIDENCE_BAD');
  const dir=dirname(path);
  const dirOk=()=>{try{const d=lstatSync(dir);return d.isDirectory()&&d.uid===uid&&(d.mode&0o7777)===0o700;}catch{return false;}};
  if(!dirOk())throw bad();
  let fd=null;
  try{
    let l=null;try{l=lstatSync(path);}catch(e){if(e.code!=='ENOENT')throw bad();}
    if(l&&!l.isFile())throw bad();
    try{fd=l?openSync(path,FS.O_RDWR|FS.O_APPEND|FS.O_NOFOLLOW|FS.O_NONBLOCK):openSync(path,FS.O_RDWR|FS.O_APPEND|FS.O_CREAT|FS.O_EXCL|FS.O_NOFOLLOW,0o600);}catch{throw bad();}
    if(!l){try{fchmodSync(fd,0o600);const d=openSync(dir,FS.O_RDONLY|FS.O_DIRECTORY);try{fsyncSync(d);}finally{closeSync(d);}}catch{throw bad();}}
    const s=fstatSync(fd);
    if((l&&(l.ino!==s.ino||l.dev!==s.dev))||!s.isFile()||s.nlink!==1||s.uid!==uid||(s.mode&0o7777)!==0o600)throw bad();
    if(s.size>max)throw coded('STARTUP_EVIDENCE_TOO_LARGE');
    const b=readFd(fd,s.size);if(!b)throw bad();
    let {seq,head}=verifyEvidenceFile(b);
    let size=s.size,latch=null;
    const digest=createHash('sha256').update(b);
    const reserve=Math.min(EVIDENCE_RESERVE,max>>3);
    const full=()=>size>=max-reserve;
    if(full())throw coded('STARTUP_EVIDENCE_TOO_LARGE');
    const stop=(why)=>{latch??=why;return coded('EVIDENCE_FILE_FAILED');};
    const live=()=>{
      if(latch||fd===null)throw stop('CLOSED');
      try{const c=lstatSync(path),f=fstatSync(fd);
        if(!c.isFile()||c.ino!==s.ino||c.dev!==s.dev||f.nlink!==1||f.uid!==uid||(f.mode&0o7777)!==0o600||f.size!==size||!dirOk())throw stop('CHANGED');}
      catch{throw stop('CHANGED');}
    };
    const persist=(row)=>{
      live();
      const line={seq,at:new Date(now()).toISOString(),row:JSON.parse(JSON.stringify(row)),prev:head};
      const {hash:ih,...ir}=line.row;
      if(sha256(canon(ir))!==ih)throw Error('EVIDENCE_CONTENT_REFUSED');
      line.hash=sha256(canon(line));
      const out=Buffer.from(canon(line)+'\n');
      if(size+out.length>max)throw stop('FULL');
      try{if(writeSync(fd,out)!==out.length)throw Error('short');fsyncSync(fd);}catch{throw stop('WRITE');}
      digest.update(out);size+=out.length;seq++;head=line.hash;
    };
    const ev=createEvidence([],persist);
    const close=()=>{if(fd!==null){try{closeSync(fd);}catch{}fd=null;}};
    return Object.freeze({...ev,path,full,close,
      latched:()=>latch,
      /** null, or why the file is no longer what this run read and wrote */
      intact:()=>{
        if(latch)return latch;
        try{live();const c=readFd(fd,size);if(!c||sha256(c)!==digest.copy().digest('hex'))latch='CHANGED';}catch{latch??='CHANGED';}
        return latch;
      }});
  }catch(e){if(fd!==null)try{closeSync(fd);}catch{}throw e;}
}
