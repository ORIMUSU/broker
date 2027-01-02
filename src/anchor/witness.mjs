// Tier 2 anchor sink: a witness log. Every published anchor body is appended to <dir>/witness.jsonl, HMAC-chained under the
// witness's OWN key (never the journal key), fsync'd before the receipt is returned. The witness refuses to go back: for one journal
// name, a lower seq than its latest record is ANCHOR_SEQ_REGRESSION and another last_mac at the same seq is ANCHOR_FORK. A receipt
// carries an HMAC under the witness key, so only the witness can confirm it (checkReceipt).
// Independence is a deployment property, not a code property: the log protects against a rollback by the journal's owner only when
// the directory and the key belong to another uid (or another host) that the journal's owner cannot write. describe().independent is
// true only when the directory is owned by a uid other than this process's. Run in the same uid (tests, a first trial) it checks the
// mechanics, not the separation.
import {openSync,writeSync,fsyncSync,closeSync,readSync,fstatSync,lstatSync,existsSync,constants as FS} from 'node:fs';
import {join} from 'node:path';
import {createHmac,createHash} from 'node:crypto';
import {canonLine} from '../actuator-journal.mjs';
import {SINK_CODES,bodyOk,bodySha256} from './sink.mjs';
const ZERO='0'.repeat(64);
const MAX_LINES=100000;
const fail=(code)=>Object.assign(Error(code),{code});
/** the whole witness log of dir, chain-checked under key: {ok:true,rows,prev,wmacs} | {ok:false,code}. Shared by the sink, the witness
 * daemon (src/anchor/witness-server.mjs) and the offline checks (src/anchor/tier2-verify.mjs). */
const fileId=(s)=>s.dev+':'+s.ino+':'+s.size+':'+s.mtimeNs+':'+s.ctimeNs+':'+s.mode;
/** this process's verified copy of each witness log, reused while its bytes stay the same */
// File timestamps alone can miss a same-size rewrite within one clock tick, so the bytes are always read.
const cache=new Map();
const freeze=(o)=>{if(o&&typeof o==='object'){for(const v of Object.values(o))freeze(v);Object.freeze(o);}return o;};
function readAll(fd,size){const b=Buffer.alloc(size);let n=0;while(n<size){const k=readSync(fd,b,n,size-n,n);if(k<=0)return null;n+=k;}return b;}
/** the identity and content digest of the witness log file, or null when it cannot be told */
export function witnessLogStamp(dir){
  try{const l=lstatSync(dir,{bigint:true});if(!l.isDirectory()||(l.mode&0o022n))return null;
    const file=join(dir,'witness.jsonl');
    const f=lstatSync(file,{bigint:true,throwIfNoEntry:false});
    if(!f)return 'absent:'+l.ino;
    if(!f.isFile()||(f.mode&0o077n))return null;
    const fd=openSync(file,FS.O_RDONLY|FS.O_NOFOLLOW);
    try{const st=fstatSync(fd,{bigint:true});if(!st.isFile()||(st.mode&0o077n))return null;
      const b=readAll(fd,Number(st.size));if(!b)return null;
      return fileId(st)+':'+createHash('sha256').update(b).digest('hex');}finally{closeSync(fd);}}catch{return null;}}
export function readWitnessLog({dir,key,epochs=null}){
  const file=join(dir,'witness.jsonl');
  const no={ok:false,code:SINK_CODES.UNAVAILABLE};
  const mac=(domain,raw,k=key)=>createHmac('sha256',k).update(domain+'\u0000'+raw).digest('hex');
  let l;try{l=lstatSync(dir);}catch{return no;}
  if(!l.isDirectory()||l.isSymbolicLink()||(l.mode&0o022))return no;
  if(!existsSync(file)){cache.delete(file);return {ok:true,rows:[],prev:ZERO,wmacs:[]};}
  let fl;try{fl=lstatSync(file);}catch{return no;}
  if(fl.isSymbolicLink()||!fl.isFile()||(fl.mode&0o077))return no;
  const kid=createHash('sha256').update(key).update(epochs?epochs.id:'').digest('hex');
  let fd;try{fd=openSync(file,FS.O_RDONLY|FS.O_NOFOLLOW);}catch{return no;}
  let bytes;const was=cache.get(file);
  try{const st=fstatSync(fd,{bigint:true});if(!st.isFile()||(st.mode&0o077n))return no;
    bytes=readAll(fd,Number(st.size));if(!bytes)return no;}
  finally{closeSync(fd);}
  // lines appended after a verified prefix are verified alone
  let from=0,prev=ZERO,rows=[],wmacs=[],h=createHash('sha256');
  if(was&&was.kid===kid&&bytes.length>=was.end){const ph=createHash('sha256').update(bytes.subarray(0,was.end));
    if(ph.copy().digest('hex')===was.digest){if(bytes.length===was.end)return was.L;
      if(was.end>0){from=was.end;prev=was.L.prev;rows=[...was.L.rows];wmacs=[...was.L.wmacs];h=ph;}}}
  cache.delete(file);
  const rest=bytes.subarray(from);h.update(rest);
  const lines=rest.toString('utf8').split('\n').filter(Boolean);if(rows.length+lines.length>MAX_LINES){cache.delete(file);return no;}
  for(const ln of lines){let o;try{o=JSON.parse(ln);}catch{cache.delete(file);return no;}
    if(!o||typeof o!=='object'||Array.isArray(o)){cache.delete(file);return no;}
    const {wmac,...r}=o;
    // with a rotated keyring each row belongs to the epoch in force at its position
    let k=key;if(epochs){const e=epochs.at(rows.length+1);if((Object.hasOwn(r,'epoch')?r.epoch:1)!==e.epoch){cache.delete(file);return no;}k=e.key;}
    else if(Object.hasOwn(r,'epoch')){cache.delete(file);return no;}
    if(r.prev!==prev||r.wseq!==rows.length+1||mac('awitness',prev+'\u0000'+canonLine(r),k)!==wmac){cache.delete(file);return no;}
    prev=wmac;rows.push(freeze(r));wmacs.push(wmac);}
  const L=Object.freeze({ok:true,rows:Object.freeze(rows),prev,wmacs:Object.freeze(wmacs)});
  if(cache.size>=16&&!cache.has(file))cache.delete(cache.keys().next().value);
  const end=bytes.length;
  if(end&&bytes[end-1]!==0x0a)return L;
  cache.set(file,{kid,end,digest:h.digest('hex'),L});
  return L;
}
/** @param {{dir:string, key:Buffer, id?:string}} o  key: 32 bytes or more, the witness's own */
export function createWitnessAnchorSink({dir,key,id='witness',epochs=null}){
  if(typeof dir!=='string'||!dir.startsWith('/')||!Buffer.isBuffer(key)||key.length<32||typeof id!=='string'||!/^[a-z][a-z0-9-]{0,31}$/.test(id))throw fail(SINK_CODES.BAD);
  const file=join(dir,'witness.jsonl');
  const mac=(domain,raw)=>createHmac('sha256',key).update(domain+'\u0000'+raw).digest('hex');
  const load=()=>readWitnessLog({dir,key,epochs});
  const act=epochs?epochs.active:null;
  const latestOf=(rows,journal)=>{for(let i=rows.length-1;i>=0;i--)if(rows[i].journal===journal)return rows[i];return null;};
  const receiptOf=(r)=>{const base={sink:id,wseq:r.wseq,seq:r.seq,last_mac:r.last_mac,body_sha256:r.body_sha256};return {...base,wmac:mac('areceipt',canonLine(base))};};
  return Object.freeze({id,tier:2,file,
    async publish(body){
      if(!bodyOk(body))return {ok:false,code:SINK_CODES.BODY};
      const L=load();if(!L.ok)return L;
      const last=latestOf(L.rows,body.journal);
      if(last){if(body.seq<last.seq)return {ok:false,code:SINK_CODES.REGRESSION};
        if(body.seq===last.seq){if(body.last_mac!==last.last_mac||bodySha256(body)!==last.body_sha256)return {ok:false,code:SINK_CODES.FORK};return {ok:true,receipt:receiptOf(last)};}}
      const rest={wseq:L.rows.length+1,prev:L.prev,journal:body.journal,seq:body.seq,last_mac:body.last_mac,body_sha256:bodySha256(body),body,at:new Date().toISOString(),...(act&&act.epoch>1?{epoch:act.epoch}:{})};
      const raw='awitness\u0000'+L.prev+'\u0000'+canonLine(rest);
      const line=JSON.stringify({...rest,wmac:createHmac('sha256',act?act.key:key).update(raw).digest('hex')})+'\n';
      let fd=null;try{fd=openSync(file,FS.O_WRONLY|FS.O_APPEND|FS.O_CREAT|FS.O_NOFOLLOW,0o600);writeSync(fd,line);fsyncSync(fd);}
      catch{return {ok:false,code:SINK_CODES.UNAVAILABLE};}finally{if(fd!==null)try{closeSync(fd);}catch{}}
      return {ok:true,receipt:receiptOf(rest)};
    },
    async latest(journal){const L=load();if(!L.ok)return L;const r=latestOf(L.rows,journal);return {ok:true,body:r?r.body:null};},
    async stamp(){const s=witnessLogStamp(dir);return s===null?{ok:false,code:SINK_CODES.UNAVAILABLE}:{ok:true,stamp:s};},
    async health(){const L=load();return L.ok?{ok:true}:{ok:false,code:L.code};},
    checkReceipt(receipt){if(!receipt||typeof receipt.wmac!=='string')return false;const {wmac,...base}=receipt;return mac('areceipt',canonLine(base))===wmac;},
    describe(){let independent=false;try{independent=lstatSync(dir).uid!==process.getuid();}catch{}return {id,tier:2,independent};},
  });
}
