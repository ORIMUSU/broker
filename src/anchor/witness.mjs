// Tier 2 anchor sink: a witness log. Every published anchor body is appended to <dir>/witness.jsonl, HMAC-chained under the
// witness's OWN key (never the journal key), fsync'd before the receipt is returned. The witness refuses to go back: for one journal
// name, a lower seq than its latest record is ANCHOR_SEQ_REGRESSION and another last_mac at the same seq is ANCHOR_FORK. A receipt
// carries an HMAC under the witness key, so only the witness can confirm it (checkReceipt).
// Independence is a deployment property, not a code property: the log protects against a rollback by the journal's owner only when
// the directory and the key belong to another uid (or another host) that the journal's owner cannot write. describe().independent is
// true only when the directory is owned by a uid other than this process's. Run in the same uid (tests, a first trial) it checks the
// mechanics, not the separation.
import {openSync,writeSync,fsyncSync,closeSync,readFileSync,lstatSync,existsSync,constants as FS} from 'node:fs';
import {join} from 'node:path';
import {createHmac} from 'node:crypto';
import {canonLine} from '../actuator-journal.mjs';
import {SINK_CODES,bodyOk,bodySha256} from './sink.mjs';
const ZERO='0'.repeat(64);
const MAX_LINES=100000;
const fail=(code)=>Object.assign(Error(code),{code});
/** the whole witness log of dir, chain-checked under key: {ok:true,rows,prev,wmacs} | {ok:false,code}. Shared by the sink, the witness
 * daemon (src/anchor/witness-server.mjs) and the offline checks (src/anchor/tier2-verify.mjs). */
export function readWitnessLog({dir,key}){
  const file=join(dir,'witness.jsonl');
  const mac=(domain,raw)=>createHmac('sha256',key).update(domain+'\u0000'+raw).digest('hex');
  let l;try{l=lstatSync(dir);}catch{return {ok:false,code:SINK_CODES.UNAVAILABLE};}
  if(!l.isDirectory()||l.isSymbolicLink()||(l.mode&0o022))return {ok:false,code:SINK_CODES.UNAVAILABLE};
  if(!existsSync(file))return {ok:true,rows:[],prev:ZERO,wmacs:[]};
  let fl;try{fl=lstatSync(file);}catch{return {ok:false,code:SINK_CODES.UNAVAILABLE};}
  if(fl.isSymbolicLink()||!fl.isFile()||(fl.mode&0o077))return {ok:false,code:SINK_CODES.UNAVAILABLE};
  let text;try{text=readFileSync(file,'utf8');}catch{return {ok:false,code:SINK_CODES.UNAVAILABLE};}
  const lines=text.split('\n').filter(Boolean);if(lines.length>MAX_LINES)return {ok:false,code:SINK_CODES.UNAVAILABLE};
  let prev=ZERO;const rows=[],wmacs=[];
  for(const ln of lines){let o;try{o=JSON.parse(ln);}catch{return {ok:false,code:SINK_CODES.UNAVAILABLE};}
    if(!o||typeof o!=='object'||Array.isArray(o))return {ok:false,code:SINK_CODES.UNAVAILABLE};
    const {wmac,...rest}=o;if(rest.prev!==prev||rest.wseq!==rows.length+1||mac('awitness',prev+'\u0000'+canonLine(rest))!==wmac)return {ok:false,code:SINK_CODES.UNAVAILABLE};
    prev=wmac;rows.push(rest);wmacs.push(wmac);}
  return {ok:true,rows,prev,wmacs};
}
/** @param {{dir:string, key:Buffer, id?:string}} o  key: 32 bytes or more, the witness's own */
export function createWitnessAnchorSink({dir,key,id='witness'}){
  if(typeof dir!=='string'||!dir.startsWith('/')||!Buffer.isBuffer(key)||key.length<32||typeof id!=='string'||!/^[a-z][a-z0-9-]{0,31}$/.test(id))throw fail(SINK_CODES.BAD);
  const file=join(dir,'witness.jsonl');
  const mac=(domain,raw)=>createHmac('sha256',key).update(domain+'\u0000'+raw).digest('hex');
  const load=()=>readWitnessLog({dir,key});
  const latestOf=(rows,journal)=>{for(let i=rows.length-1;i>=0;i--)if(rows[i].journal===journal)return rows[i];return null;};
  const receiptOf=(r)=>{const base={sink:id,wseq:r.wseq,seq:r.seq,last_mac:r.last_mac,body_sha256:r.body_sha256};return {...base,wmac:mac('areceipt',canonLine(base))};};
  return Object.freeze({id,tier:2,file,
    async publish(body){
      if(!bodyOk(body))return {ok:false,code:SINK_CODES.BODY};
      const L=load();if(!L.ok)return L;
      const last=latestOf(L.rows,body.journal);
      if(last){if(body.seq<last.seq)return {ok:false,code:SINK_CODES.REGRESSION};
        if(body.seq===last.seq){if(body.last_mac!==last.last_mac||bodySha256(body)!==last.body_sha256)return {ok:false,code:SINK_CODES.FORK};return {ok:true,receipt:receiptOf(last)};}}
      const rest={wseq:L.rows.length+1,prev:L.prev,journal:body.journal,seq:body.seq,last_mac:body.last_mac,body_sha256:bodySha256(body),body,at:new Date().toISOString()};
      const line=JSON.stringify({...rest,wmac:mac('awitness',L.prev+'\u0000'+canonLine(rest))})+'\n';
      let fd=null;try{fd=openSync(file,FS.O_WRONLY|FS.O_APPEND|FS.O_CREAT|FS.O_NOFOLLOW,0o600);writeSync(fd,line);fsyncSync(fd);}
      catch{return {ok:false,code:SINK_CODES.UNAVAILABLE};}finally{if(fd!==null)try{closeSync(fd);}catch{}}
      return {ok:true,receipt:receiptOf(rest)};
    },
    async latest(journal){const L=load();if(!L.ok)return L;const r=latestOf(L.rows,journal);return {ok:true,body:r?r.body:null};},
    async health(){const L=load();return L.ok?{ok:true}:{ok:false,code:L.code};},
    checkReceipt(receipt){if(!receipt||typeof receipt.wmac!=='string')return false;const {wmac,...base}=receipt;return mac('areceipt',canonLine(base))===wmac;},
    describe(){let independent=false;try{independent=lstatSync(dir).uid!==process.getuid();}catch{}return {id,tier:2,independent};},
  });
}
