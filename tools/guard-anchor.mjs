#!/usr/bin/env node
// guard anchor verify: offline check of a Broker actuator journal and its anchors.
//   node tools/guard-anchor.mjs verify --journal /abs/actuator-journal.jsonl --key /abs/evidence.key
//                                      [--witness-dir /abs/dir --witness-key /abs/witness.key [--witness-receipt /abs/receipt.json] [--witness-id ID]]
//                                      [--git-dir /abs/anchor.git [--git-ref refs/heads/anchors] [--git-receipt /abs/receipt.json] [--git-id ID]] [--json]
// Checks, in order: the HMAC chain of every journal line (JOURNAL_CHAIN_BAD), the local tail anchor <journal>.anchor against the chain
// (JOURNAL_ANCHOR_MISSING / _BAD / JOURNAL_TRUNCATED / JOURNAL_DIVERGED / JOURNAL_ANCHOR_BEHIND), and, with a witness, that the
// witness log's own chain holds and that its latest record for this journal is covered by the local chain (ANCHOR_ROLLBACK_DETECTED:
// the journal is shorter than, or differs from, what the witness saw; both local files rolled back together are caught here).
// File permissions follow the Broker's own rules: the evidence key 0600 or 0400 (src/evidence-key.mjs), the journal and its anchor
// regular files with no group or other bits (0600; JOURNAL_BAD_PERMS / JOURNAL_ANCHOR_BAD_PERMS), the witness key 0600 or 0400.
// Tier 2 (src/anchor/tier2-verify.mjs): a witness daemon directory (one with witness.init) is checked with its state and sentinel,
// every witness record of this journal must be covered by the local chain, and every "anchor-receipt" line of the journal that names
// the witness (--witness-id, default witness) must have a witness record at its seq (ANCHOR_RECEIPT_MISSING); --witness-receipt checks
// one receipt's witness_mac and that it names a record of the log. --git-dir checks a local copy of the anchor repository the same way
// (--git-id, default git-anchor); --git-receipt checks that the receipt's commit holds the line it names and is in the history of the ref.
// Limit: a witness log kept under the same uid as the journal shows the mechanics only; that uid can cut the tail of the witness log
// together with the journal, and the witness log alone cannot tell. Keep the witness under another uid or host for that protection.
// Output: one JSON line (--json) or a short text report. Exit 0 ok, 1 a check failed, 2 bad input. Keys are read, never printed.
import {openSync,fstatSync,readSync,closeSync,existsSync,lstatSync,constants as FS} from 'node:fs';
import {isAbsolute,basename} from 'node:path';
import {parseArgs} from 'node:util';
import {loadEvidenceKey} from '../src/evidence-key.mjs';
import {checkJournalChain,checkJournalAnchor} from '../src/actuate-record-verify.mjs';
import {anchorPathOf} from '../src/actuator-journal.mjs';
import {createWitnessAnchorSink} from '../src/anchor/witness.mjs';
import {compareWithLocal} from '../src/anchor/sink.mjs';
import {verifyWitnessDir,verifyGitAnchor,claimsOf} from '../src/anchor/tier2-verify.mjs';
if(process.argv.slice(2).some((x)=>x==='--help'||x==='-h')){process.stdout.write('Usage: guard-anchor verify --journal /abs/actuator-journal.jsonl --key /abs/evidence.key [--witness-dir /abs/dir --witness-key /abs/witness.key] [--git-dir /abs/anchor.git] [--json]\n');process.exit(0);}
let json=false;
const out=(o,code)=>{process.stdout.write(json?JSON.stringify(o)+'\n':(o.ok?'OK':'FAILED')+' '+Object.entries(o).filter(([k])=>k!=='ok').map(([k,v])=>k+'='+(typeof v==='object'?JSON.stringify(v):v)).join(' ')+'\n');process.exit(code);};
const bad=(code)=>out({ok:false,code},2);
function readFile(p,max,code,permCode){
  if(typeof p!=='string'||!isAbsolute(p))bad(code);
  let fd;try{fd=openSync(p,FS.O_RDONLY|FS.O_NOFOLLOW);}catch{return null;}
  try{const st=fstatSync(fd);if(!st.isFile()||st.size>max)bad(code);
    if(permCode&&(st.mode&0o077))out({ok:false,code:permCode,mode:(st.mode&0o777).toString(8)},1);   // the Broker opens these only without group/other bits
    const b=Buffer.alloc(st.size);let n=0;while(n<st.size){const r=readSync(fd,b,n,st.size-n,n);if(r<=0)break;n+=r;}
    if(n!==st.size)bad(code);return b;}finally{try{closeSync(fd);}catch{}}}
function witnessKey(p,dirUid){const b=readFile(p,4096,'WITNESS_KEY_BAD');if(!b)bad('WITNESS_KEY_UNREADABLE');
  let st;{const fd=openSync(p,FS.O_RDONLY|FS.O_NOFOLLOW);try{st=fstatSync(fd);}finally{closeSync(fd);}}
  if((st.uid!==process.getuid()&&st.uid!==dirUid)||((st.mode&0o777)!==0o600&&(st.mode&0o777)!==0o400)||b.length<32)bad('WITNESS_KEY_BAD');return b;}
let a;try{a=parseArgs({allowPositionals:true,options:{journal:{type:'string'},key:{type:'string'},'witness-dir':{type:'string'},'witness-key':{type:'string'},'witness-receipt':{type:'string'},'witness-id':{type:'string'},
  'git-dir':{type:'string'},'git-ref':{type:'string'},'git-receipt':{type:'string'},'git-id':{type:'string'},json:{type:'boolean'}}});}catch{bad('USAGE');}
json=a.values.json===true;
if(a.positionals.length!==1||a.positionals[0]!=='verify')bad('USAGE');
const V=a.values;if(!V.journal||!V.key)bad('USAGE');if((V['witness-dir']===undefined)!==(V['witness-key']===undefined))bad('USAGE');
let hmac;try{hmac=loadEvidenceKey(V.key).hmac;}catch(e){bad(typeof e?.code==='string'?e.code:'EVIDENCE_KEY_BAD');}
const jb=readFile(V.journal,64*1024*1024,'JOURNAL_BAD','JOURNAL_BAD_PERMS');
const anchorFile=anchorPathOf(V.journal);const ab=existsSync(anchorFile)?readFile(anchorFile,4096,'JOURNAL_ANCHOR_BAD','JOURNAL_ANCHOR_BAD_PERMS'):null;
const text=jb?jb.toString('utf8'):'';
let macs=[],lines=0,rows=[];
if(text.split('\n').some(Boolean)){
  const ch=checkJournalChain(text,hmac);if(!ch.ok)out({ok:false,code:ch.code},1);
  macs=ch.macs;lines=ch.rows.length;rows=ch.rows;
  const an=checkJournalAnchor(ch,ab?ab.toString('utf8'):undefined,hmac);if(!an.ok)out({ok:false,code:an.code,lines},1);
}else if(ab){   // no lines yet: only the first-ever (seq 0) anchor is consistent
  const ch={rows:[],macs:[]};const an=checkJournalAnchor(ch,ab.toString('utf8'),hmac);if(!an.ok)out({ok:false,code:an.code,lines:0},1);
}else out({ok:false,code:'JOURNAL_ANCHOR_MISSING',lines:0},1);
const res={ok:true,lines};
const ID_RE=/^[a-z][a-z0-9-]{0,31}$/;
const claims=claimsOf(rows);
const receiptOf=(p)=>{const b=readFile(p,64*1024,'RECEIPT_BAD');if(!b)bad('RECEIPT_UNREADABLE');try{return JSON.parse(b.toString('utf8'));}catch{bad('RECEIPT_BAD');}};
if(V['witness-dir']!==undefined){
  if(!isAbsolute(V['witness-dir']))bad('USAGE');
  const wid=V['witness-id']??'witness';if(!ID_RE.test(wid))bad('USAGE');
  let dirUid=null;try{dirUid=lstatSync(V['witness-dir']).uid;}catch{}
  const key=witnessKey(V['witness-key'],dirUid);
  if(existsSync(V['witness-dir']+'/witness.init')){   // the witness daemon's directory: state, sentinel, records, claims, receipt
    const r=verifyWitnessDir({dir:V['witness-dir'],key,journal:basename(V.journal),macs,claims:claims.get(wid)??[],...(V['witness-receipt']!==undefined?{receipt:receiptOf(V['witness-receipt'])}:{})});
    if(!r.ok)out({ok:false,code:r.code,...(r.at_seq!==undefined?{at_seq:r.at_seq}:{}),...(r.detail?{detail:r.detail}:{}),lines},1);
    res.witness={seq:r.seq,behind:r.behind,records:r.records,wseq:r.wseq,key_id:r.key_id,claims:(claims.get(wid)??[]).length,independent:dirUid!==null&&dirUid!==process.getuid(),...(V['witness-receipt']!==undefined?{receipt:'valid'}:{})};
  }else{
    if(V['witness-receipt']!==undefined)bad('USAGE');
    let w;try{w=createWitnessAnchorSink({dir:V['witness-dir'],key});}catch(e){bad(e?.code??'ANCHOR_SINK_BAD');}
    const l=await w.latest(basename(V.journal));if(!l.ok)out({ok:false,code:l.code,lines},1);
    const c=compareWithLocal(l.body,macs);if(!c.ok)out({ok:false,code:c.code,detail:c.detail,lines,witness_seq:l.body?.seq??null},1);
    res.witness={seq:l.body?l.body.seq:null,behind:c.empty?null:c.behind,independent:w.describe().independent};
  }
}else if(V['witness-receipt']!==undefined||V['witness-id']!==undefined)bad('USAGE');
if(V['git-dir']!==undefined){
  if(!isAbsolute(V['git-dir']))bad('USAGE');
  const gid=V['git-id']??'git-anchor',ref=V['git-ref']??'refs/heads/anchors';if(!ID_RE.test(gid)||!/^refs\/[A-Za-z0-9._\/-]{1,200}$/.test(ref)||ref.includes('..'))bad('USAGE');
  const r=verifyGitAnchor({gitDir:V['git-dir'],ref,journal:basename(V.journal),macs,claims:claims.get(gid)??[],...(V['git-receipt']!==undefined?{receipt:receiptOf(V['git-receipt'])}:{})});
  if(!r.ok)out({ok:false,code:r.code,...(r.at_seq!==undefined?{at_seq:r.at_seq}:{}),...(r.detail?{detail:r.detail}:{}),lines},1);
  res.git={seq:r.seq,behind:r.behind,records:r.records,commit:r.commit,claims:(claims.get(gid)??[]).length,...(V['git-receipt']!==undefined?{receipt:'valid'}:{})};
}else if(V['git-ref']!==undefined||V['git-receipt']!==undefined||V['git-id']!==undefined)bad('USAGE');
out(res,0);
