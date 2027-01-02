#!/usr/bin/env node
// receiving-side check of one Broker actuate record (src/actuate-record-verify.mjs) as a separate process.
// Input: ONE JSON object on stdin (no paths or keys in argv, like the Broker):
//   {journal_path, anchor_path, key_path, statement_path, sig_path, delegation_path, parents_path?,   (parents_path: JSON array holding the parents of a chained delegation)
//    approval:{mode:'test'|'prod', allowed_signers, krl, test_signers?, founder_pin?, deployment_profile?, sig_dir},   (founder_pin XOR deployment_profile)
//    expect:{attempt_id, op_kind, target_kind, target_id, content, bind, body_digest, record_ref, delegation_sha},
//    tier2?:{witness?:{dir, key_path, id?, receipt_path?}, git?:{git_dir, ref?, id?, receipt_path?}}}
// tier2 (optional) adds the Tier 2 anchor checks of src/anchor/tier2-verify.mjs once the record itself verified: every Tier 2 record of
// this journal covered by the chain, every "anchor-receipt" line matched by the sink, and the given receipt valid. The answer then
// carries tier2:{witness?:{seq,records,...}, git?:{seq,records,commit,...}}; a failed Tier 2 check answers {ok:false,code} (exit 1).
// The key goes through loadEvidenceKey (absolute path, 0400/0600, owner, every ancestor: EVIDENCE_KEY_* fail closed); the signature
// through createSshVerifier (the Broker's verifier; prod mode keeps its root-owned file rules). sig_dir is REQUIRED (the verifier's
// scratch dir; no OS temp dir default here). Files are opened O_NOFOLLOW, regular, at most 64 MiB (journal) / 256 KiB (others).
// Output: one JSON line {ok:true,attempt_id,record_ref,begin_seq,end_seq,lines} or {ok:false,code}. Exit 0 ok, 1 refused, 2 input/config.
import {openSync,fstatSync,readSync,closeSync,constants as FS} from 'node:fs';
import {isAbsolute,basename} from 'node:path';
import {loadEvidenceKey} from '../src/evidence-key.mjs';
import {buildApprovalVerifier} from '../src/approval-config.mjs';
import {verifyActuateRecord,checkJournalChain} from '../src/actuate-record-verify.mjs';
import {verifyWitnessDir,verifyGitAnchor,claimsOf} from '../src/anchor/tier2-verify.mjs';
const out=(o,code)=>{process.stdout.write(JSON.stringify(o)+'\n');process.exit(code);};
const bad=(code)=>out({ok:false,code},2);
function readSmall(p,max,code,asBuffer=false){
  if(typeof p!=='string'||!isAbsolute(p))bad(code);
  let fd;try{fd=openSync(p,FS.O_RDONLY|FS.O_NOFOLLOW);}catch{bad(code);}
  try{const st=fstatSync(fd);if(!st.isFile()||st.size>max)bad(code);const b=Buffer.alloc(st.size);let n=0;while(n<st.size){const r=readSync(fd,b,n,st.size-n,n);if(r<=0)break;n+=r;}
    if(n!==st.size)bad(code);if(asBuffer){const m=st.mode&0o777;if(m!==0o600&&m!==0o400)bad(code);return b;}return b.toString('utf8');}finally{try{closeSync(fd);}catch{}}}
let raw='';process.stdin.setEncoding('utf8');
for await(const c of process.stdin){raw+=c;if(raw.length>1<<20)bad('INPUT_TOO_LARGE');}
let req;try{req=JSON.parse(raw);}catch{bad('INPUT_BAD');}
if(!req||typeof req!=='object')bad('INPUT_BAD');
const ap=req.approval;if(!ap||typeof ap!=='object'||typeof ap.sig_dir!=='string'||!isAbsolute(ap.sig_dir))bad('APPROVAL_CONFIG_BAD');
let key;try{key=loadEvidenceKey(req.key_path);}catch(e){bad(typeof e?.code==='string'?e.code:'EVIDENCE_KEY_BAD');}
let verifier;try{verifier=buildApprovalVerifier(ap,ap.sig_dir);}   // the Broker's own builder; approval.deployment_profile is read exactly as the Broker reads it
catch(e){bad(typeof e?.code==='string'?e.code:'APPROVAL_CONFIG_BAD');}
const journal=readSmall(req.journal_path,64<<20,'JOURNAL_UNREADABLE');
const anchor=readSmall(req.anchor_path,4096,'ANCHOR_UNREADABLE');
const statement=readSmall(req.statement_path,256<<10,'STATEMENT_UNREADABLE');
const sig=readSmall(req.sig_path,8<<10,'SIG_UNREADABLE');
let delegation;try{delegation=JSON.parse(readSmall(req.delegation_path,256<<10,'DELEGATION_UNREADABLE'));}catch{bad('DELEGATION_BAD');}
let parents;if(req.parents_path!==undefined){try{parents=JSON.parse(readSmall(req.parents_path,256<<10,'DELEGATION_UNREADABLE'));}catch{bad('DELEGATION_BAD');}if(!Array.isArray(parents))bad('DELEGATION_BAD');}
const r=await verifyActuateRecord({journal,anchor,hmac:key.hmac,proof:{statement,sig},verifier,mode:ap.mode,delegation,parents,expect:req.expect});
if(!r.ok||req.tier2===undefined)out(r,r.ok?0:1);
// Tier 2: only after the record itself verified
const t2=req.tier2;if(!t2||typeof t2!=='object'||Array.isArray(t2)||Object.keys(t2).some((k)=>!['witness','git'].includes(k))||!Object.keys(t2).length)bad('TIER2_CONFIG_BAD');
const ch=checkJournalChain(journal,key.hmac);if(!ch.ok)out({ok:false,code:ch.code},1);
const claims=claimsOf(ch.rows),jname=basename(req.journal_path),ID_RE=/^[a-z][a-z0-9-]{0,31}$/;
const rcpt=(p)=>{if(p===undefined)return {};try{return {receipt:JSON.parse(readSmall(p,64<<10,'RECEIPT_UNREADABLE'))};}catch{bad('RECEIPT_BAD');}};
const tier2={};
if(t2.witness!==undefined){const w=t2.witness;if(!w||typeof w!=='object'||typeof w.dir!=='string'||!isAbsolute(w.dir))bad('TIER2_CONFIG_BAD');const id=w.id??'witness';if(!ID_RE.test(id))bad('TIER2_CONFIG_BAD');
  const wk=readSmall(w.key_path,4096,'WITNESS_KEY_BAD',true);if(wk.length<32)bad('WITNESS_KEY_BAD');
  const x=verifyWitnessDir({dir:w.dir,key:wk,journal:jname,macs:ch.macs,claims:claims.get(id)??[],...rcpt(w.receipt_path)});wk.fill(0);
  if(!x.ok)out({ok:false,code:x.code,...(x.at_seq!==undefined?{at_seq:x.at_seq}:{})},1);
  tier2.witness={seq:x.seq,records:x.records,wseq:x.wseq,key_id:x.key_id,claims:(claims.get(id)??[]).length,...(w.receipt_path!==undefined?{receipt:'valid'}:{})};}
if(t2.git!==undefined){const g=t2.git;if(!g||typeof g!=='object'||typeof g.git_dir!=='string'||!isAbsolute(g.git_dir))bad('TIER2_CONFIG_BAD');const id=g.id??'git-anchor',ref=g.ref??'refs/heads/anchors';
  if(!ID_RE.test(id)||typeof ref!=='string'||!/^refs\/[A-Za-z0-9._\/-]{1,200}$/.test(ref)||ref.includes('..'))bad('TIER2_CONFIG_BAD');
  const x=verifyGitAnchor({gitDir:g.git_dir,ref,journal:jname,macs:ch.macs,claims:claims.get(id)??[],...rcpt(g.receipt_path)});
  if(!x.ok)out({ok:false,code:x.code,...(x.at_seq!==undefined?{at_seq:x.at_seq}:{})},1);
  tier2.git={seq:x.seq,records:x.records,commit:x.commit,claims:(claims.get(id)??[]).length,...(g.receipt_path!==undefined?{receipt:'valid'}:{})};}
out({...r,tier2},0);
