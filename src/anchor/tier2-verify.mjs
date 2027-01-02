// Offline checks of the Tier 2 anchors against a local journal (tools/guard-anchor.mjs verify, tools/verify-actuate-record.mjs).
//   witness  the witness directory (its log, state and sentinel) with the witness key: the log chain, the state, every record of this
//            journal covered by the local chain (same mac at its seq, the journal not shorter), and every journal "anchor-receipt"
//            line naming this sink matched by a record at its seq. A receipt can be checked too (its witness_mac, and that it names a
//            record of the log).
//   git      a local copy (bare or clone) of the anchor repository at a ref: the line chain of <journal>.jsonl, coverage by the local
//            chain, and every "anchor-receipt" line naming this sink matched by a line at its seq; a receipt's commit must contain the
//            line it names.
// Codes: ANCHOR_ROLLBACK_DETECTED (a Tier 2 record the journal does not cover), ANCHOR_RECEIPT_MISSING (the journal claims a
// confirmation the sink has no record of), ANCHOR_RECEIPT_INVALID, ANCHOR_BODY_BAD, WITNESS_* (the witness directory), ANCHOR_GIT_UNREADABLE.
import {spawnSync} from 'node:child_process';
import {readWitnessLog} from './witness.mjs';
import {openWitness,checkWitnessReceipt,keyIdOf} from './witness-server.mjs';
import {parseAnchorFile} from './git-sink.mjs';
const ZERO='0'.repeat(64);
const no=(code,extra={})=>({ok:false,code,...extra});
/** the seqs the journal says each sink confirmed: Map sinkId -> [anchored_seq...] (from chain-checked journal rows) */
export function claimsOf(rows){const m=new Map();for(const r of rows??[])if(r&&r.type==='anchor-receipt'&&Array.isArray(r.sinks)&&Number.isInteger(r.anchored_seq))
  for(const s of r.sinks){if(!m.has(s))m.set(s,[]);m.get(s).push(r.anchored_seq);}return m;}
const covered=(seq,last_mac,macs)=>Number.isInteger(seq)&&seq>=0&&seq<=macs.length&&(seq===0?ZERO:macs[seq-1])===last_mac;
function coverage(records,macs,claims){
  for(const r of records)if(!covered(r.seq,r.last_mac,macs))return no('ANCHOR_ROLLBACK_DETECTED',{at_seq:r.seq,detail:r.seq>macs.length?'local_shorter':'diverged'});
  const have=new Set(records.map((r)=>r.seq));for(const s of claims??[])if(!have.has(s))return no('ANCHOR_RECEIPT_MISSING',{at_seq:s});
  return {ok:true};}
/** @param {{dir:string, key:Buffer, journal:string, macs:string[], claims?:number[], receipt?:object, id?:string}} a */
export function verifyWitnessDir({dir,key,journal,macs,claims,receipt}){
  const O=openWitness(dir,{readOnly:true});   // never writes; a state one record behind (the crash window) is reported as it is
  if(!O.ok)return no(O.code);
  if(!key.equals(O.key))return no('WITNESS_KEY_BAD');
  const L=readWitnessLog({dir,key,epochs:O.epochs});if(!L.ok)return no('WITNESS_LOG_BAD');
  const recs=L.rows.filter((r)=>r.journal===journal);
  const c=coverage(recs,macs,claims);if(!c.ok)return c;
  const rk=O.epochs&&receipt?O.epochs.list.find((e)=>keyIdOf(e.key)===receipt.witness_key_id)?.key??key:key;
  if(receipt!==undefined&&!checkWitnessReceipt(rk,receipt,L.rows))return no('ANCHOR_RECEIPT_INVALID');
  const last=recs.at(-1)??null;
  return {ok:true,records:recs.length,seq:last?last.seq:null,behind:last?macs.length-last.seq:null,wseq:L.rows.length,key_id:O.key_id};}
const GENV={PATH:'/usr/bin:/bin',HOME:'/nonexistent',XDG_CONFIG_HOME:'/nonexistent',GIT_CONFIG_NOSYSTEM:'1',GIT_CONFIG_GLOBAL:'/dev/null',LC_ALL:'C'};
const git=(dir,args)=>spawnSync('/usr/bin/git',['--git-dir='+dir,...args],{env:GENV,encoding:'buffer',stdio:['ignore','pipe','ignore'],timeout:30000});
/** @param {{gitDir:string, ref:string, journal:string, macs:string[], claims?:number[], receipt?:object}} a */
export function verifyGitAnchor({gitDir,ref,journal,macs,claims,receipt}){
  const tip=git(gitDir,['rev-parse','--verify','--quiet',ref+'^{commit}']);if(tip.status!==0)return no('ANCHOR_GIT_UNREADABLE');
  const commit=tip.stdout.toString('utf8').trim();
  const f=git(gitDir,['cat-file','blob',commit+':'+journal+'.jsonl']);const text=f.status===0?f.stdout.toString('utf8'):'';
  const P=parseAnchorFile(text,journal);if(!P.ok)return no(P.code);
  const c=coverage(P.rows,macs,claims);if(!c.ok)return c;
  if(receipt!==undefined){
    if(!receipt||typeof receipt!=='object'||typeof receipt.commit!=='string'||!/^[0-9a-f]{40}([0-9a-f]{24})?$/.test(receipt.commit))return no('ANCHOR_RECEIPT_INVALID');
    const anc=git(gitDir,['merge-base','--is-ancestor',receipt.commit,commit]);if(anc.status!==0)return no('ANCHOR_RECEIPT_INVALID');
    const at=git(gitDir,['cat-file','blob',receipt.commit+':'+journal+'.jsonl']);if(at.status!==0)return no('ANCHOR_RECEIPT_INVALID');
    const Q=parseAnchorFile(at.stdout.toString('utf8'),journal);const row=Q.ok?Q.rows[receipt.n-1]:null;
    if(!row||row.n!==Q.rows.length||row.seq!==receipt.seq||row.last_mac!==receipt.last_mac||row.body_sha256!==receipt.body_sha256)return no('ANCHOR_RECEIPT_INVALID');}
  const last=P.rows.at(-1)??null;
  return {ok:true,records:P.rows.length,seq:last?last.seq:null,behind:last?macs.length-last.seq:null,commit};}
