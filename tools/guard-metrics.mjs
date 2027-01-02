#!/usr/bin/env node
// guard-metrics: approval-fatigue metrics from Guard evidence logs and Broker actuator journals. Zero dependencies, READ-ONLY (files are
// only opened for reading; nothing is written, created, locked or sent).
//   guard-metrics [--json|--prometheus|--otlp] [--now <ISO time>] <file-or-directory>...
// Inputs: actuator-journal.jsonl (Broker: card / approve / reject / burn / begin / end / git-push-logged lines, each with "at"), the guard-mcp
// approval receiver journal (card / approve_intent / approve / reject / burn lines with "at" and "chain"; given together with the Broker
// journal, an approval is counted once, not as both a receiver card and a Broker run) and
// Guard evidence (JSON Lines or a JSON array of rows: decision / read-audit / approval rows). A directory is scanned for *.jsonl and
// *.json files (3 levels deep at most; symlinks are not followed; files that are not Guard rows, such as configuration, are skipped).
// Output: counts, rates, dates, operation kinds and latency percentiles ONLY. No message body, preview, statement, token, target,
// path, request id or any other field value of a row is ever printed; operation kinds this release does not know are shown as "unknown".
// Exit: 0 ok, 2 usage error or unreadable / malformed input (the message names the file and line, never the line's content).
import {readFileSync,readdirSync,lstatSync,realpathSync,openSync,closeSync,fstatSync,readSync,constants as FC} from 'node:fs';
import {join,resolve,dirname} from 'node:path';
import {fileURLToPath} from 'node:url';
const HERE=dirname(fileURLToPath(import.meta.url));
const VERSION=(()=>{try{return JSON.parse(readFileSync(join(HERE,'..','package.json'),'utf8')).version;}catch{return 'unknown';}})();
const MAX_FILE=64*1024*1024,MAX_FILES=10000,RUBBER_MS=2000;
const USAGE=`usage: guard-metrics [--json|--prometheus|--otlp] [--now <ISO time>] <file-or-directory>...

Approval-fatigue metrics from Guard evidence and Broker actuator journals (read-only).

  <file-or-directory>  actuator-journal.jsonl, a Guard evidence file (JSON Lines or a JSON array),
                       or a directory holding them (*.jsonl / *.json, up to 3 levels deep;
                       configuration and other non-evidence files are skipped)
  --json               machine-readable JSON instead of the summary table
  --prometheus         Prometheus text format (0.0.4)
  --otlp               OpenTelemetry (OTLP/JSON) metrics
  --now <ISO time>     the time used to decide whether a still-pending card has expired (default: now)
  -h, --help           this text
  -v, --version        the version

Reports: owner cards per day and per operation kind; AUTO / APPROVE / DENY shares (AUTO split into
read-audit, git-push-logged and other); owner response time (median, p95, share under 2 s);
deny rate and expiry rate of owner cards; grant consumption rate, batch approval ratio and approval
latency (avg / p50 / p95 / max). Only counts, rates, dates and operation kinds are printed.
Exit 0 = ok, 2 = usage error or unreadable / malformed input.`;
class UsageError extends Error{}
const die=(msg,next)=>{throw new UsageError(`guard-metrics: ${msg}\nNext step: ${next}`);};
// ---------- arguments
export function parseArgs(argv){
  const o={json:false,prometheus:false,otlp:false,now:null,paths:[],help:false,version:false};
  for(let i=0;i<argv.length;i++){const a=argv[i];
    if(a==='-h'||a==='--help')o.help=true;
    else if(a==='-v'||a==='--version')o.version=true;
    else if(a==='--json')o.json=true;
    else if(a==='--prometheus')o.prometheus=true;
    else if(a==='--otlp')o.otlp=true;
    else if(a==='--now'){const v=argv[++i];const t=typeof v==='string'?Date.parse(v):NaN;if(!Number.isFinite(t))die('--now needs an ISO time (e.g. 2026-12-12T00:00:00Z).','pass --now <ISO time> or leave it out.');o.now=t;}
    else if(a==='--')o.paths.push(...argv.slice(i+1)),i=argv.length;
    else if(a.startsWith('-'))die(`unknown option ${JSON.stringify(a.slice(0,40))}.`,'run guard-metrics --help for the options.');
    else o.paths.push(a);}
  if(!o.help&&!o.version&&[o.json,o.prometheus,o.otlp].filter(Boolean).length>1)die('more than one output format.','pass one of --json, --prometheus and --otlp.');
  if(!o.help&&!o.version&&!o.paths.length)die('no input given.','pass an actuator-journal.jsonl, a Guard evidence file or a directory (guard-metrics --help).');
  return o;
}
// ---------- input (read-only)
function readOnly(file){let fd;try{fd=openSync(file,FC.O_RDONLY|FC.O_NOFOLLOW);}catch(e){die(`cannot read ${file} (${e&&e.code||'error'}).`,'check the path and that you may read it.');}
  try{const st=fstatSync(fd);if(!st.isFile())die(`${file} is not a regular file.`,'pass a log file or a directory.');
    if(st.size>MAX_FILE)die(`${file} is larger than 64 MiB.`,'split the log or pass a smaller file.');
    const b=Buffer.alloc(st.size);let n=0;while(n<st.size){const k=readSync(fd,b,n,st.size-n,n);if(k<=0)break;n+=k;}return b.subarray(0,n).toString('utf8');}
  finally{try{closeSync(fd);}catch{}}}
const SKIP_DIRS=new Set(['actuator-config','sig']);
// configuration a workspace keeps next to its logs (never evidence), and the files a directory scan left out (named on stderr)
const SKIP_FILES=new Set(['guard.json','gate.json','delegations.json','guard-broker.json','guard-broker.strict.json','deployment-profile.json','package.json','tool-table.json','pins.json']);
const SKIPPED=[];const EMPTY=[];
const isRow=(o)=>!!o&&typeof o==='object'&&!Array.isArray(o)&&typeof o.type==='string';
/** a directory scan takes a file only when it reads as Guard rows: a JSON array whose every element is a row, or JSON Lines whose first line is a row */
export function looksLikeEvidence(text){const t=text.replace(/^\uFEFF/,'');const s=t.trimStart();if(!s)return false;
  if(s.startsWith('[')){try{const a=JSON.parse(t);return Array.isArray(a)&&a.length>0&&a.every(isRow);}catch{return false;}}
  const first=s.split('\n',1)[0];try{return isRow(JSON.parse(first));}catch{return false;}}
function collect(p,depth,out){let st;try{st=lstatSync(p);}catch(e){die(`cannot read ${p} (${e&&e.code||'error'}).`,'check the path (guard-metrics --help).');}
  if(st.isSymbolicLink()){if(depth===0)die(`${p} is a symbolic link.`,'pass the real file or directory.');return;}
  if(st.isDirectory()){if(depth>3)return;let names;try{names=readdirSync(p).sort();}catch(e){die(`cannot list ${p} (${e&&e.code||'error'}).`,'check the directory permissions.');}
    // a workspace or Broker directory also holds configuration: actuator-config/ and the private signature directory are skipped, and a
    // *.json / *.jsonl file found by the scan is taken only when it reads as Guard rows (looksLikeEvidence; known configuration names never);
    // the others are named on stderr. A file named directly is always read.
    for(const n of names){const q=join(p,n);let s;try{s=lstatSync(q);}catch{continue;}
      if(s.isDirectory()){if(!SKIP_DIRS.has(n))collect(q,depth+1,out);}
      else if(s.isFile()&&/\.jsonl?$/.test(n)){if(SKIP_FILES.has(n)){SKIPPED.push(q);continue;}const txt=readOnly(q);
        // an empty journal (a Broker that has not acted yet writes none) is reported as such, not as a file that is not Guard evidence
        if(/\.jsonl$/.test(n)&&!txt.trim())EMPTY.push(q);else if(looksLikeEvidence(txt))out.push(q);else SKIPPED.push(q);}}return;}
  if(st.isFile()){out.push(p);return;}
  die(`${p} is not a file or directory.`,'pass a log file or a directory.');}
/** rows of one file: [{row, src:'journal'|'evidence'}] */
export function parseText(text,file){
  const rows=[];const t=text.replace(/^\uFEFF/,'');const trimmed=t.trimStart();
  const take=(o,where)=>{if(o&&typeof o==='object'&&o.type===undefined&&typeof o.hash==='string'&&typeof o.at==='string'&&isRow(o.row))o={...o.row,at:o.row.at??o.at};if(!o||typeof o!=='object'||Array.isArray(o)||typeof o.type!=='string')die(`${file}${where}: not a Guard evidence row or actuator journal line.`,'pass only Guard evidence or actuator-journal files.');
    rows.push({row:o,src:(typeof o.mac==='string'||typeof o.chain==='string')&&typeof o.at==='string'?'journal':'evidence'});};
  if(trimmed.startsWith('[')){let a;try{a=JSON.parse(t);}catch{die(`${file}: not valid JSON.`,'check that the file is a complete JSON array or JSON Lines.');}
    if(!Array.isArray(a))die(`${file}: not a JSON array.`,'pass JSON Lines or a JSON array of rows.');a.forEach((o,i)=>take(o,` row ${i+1}`));return rows;}
  t.split('\n').forEach((l,i)=>{if(!l.trim())return;let o;try{o=JSON.parse(l);}catch{die(`${file} line ${i+1}: not valid JSON.`,i+1<t.split('\n').filter((x)=>x.trim()).length?'pass only Guard evidence or actuator-journal files (for a guard init workspace: <dir>/broker/actuator-journal.jsonl or <dir>/broker).':'fix or remove that line (a torn last line after a crash), then run again.');}take(o,` line ${i+1}`);});
  return rows;
}
// ---------- metrics (pure)
// the Broker operation kinds this release knows; any other op_kind string in a log (a typo, a newer kind, or a forged row) is counted as
// "unknown", so a log line can never add, rename or spoof a metric key
export const KNOWN_OPS=Object.freeze(['authority.grant','discord.post','file.delete','file.move','file.write','git.push','git.push_commits','github.pr_create','github.release','http.request','mail.send',
  'mcp.call','payment.refund','resource.delete','slack.post']);
const KNOWN_OP_SET=new Set(KNOWN_OPS);
export const opName=(x)=>typeof x==='string'&&KNOWN_OP_SET.has(x)?x:'unknown';
const dayOf=(at)=>{if(typeof at!=='string'||!/^\d{4}-\d{2}-\d{2}T/.test(at))return null;const t=Date.parse(at);return Number.isFinite(t)?new Date(t).toISOString().slice(0,10):null;};
const tOf=(at)=>{const t=typeof at==='string'?Date.parse(at):NaN;return Number.isFinite(t)?t:null;};
const READ_TOOLS=new Set(['read_file','read_web','read_mail','read_task']);
const inc=(m,k,n=1)=>{m[k]=(m[k]??0)+n;};
const ratio=(a,b)=>b>0?Math.round(a/b*10000)/10000:null;
function pct(sorted,p){if(!sorted.length)return null;const i=Math.min(sorted.length-1,Math.max(0,Math.ceil(p/100*sorted.length)-1));return sorted[i];}
const median=(s)=>{if(!s.length)return null;const m=s.length>>1;return s.length%2?s[m]:Math.round((s[m-1]+s[m])/2);};
const sortObj=(o)=>Object.fromEntries(Object.entries(o).sort(([a],[b])=>a<b?-1:a>b?1:0));
/**
 * @param {{row:object,src:string}[]} rows
 * @param {{now?:number}} opt
 */
export function computeMetrics(rows,{now=Date.now()}={}){
  const cards=new Map();   // request_id -> {op, at, deadline, state, decided}
  const auto={read_audit:0,git_push_logged:0,other:0};let approve=0,deny=0;
  const guard={approvals:0,denied:0,expired:0};
  const begins=[],logged=new Set();const days=new Set();
  const recvApproved=new Set();   // approval-receiver journal: request ids whose approval ran (its `approve` line)
  let nJ=0,nE=0,guardLogged=0;
  // grants (budgeted temporary delegation), batch approvals and logged runs of other kinds (Broker journal lines; counts only)
  const grants=new Map();let grantRuns=0,batches=0;const viaBatch=new Set(),opLogged=new Set();   // guardLogged: Guard 'decision' rows of a logged git.push (AUTO, first reason GIT_PUSH_LOGGED)
  for(const {row:r,src} of rows){
    if(src==='journal'){nJ++;const d=dayOf(r.at);if(d)days.add(d);
      const rid=typeof r.request_id==='string'?r.request_id:null;
      // the approval-receiver journal is hash-chained (`chain`), the Broker's journal is HMAC-chained (`mac`)
      if(r.type==='approve'&&rid&&typeof r.chain==='string'&&typeof r.mac!=='string')recvApproved.add(rid);
      if(typeof r.mac==='string'){const gid=typeof r.grant_id==='string'?r.grant_id:null;
        if(r.type==='grant'&&gid&&!grants.has(gid))grants.set(gid,{...(typeof r.parent_grant_id==='string'?{up:r.parent_grant_id}:{}),max:Number.isInteger(r.max_uses)&&r.max_uses>0?r.max_uses:0,uses:0,revoked:false});
        else if(r.type==='grant-use'&&gid){let g=grants.get(gid);for(let n=0;g&&n<4;n++){g.uses++;g=g.up?grants.get(g.up):null;}}
        else if(r.type==='grant-release'&&gid&&r.v1===true){let g=grants.get(gid);for(let n=0;g&&n<4;n++){g.uses=Math.max(0,g.uses-1);g=g.up?grants.get(g.up):null;}}
        else if(r.type==='grant-revoke'&&gid){const g=grants.get(gid);if(g)g.revoked=true;}
        else if(r.type==='batch-approve')batches++;
        else if(r.type==='approve'&&rid&&r.via==='batch')viaBatch.add(rid);
        else if(r.type==='op-logged'&&rid&&r.phase==='intent')opLogged.add(rid);
        if(r.type==='begin'&&gid)grantRuns++;}
      if(r.type==='card'&&rid){if(!cards.has(rid))cards.set(rid,{op:opName(r.op_kind),at:tOf(r.at),day:d,deadline:Number.isFinite(r.deadline)?r.deadline:null,state:'pending',decided:null});}
      else if((r.type==='approve'||r.type==='reject'||r.type==='burn')&&rid){const c=cards.get(rid);if(c&&c.state==='pending'){c.state=r.type==='approve'?'approved':r.type==='reject'?'rejected':'burned';c.decided=tOf(r.at);}}
      else if(r.type==='git-push-logged'&&rid&&r.phase!=='result'){if(!logged.has(rid)){logged.add(rid);auto.git_push_logged++;}}
      else if(r.type==='begin'&&typeof r.attempt_id==='string')begins.push({id:r.attempt_id,proof:typeof r.proof_k==='string'});
    }else{nE++;
      if(r.type==='read-audit'){if(r.result==='AUTO')auto.read_audit++;else if(r.result==='DENY')deny++;else if(r.result==='APPROVE')approve++;}
      else if(r.type==='decision'){if(READ_TOOLS.has(r.op))continue;   // reads are counted from their read-audit rows (one per call)
        if(r.decision==='AUTO'&&Array.isArray(r.reasons)&&r.reasons[0]==='GIT_PUSH_LOGGED')guardLogged++;
        else if(r.decision==='AUTO')auto.other++;else if(r.decision==='APPROVE')approve++;else if(r.decision==='DENY')deny++;}
      else if(r.type==='approval'){guard.approvals++;const res=typeof r.result==='string'?r.result:'';if(/EXPIRED/.test(res))guard.expired++;else if(/^(DENY|REJECT)/.test(res))guard.denied++;}
    }
  }
  // a logged git.push through the Guard (the MCP shell) appears in BOTH inputs: the Guard's AUTO decision row and the Broker's
  // git-push-logged line. Counted once: the larger of the two counts (with only one of the inputs, that input's count).
  if(guardLogged>auto.git_push_logged)auto.git_push_logged=guardLogged;
  // a begin without an owner card and without a logged line: an owner-signed Guard statement (APPROVE) or a pre-approving delegation (AUTO)
  let proofRuns=0;
  for(const b of begins){if(cards.has(b.id)||logged.has(b.id))continue;if(b.proof)proofRuns++;else auto.other++;}
  // With both journals, one approval through the approval receiver appears twice: as the receiver's card (counted with the cards below)
  // and as the Broker's run on that owner-signed statement (a begin with proof_k). Each receiver approval that ran stands for one such
  // run, so only the owner-signed runs beyond them are counted here. With the Broker journal alone nothing changes.
  approve+=Math.max(0,proofRuns-recvApproved.size);
  approve+=cards.size;
  const byDay={},byOp={},byDayOp={};let approved=0,rejected=0,burned=0,expired=0,pending=0;const lat=[];
  for(const c of cards.values()){const d=c.day??'undated';inc(byDay,d);inc(byOp,c.op);(byDayOp[d]??={});inc(byDayOp[d],c.op);
    if(c.state==='approved'){approved++;if(c.at!==null&&c.decided!==null&&c.decided>=c.at)lat.push(c.decided-c.at);}
    else if(c.state==='rejected')rejected++;else if(c.state==='burned')burned++;
    else if(c.deadline!==null&&now>=c.deadline)expired++;else pending++;}
  lat.sort((a,b)=>a-b);
  let batchApproved=0;for(const [id,c] of cards)if(c.state==='approved'&&viaBatch.has(id))batchApproved++;
  let gUses=0,gBudget=0,gExhausted=0,gRevoked=0;for(const g of grants.values()){gUses+=Math.min(g.uses,g.max||g.uses);gBudget+=g.max;if(g.max&&g.uses>=g.max)gExhausted++;if(g.revoked)gRevoked++;}
  const avg=lat.length?Math.round(lat.reduce((a,b)=>a+b,0)/lat.length):null;
  const fast=lat.filter((x)=>x<RUBBER_MS).length;
  const autoN=auto.read_audit+auto.git_push_logged+auto.other,total=autoN+approve+deny;
  const nDays=Object.keys(byDay).filter((d)=>d!=='undated').length;
  return {
    tool:'guard-metrics',version:VERSION,
    inputs:{rows:rows.length,journal_rows:nJ,evidence_rows:nE,days:[...days].sort()},
    cards:{total:cards.size,per_day_mean:nDays?Math.round(cards.size/nDays*100)/100:null,by_day:sortObj(byDay),by_op:sortObj(byOp),
      by_day_op:sortObj(Object.fromEntries(Object.entries(byDayOp).map(([d,m])=>[d,sortObj(m)])))},
    decisions:{total,AUTO:autoN,APPROVE:approve,DENY:deny,share:{AUTO:ratio(autoN,total),APPROVE:ratio(approve,total),DENY:ratio(deny,total)},
      auto_breakdown:{read_audit:{count:auto.read_audit,share_of_auto:ratio(auto.read_audit,autoN)},git_push_logged:{count:auto.git_push_logged,share_of_auto:ratio(auto.git_push_logged,autoN)},
        other:{count:auto.other,share_of_auto:ratio(auto.other,autoN)}}},
    response_time_ms:{count:lat.length,median:median(lat),p95:pct(lat,95),min:lat.length?lat[0]:null,max:lat.length?lat.at(-1):null,
      under_2s:{count:fast,rate:ratio(fast,lat.length)}},
    outcomes:{approved,rejected,bad_signature:burned,expired,pending,deny_rate:ratio(rejected,cards.size),expiry_rate:ratio(expired,cards.size)},
    guard_approvals:{rows:guard.approvals,denied:guard.denied,expired:guard.expired},
    // grant consumption rate = uses / the sum of max_uses over every registered grant (a use beyond max_uses is never possible)
    grants:{registered:grants.size,revoked:gRevoked,exhausted:gExhausted,uses:gUses,budget:gBudget,consumption_rate:ratio(gUses,gBudget),runs:grantRuns},
    // batch ratio = owner cards approved through a batch / all owner cards approved
    batch:{batches,approved_via_batch:batchApproved,approved_total:approved,batch_ratio:ratio(batchApproved,approved)},
    // approval latency = owner card written -> approved (Broker journal "at" times), all approvals, single and batch
    approval_latency_ms:{count:lat.length,avg,p50:median(lat),p95:pct(lat,95),max:lat.length?lat.at(-1):null},
    logged_runs:{git_push:auto.git_push_logged,other_kinds:opLogged.size},
  };
}
// ---------- output
const pc=(x)=>x===null?'-':(x*100).toFixed(1)+'%';
const ms=(x)=>x===null?'-':x<1000?`${x} ms`:`${(x/1000).toFixed(x<10000?2:1)} s`;
export function renderTable(m){
  const L=[];const row=(a,b)=>L.push(`  ${a.padEnd(36)} ${b}`);
  L.push(`guard-metrics ${m.version}: ${m.inputs.rows} rows (${m.inputs.journal_rows} actuator journal, ${m.inputs.evidence_rows} Guard evidence)`);
  L.push('');L.push('Owner cards');row('total',String(m.cards.total));row('per day (mean)',m.cards.per_day_mean===null?'-':String(m.cards.per_day_mean));
  for(const [d,n] of Object.entries(m.cards.by_day))row('  '+d,`${n}  (${Object.entries(m.cards.by_day_op[d]??{}).map(([k,v])=>`${k} ${v}`).join(', ')})`);
  if(Object.keys(m.cards.by_op).length){L.push('  by operation kind');for(const [k,n] of Object.entries(m.cards.by_op))row('  '+k,String(n));}
  L.push('');L.push('Decisions');const s=m.decisions;
  row('AUTO',`${s.AUTO}  ${pc(s.share.AUTO)}`);
  row('  read-audit',`${s.auto_breakdown.read_audit.count}  ${pc(s.auto_breakdown.read_audit.share_of_auto)} of AUTO`);
  row('  git-push-logged',`${s.auto_breakdown.git_push_logged.count}  ${pc(s.auto_breakdown.git_push_logged.share_of_auto)} of AUTO`);
  row('  other',`${s.auto_breakdown.other.count}  ${pc(s.auto_breakdown.other.share_of_auto)} of AUTO`);
  row('APPROVE',`${s.APPROVE}  ${pc(s.share.APPROVE)}`);row('DENY',`${s.DENY}  ${pc(s.share.DENY)}`);
  L.push('');L.push('Owner response time (card shown -> approved)');const r=m.response_time_ms;
  row('approvals timed',String(r.count));row('median',ms(r.median));row('p95',ms(r.p95));row('under 2 s (rubber-stamp)',`${r.under_2s.count}  ${pc(r.under_2s.rate)}`);
  L.push('');L.push('Card outcomes');const o=m.outcomes;
  row('approved / rejected / bad signature',`${o.approved} / ${o.rejected} / ${o.bad_signature}`);row('expired / still pending',`${o.expired} / ${o.pending}`);
  row('deny rate',pc(o.deny_rate));row('expiry rate',pc(o.expiry_rate));
  if(m.grants.registered||m.batch.batches||m.logged_runs.other_kinds){L.push('');L.push('Approval UX');const g=m.grants,b=m.batch,a=m.approval_latency_ms;
    row('grants registered / revoked / spent',`${g.registered} / ${g.revoked} / ${g.exhausted}`);row('grant consumption (uses / budget)',`${g.uses} / ${g.budget}  ${pc(g.consumption_rate)}`);
    row('batch approvals (cards via batch / all)',`${b.approved_via_batch} / ${b.approved_total}  ${pc(b.batch_ratio)}`);
    row('approval latency avg / p50 / p95 / max',`${ms(a.avg)} / ${ms(a.p50)} / ${ms(a.p95)} / ${ms(a.max)}`);
    row('logged runs (git / other kinds)',`${m.logged_runs.git_push} / ${m.logged_runs.other_kinds}`);}
  if(m.guard_approvals.rows){L.push('');L.push('Guard approval rows');row('rows / denied / expired',`${m.guard_approvals.rows} / ${m.guard_approvals.denied} / ${m.guard_approvals.expired}`);}
  return L.join('\n')+'\n';
}
// ---------- Prometheus and OTLP: the same figures as the JSON report, under fixed names and labels
const PRE='orimusu_broker_';
/** [{name, help, unit, points:[{labels, value}]}]; a figure with no value is left out */
function series(m){
  const S=[];
  const add=(name,help,points,unit='1')=>{const p=points.filter((x)=>Number.isFinite(x.value));if(p.length)S.push({name:PRE+name,help,unit,points:p});};
  const one=(name,help,value,unit)=>add(name,help,[{labels:{},value}],unit);
  const by=(name,help,label,obj,unit='1')=>add(name,help,Object.entries(obj).map(([k,value])=>({labels:{[label]:k},value})),unit);
  const pick=(o,ks)=>Object.fromEntries(ks.map((k)=>[k,o[k]]));
  by('input_rows','Rows read.','source',{journal:m.inputs.journal_rows,evidence:m.inputs.evidence_rows});
  one('cards','Owner cards.',m.cards.total);
  one('cards_per_day_mean','Owner cards per day with cards.',m.cards.per_day_mean);
  add('cards_by_op','Owner cards by operation kind.',Object.entries(m.cards.by_op).map(([k,value])=>({labels:{op:opName(k)},value})));
  by('decisions','Decisions by kind.','decision',pick(m.decisions,['AUTO','APPROVE','DENY']));
  by('decision_share','Share of each decision kind.','decision',pick(m.decisions.share,['AUTO','APPROVE','DENY']));
  by('auto_decisions','AUTO decisions by source.','source',Object.fromEntries(['read_audit','git_push_logged','other'].map((k)=>[k,m.decisions.auto_breakdown[k].count])));
  by('card_outcomes','Owner cards by outcome.','outcome',pick(m.outcomes,['approved','rejected','bad_signature','expired','pending']));
  one('card_deny_rate','Rejected share of owner cards.',m.outcomes.deny_rate);
  one('card_expiry_rate','Expired share of owner cards.',m.outcomes.expiry_rate);
  one('approval_latency_count','Timed approvals.',m.approval_latency_ms.count);
  by('approval_latency_ms','Time from owner card to approval.','stat',{avg:m.approval_latency_ms.avg,min:m.response_time_ms.min,p50:m.approval_latency_ms.p50,p95:m.approval_latency_ms.p95,max:m.approval_latency_ms.max},'ms');
  one('approvals_under_2s','Approvals given within 2 s.',m.response_time_ms.under_2s.count);
  one('approvals_under_2s_rate','Share of timed approvals given within 2 s.',m.response_time_ms.under_2s.rate);
  by('guard_approval_rows','Guard approval evidence rows.','result',pick(m.guard_approvals,['rows','denied','expired']));
  by('grants','Grants.','state',pick(m.grants,['registered','revoked','exhausted']));
  by('grant_uses','Grant uses, budget and runs.','kind',pick(m.grants,['uses','budget','runs']));
  one('grant_consumption_rate','Grant uses over the granted budget.',m.grants.consumption_rate);
  one('batches','Batch approvals.',m.batch.batches);
  one('batched_approvals','Owner cards approved in a batch.',m.batch.approved_via_batch);
  one('batch_ratio','Share of approvals given in a batch.',m.batch.batch_ratio);
  by('logged_runs','Logged runs.','kind',pick(m.logged_runs,['git_push','other_kinds']));
  return S;
}
const promLabel=(v)=>String(v).replace(/\\/g,'\\\\').replace(/"/g,'\\"').replace(/\n/g,'\\n');
const promLabels=(l)=>{const e=Object.entries(l);return e.length?'{'+e.map(([k,v])=>k+'="'+promLabel(v)+'"').join(',')+'}':'';};
/** Prometheus text exposition format 0.0.4 */
export function renderPrometheus(m){
  const L=[];for(const s of series(m)){L.push('# HELP '+s.name+' '+s.help,'# TYPE '+s.name+' gauge');for(const p of s.points)L.push(s.name+promLabels(p.labels)+' '+p.value);}
  return L.join('\n')+'\n';
}
const otlpAttrs=(o)=>Object.entries(o).map(([key,v])=>({key,value:{stringValue:String(v)}}));
/** OTLP/JSON metrics (ExportMetricsServiceRequest) */
export function renderOtlp(m,{now=Date.now()}={}){
  const timeUnixNano=(BigInt(Math.trunc(now))*1000000n).toString(),version=String(m.version);
  const metrics=series(m).map((s)=>({name:s.name,description:s.help,unit:s.unit,gauge:{dataPoints:s.points.map((p)=>({attributes:otlpAttrs(p.labels),timeUnixNano,
    ...(Number.isSafeInteger(p.value)?{asInt:String(p.value)}:{asDouble:p.value})}))}}));
  return {resourceMetrics:[{resource:{attributes:otlpAttrs({'service.name':'orimusu-broker','service.version':version})},scopeMetrics:[{scope:{name:'guard-metrics',version},metrics}]}]};
}
export function main(argv,{stdout=process.stdout,stderr=process.stderr}={}){
  try{const o=parseArgs(argv);
    if(o.help){stdout.write(USAGE+'\n');return 0;}
    if(o.version){stdout.write(`guard-metrics ${VERSION}\n`);return 0;}
    const files=[];SKIPPED.length=0;EMPTY.length=0;for(const p of o.paths)collect(resolve(p),0,files);
    if(EMPTY.length)stderr.write('guard-metrics: '+EMPTY.length+' empty journal(s) (0 rows): '+EMPTY.slice(0,8).map((f)=>f.split('/').slice(-2).join('/')).join(', ')+(EMPTY.length>8?' ...':'')+'\n');
    if(SKIPPED.length)stderr.write('guard-metrics: skipped '+SKIPPED.length+' file(s) that are not Guard evidence or an actuator journal: '+SKIPPED.slice(0,8).map((f)=>f.split('/').slice(-2).join('/')).join(', ')+(SKIPPED.length>8?' ...':'')+'\n');
    if(!files.length&&!SKIPPED.length&&!EMPTY.length)die('no *.jsonl or *.json file found in the given directories.','pass the Broker workdir (actuator-journal.jsonl) or a Guard evidence file.');
    if(files.length>MAX_FILES)die('more than 10000 input files.','pass a narrower directory.');
    const rows=[];for(const f of files)rows.push(...parseText(readOnly(f),f));
    const now=o.now??Date.now(),m=computeMetrics(rows,{now});
    stdout.write(o.json?JSON.stringify(m,null,2)+'\n':o.prometheus?renderPrometheus(m):o.otlp?JSON.stringify(renderOtlp(m,{now}))+'\n':renderTable(m));return 0;}
  catch(e){if(e instanceof UsageError){stderr.write(e.message+'\n');return 2;}stderr.write('guard-metrics: internal error ('+String(e&&e.code||'unexpected')+').\nNext step: run again; if it repeats, report the command line (not the log contents).\n');return 2;}
}
// run as a program (also through an npm bin symlink), not when imported by a test
const self=()=>{try{return realpathSync(process.argv[1])===realpathSync(fileURLToPath(import.meta.url));}catch{return false;}};
if(process.argv[1]&&self())process.exitCode=main(process.argv.slice(2));
