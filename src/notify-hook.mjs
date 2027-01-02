// Metadata-only notification hook: tells the owner that an owner card is waiting (or that a grant was used) without carrying anything
// secret. The hook receives ONE JSON line on stdin with fixed keys only:
//   {event:"card"|"grant_use", card_id?, grant_id?, op, target, risk:"normal"|"high", expires_at?, uses?, max_uses?}
// Never a message body, preview, statement, nonce, signature, token, URL userinfo, URL query or path outside the target id. Values are capped and
// control / hidden characters are replaced, so a target id cannot smuggle terminal escapes into a notification.
// A secret the DLP scan recognizes inside a target id is replaced with a [REDACTED:...] marker.
// format "otlp" hands the same fields over as one OTLP/JSON log record instead; the default format is "json".
// The command is spawned without a shell, with an empty environment except PATH, no arguments, stdout / stderr ignored, killed after
// timeout_ms; at most 4 run at once (more are dropped, never queued without bound). A hook failure never changes a decision.
import {spawn} from 'node:child_process';
import {lstatSync} from 'node:fs';
import {isAbsolute,normalize} from 'node:path';
import {inspectOutboundDlp,normalizeForDlp} from './security/dlp.mjs';
const EVENTS=new Set(['card','grant_use']);
const HIDDEN=/[\u0000-\u001f\u007f-\u009f\u00ad\u061c\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff\u{e0000}-\u{e007f}]/gu;
const ID=/^[0-9a-f]{16,64}$/;
const OP=/^[a-z][a-z0-9_]{0,31}\.[a-z][a-z0-9_]{0,31}$/;
const clean=(s,n)=>String(s).replace(HIDDEN,'?').slice(0,n);
// URL userinfo ("scheme://user:secret@host") is removed wherever it appears in the string (also after a prefix such as "git:"), before
// anything else: everything from "//" up to the last "@" before the next "/" goes, so "https://u:t@x@host/p" -> "https://host/p".
// Runs again after the hidden-character replacement and the query cut, so no ordering can bring a userinfo part back.
// Variants are normalised first: a backslash counts as "/" (as URL parsers treat it for http(s)), percent-encoded "/", "\\" and "@" are
// decoded, and a web scheme written with one slash or none ("https:/u:t@h", "HTTPS:u:t@h") gets its userinfo removed as well.
const USERINFO=/(\/\/)[^\/]*@/g;
const SCHEME_LOOSE=/\b(https?|wss?|ftps?|git|ssh|svn)(:)\/?(?!\/)[^\/]*@/gi;
const normalizeUrlish=(x)=>x.replace(/%2f/gi,'/').replace(/%5c/gi,'\\').replace(/%40/gi,'@').replace(/\\/g,'/');
export const stripUserinfo=(s)=>{let x=String(s),prev;do{prev=x;x=normalizeUrlish(x).replace(USERINFO,'$1').replace(SCHEME_LOOSE,'$1://');}while(x!==prev);return x;};
// a target id that carries a query or fragment is cut at the first "?" / "#"; URL userinfo is removed first
const SECRETS={mode:'sanitize',check_secrets:true,check_pii:false};
const LEGACY_SECRET=/(?<![A-Za-z0-9])(?:(?:[spr]k_(?:live|test)|gh[pousr]|github_pat)_[A-Za-z0-9_]{8,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,}|Bearer\s+[A-Za-z0-9._~+/=-]{8,})/gi;
const secrets=(s)=>{s=s.replace(/-----BEGIN ([A-Z0-9 ]*)PRIVATE KEY-----[\s\S]*/,'[REDACTED:pem_private_key]');const r=inspectOutboundDlp(s,SECRETS);return typeof r.sanitized==='string'?r.sanitized.replace(LEGACY_SECRET,'[REDACTED]'):'[REDACTED]';};
const target=(t)=>{if(typeof t!=='string')return null;let s=stripUserinfo(t.slice(0,8192));const q=s.search(/[?#]/);if(q>=0)s=s.slice(0,q);
  const bare=normalizeForDlp(s);if(bare!==s&&secrets(bare)!==bare)s=bare;
  return stripUserinfo(clean(secrets(s),200));};
/** the only object a hook ever sees: fixed keys, fixed types */
export function notifyMeta(m){
  const x=m&&typeof m==='object'?m:{};
  const out={event:EVENTS.has(x.event)?x.event:'card',op:typeof x.op==='string'&&OP.test(x.op)?x.op:'unknown',target:target(x.target),risk:x.risk==='high'?'high':'normal'};
  if(typeof x.card_id==='string'&&ID.test(x.card_id))out.card_id=x.card_id;
  if(typeof x.grant_id==='string'&&ID.test(x.grant_id))out.grant_id=x.grant_id;
  if(typeof x.expires_at==='string'&&/^\d{4}-\d{2}-\d{2}T[0-9:.]{8,12}Z$/.test(x.expires_at))out.expires_at=x.expires_at;
  if(Number.isInteger(x.uses)&&x.uses>=0)out.uses=x.uses;
  if(Number.isInteger(x.max_uses)&&x.max_uses>=0)out.max_uses=x.max_uses;
  return out;
}
const fail=(c)=>Object.assign(Error(c),{code:c});
/** notifyMeta(m) as an OTLP/JSON logs request holding one record */
export function notifyOtlp(m,now=Date.now()){
  const x=notifyMeta(m);
  const attributes=Object.entries(x).filter(([,v])=>v!==null).map(([k,v])=>({key:'orimusu.'+k,value:typeof v==='number'?{intValue:String(v)}:{stringValue:v}}));
  const t=(BigInt(Math.trunc(now))*1000000n).toString();
  return {resourceLogs:[{resource:{attributes:[{key:'service.name',value:{stringValue:'orimusu-broker'}}]},scopeLogs:[{scope:{name:'orimusu-broker.notify'},logRecords:[{
    timeUnixNano:t,observedTimeUnixNano:t,severityNumber:x.risk==='high'?13:9,severityText:x.risk==='high'?'WARN':'INFO',body:{stringValue:x.event},attributes}]}]}]};
}
/** config {command:"/abs/executable", timeout_ms?:100..10000, format?:"json"|"otlp"} -> (meta)=>void. Throws NOTIFY_CONFIG_BAD / NOTIFY_COMMAND_BAD at start. */
export function createNotifyHook(cfg,{uid=typeof process.getuid==='function'?process.getuid():null}={}){
  if(!cfg||typeof cfg!=='object'||Array.isArray(cfg)||Object.keys(cfg).some((k)=>k!=='command'&&k!=='timeout_ms'&&k!=='format'))throw fail('NOTIFY_CONFIG_BAD');
  const fmt=cfg.format===undefined?'json':cfg.format;if(fmt!=='json'&&fmt!=='otlp')throw fail('NOTIFY_CONFIG_BAD');
  const cmd=cfg.command;if(typeof cmd!=='string'||!isAbsolute(cmd)||normalize(cmd)!==cmd)throw fail('NOTIFY_CONFIG_BAD');
  const tm=cfg.timeout_ms===undefined?3000:cfg.timeout_ms;if(!Number.isInteger(tm)||tm<100||tm>10000)throw fail('NOTIFY_CONFIG_BAD');
  let st;try{st=lstatSync(cmd);}catch{throw fail('NOTIFY_COMMAND_BAD');}
  if(st.isSymbolicLink()||!st.isFile()||!(st.mode&0o100)||(st.mode&0o022)||(uid!==null&&st.uid!==uid&&st.uid!==0))throw fail('NOTIFY_COMMAND_BAD');
  let running=0;
  return function notify(m){
    if(running>=4)return;
    const line=JSON.stringify(fmt==='otlp'?notifyOtlp(m):notifyMeta(m))+'\n';
    let p;try{p=spawn(cmd,[],{env:{PATH:'/usr/bin:/bin'},stdio:['pipe','ignore','ignore'],shell:false});}catch{return;}
    running++;let done=false;const end=()=>{if(done)return;done=true;running--;clearTimeout(t);};
    const t=setTimeout(()=>{try{p.kill('SIGKILL');}catch{}},tm);t.unref?.();
    p.on('error',end);p.on('close',end);
    if(p.stdin){p.stdin.on('error',()=>{});p.stdin.end(line);}
  };
}
