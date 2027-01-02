// actuator: mail.send to a LOCAL SMTP sink (127.0.0.1 only; no real mail leaves the box). Runs inside the Broker.
// Config: ctx.config or <Broker state dir>/actuator-config/mail.send.json:
//   {smtp_port:N, from:"broker@orimusu.invalid", recipients:["a@b",...], password_path:"/abs/0600" (AUTH PLAIN; stays in the Broker),
//    maildir:"/abs" (the sink's store, read back by verify)}
// The agent names a configured recipient, a subject (no CR/LF) and the text. Message-ID = <attempt@broker.invalid>.
// Binding: recipient, from, subject sha256, text sha256 / bytes. 250 after DATA = DELIVERED; an error or silence AFTER the
// message was handed over = UNKNOWN (it may be stored); an error before DATA = NOT_SENT.
import {unsent,builtin} from './unsent.mjs';
import {createHash} from 'node:crypto';
import {createConnection} from 'node:net';
import {readFileSync,lstatSync} from 'node:fs';
import {actuatorConfig} from './config.mjs';
import {join,isAbsolute} from 'node:path';
const sha=(s)=>createHash('sha256').update(s).digest('hex');
// tool: its own name mail_send. exit EXIT-SEND-PARTNER, so isExternalSend() is true for it and every
// external-send rule of the Guard applies; the Guard itself refuses it (ACTUATE_VIA_BROKER_ONLY): it runs through the Broker's actuate.
export const meta=Object.freeze({op_kind:'mail.send',reversible:false,widens_authority:false,target_ns:Object.freeze(['mail:']),tool:'mail_send',target_kind:'mail_recipient',exit:'EXIT-SEND-PARTNER',control:['to'],destructive:false});
const ADDR=/^[A-Za-z0-9._+-]{1,64}@[A-Za-z0-9.-]{1,190}$/;
function conf(ctx){let c=ctx&&ctx.config&&Number.isInteger(ctx.config.smtp_port)?ctx.config:null;
  if(!c){c=actuatorConfig('mail.send',null);if(!c)return null;}
  if(!Number.isInteger(c.smtp_port)||!ADDR.test(String(c.from))||!Array.isArray(c.recipients)||typeof c.password_path!=='string'||!isAbsolute(c.password_path)||typeof c.maildir!=='string'||!isAbsolute(c.maildir))return null;
  let st;try{st=lstatSync(c.password_path);}catch{return null;}if(!st.isFile()||(st.mode&0o077)||st.uid!==process.getuid())return null;
  return {port:c.smtp_port,from:c.from,rcpts:new Set(c.recipients.filter((x)=>ADDR.test(x))),pw:c.password_path,maildir:c.maildir};}
/** one SMTP session; resolves {stage, code} where stage = 'before_data' | 'after_data' | 'done' */
function smtp(c,lines,msg,timeoutMs=4000){return new Promise((resolve)=>{
  const s=createConnection({host:'127.0.0.1',port:c.port});let buf='',step=-1,stage='before_data',fin=false;
  const end=(o)=>{if(fin)return;fin=true;clearTimeout(t);s.destroy();resolve(o);};const t=setTimeout(()=>end({stage,code:'MAIL_TIMEOUT'}),timeoutMs);
  const cmds=[...lines,'DATA'];
  s.setEncoding('utf8');s.on('error',()=>end({stage,code:'MAIL_CONNECTION_LOST'}));s.on('close',()=>end({stage,code:'MAIL_CONNECTION_LOST'}));
  s.on('data',(d)=>{buf+=d;let i;while((i=buf.indexOf('\r\n'))>=0){const l=buf.slice(0,i);buf=buf.slice(i+2);if(/^\d{3}-/.test(l))continue;const code=Number(l.slice(0,3));
    if(stage==='after_data'){if(code===250){s.write('QUIT\r\n');return end({stage:'done',code:null});}return end({stage,code:'MAIL_REJECTED_AFTER_DATA'});}
    if(step===cmds.length-1){if(code!==354)return end({stage,code:'MAIL_REFUSED'});stage='after_data';s.write(msg);continue;}
    if(code>=400)return end({stage,code:'MAIL_REFUSED'});step++;s.write(cmds[step]+'\r\n');}});});}
export function resolveTarget(req,ctx){const c=conf(ctx);if(!c)return {ok:false,code:'MAIL_NOT_READY'};const a=req.args&&typeof req.args==='object'?req.args:{};
  if(typeof a.to!=='string'||!c.rcpts.has(a.to))return {ok:false,code:'MAIL_UNKNOWN_RECIPIENT'};
  const subject=typeof a.subject==='string'?a.subject:'';if(/[\r\n\0]/.test(subject)||subject.length>200)return {ok:false,code:'MAIL_SUBJECT_BAD'};
  const text=typeof a.text==='string'?a.text:'';if(text.includes('\0')||Buffer.byteLength(text)>64*1024)return {ok:false,code:'MAIL_BODY_BAD'};
  return {ok:true,plan:{target_kind:meta.target_kind,target_id:'mail:'+a.to,facts:{chars:[...text].length,bytes:Buffer.byteLength(text)},body:{content:text,to:a.to,subject},
    body_digest:sha(JSON.stringify(['mail',a.to,sha(subject),sha(text)])),deny_key:sha(JSON.stringify([a.to,text.normalize('NFKC').toLowerCase().replace(/[\s\p{P}\p{S}]+/gu,'')])),
    bind:{to:a.to,from:c.from,subject_sha256:sha(subject),text_sha256:sha(text),bytes:Buffer.byteLength(text),smtp:'127.0.0.1:'+c.port}}};}
export async function execute(plan,key,ctx){const c=conf(ctx);if(!c)return unsent({outcome:'NOT_SENT',record_ref:null,claims:{},code:'MAIL_NOT_READY'});const b=plan.body;
  const auth=Buffer.from('\0broker\0'+readFileSync(c.pw,'utf8').trim()).toString('base64');
  const body=b.content.replace(/\r?\n/g,'\r\n').split('\r\n').map((l)=>l.startsWith('.')?'.'+l:l).join('\r\n');
  const msg=`From: <${c.from}>\r\nTo: <${b.to}>\r\nSubject: =?UTF-8?B?${Buffer.from(b.subject).toString('base64')}?=\r\nMessage-ID: <${key}@broker.invalid>\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n${body}\r\n.\r\n`;
  const r=await smtp(c,['EHLO broker.invalid','AUTH PLAIN '+auth,`MAIL FROM:<${c.from}>`,`RCPT TO:<${b.to}>`],msg);
  if(r.stage==='done')return {outcome:'DELIVERED',record_ref:key,claims:{to:b.to,text_sha256:sha(b.content.replace(/\r\n/g,'\n'))}};
  if(r.stage==='after_data')return {outcome:'UNKNOWN',record_ref:null,claims:{},code:r.code};
  return unsent({outcome:'NOT_SENT',record_ref:null,claims:{},code:r.code});}
builtin(meta.op_kind,execute);
export async function verify(rc,ctx){const c=conf(ctx);if(!c)return {reachable:false,found:false,observed:{}};if(!rc||typeof rc.record_ref!=='string'||!/^[0-9a-f]{16,64}$/.test(rc.record_ref))return {reachable:true,found:false,observed:{}};
  let raw;try{lstatSync(c.maildir);}catch{return {reachable:false,found:false,observed:{}};}try{raw=readFileSync(join(c.maildir,rc.record_ref+'.eml'),'utf8');}catch{return {reachable:true,found:false,observed:{}};}
  const i=raw.indexOf('\r\n\r\n');const head=raw.slice(0,i),text=raw.slice(i+4).replace(/\r\n$/,'').split('\r\n').map((l)=>l.startsWith('..')?l.slice(1):l).join('\n');
  return {reachable:true,found:true,observed:{to:(/^To: <([^>]+)>/m.exec(head)||[])[1]??null,text_sha256:sha(text)}};}
