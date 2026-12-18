// Shared endpoint rules for the Broker's HTTP API actuators (slack.post, github.release). Runs inside the Broker only.
// An actuator config names its endpoint with api_base, and exactly three forms are accepted:
//   "http://127.0.0.1:<port>"    a loopback mock on this machine (local trials and tests)
//   "https://127.0.0.1:<port>"   a loopback HTTPS endpoint (a local relay or a test server). Only here may a private CA be named, and only
//                                with test_only:true + test_ca_file:"/abs/ca.pem"; the certificate is still verified against that CA
//   "<the service's real origin>"  e.g. "https://slack.com" or "https://api.github.com", matched EXACTLY (no other host, port or path),
//                                and only with real_endpoint:true in the same config. The system trust store is used; a private CA is
//                                refused for a real host, so a config cannot point the token at an interception proxy.
// Anything else (another host, plain http to a non-loopback host, credentials or a path in the URL) is refused before any request.
// Redirects are never followed. The bearer token is read from a 0600/0400 regular file owned by the Broker uid (opened O_NOFOLLOW) for
// each call; it is only ever put in the Authorization header and never in an answer, an error, the card or the journal.
import {request as httpsRequest} from 'node:https';
import {openSync,fstatSync,readSync,closeSync,readFileSync,constants as FC} from 'node:fs';
import {isAbsolute} from 'node:path';
const CA_RE=/^\/[A-Za-z0-9._\/-]+$/;
export const TOKEN_RE=/^[\x21-\x7e]{8,4096}$/;
/** the endpoint of config c for a service whose real origin is realOrigin: {mode:'loopback'|'loopback-https'|'real', origin, host, port, ca} or null */
export function endpointOf(c,realOrigin){
  if(!c||typeof c.api_base!=='string')return null;
  let u;try{u=new URL(c.api_base);}catch{return null;}
  if(u.pathname!=='/'||u.search||u.hash||u.username||u.password)return null;
  if(u.protocol==='http:')return u.hostname==='127.0.0.1'?{mode:'loopback',origin:u.origin,host:u.hostname,port:Number(u.port||80),ca:null}:null;
  if(u.protocol!=='https:')return null;
  if(u.hostname==='127.0.0.1'){let ca=null;
    if(c.test_ca_file!==undefined){if(c.test_only!==true||typeof c.test_ca_file!=='string'||!isAbsolute(c.test_ca_file)||!CA_RE.test(c.test_ca_file))return null;
      try{ca=readFileSync(c.test_ca_file);}catch{return null;}}
    return {mode:'loopback-https',origin:u.origin,host:u.hostname,port:Number(u.port||443),ca};}
  if(u.origin!==realOrigin||c.real_endpoint!==true||c.test_ca_file!==undefined||c.test_only!==undefined)return null;
  return {mode:'real',origin:u.origin,host:u.hostname,port:443,ca:null};
}
/** the bearer token from a 0600/0400 regular file owned by this uid, or null (never thrown, never logged) */
export function readToken(p){if(typeof p!=='string'||!isAbsolute(p))return null;let fd;
  try{fd=openSync(p,FC.O_RDONLY|FC.O_NOFOLLOW|FC.O_NONBLOCK);}catch{return null;}
  try{const st=fstatSync(fd);if(!st.isFile()||st.uid!==process.getuid()||((st.mode&0o777)!==0o600&&(st.mode&0o777)!==0o400)||st.size>8192)return null;
    const b=Buffer.alloc(st.size);let n=0;while(n<st.size){const r=readSync(fd,b,n,st.size-n,n);if(r<=0)break;n+=r;}
    const t=b.subarray(0,n).toString('latin1').trim();b.fill(0);return TOKEN_RE.test(t)?t:null;}
  catch{return null;}finally{try{closeSync(fd);}catch{}}}
const MAX_BODY=1024*1024;
/** one JSON call: {status, j, headers}. Throws (the caller maps it to UNKNOWN) when no answer arrived. */
export async function callJson(ep,{method,path,token,headers={},body,timeoutMs=4000}){
  const h={authorization:'Bearer '+token,...headers};
  const payload=body!==undefined?JSON.stringify(body):undefined;
  if(ep.mode==='loopback'){const ac=new AbortController();const t=setTimeout(()=>ac.abort(),timeoutMs);
    try{const r=await fetch(ep.origin+path,{method,headers:h,body:payload,signal:ac.signal,redirect:'error'});let j=null;try{j=await r.json();}catch{}
      return {status:r.status,j,headers:{'retry-after':r.headers.get('retry-after')}};}finally{clearTimeout(t);}}
  return await new Promise((resolve,reject)=>{
    const rq=httpsRequest({host:ep.host,port:ep.port,path,method,agent:false,rejectUnauthorized:true,...(ep.ca?{ca:ep.ca}:{}),...(ep.mode==='real'?{servername:ep.host}:{}),
      headers:{...h,...(payload!==undefined?{'content-length':Buffer.byteLength(payload)}:{})},timeout:timeoutMs},(res)=>{
      const cs=[];let n=0;res.on('data',(c)=>{n+=c.length;if(n>MAX_BODY){res.destroy();return;}cs.push(c);});
      res.on('error',()=>reject(Error('NO_ANSWER')));
      res.on('end',()=>{let j=null;try{j=JSON.parse(Buffer.concat(cs).toString('utf8'));}catch{}
        resolve({status:res.statusCode??0,j,headers:{'retry-after':typeof res.headers['retry-after']==='string'?res.headers['retry-after']:null}});});});
    rq.on('timeout',()=>rq.destroy(Error('TIMEOUT')));rq.on('error',()=>reject(Error('NO_ANSWER')));
    if(payload!==undefined)rq.write(payload);rq.end();});
}
/** Retry-After in whole seconds (0..3600), or null */
export const retryAfterS=(v)=>{const n=Number(v);return Number.isInteger(n)&&n>=0&&n<=3600?n:null;};
