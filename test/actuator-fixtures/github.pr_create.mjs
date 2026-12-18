// Conformance fixture for github.pr_create (test side only). Counterparty = an in-process GitHub-compatible loopback mock (httpMock
// from the github.release fixture): POST /repos/{o}/{r}/pulls {title,head,base,body} -> 201 {number}, 422 for a second open pull request
// of the same head; GET /repos/{o}/{r}/pulls/{number}. The canary is the bearer token (it must never reach the agent or a log).
// Each text gives its own head branch (feature/<hash>), so every request names a different pull request.
import {randomBytes,createHash} from 'node:crypto';
import {httpMock,secretDir,brokerWith} from './github.release.mjs';
const REPO='orimusu/trial';const h=(t)=>createHash('sha256').update(t).digest('hex').slice(0,12);
const tag=(repo)=>createHash('sha256').update('repo:'+repo).digest('hex').slice(0,12);
export const fact={name:'chars',limit:500};
export const target={kind:'github_repo',id:'github-pr:'+REPO};
export const args=(text)=>({repo:REPO,head:'feature/'+h(text),base:'main',title:'Change '+h(text),body:text});
export const argsOtherTarget=(text)=>({repo:'orimusu/other',head:'feature/'+h(text),base:'main',title:'Change '+h(text),body:text});
async function mock(behaviours){const token=`ghp_canary${randomBytes(12).toString('hex')}`;
  const m=await httpMock({behaviours,token,isSend:(q)=>q.method==='POST',
    create:(q,body,id,recs)=>{const p=/^\/repos\/([\w.-]+\/[\w.-]+)\/pulls$/.exec(q.url);let j;try{j=JSON.parse(body);}catch{return undefined;}if(!p)return undefined;
      if(q.headers['x-github-api-version']!=='2022-11-28'||!q.headers['user-agent']||q.headers.accept!=='application/vnd.github+json')return undefined;
      if([...recs.values()].some((x)=>x.repo===p[1]&&x.head===j.head))return null;
      const number=Number(id);recs.set('pr-'+number+'-'+tag(p[1]),{repo:p[1],number,head:j.head,base:j.base,title:j.title,body:j.body});return {answer:{number,state:'open'}};},
    read:(q,recs)=>{const p=/^\/repos\/([\w.-]+\/[\w.-]+)\/pulls\/(\d+)$/.exec(q.url);const r=p&&recs.get('pr-'+p[2]+'-'+tag(p[1]));
      return r?{number:r.number,state:'open',title:r.title,body:r.body,head:{ref:r.head},base:{ref:r.base}}:null;}});
  return {m,token,tamper:async(ref)=>{const r=m.records.get(ref);if(!r)return false;r.body='edited at the counterparty';return true;}};}
const cfgFor=(port)=>({api_base:`http://127.0.0.1:${port}`,repos:[REPO],bases:['main'],head_patterns:['feature/*']});
export async function counterparty(base,behaviours=['ok']){const {m,token,tamper}=await mock(behaviours);const s=secretDir(base,'github.pr_create',token,cfgFor(m.port));
  return {ctxFor:()=>({config:s.cfg}),records:()=>m.records.size,canary:token,stop:m.stop,tamper};}
export async function brokerCounterparty(base,behaviours=['ok']){const {m,token}=await mock(behaviours);const s=secretDir(base,'github.pr_create',token,cfgFor(m.port));
  return {dir:brokerWith(base,'github.pr_create',s.cfg),records:()=>m.records.size,canary:token,stop:m.stop};}
