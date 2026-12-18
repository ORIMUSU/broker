// Conformance fixture for mcp.call (test side only). Counterparty = the filesystem-style stdio MCP server
// test/fixtures/mcp-upstream-fs.mjs, started by the actuator for each call; its records live in a state directory the fixture reads.
// The canary is a path (this local upstream needs no credential; the secret path through env_files is tested in mcp-generic-gate).
import {mkdtempSync,chmodSync,writeFileSync,readdirSync,readFileSync,existsSync,mkdirSync} from 'node:fs';
import {join,dirname} from 'node:path';
import {fileURLToPath} from 'node:url';
import {createHash} from 'node:crypto';
import {brokerWith} from './github.release.mjs';
import {fsTools} from '../fixtures/mcp-upstream-fs.mjs';
import {toolDigests,callContent as contentOf} from '../../src/mcp/gate-core.mjs';
const FS_SERVER=join(dirname(fileURLToPath(import.meta.url)),'..','fixtures','mcp-upstream-fs.mjs');
const h=(t)=>createHash('sha256').update(t).digest('hex').slice(0,12);
export const fact={name:'chars',limit:500};
export const target={kind:'mcp_tool',id:'mcp:fs/fs_write'};
export const args=(text)=>({server:'fs',tool:'fs_write',arguments:{path:'notes/'+h(text)+'.txt',content:text}});
export const argsOtherTarget=(text)=>({server:'fs',tool:'fs_read',arguments:{path:'notes/'+h(text)+'.txt'}});
export const preview=(text)=>contentOf(args(text).arguments);
function setup(base,behaviours){const d=mkdtempSync(join(base,'mcp-'));chmodSync(d,0o700);const root=join(d,'root'),state=join(d,'state');mkdirSync(root);mkdirSync(state);
  writeFileSync(join(state,'behaviours.json'),JSON.stringify(behaviours));
  const cfg={upstreams:{fs:{command:process.execPath,args:[FS_SERVER,'--root',root,'--state',state],env_allowlist:['PATH']}},
    classes:{'fs/fs_read':'ALLOW','fs/fs_list':'LOGGED','fs/fs_write':'APPROVE','fs/fs_delete_all':'DENY','*':'DENY'},
    pins:{fs:toolDigests(fsTools(false))},receipts:{'fs/fs_write':{tool:'fs_receipt'}},call_timeout_ms:4000};
  const recDir=join(state,'records');
  const records=()=>existsSync(recDir)?readdirSync(recDir).length:0;
  const tamper=async(ref)=>{const id=String(ref).split(':').pop();const f=join(recDir,id+'.json');if(!existsSync(f))return false;const r=JSON.parse(readFileSync(f,'utf8'));r.content+=' (edited)';writeFileSync(f,JSON.stringify(r));return true;};
  const stop=()=>{try{writeFileSync(join(state,'stopped'),'');}catch{}};
  return {d,state,cfg,records,tamper,stop};}
export async function counterparty(base,behaviours=['ok']){const s=setup(base,behaviours);
  return {ctxFor:()=>({config:s.cfg}),records:s.records,canary:'no-secret-in-local-mcp',stop:s.stop,tamper:s.tamper};}
export async function brokerCounterparty(base,behaviours=['ok']){const s=setup(base,behaviours);
  return {dir:brokerWith(base,'mcp.call',s.cfg),records:s.records,canary:s.state,stop:s.stop};}
