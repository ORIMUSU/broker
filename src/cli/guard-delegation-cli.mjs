// guard delegation sha: the sha256 id of a well-formed delegation record (or of each record in a JSON array). The Broker looks up a
// request by this id in its own store; the agent only names the id.
//   guard delegation sha [--manifest FILE | --broker-config FILE] DELEGATIONS.json
//   guard delegation sha --dir DIR      the delegations of a guard workspace, with its Broker config's manifest
// Manifest resolution (fail-closed, C1 security checks): --manifest, or actuator_manifest of --broker-config, or else GUARD_ACTUATOR_MANIFEST.
import {readFileSync} from 'node:fs';
import {join} from 'node:path';
import {delegationSha,malformed,checkDelegation} from '../delegation.mjs';
import {OP_KINDS} from '../actuator-types.mjs';
import {loadManifest} from '../actuators/manifest.mjs';

export const DELEGATION_USAGE='guard delegation sha [--manifest <abs-path> | --broker-config <abs-path>] /abs/delegations.json';

/** prints the ids; fail(code) must throw. Returns 0, or 1 when a record was refused */
export function delegationShaRun(argv,{fail,out,err}){
  let manifestPath=null,brokerCfgPath=null,delPath=null;
  for(let i=0;i<argv.length;i++){
    const a=argv[i];
    if(a==='--manifest'){if(manifestPath!==null||i+1>=argv.length)fail('USAGE');manifestPath=argv[++i];continue;}
    if(a==='--broker-config'){if(brokerCfgPath!==null||i+1>=argv.length)fail('USAGE');brokerCfgPath=argv[++i];continue;}
    if(a.startsWith('-')||delPath!==null)fail('USAGE');
    delPath=a;
  }
  if(!delPath||(manifestPath!==null&&brokerCfgPath!==null))fail('USAGE');
  let resolvedManifest=manifestPath;
  if(resolvedManifest===null&&brokerCfgPath!==null){
    let cfg;try{cfg=JSON.parse(readFileSync(brokerCfgPath,'utf8'));}catch{fail('BROKER_CONFIG_BAD_JSON');}
    if(!cfg||typeof cfg!=='object'||Array.isArray(cfg))fail('BROKER_CONFIG_BAD_JSON');
    if(cfg.actuator_manifest!==undefined){
      if(typeof cfg.actuator_manifest!=='string'||!cfg.actuator_manifest)fail('ACTUATOR_MANIFEST_PATH_BAD');
      resolvedManifest=cfg.actuator_manifest;
    }
  }else if(resolvedManifest===null&&typeof process.env.GUARD_ACTUATOR_MANIFEST==='string'&&process.env.GUARD_ACTUATOR_MANIFEST.length>0){
    resolvedManifest=process.env.GUARD_ACTUATOR_MANIFEST;
  }
  let allowedKinds=OP_KINDS;
  if(resolvedManifest!==null){
    try{allowedKinds=[...OP_KINDS,...loadManifest(resolvedManifest,{builtinKinds:OP_KINDS}).map(([k])=>k)];}
    catch(e){fail(typeof e?.code==='string'?e.code:'ACTUATOR_MANIFEST_BAD');}
  }
  let raw;try{raw=JSON.parse(readFileSync(delPath,'utf8'));}catch{fail('DELEGATIONS_UNREADABLE');}
  const list=Array.isArray(raw)?raw:[raw];let bad=0;
  const idOf=(d)=>{try{return delegationSha(d);}catch{return null;}};
  const all=new Map(list.map((d)=>[idOf(d),d]));
  for(const d of list){
    let m;try{m=malformed(d,allowedKinds);}catch{m='RECORD';}
    if(m){err('DELEGATION_MALFORMED '+m);bad=1;continue;}
    if(d.parent!==undefined){const c=checkDelegation(d,{agent:d.agent,op_kind:d.op_kind,now:Date.parse(d.expires_at)-1,lookup:(s)=>all.get(s)},allowedKinds);if(!c.ok){err(c.reason+' '+delegationSha(d));bad=1;continue;}}
    out(delegationSha(d));
  }
  return bad;
}

export function delegationCmd(rest,{fail,say,wsDir,readWorkspace,paths}){
  const usage='guard delegation sha [--manifest FILE | --broker-config FILE] FILE  |  guard delegation sha --dir DIR';
  if(rest[0]!=='sha')fail('GUARD_USAGE',usage);
  let argv=rest.slice(1);
  if(argv.includes('--dir')){
    if(argv.length!==2||argv[0]!=='--dir')fail('GUARD_USAGE',usage);
    const d=wsDir({dir:argv[1]});readWorkspace(d);const P=paths(d);
    const cfgPath=join(P.broker,'guard-broker.json');
    let cfg;try{cfg=JSON.parse(readFileSync(cfgPath,'utf8'));}catch{fail('BROKER_CONFIG_BAD_JSON','check '+cfgPath);}
    const del=cfg?.delegations_path;   // the file the Broker reads
    if(typeof del!=='string'||!del)fail('DELEGATIONS_UNREADABLE',cfgPath+' names no delegations_path');
    argv=['--broker-config',cfgPath,del];
  }
  return delegationShaRun(argv,{
    fail:(code)=>code==='USAGE'?fail('GUARD_USAGE',usage):fail(code,code==='DELEGATIONS_UNREADABLE'?'pass a readable JSON file of delegation records':'check the manifest or Broker config named for this delegation'),
    out:say,err:(s)=>process.stderr.write(s+'\n')});
}
