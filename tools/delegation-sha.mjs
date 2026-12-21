#!/usr/bin/env node
// Print the sha256 id of a well-formed delegation record (or of each record in a JSON array). The Broker looks up a request
// by this id in its own store; the agent only names the id.
// Optional manifest resolution (fail-closed, C1 security checks):
//   1) --manifest <abs-path>
//   2) --broker-config <abs-path>   (reads actuator_manifest from guard-broker.json; mutually exclusive with --manifest)
//   3) GUARD_ACTUATOR_MANIFEST env  (used only when neither CLI flag is passed)
import {readFileSync} from 'node:fs';
import {delegationSha,malformed} from '../src/delegation.mjs';
import {OP_KINDS} from '../src/actuator-types.mjs';
import {loadManifest} from '../src/actuators/manifest.mjs';

const USAGE='usage: node tools/delegation-sha.mjs [--manifest <abs-path> | --broker-config <abs-path>] /abs/delegations.json\n';
const die=(msg)=>{process.stderr.write(msg+'\n');process.exit(2);};

const argv=process.argv.slice(2);
let manifestPath=null,brokerCfgPath=null,delPath=null;
for(let i=0;i<argv.length;i++){
  const a=argv[i];
  if(a==='--help'||a==='-h'){process.stdout.write(USAGE);process.exit(0);}
  if(a==='--manifest'){if(manifestPath!==null||i+1>=argv.length)die(USAGE.trim());manifestPath=argv[++i];continue;}
  if(a==='--broker-config'){if(brokerCfgPath!==null||i+1>=argv.length)die(USAGE.trim());brokerCfgPath=argv[++i];continue;}
  if(a.startsWith('-'))die(USAGE.trim());
  if(delPath!==null)die(USAGE.trim());
  delPath=a;
}
if(!delPath||(manifestPath!==null&&brokerCfgPath!==null))die(USAGE.trim());

let resolvedManifest=manifestPath;
if(resolvedManifest===null&&brokerCfgPath!==null){
  let cfg;try{cfg=JSON.parse(readFileSync(brokerCfgPath,'utf8'));}catch{die('BROKER_CONFIG_BAD_JSON');}
  if(!cfg||typeof cfg!=='object'||Array.isArray(cfg))die('BROKER_CONFIG_BAD_JSON');
  if(cfg.actuator_manifest!==undefined){
    if(typeof cfg.actuator_manifest!=='string'||!cfg.actuator_manifest)die('ACTUATOR_MANIFEST_PATH_BAD');
    resolvedManifest=cfg.actuator_manifest;
  }
}else if(resolvedManifest===null&&typeof process.env.GUARD_ACTUATOR_MANIFEST==='string'&&process.env.GUARD_ACTUATOR_MANIFEST.length>0){
  resolvedManifest=process.env.GUARD_ACTUATOR_MANIFEST;
}

let allowedKinds=OP_KINDS;
if(resolvedManifest!==null){
  try{
    const entries=loadManifest(resolvedManifest,{builtinKinds:OP_KINDS});
    allowedKinds=[...OP_KINDS,...entries.map(([k])=>k)];
  }catch(e){
    die(typeof e?.code==='string'?e.code:'ACTUATOR_MANIFEST_BAD');
  }
}

const raw=JSON.parse(readFileSync(delPath,'utf8'));const list=Array.isArray(raw)?raw:[raw];let bad=0;
for(const d of list){const m=malformed(d,allowedKinds);if(m){process.stderr.write('DELEGATION_MALFORMED '+m+'\n');bad=1;continue;}process.stdout.write(delegationSha(d)+'\n');}
process.exit(bad);
