// common actuator: loads the registry (src/actuators/index.mjs) and optional static config manifest, checking every module's shape. Common layer.
import {pathToFileURL} from 'node:url';
import {REGISTRY,AXES,TARGET_NS} from './index.mjs';
import {checkActuator,OP_KINDS} from '../actuator-types.mjs';
import {loadManifest,validateManifestModule} from './manifest.mjs';
const fail=(code)=>{const e=Error(code);e.code=code;return e;};
/** @returns {Promise<Map<string,object>>} op_kind -> actuator module (meta + resolveTarget / execute / verify [+ ownerSpec for external v2]) */
export async function loadActuators(list=REGISTRY,opts=undefined){
  const out=new Map();
  const manifestPath=opts&&typeof opts==='object'?opts.manifestPath:undefined;
  const manifestEntries=manifestPath!==undefined?loadManifest(manifestPath,{builtinKinds:OP_KINDS}):[];
  const allowedKinds=manifestEntries.length?new Set([...OP_KINDS,...manifestEntries.map(([k])=>k)]):OP_KINDS;
  const usedNamespaces=new Set(Object.values(TARGET_NS).flat());
  for(const [kind,load] of list){
    if(!OP_KINDS.includes(kind)||out.has(kind))throw fail('ACTUATOR_REGISTRY_BAD');
    const m=await load();const c=checkActuator(m,allowedKinds);if(!c.ok)throw fail(c.code);
    if(m.meta.op_kind!==kind)throw fail('ACTUATOR_REGISTRY_BAD');
    if(list===REGISTRY&&Object.hasOwn(TARGET_NS,kind)){const ns=m.meta.target_ns;
      if(!Array.isArray(ns)||ns.length!==TARGET_NS[kind].length||ns.some((p,i)=>p!==TARGET_NS[kind][i]))throw fail('ACTUATOR_META_BAD');}
    if(list===REGISTRY&&!(Object.hasOwn(AXES,kind)&&Object.hasOwn(TARGET_NS,kind))&&(!Array.isArray(m.meta.target_ns)||!m.meta.target_ns.length||
      !m.meta.target_ns.every((p)=>typeof p==='string'&&/^[a-z][a-z0-9-]{0,31}:$/.test(p))||typeof m.meta.reversible!=='boolean'||typeof m.meta.widens_authority!=='boolean'))throw fail('ACTUATOR_META_BAD');
    if(list===REGISTRY&&Object.hasOwn(AXES,kind)&&(m.meta.reversible!==AXES[kind].reversible||m.meta.widens_authority!==AXES[kind].widens_authority))throw fail('ACTUATOR_META_BAD');
    out.set(kind,m);
  }
  for(const [kind,modPath,ownerSpec] of manifestEntries){
    if(out.has(kind))throw fail('ACTUATOR_MANIFEST_COLLISION');
    let m;try{m=await import(pathToFileURL(modPath).href);}catch{throw fail('ACTUATOR_MODULE_LOAD_FAILED');}
    const c=checkActuator(m,allowedKinds);if(!c.ok)throw fail(c.code);
    validateManifestModule(kind,m,usedNamespaces,ownerSpec);
    // Attach owner-pinned manifest specification (never trust adapter self-claims for risk/budget/evidence/precondition)
    out.set(kind,Object.freeze({meta:m.meta,resolveTarget:m.resolveTarget,execute:m.execute,verify:m.verify,...(m.policy?{policy:m.policy}:{}),ownerSpec}));
  }
  return out;
}
