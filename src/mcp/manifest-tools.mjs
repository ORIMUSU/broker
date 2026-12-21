// H11: Load manifest-registered actuators via the C1 fail-closed loader (src/actuators/load.mjs + manifest.mjs)
// and derive MCP GATED tool entries + Guard extraTools with zero edits to src/mcp/tool-table.mjs.
import {REGISTRY} from '../actuators/index.mjs';
import {loadActuators} from '../actuators/load.mjs';
import {TOOLS} from '../tools.mjs';
import {KNOWN_GATED_TOOLS,GRANT_ID_PATTERN} from './tool-table.mjs';

const fail=(code)=>Object.assign(new Error(code),{code});
const BUILTIN_MCP=new Set([...KNOWN_GATED_TOOLS,'guard_status']);
const GRANT_NOTE=" Optional grant_id: the id of a grant the owner issued for this kind of operation (guard grant issue). With it, the Broker runs the call inside that grant's limits without a card, or refuses it; a refused grant call never turns into a card.";
const ARG_PROP=Object.freeze({type:Object.freeze(['string','integer','boolean']),maxLength:16384,minimum:-9007199254740991,maximum:9007199254740991});
const GRANT_PROP=Object.freeze({type:'string',minLength:16,maxLength:64,pattern:GRANT_ID_PATTERN});

const deepFreeze=(o)=>{if(o&&typeof o==='object'&&!Object.isFrozen(o)){Object.freeze(o);for(const v of Object.values(o))deepFreeze(v);}return o;};

/**
 * Load manifest operations via C1 fail-closed security checks and derive MCP + Guard tool definitions.
 * @param {string} manifestPath
 * @returns {Promise<{extraGated: Record<string, object>, extraTools: Record<string, object>, byTool: Map<string, string>, byOp: Map<string, string>}>}
 */
export async function loadMcpManifestTools(manifestPath){
  const all=await loadActuators(REGISTRY,{manifestPath});
  const extraGated={};
  const extraTools={};
  const byTool=new Map();
  const byOp=new Map();
  const builtinOps=new Set(REGISTRY.map(([k])=>k));
  for(const [opKind,mod] of all){
    if(builtinOps.has(opKind))continue;
    const m=mod.meta;
    const tool=m.tool;
    if(BUILTIN_MCP.has(tool)||Object.hasOwn(TOOLS,tool)||Object.hasOwn(extraGated,tool))throw fail('ACTUATOR_MANIFEST_TOOL_COLLISION');
    const os=mod.ownerSpec;
    const highRisk=!!os&&(os.reversible!==true||os.risk_class==='money'||os.risk_class==='delete');
    const grantable=m.widens_authority===false&&!!os&&(!highRisk||!!os.budget_source);
    const highRiskGrantRequires=highRisk&&grantable?Object.freeze(['grant_v2','allow_high_risk','max_per_op','max_total','per_window','ttl']):null;
    const properties={};
    for(const a of m.args){
      if(a==='grant_id')throw fail('ACTUATOR_META_ARGS_BAD');
      properties[a]=ARG_PROP;
    }
    if(grantable)properties.grant_id=GRANT_PROP;
    const baseDesc=`Asks the ORIMUSU Broker to run ${opKind}. The owner's approval and signature are required; this tool only requests. Returns pending_approval and a pending_id; poll guard_status.`;
    const hrGrantNote=" Optionally accepts grant_id for an owner-signed Grant v2 with explicit allow_high_risk:true, max_per_op, max_total, per_window, and TTL.";
    const tf=m.target_from&&typeof m.target_from==='object'?{arg:m.target_from.arg,prefix:m.target_from.prefix}:null;
    extraGated[tool]={
      guardTool:tool,
      op_kind:opKind,
      title:`${opKind} (owner approval required)`,
      description:grantable?(highRisk?baseDesc+hrGrantNote:baseDesc+GRANT_NOTE):baseDesc,
      targetFrom:tf,
      bindOptional:false,
      grantable,
      ...(highRiskGrantRequires?{high_risk_grant_requires:highRiskGrantRequires}:{}),
      inputSchema:{
        type:'object',
        properties,
        required:[],
        additionalProperties:false,
      },
    };
    extraTools[tool]={
      op:opKind,
      exit:m.exit,
      control:[...m.control],
      ...(m.destructive?{destructive:true}:{}),
    };
    byTool.set(tool,opKind);
    byOp.set(opKind,tool);
  }
  return Object.freeze({extraGated:deepFreeze(extraGated),extraTools:deepFreeze(extraTools),byTool,byOp});
}
