// IMMUNE Guard MCP shell: the shell-side binding record.
//   idempotency key  = sha256(canon({v, server_pin, tool, input_schema_sha256, args_sha256}))   — known BEFORE the Guard is called
//   binding          = {v, server_pin, tool, input_schema_sha256, args_sha256, pre_state:{target_id, broker_bind_sha256}}
//   binding_sha256   = sha256(canon(binding))                                                   — known AFTER the card is issued
// pre_state comes from the card the Guard issued through the Broker's actuate_prepare: target_id (statement.recipient.id) and the
// Broker's bind_sha256 (sha256 of the actuator's declared bind: real paths, pre-execution sha / old ref SHA, content sha, ...).
// Confirmed (code): the Broker recomputes bind_sha256 at actuate time and refuses a missing / different value (IFC_PROOF_INCOMPLETE /
// IFC_PROOF_MISMATCH), and re-resolves right before execution (TARGET_CHANGED). Note: the shell binding adds NO security boundary
// (it lives in the agent's process); it is a consistency record so one pending_id names exactly one (tool, schema, args, pre-state).
import {canon,sha256,HEX64} from './canon.mjs';
export const BIND_V='immune-mcp-bind-v1';
const fail=(c)=>Object.assign(new Error(c),{code:c});
export function argsSha256(canonicalArgs){if(typeof canonicalArgs!=='string')throw fail('BIND_BAD');return sha256(canonicalArgs);}
export function idempotencyKey({serverPin,tool,inputSchemaSha256,argsSha}){
  if(!HEX64.test(serverPin??'')||!HEX64.test(inputSchemaSha256??'')||!HEX64.test(argsSha??'')||typeof tool!=='string')throw fail('BIND_BAD');
  return sha256(canon({v:BIND_V,server_pin:serverPin,tool,input_schema_sha256:inputSchemaSha256,args_sha256:argsSha}));
}
export function bindingOf({serverPin,tool,inputSchemaSha256,argsSha,targetId,brokerBindSha256}){
  if(!HEX64.test(serverPin??'')||!HEX64.test(inputSchemaSha256??'')||!HEX64.test(argsSha??'')||typeof tool!=='string'
    ||typeof targetId!=='string'||targetId.length<1||targetId.length>256||!HEX64.test(brokerBindSha256??''))throw fail('BIND_BAD');
  const binding={v:BIND_V,server_pin:serverPin,tool,input_schema_sha256:inputSchemaSha256,args_sha256:argsSha,
    pre_state:{target_id:targetId,broker_bind_sha256:brokerBindSha256}};
  return Object.freeze({binding:Object.freeze(binding),binding_sha256:sha256(canon(binding))});
}
