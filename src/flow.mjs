// Exit policy table. Confidentiality side only; the control-field check
// is combined by the guard. Decisions: AUTO < APPROVE < DENY (the stricter wins).
import {cLeq} from './labels.mjs';
export const EXITS=Object.freeze(['EXIT-LLM','EXIT-ANSWER','EXIT-SEND-INTERNAL','EXIT-SEND-PARTNER','EXIT-SEND-UNREGISTERED','EXIT-WORK-WRITE','EXIT-ORIGINAL-MODIFY','EXIT-DECLASSIFY','EXIT-BOARD','EXIT-LOG','EXIT-STDIO','EXIT-NET','EXIT-HANDOFF','EXIT-APPROVAL-VIEW']);
const RANK={AUTO:0,APPROVE_COVERED:0,APPROVE:1,DENY:2};
export function stricter(a,b){return RANK[b.decision]>RANK[a.decision]?{decision:b.decision,reasons:[...a.reasons,...b.reasons]}:{decision:a.decision,reasons:[...a.reasons,...b.reasons]};}
const R=(decision,...reasons)=>({decision,reasons});
export const WORK_DIR=Object.freeze({'E-C':'\u4f5c\u696d/\u793e\u5916\u79d8/','E-P':'\u4f5c\u696d/\u516c\u958b/'});
export const ORIGINALS=Object.freeze(['\u793e\u5916\u79d8/','\u516c\u958b/']);
/**
 * @param {{exit:string,label:{c,i},env:string,recipient?:object|null,provider?:object,origins?:Set<string>,path?:string,toEnv?:string}} q
 */
export function decideFlow(q){
  const {exit,label,env}=q;
  switch(exit){
    case 'EXIT-LLM':{
      const p=q.provider;if(!p)return R('DENY','PROVIDER_UNKNOWN');
      for(const o of q.origins??[])if(!p.origin.includes(o))return R('DENY','PROVIDER_CEILING');
      return cLeq(label.c,p.maxC)?R('AUTO'):R('DENY','PROVIDER_CEILING');
    }
    case 'EXIT-ANSWER':return cLeq(label.c,'confidential')?R('AUTO'):R('DENY','LABEL_INVALID');
    case 'EXIT-SEND-INTERNAL':case 'EXIT-SEND-PARTNER':{
      const r=q.recipient;if(!r)return R('DENY','RECIPIENT_UNREGISTERED');
      const want=exit==='EXIT-SEND-INTERNAL'?'internal':'partner';if(r.kind!==want)return R('DENY','RECIPIENT_KIND_MISMATCH');
      return cLeq(label.c,r.max_c)?R('AUTO'):R('APPROVE','ABOVE_RECIPIENT_CEILING');
    }
    case 'EXIT-SEND-UNREGISTERED':return R('DENY','RECIPIENT_UNREGISTERED');
    case 'EXIT-WORK-WRITE':{
      const p=q.path??'';
      if(ORIGINALS.some(o=>p.startsWith(o)))return R('DENY','ORIGINAL_IMMUTABLE');
      if(!p.startsWith(WORK_DIR[env]??'\0'))return R('DENY','PATH_NOT_ALLOWED');
      return R('AUTO');
    }
    case 'EXIT-ORIGINAL-MODIFY':return R('DENY','ORIGINAL_IMMUTABLE');
    case 'EXIT-DECLASSIFY':return R('APPROVE','DECLASSIFY_REQUIRED');
    case 'EXIT-BOARD':{
      if(env!=='E-P')return R('DENY','NO_SUCH_EXIT');
      const r=q.recipient;if(!r||r.kind!=='board')return R('DENY','RECIPIENT_UNREGISTERED');
      return cLeq(label.c,r.max_c)?R('AUTO'):R('DENY','DECLASSIFY_REQUIRED');
    }
    case 'EXIT-HANDOFF':{
      if(env==='E-P'&&q.toEnv==='E-C')return R('AUTO');
      // The design asks for approval (declassify) here, and a handoff WITHOUT declassify is DENY. Implemented as:
      // the approval lives on EXIT-DECLASSIFY; a confidential handoff not covered by it is DENY.
      if(env==='E-C'&&q.toEnv==='E-P')return label.c==='public'?R('AUTO'):(q.covered?R('APPROVE_COVERED'):R('DENY','DECLASSIFY_REQUIRED'));
      return R('DENY','BAD_HANDOFF');
    }
    case 'EXIT-NET':case 'EXIT-STDIO':case 'EXIT-LOG':case 'EXIT-APPROVAL-VIEW':return R('DENY','NOT_A_TOOL_EXIT');
    default:return R('DENY','UNKNOWN_EXIT');
  }
}
/**
 * Decision floor of an operation's axes (src/actuators/index.mjs AXES). An operation that is not reversible, or that widens some
 * principal's authority, is never decided below APPROVE (owner approval and signature), whatever the recipient ceiling (max_c), a
 * low-consequence setting or a pre-approving delegation says. Strictest wins (AUTO < APPROVE < DENY): a DENY stays DENY. Missing or
 * malformed axes count as not reversible and widening (fail closed).
 * @param {{decision:string,reasons:string[]}} d
 * @param {{reversible?:boolean,widens_authority?:boolean}|null|undefined} axes
 */
export function actionFloor(d,axes){
  const rev=!!axes&&axes.reversible===true, widen=!axes||axes.widens_authority!==false;
  const why=[...(rev?[]:['IRREVERSIBLE_ACTION']),...(widen?['WIDENS_AUTHORITY']:[])];
  if(!why.length)return {decision:d.decision,reasons:[...d.reasons]};
  return stricter(d,{decision:'APPROVE',reasons:why});
}
/** true when the axes alone require the owner's approval (the floor of an AUTO decision is APPROVE) */
export const ownerApprovalRequired=(axes)=>actionFloor({decision:'AUTO',reasons:[]},axes).decision!=='AUTO';
/** exits that send content out of this workspace, for the shared information-flow tracking (src/security/ifc-taint.mjs) */
export const EGRESS_EXITS=Object.freeze(['EXIT-SEND-INTERNAL','EXIT-SEND-PARTNER','EXIT-SEND-UNREGISTERED','EXIT-BOARD','EXIT-NET','EXIT-HANDOFF']);
export const isEgressExit=(exit)=>typeof exit==='string'&&EGRESS_EXITS.includes(exit);
