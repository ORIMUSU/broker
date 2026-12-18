// Tier 1 anchor sink: the local anchor file next to the journal (<journal>.anchor). The journal itself keeps this file current after
// every line (src/actuator-journal.mjs); this sink reads it and can write the same bytes, so every tool that verifies anchors goes
// through one interface (src/anchor/sink.mjs). Byte for byte the format of the journal's own anchor file.
import {basename} from 'node:path';
import {anchorPathOf,anchorTextOf,writeAnchorFile,readAnchorFile,canonLine} from '../actuator-journal.mjs';
import {SINK_CODES,bodySha256} from './sink.mjs';
/** @param {{journalFile:string, hmac:(raw:string,domain:string)=>string, domain:string}} o */
export function createLocalAnchorSink({journalFile,hmac,domain}){
  if(typeof journalFile!=='string'||typeof hmac!=='function'||typeof domain!=='string')throw Object.assign(Error(SINK_CODES.BAD),{code:SINK_CODES.BAD});
  const file=anchorPathOf(journalFile),journal=basename(journalFile);
  const strip=(b)=>{const {mac,...rest}=b;return rest;};
  return Object.freeze({id:'local',tier:1,file,
    async publish(body){try{writeAnchorFile(file,anchorTextOf(strip(body),hmac,domain));}catch{return {ok:false,code:SINK_CODES.UNAVAILABLE};}
      return {ok:true,receipt:{sink:'local',seq:body.seq,last_mac:body.last_mac,body_sha256:bodySha256(body)}};},
    async latest(name=journal){if(name!==journal)return {ok:true,body:null};const b=readAnchorFile(file,hmac,domain);
      if(b===undefined)return {ok:true,body:null};if(b===null)return {ok:false,code:SINK_CODES.BODY};
      return {ok:true,body:{...b,mac:hmac(canonLine(b),domain)}};},
    async health(){return {ok:true};},
  });
}
