// IMMUNE Guard MCP shell: canonical JSON + sha256.
// rc9 (L-19): written as a loop with an explicit stack, not by recursion, so a deeply nested value (thousands of levels, as a JSON
// parser can produce) is serialised instead of overflowing the call stack. The output is byte-for-byte the recursive version's.
import {createHash} from 'node:crypto';
const fail=()=>Object.assign(new Error('CANON_BAD'),{code:'CANON_BAD'});
export function canon(root){
  const out=[];const stack=[{v:root,close:null,comma:false}];
  while(stack.length){
    const f=stack[stack.length-1];
    if(f.close!==null){                       // inside a container: emit the next child, or close it
      if(f.i>=f.items.length){out.push(f.close);stack.pop();continue;}
      const it=f.items[f.i++];if(f.comma)out.push(',');f.comma=true;
      if(f.keys)out.push(JSON.stringify(it.k)+':');
      stack.push({v:f.keys?it.v:it,close:null,comma:false});continue;}
    const v=f.v;stack.pop();
    if(v===null){out.push('null');continue;}
    const t=typeof v;
    if(t==='string'||t==='boolean'){out.push(JSON.stringify(v));continue;}
    if(t==='number'){if(!Number.isFinite(v))throw fail();out.push(JSON.stringify(v));continue;}
    if(t!=='object')throw fail();
    if(Array.isArray(v)){out.push('[');stack.push({close:']',items:v,i:0,comma:false,keys:false});continue;}
    const ks=Object.keys(v).filter((k)=>v[k]!==undefined).sort();
    out.push('{');stack.push({close:'}',items:ks.map((k)=>({k,v:v[k]})),i:0,comma:false,keys:true});}
  return out.join('');
}
export const sha256=(b)=>createHash('sha256').update(b).digest('hex');
export const fpOf=(v)=>sha256(canon(v));
export const HEX64=/^[0-9a-f]{64}$/;
