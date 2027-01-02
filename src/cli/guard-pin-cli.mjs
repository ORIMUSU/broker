// guard pin tool-list | s4-tree: the two pins a guard-mcp config needs.
//   guard pin tool-list [--manifest FILE] TOOL [TOOL ...]   tool_table_pin for exactly this expose list (same order)
//   guard pin s4-tree DIR [--owner-uid UID]                 guard_wiring.s4_src_sha256 for the src/ tree under DIR
// s4-tree checks ownership like the launcher does: by default every file must be owned by root (uid 0) and no directory on the way may be
// writable by group or others. To preview the value for your own checkout without root, pass --owner-uid with your uid; the production
// launcher will only accept the pin computed against the root-owned install.
import {computeListSha256,KNOWN_GATED_TOOLS} from '../mcp/tool-table.mjs';
import {loadMcpManifestTools} from '../mcp/manifest-tools.mjs';
import {s4SrcPin} from '../mcp/guard-wiring.mjs';

export const PIN_VALUE_USAGE='usage: guard pin tool-list [--manifest <abs-path>] <tool> [<tool> ...]\n       guard pin s4-tree <abs dir> [--owner-uid <uid>]\n';

/** computes one pin value; fail(code, cause, next) must throw */
export async function pinValue(cmd,rest,fail){
  if(cmd==='tool-list'){
    let manifestPath=null;const tools=[];
    for(let i=0;i<rest.length;i++){
      if(rest[i]==='--manifest'){if(manifestPath!==null||i+1>=rest.length)fail('PIN_USAGE','--manifest needs one absolute path.','guard pin tool-list --manifest /abs/manifest.json <tool> ...');manifestPath=rest[++i];continue;}
      tools.push(rest[i]);
    }
    if(!tools.length)fail('PIN_USAGE','no tool names given.','pass the same names, in the same order, as the config\'s "expose" list (gated tools: '+KNOWN_GATED_TOOLS.join(', ')+')');
    let extraGated;
    if(manifestPath!==null){
      try{extraGated=(await loadMcpManifestTools(manifestPath)).extraGated;}
      catch(e){fail(String(e?.code||e?.message||'ACTUATOR_MANIFEST_BAD').slice(0,64),'the actuator manifest failed C1 security checks.','fix ownership (your uid), permissions (go-w), symlinks, or manifest JSON and try again');}
    }
    try{return computeListSha256(tools,extraGated);}
    catch(e){fail(String(e?.code||e?.message||'PIN_FAILED').slice(0,64),'the expose list is not valid (unknown or duplicated tool name).','use only built-in tools ('+KNOWN_GATED_TOOLS.join(', ')+') or manifest-declared tools, each once');}
  }
  if(cmd==='s4-tree'){
    const dir=rest[0];let uid=0;const i=rest.indexOf('--owner-uid');
    if(i>=0){uid=Number(rest[i+1]);if(!Number.isInteger(uid)||uid<0)fail('PIN_USAGE','--owner-uid needs a numeric uid.','for example: --owner-uid "$(id -u)"');}
    if(!dir||!dir.startsWith('/')||!(rest.length===1||(rest.length===3&&i===1)))fail('PIN_USAGE','s4-tree needs one absolute directory (the checkout that contains src/).','guard pin s4-tree /opt/immune-guard');
    try{return s4SrcPin(dir,{rootUid:uid});}
    catch(e){const code=/^[A-Z][A-Z0-9_]{0,63}$/.test(String(e?.code))?e.code:'PIN_FAILED';
      if(code==='WIRING_PATH_UNTRUSTED'||code==='WIRING_PATH_SYMLINK')fail(code,'a file under '+dir+'/src, or a directory on the way to it, is not owned by uid '+uid+', is a symlink, or is writable by group/others.',uid===0?'for production, install the tree root-owned (not group/other writable) and run this against it; to preview the value for your own checkout, add --owner-uid "$(id -u)"':'check ownership and modes (chmod go-w) of the tree and its parent directories');
      fail(code,'the tree under '+dir+' could not be pinned.','check that the directory exists, contains src/, and is readable; see docs/MCP-QUICKSTART.md, section 5');}
  }
  fail('PIN_USAGE','unknown pin.','guard pin tool-list | s4-tree');
}

export async function pinValueCmd(cmd,rest,{fail,say}){
  say(await pinValue(cmd,rest,(code,cause,next)=>fail(code,cause+' '+next)));
  return 0;
}
