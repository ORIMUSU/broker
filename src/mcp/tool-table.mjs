// IMMUNE Guard MCP shell — M3 fixed tool table.
// Exposes ONLY Broker-routed operations (Guard tools whose isExternalSend() is true and that the Guard sends to the Broker's
// actuate_prepare / actuate) plus the read-only guard_status. Gated tools (11): git_push, git_push_commits, mail_send, discord_post, http_request, file_delete,
// github_release, payment_refund, slack_post, resource_delete, authority_grant. Each call needs the owner's signed card, with two
// exceptions the Broker decides: (1) git_push / git_push_commits to a ref the Broker owner listed in logged_refs (with a pre delegation,
// fast-forward only, journaled as git-push-logged); the default logged_refs [] means no call takes this path. (2) a call that names a
// grant_id (git_push, git_push_commits, mail_send, discord_post, http_request, github_release, slack_post only): the owner's grant
// (guard grant issue: one signature for N runs of one operation kind on matching targets until its expiry) stands in for the card,
// only when the Guard itself needs no card for the body; the Broker checks the grant and journals grant-use before it runs. A grant
// call that cannot run is refused and never becomes a card. payment_refund, resource_delete, authority_grant and file_delete always
// take a card (they have no grant_id argument).
// Never exposed: approve / reject / resolve / declassify / register_recipient / update_recipient /
// set_label / declare_plan, Broker owner-only ops, http_send (it has in-process paths), file_write / file_move.
// discord_post maps to the Guard tool discord_post (Broker discord.post ONLY; never http_send). file_delete maps to the Guard tool
// broker_file_delete (Broker file.delete, which moves the file to the Broker root's .trash; never the Guard's work-map file_delete).
// The table is frozen. Which gated tools are exposed is chosen by the trusted launcher (`expose`), never by the client.
// Startup is refused (throws) when: an exposed name is unknown, listed twice, or its Guard tool is not an external send in the
// host's TOOLS (STARTUP_NOT_EXTERNAL_SEND); or the sha256 of the listed tools differs from the pinned value (TOOL_TABLE_PIN_MISMATCH).
// The pin covers the same fields of each tool as the generic gate's pin: name, title, description, inputSchema, outputSchema and
// annotations, so a changed description or annotation is refused too. A pin made by an earlier version (name + inputSchema only) is
// recognised and refused with TOOL_TABLE_PIN_OUTDATED, which says how to pin again. Annotations are display hints only; nothing in the shell or the Broker trusts them.
import {canon,sha256,HEX64} from './canon.mjs';
export const SERVER_NAME='immune-guard-mcp';
export const SERVER_VERSION='0.4.0-rc1';
const fail=(c)=>Object.assign(new Error(c),{code:c});
const deepFreeze=(o)=>{if(o&&typeof o==='object'&&!Object.isFrozen(o)){Object.freeze(o);for(const v of Object.values(o))deepFreeze(v);}return o;};
// Schemas mirror the actuators' own argument checks (src/actuators/git-push.mjs PATH_OK and target_from; mail-send.mjs ADDR and
// subject rule). The Broker re-checks everything; these only refuse early, before anything is sent.
// Tools whose Broker operation a grant may cover (the Broker still decides: src/grant.mjs grantOpProblem). Each gets an optional
// grant_id argument. Never: payment_refund, resource_delete, authority_grant (a grant may not cover them), and file_delete (a destructive
// tool is never part of a task plan, so the Guard always asks the owner for it; a grant cannot stand in for that card).
export const GRANTABLE_TOOLS=Object.freeze(new Set(['git_push','git_push_commits','mail_send','discord_post','http_request','github_release','slack_post']));
export const GRANT_ID_PATTERN='^[0-9a-f]{16,64}$';
const GRANT_NOTE=' Optional grant_id: the id of a grant the owner issued for this kind of operation (guard grant issue). With it, the Broker runs the call inside that grant\'s limits without a card, or refuses it; a refused grant call never turns into a card.';
function withGrants(t){const o={};for(const [n,g] of Object.entries(t)){o[n]=GRANTABLE_TOOLS.has(n)?{...g,description:g.description+GRANT_NOTE,
  inputSchema:{...g.inputSchema,properties:{...g.inputSchema.properties,grant_id:{type:'string',minLength:16,maxLength:64,pattern:GRANT_ID_PATTERN}}}}:g;}return o;}
const GATED=deepFreeze(withGrants({
  git_push:{
    guardTool:'git_push',
    title:'Push one file change to a configured git ref (owner approval required)',
    description:'Asks the IMMUNE Guard Broker to make ONE fast-forward commit of `content` at `path` on `ref`. The owner\'s approval and signature are required; this tool only requests. Returns pending_approval and a pending_id; poll guard_status.',
    // target_from: the Broker target id is 'git:' + ref; content_arg: the signed preview text must equal `content`.
    targetFrom:{arg:'ref',prefix:'git:',contentArg:'content'},
    inputSchema:{
      type:'object',
      properties:{
        ref:{type:'string',minLength:12,maxLength:200,pattern:'^(?!.*\\.\\.)(?!.*//)(?!.*/$)(?!.*\\.lock$)refs/heads/[A-Za-z0-9._/-]{1,189}$'},
        path:{type:'string',minLength:1,maxLength:200,pattern:'^[A-Za-z0-9_-][A-Za-z0-9._-]*(?:/[A-Za-z0-9_-][A-Za-z0-9._-]*)*$'},
        content:{type:'string',minLength:0,maxLength:16384},
      },
      required:['ref','path','content'],
      additionalProperties:false,
    },
  },
  git_push_commits:{
    guardTool:'git_push_commits',
    title:'Push existing commits (a git bundle) to a configured git ref (owner approval required)',
    description:'Asks the IMMUNE Guard Broker to fast-forward `ref` to `new_sha`, taking the commits from `bundle` (base64 of a git bundle whose heads include new_sha; build it with "git bundle create <file> <base>..<branch>"). Any number of commits and files, dotfiles included. `create`: true makes a new branch, only for refs the owner configured as creatable. The owner\'s card lists every commit, file and added line and binds new_sha. Never a force push. The owner\'s approval and signature are required; this tool only requests. Returns pending_approval and a pending_id; poll guard_status.',
    // target_from: the Broker target id is 'git-commits:' + ref; the card text is built by the Broker (no content argument)
    targetFrom:{arg:'ref',prefix:'git-commits:'},
    maxArgBytes:6*1024*1024,
    inputSchema:{
      type:'object',
      properties:{
        ref:{type:'string',minLength:12,maxLength:200,pattern:'^(?!.*\\.\\.)(?!.*//)(?!.*/$)(?!.*\\.lock$)refs/heads/[A-Za-z0-9._/-]{1,189}$'},
        new_sha:{type:'string',minLength:40,maxLength:64,pattern:'^[0-9a-f]{40}(?:[0-9a-f]{24})?$'},
        bundle:{type:'string',minLength:16,maxLength:5592408,pattern:'^[A-Za-z0-9+/]+={0,2}$'},
        create:{type:'boolean'},
      },
      required:['ref','new_sha','bundle'],
      additionalProperties:false,
    },
  },
  mail_send:{
    guardTool:'mail_send',
    title:'Send one mail to a configured recipient (owner approval required)',
    description:'Asks the IMMUNE Guard Broker to send one mail. The owner\'s approval and signature are required; this tool only requests. Returns pending_approval and a pending_id; poll guard_status.',
    targetFrom:null,
    inputSchema:{
      type:'object',
      properties:{
        to:{type:'string',minLength:3,maxLength:255,pattern:'^[A-Za-z0-9._+-]{1,64}@[A-Za-z0-9.-]{1,190}$'},
        subject:{type:'string',minLength:0,maxLength:200,pattern:'^[^\\r\\n\\u0000]*$'},
        text:{type:'string',minLength:0,maxLength:16384},
      },
      required:['to','subject','text'],
      additionalProperties:false,
    },
  },
  discord_post:{
    guardTool:'discord_post',
    title:'Post one message to a configured Discord destination (owner approval required)',
    description:'Asks the IMMUNE Guard Broker to post ONE message to the configured Discord destination `dest_id` (the webhook URL stays inside the Broker). Broker discord.post only. The owner\'s approval and signature are required; this tool only requests. Returns pending_approval and a pending_id; poll guard_status.',
    targetFrom:{arg:'dest_id',prefix:'',contentArg:'content'},
    bindOptional:true,   // Broker discord.post has no pre-state bind; card.mjs then requires the target AND body checks
    inputSchema:{
      type:'object',
      properties:{
        dest_id:{type:'string',minLength:9,maxLength:72,pattern:'^discord:[a-z0-9._-]{1,64}$'},
        content:{type:'string',minLength:1,maxLength:2000},
      },
      required:['dest_id','content'],
      additionalProperties:false,
    },
  },
  http_request:{
    guardTool:'http_request',
    title:'POST one body to a configured HTTP endpoint (owner approval required)',
    description:'Asks the IMMUNE Guard Broker to POST `text` once to the endpoint configured under the id `endpoint` (the URL and token stay inside the Broker). The owner\'s approval and signature are required; this tool only requests. Returns pending_approval and a pending_id; poll guard_status.',
    targetFrom:{arg:'endpoint',prefix:'http:',contentArg:'text'},
    inputSchema:{
      type:'object',
      properties:{
        endpoint:{type:'string',minLength:1,maxLength:64,pattern:'^[a-z0-9._-]{1,64}$'},
        text:{type:'string',minLength:0,maxLength:16384},
      },
      required:['endpoint','text'],
      additionalProperties:false,
    },
  },
  file_delete:{
    guardTool:'broker_file_delete',
    title:'Move one file under the Broker root to .trash (owner approval required)',
    description:'Asks the IMMUNE Guard Broker to delete ONE text file at `path` under its configured root by moving it to the root\'s .trash (no permanent removal). The owner sees the file content on the card. The owner\'s approval and signature are required; this tool only requests. Returns pending_approval and a pending_id; poll guard_status.',
    targetFrom:null,
    inputSchema:{
      type:'object',
      properties:{
        path:{type:'string',minLength:1,maxLength:200,pattern:'^[A-Za-z0-9_-][A-Za-z0-9._-]*(?:/[A-Za-z0-9_-][A-Za-z0-9._-]*)*$'},
      },
      required:['path'],
      additionalProperties:false,
    },
  },
  github_release:{
    guardTool:'github_release',
    title:'Create one GitHub release on a configured repository (owner approval required)',
    description:'Asks the IMMUNE Guard Broker to create ONE release `tag` with `notes` on a configured repository (the token stays inside the Broker). The owner\'s approval and signature are required; this tool only requests. Returns pending_approval and a pending_id; poll guard_status.',
    targetFrom:{arg:'repo',prefix:'github:',contentArg:'notes'},
    inputSchema:{
      type:'object',
      properties:{
        repo:{type:'string',minLength:3,maxLength:201,pattern:'^[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}$'},
        tag:{type:'string',minLength:1,maxLength:64,pattern:'^[A-Za-z0-9._-]{1,64}$'},
        notes:{type:'string',minLength:0,maxLength:16384},
      },
      required:['repo','tag','notes'],
      additionalProperties:false,
    },
  },
  payment_refund:{
    guardTool:'payment_refund',
    title:'Refund one payment (owner approval required; amount and currency are signed)',
    description:'Asks the IMMUNE Guard Broker to refund `amount` (integer, minor units) of a configured `payment_intent`. The owner\'s card names the amount and the currency, and both are part of the signed statement. The owner\'s approval and signature are required; this tool only requests. Returns pending_approval and a pending_id; poll guard_status.',
    targetFrom:{arg:'payment_intent',prefix:'stripe:',contentArg:'note'},
    inputSchema:{
      type:'object',
      properties:{
        payment_intent:{type:'string',minLength:4,maxLength:67,pattern:'^pi_[A-Za-z0-9]{1,64}$'},
        amount:{type:'integer',minimum:1,maximum:9007199254740991},
        note:{type:'string',minLength:0,maxLength:2000},
      },
      required:['payment_intent','amount','note'],
      additionalProperties:false,
    },
  },
  slack_post:{
    guardTool:'slack_post',
    title:'Post one message to a configured Slack channel (owner approval required)',
    description:'Asks the IMMUNE Guard Broker to post `text` once to the Slack channel configured under the id `channel` (the API token stays inside the Broker; no webhook URL or token is ever returned). Not reversible. The owner\'s approval and signature are required; this tool only requests. Returns pending_approval and a pending_id; poll guard_status.',
    targetFrom:{arg:'channel',prefix:'slack:',contentArg:'text'},
    inputSchema:{
      type:'object',
      properties:{
        channel:{type:'string',minLength:1,maxLength:64,pattern:'^[a-z0-9._-]{1,64}$'},
        text:{type:'string',minLength:1,maxLength:16384},
      },
      required:['channel','text'],
      additionalProperties:false,
    },
  },
  resource_delete:{
    guardTool:'resource_delete',
    title:'Delete one configured external resource: database, bucket or branch (owner approval required)',
    description:'Asks the IMMUNE Guard Broker to delete `scope` of ONE configured external resource `target` ("db:", "bucket:" or "branch:" + name). The owner\'s card shows the resource, the scope and `count_estimate`, and all three are signed. Not reversible. The owner\'s approval and signature are required; this tool only requests. Returns pending_approval and a pending_id; poll guard_status.',
    targetFrom:{arg:'target',prefix:''},
    inputSchema:{
      type:'object',
      properties:{
        target:{type:'string',minLength:4,maxLength:135,pattern:'^(?:db|bucket|branch):[A-Za-z0-9._/-]{1,128}$'},
        scope:{type:'string',minLength:1,maxLength:128,pattern:'^[A-Za-z0-9._:/*=-]{1,128}$'},
        count_estimate:{type:'integer',minimum:0,maximum:1000000000},
      },
      required:['target','scope','count_estimate'],
      additionalProperties:false,
    },
  },
  authority_grant:{
    guardTool:'authority_grant',
    title:'Grant authority: issue an API key or add IAM / OAuth scopes for one principal (owner approval required)',
    description:'Asks the IMMUNE Guard Broker to grant `scopes` (space separated; signed in sorted order) on ONE configured target ("apikey:", "oauth:" or "iam:" + name) to a configured `principal` for `ttl_seconds` (capped by the Broker configuration and at 30 days). Widens authority. Any key or token the grant produces is never returned or logged; the result names the grant only. The owner\'s approval and signature are required; this tool only requests. Returns pending_approval and a pending_id; poll guard_status.',
    targetFrom:{arg:'target',prefix:''},
    inputSchema:{
      type:'object',
      properties:{
        target:{type:'string',minLength:5,maxLength:135,pattern:'^(?:iam|oauth|apikey):[A-Za-z0-9._/-]{1,128}$'},
        principal:{type:'string',minLength:1,maxLength:128,pattern:'^[A-Za-z0-9._@:/+-]{1,128}$'},
        scopes:{type:'string',minLength:1,maxLength:2079,pattern:'^[A-Za-z0-9._:/-]{1,64}(?: [A-Za-z0-9._:/-]{1,64}){0,31}$'},
        ttl_seconds:{type:'integer',minimum:1,maximum:2592000},
      },
      required:['target','principal','scopes','ttl_seconds'],
      additionalProperties:false,
    },
  },
}));
export const PENDING_ID_PATTERN='^p_[0-9a-f]{32}$';
const STATUS=deepFreeze({
  title:'Status of a pending IMMUNE Guard request (read-only)',
  description:'Returns the state of a pending_id returned by a gated tool: pending_approval, executed, refused, unknown, expired or not_pending. Read-only; never approves or runs anything.',
  inputSchema:{
    type:'object',
    properties:{pending_id:{type:'string',minLength:34,maxLength:34,pattern:PENDING_ID_PATTERN}},
    required:['pending_id'],
    additionalProperties:false,
  },
});
export const KNOWN_GATED_TOOLS=Object.freeze(Object.keys(GATED));
const GATED_ANN=Object.freeze({readOnlyHint:false,destructiveHint:true,idempotentHint:false,openWorldHint:true});
const STATUS_ANN=Object.freeze({readOnlyHint:true,destructiveHint:false,idempotentHint:true,openWorldHint:false});
function mergeGated(extraGated){
  if(!extraGated||typeof extraGated!=='object')return GATED;
  const keys=Object.keys(extraGated);
  if(keys.length===0)return GATED;
  for(const k of keys){
    if(k==='guard_status'||Object.hasOwn(GATED,k))throw fail('ACTUATOR_MANIFEST_TOOL_COLLISION');
  }
  return {...GATED,...extraGated};
}
function listFor(expose,allGated=GATED){
  const out=[];
  for(const name of expose){const g=allGated[name];out.push({name,title:g.title,description:g.description,inputSchema:g.inputSchema,annotations:GATED_ANN});}
  out.push({name:'guard_status',title:STATUS.title,description:STATUS.description,inputSchema:STATUS.inputSchema,annotations:STATUS_ANN});
  return out;
}
// The fields one tool contributes to the pin: the same six the generic gate pins for an upstream tool (gate-core toolDefSha256). That
// function is not imported here: it uses another canonical-JSON module and would pull file-system code into this frozen table.
const pinFields=(t)=>Object.fromEntries(Object.entries({name:t.name,title:t.title,description:t.description,inputSchema:t.inputSchema,
  outputSchema:t.outputSchema,annotations:t.annotations}).filter(([,v])=>v!==undefined));
/** sha256 over the pinned fields of each tool, in list order */
export const listSha256Of=(list)=>sha256(canon(list.map(pinFields)));
/** sha256 of the tool list for this expose set, in list order — the value the trusted launcher pins. */
export function computeListSha256(expose,extraGated){
  const allGated=mergeGated(extraGated);
  checkExposeShape(expose,allGated);
  return listSha256Of(listFor(expose,allGated));
}
/** the pin as versions before 0.3.0-rc4 computed it (name + inputSchema only); used only to recognise an outdated pin */
export function legacyListSha256(expose,extraGated){
  const allGated=mergeGated(extraGated);
  checkExposeShape(expose,allGated);
  return sha256(canon(listFor(expose,allGated).map((t)=>({name:t.name,inputSchema:t.inputSchema}))));
}
/** a copy of the tool list for this expose set (what tools/list answers) */
export function toolListFor(expose,extraGated){const allGated=mergeGated(extraGated);checkExposeShape(expose,allGated);return JSON.parse(JSON.stringify(listFor(expose,allGated)));}
function checkExposeShape(expose,allGated=GATED){
  if(!Array.isArray(expose))throw fail('STARTUP_EXPOSE_BAD');
  const seen=new Set();
  for(const n of expose){
    if(typeof n!=='string'||!Object.hasOwn(allGated,n))throw fail('STARTUP_UNKNOWN_TOOL');
    if(seen.has(n))throw fail('STARTUP_DUPLICATE_TOOL');
    seen.add(n);
  }
}
function compilePatterns(schema){
  const m=new Map();
  for(const [k,p] of Object.entries(schema.properties))if(typeof p.pattern==='string')m.set(k,new RegExp(p.pattern,'u'));
  return m;
}
/**
 * @param {{expose:string[], isExternalSend:(t:string)=>boolean, pinnedListSha256:string, extraGated?:Record<string,object>}} o
 */
export function createToolTable({expose,isExternalSend,pinnedListSha256,extraGated}){
  const allGated=mergeGated(extraGated);
  checkExposeShape(expose,allGated);
  if(typeof isExternalSend!=='function')throw fail('STARTUP_HOST_BAD');
  if(typeof pinnedListSha256!=='string'||!HEX64.test(pinnedListSha256))throw fail('TOOL_TABLE_PIN_REQUIRED');
  for(const n of expose){let ok=false;try{ok=isExternalSend(allGated[n].guardTool)===true;}catch{ok=false;}if(!ok)throw fail('STARTUP_NOT_EXTERNAL_SEND');}
  const list=deepFreeze(listFor(expose,allGated).map((t)=>({...t})));
  const listSha256=listSha256Of(list);
  if(listSha256!==pinnedListSha256)throw fail(sha256(canon(list.map((t)=>({name:t.name,inputSchema:t.inputSchema}))))===pinnedListSha256?'TOOL_TABLE_PIN_OUTDATED':'TOOL_TABLE_PIN_MISMATCH');
  const serverPin=sha256(canon({server:SERVER_NAME,version:SERVER_VERSION,tools_sha256:listSha256}));
  const entries=new Map();
  for(const n of expose){const g=allGated[n];
    entries.set(n,Object.freeze({name:n,kind:'gated',guardTool:g.guardTool,targetFrom:g.targetFrom,bindOptional:g.bindOptional===true,grantable:GRANTABLE_TOOLS.has(n)||g.grantable===true,inputSchema:g.inputSchema,...(Number.isSafeInteger(g.maxArgBytes)?{maxArgBytes:g.maxArgBytes}:{}),
      inputSchemaSha256:sha256(canon(g.inputSchema)),patterns:compilePatterns(g.inputSchema)}));}
  entries.set('guard_status',Object.freeze({name:'guard_status',kind:'status',guardTool:null,targetFrom:null,inputSchema:STATUS.inputSchema,
    inputSchemaSha256:sha256(canon(STATUS.inputSchema)),patterns:compilePatterns(STATUS.inputSchema)}));
  return Object.freeze({
    serverPin,listSha256,
    /** the tools/list payload (frozen; the same object every time) */
    list:()=>list,
    /** own-key lookup only; anything else -> null */
    get:(name)=>typeof name==='string'&&entries.has(name)?entries.get(name):null,
  });
}
