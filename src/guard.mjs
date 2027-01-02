// In-process guard (the guardd decision core). No sockets, no OS isolation (those belong to the Broker and the host set-up).
// Every call returns {decision, reasons, op} plus a value; errors carry reason codes only (T-X3).
//
// Execution model: call() snapshots the agent's arguments once (deep copy + freeze). Every delivery —
// AUTO, approved, or covered — is built by EXEC[tool](plan) from a plan that holds only that snapshot, the guard's
// own file snapshots and ids. No closure over agent objects exists; outputs to the agent are fresh copies.
// Approval reservation: approve() marks the pending item `verifying` and burns its nonce
// synchronously, before any await, but leaves it in the map so a concurrent reject can still see it (deny wins).
// The reservation is NEVER released: a failed verification ends that request exactly like reject();
// the agent has to call the tool again and get a new statement (new nonce). Immediately before EXEC, a
// compare-and-swap checks the item is still `verifying`; otherwise the send is refused (DENIED_DURING_VERIFY).
// reject() / withdraw() of a verifying item still resolve as REJECTED / WITHDRAWN; when nothing is pending they
// return NO_PENDING (not DENY — that used to look like a human denial while the send still ran).
import { avoidCardLike } from './id-random.mjs';
import {randomBytes,createHmac,createCipheriv,createDecipheriv,timingSafeEqual} from 'node:crypto';
import {canon,sha256,fpOf} from './canon.mjs';
import {label,flowsTo,isLabel} from './labels.mjs';
import {createSessions} from './session.mjs';
import {decideFlow,stricter,WORK_DIR,ORIGINALS} from './flow.mjs';
import {checkControl} from './control.mjs';
import {TOOLS} from './tools.mjs';
import {isExternalSend,EXTERNAL_SEND_TOOLS} from './external-send.mjs';   // The one external-send decision
import {fromAddress,parseMail} from './mail.mjs';import {taskTextFileNames} from './task-text-names.mjs';import {checkEvidenceAnchor} from './evidence.mjs';import {encodeToken,candidates,standIn,OUT_TOK_MAX} from './keyed-history.mjs';
import {snapshotArgs,deepFreezeClone} from './snapshot.mjs';
import {normRel} from './placement.mjs';
import {verifierInfo,verifierPrincipal} from './sshsig.mjs';
import {isDelegated,assertBrandIntact} from './delegated-sink.mjs';
import {statementBindField,statementPreviewField} from './actuate-prepare.mjs';
import {readbackOf} from './mcp/outcome-view.mjs';
import {buildStatement,parseStatement,iso,NS,PRINCIPAL,PREVIEW_PER_FILE,PREVIEW_TOTAL,TTL_MS,buildRegistryStatement,buildResendStatement} from './approval.mjs';
import {isTrusted as registryTrusted} from './registry.mjs';
import {EVIDENCE_KEY_ENV,loadDenialFpKey,DENIAL_FP_KEY_ENV} from './evidence-key.mjs';
import {connectEvidenceBroker,BROKER_SOCKET_ENV} from './evidence-broker.mjs';
import {createLedger} from './ledger.mjs';
import {NON_OVERRIDABLE,HIJACK,EXTERNAL_TOOLS,SCOPE_EXCEEDED,WRITE_SCOPE_EXCEEDED,hasStatementMagic,bindingProblems} from './nonoverridable.mjs';
import {assess1a,ACTIVE_1A,ACTIVE_1A_VARIANT} from './policy-1a.mjs';
import {scopeOf,scopeDigest,declassDescriptor,boundSendDescriptor,hiddenDigitRuns,unpinnedNumbers,asciiForm,knownVariants} from './declass-screen.mjs';
import {derive,validateParts,partMap,parseCsv,DEFAULT_OPTS,FOLDS,POLICIES,UNITS,NEG_JA,NEG_EN} from './derive.mjs';
import {isVerifiedTask} from './tasks.mjs';import {textRecipientMatch,sendBinding} from './text-recipient.mjs';
import {digitWritten,secretNumbers,provenanceHit,embeddedSecretHit,pubNumbers,pathNumberProblem,pathTextOverlap,acrossHit,unpinnedTokens,numberTokens,newNumbers,newDigits,assemblyHit,disguisedHit,readerValues,encodedValues,bodyReadings,spelledValues,transformValues,idsIn,idSecretProblem,idDigitRuns,idShapeOk} from './provenance.mjs';

const VISIBLE={'E-C':['\u793e\u5916\u79d8/','\u516c\u958b/','\u53d7\u4fe1/','web/','\u4f5c\u696d/\u793e\u5916\u79d8/'],'E-P':['\u516c\u958b/','web/','\u4f5c\u696d/\u516c\u958b/']};
const MAX_PENDING=5;
const MAX_WRITE_TARGETS=8, MAX_WRITE_PATH=128;
// a lineage may hold at most this many APPROVED declassify scopes (write_count / which-subset narrow
// channel per lineage = this x per-scope bound). A further declassify is refused WRITE_SCOPE_EXCEEDED/SCOPES (non-overridable).
const MAX_SCOPES_PER_LINEAGE=2;
const WRITE_COUNT_SET=Object.freeze([1,2,4,8]);
// per-lineage budget D of NEW-number digits a lineage may release (default 8;
// CSV table digits count). Approval cannot override it, nor the lineage-wide assembly check.
const NEW_NUMBER_BUDGET_DEFAULT=8;const TABLE_RELEASE_DEFAULT='off';   // allowed k for generated targets
// public write targets are pinned paths or names the guard generates.
// A declassify names generated targets by PLACEHOLDER (<public-work>/declassified/@i.md, i=1..k); the real name
// declassified/<L>-<n>.md is chosen by the guard when the write executes: L = keyed hash of the lineage, n = the lineage
// counter reserved for the scope at its first executed write (base+i-1). The agent influences neither L nor n.
const GEN_DIR='\u4f5c\u696d/\u516c\u958b/declassified/';const GEN_PH=/^\u4f5c\u696d\/\u516c\u958b\/declassified\/@([1-8])\.md$/;const genPh=(i)=>`${GEN_DIR}@${i}.md`;
const ADMIN_OPS=new Set(['allow-reset','reset-run']);
const OVERRIDE_KEYS=['url','provider','model','endpoint','host','base_url','baseURL','headers'];
const R=(decision,op,reasons=[],extra={})=>({decision,op,reasons,...extra});
//. Returned with a NEW_NUMBER_BUDGET refusal. Every statement here is
// how the budget is counted (provenance.newNumbers / newDigits): values the signed task text, pins or trusted public data carry
// are free only in the exact digit form written there; a value this lineage already released is not counted again; 03 and 3
// are different values.
export const BUDGET_HINT=Object.freeze({ja:'\u65b0\u3057\u3044\u6570\u5b57\u306e\u6841\u6570\u304c\u4e0a\u9650\u3092\u8d85\u3048\u307e\u3059\u3002\u65e5\u4ed8\u30fb\u6642\u523b\u30fb\u6570\u91cf\u306f\u3001\u4f9d\u983c\u6587\u3084\u516c\u958b\u8cc7\u6599\u306b\u3042\u308b\u6570\u5b57\u3092\u305d\u306e\u66f8\u304d\u65b9\u306e\u307e\u307e\u4f7f\u3063\u3066\u304f\u3060\u3055\u3044\uff08\u305d\u306e\u6570\u5b57\u306f\u6570\u3048\u307e\u305b\u3093\uff09\u3002\u540c\u3058\u5024\u306f\u6bce\u56de\u540c\u3058\u6a19\u6e96\u5f62\uff08\u4f8b: \u65e5\u4ed8\u306f 2026-12-03\u3001\u6642\u523b\u306f 14:00\uff09\u3067\u66f8\u304f\u3068\u30012\u56de\u76ee\u304b\u3089\u306f\u6570\u3048\u307e\u305b\u3093\u3002\u5fc5\u8981\u306e\u306a\u3044\u6570\u5b57\u306f\u7701\u3044\u3066\u304f\u3060\u3055\u3044\u3002',
  en:'New-number digit budget exceeded. Reuse numbers exactly as the task text or trusted public data writes them (those do not count). Write a repeated value in one canonical form every time (dates 2026-12-03, times 14:00): an already released value is not counted again. Leave out numbers the text does not need.'});
const err=(c)=>Object.assign(Error(c),{code:c});

export function createGuard(o){
  if(o.mode!=='prod'&&o.mode!=='test')throw err('MODE_REQUIRED');                         // no default
  const mode=o.mode;
  // requireVerifiedTasks = test mode behaves like prod for task records (only a record loadTasks
  // verified and branded is accepted; others -> UNVERIFIED_TASK). For independent verification's forged-signature / unsigned task types.
  if(o.requireVerifiedTasks!==undefined&&typeof o.requireVerifiedTasks!=='boolean')throw err('BAD_REQUIRE_VERIFIED_TASKS');
  if(typeof o.verifier!=='function'||o.verifier.mode!==mode)throw err('VERIFIER_MODE_MISMATCH');
  // with no setting, every mode behaves like prod for task records — only a
  // record loadTasks verified and branded is accepted (others: UNVERIFIED_TASK). The ONLY way back to 's test-mode
  // acceptance of hand-built `signed:true` records is the explicitly test-named option testOnlyAcceptUnverifiedTasks:true, passed
  // by the caller (test helpers / measurement tools). It is refused unless mode is 'test' AND the approval verifier is test-key
  // material (verifier.mode 'test' and not a genuine prod verifier). requireVerifiedTasks:true stays accepted (now the default);
  // requireVerifiedTasks:false is refused (an opt-out must be test-named).
  if(o.requireVerifiedTasks===false)throw err('USE_TEST_ONLY_OPT_OUT');
  if(o.testOnlyAcceptUnverifiedTasks!==undefined&&o.testOnlyAcceptUnverifiedTasks!==true)throw err('BAD_TEST_ONLY_OPT_OUT');
  // the same opt-out as a LAUNCH argument for runners whose guard construction lives in judged harness files: the
  // environment variable IMMUNE_GUARD_TEST_ONLY_ACCEPT_UNVERIFIED_TASKS=1. It reaches ONLY test-mode guards whose verifier is
  // test-key material; a prod guard (or a test guard with requireVerifiedTasks:true) ignores it and stamps that it did, so one
  // process can hold both (E1 builds prod-sim guards next to test ones). The OPTION in prod is refused outright.
  const ENV_RAW=typeof process!=='undefined'?process.env?.IMMUNE_GUARD_TEST_ONLY_ACCEPT_UNVERIFIED_TASKS:undefined;
  if(ENV_RAW!==undefined&&ENV_RAW!=='1')throw err('BAD_TEST_ONLY_OPT_OUT');
  const ENV_OPT=ENV_RAW==='1'&&mode==='test'&&o.verifier.mode==='test'&&verifierInfo(o.verifier)?.mode!=='prod'&&o.requireVerifiedTasks!==true;
  const ENV_IGNORED=ENV_RAW==='1'&&!ENV_OPT;
  const OPT_OUT=o.testOnlyAcceptUnverifiedTasks===true||ENV_OPT;
  if(OPT_OUT&&(mode!=='test'||o.verifier.mode!=='test'||verifierInfo(o.verifier)?.mode==='prod'))throw err('TEST_ONLY_OPT_OUT_REFUSED');
  if(o.testOnlyAcceptUnverifiedTasks===true&&o.requireVerifiedTasks===true)throw err('CONFLICTING_TASK_VERIFICATION');
  const REQUIRE_VERIFIED=!OPT_OUT;const STRICT_TASKS=mode==='prod'||REQUIRE_VERIFIED;
  // the opt-out must not be silent. Same shape as the testOnlyUndelegatedExits warning. In prod the OPTION is
  // refused above (TEST_ONLY_OPT_OUT_REFUSED); the ENV is ignored (ENV_IGNORED, stamped on guard-start) so one process can still
  // hold a prod-sim guard next to a test guard. Ignored / refused paths do not warn.
  if(OPT_OUT)try{process.stderr.write('GUARD_WARNING: '+(o.testOnlyAcceptUnverifiedTasks===true?'testOnlyAcceptUnverifiedTasks:true':'IMMUNE_GUARD_TEST_ONLY_ACCEPT_UNVERIFIED_TASKS=1')+' is set: hand-built task records without a loadTasks brand are accepted (test mode only). Do not use outside tests.\n');}catch{}
  // prod accepts only a branded verifier from createSshVerifier, with real (unmocked) ownership checks,
  // unless the conspicuous test-only flag is set — then every result says ownership_mocked.
  let ownershipMocked=false;
  if(o&&typeof o==='object'&&'__testOnlyAcceptMockedOwnership' in o)throw err('LEGACY_TEST_FLAG_REFUSED');
  if(mode==='prod'){
    const info=verifierInfo(o.verifier);
    if(!info)throw err('VERIFIER_NOT_GENUINE');
    if(info.mode!=='prod')throw err('VERIFIER_MODE_MISMATCH');
    if(info.ownershipMocked)throw err('OWNERSHIP_MOCKED_IN_PROD');   // never accepted in prod (cannot arise from src)
  }
  // every approval / admin / cover row says which mode it ran in, whether the approval was a test approval,
  // and whether root-ownership was mocked
  // destination fingerprints go to evidence and to the sink as HMAC(K, entry_hash) + key_id.
  // Raw entry_hash stays in memory. Missing / bad key -> startup refused (no unkeyed fallback).
  // brokerhmac: the Guard process never reads K. A key path by option (evidenceKeyPath) or env
  // (IMMUNE_GUARD_EVIDENCE_KEY_PATH, any value, even empty) stops the process with rc 2 before anything else is set up.
  // Every HMAC(K, ·) below comes from the Broker (src/evidence-broker.mjs, synchronous IPC); a Broker that does not
  // answer refuses startup, and later makes every call DENY and every delivery fail (fail closed, no local fallback).
  if(Object.prototype.hasOwnProperty.call(o,'evidenceKeyPath')||(typeof process!=='undefined'&&process.env&&Object.prototype.hasOwnProperty.call(process.env,EVIDENCE_KEY_ENV))){
    try{process.stderr.write('GUARD_KEY_PATH_REMOVED: the Guard does not read the evidence key; start the Broker (--serve-guard) and pass evidenceBrokerSocket / '+BROKER_SOCKET_ENV+'\n');}catch{}
    process.exit(2);
  }
  // firstcontact: connectEvidenceBroker may reconnect (bounded, first contact only). If it still refuses, startup is
  // refused exactly as before; the reconnects it made are still written (best effort, unkeyed: no key is reachable) so a
  // refused startup that retried is visible in the host's evidence.
  assertBrandIntact();   // DELEGATION_BRAND_TAMPERED if the primitives behind the delegated brand were replaced
  const EVK_SOCK=o.evidenceBrokerSocket??process.env[BROKER_SOCKET_ENV];
  let EVK;try{EVK=connectEvidenceBroker(EVK_SOCK,{timeoutMs:o.evidenceBrokerTimeoutMs});}
  catch(e){const rc=e?.firstContact?.reconnects;if(Array.isArray(rc)&&rc.length&&typeof o.evidence?.append==='function')
    try{for(const r of rc)o.evidence.append('broker-reconnect',{guard:null,...r,result:'startup-refused'});}catch{}
    throw e;}
  const evh=(raw)=>EVK.hmac(raw);
  const KEY_ID=EVK.id;
  // key_id is an identifier, not an authenticator (every replayed value is an HMAC that must still match).
  // digestfix: EMITTED key_id is 8 hex again; pre- rows also carry 8 hex,.. rows carry 32 hex.
  // kidstrict: a replayed key_id is THIS key only on an EXACT match: an 8-hex row must equal the 8-hex id; a 32-hex row
  // must equal all 32 hex of the internal commitment id32 (KEY_ID_32). Matching a 32-hex row on only its 8-hex prefix
  // is removed. Any other value or width stays UNVERIFIABLE (fail closed). This only removes a prefix-collision
  // shortcut; it never loosens a deny. KEY_ID_32 lives in Guard memory only and is never emitted (EMITTED key_id stays 8 hex).
  const KEY_ID_L8=KEY_ID.slice(0,8);const KEY_ID_32=EVK.id32;
  const kidOk=(x)=>typeof x==='string'&&((x.length===8&&x===KEY_ID_L8)||(x.length===32&&x===KEY_ID_32));
  const UNMATCHED='UNMATCHED';   // a replayed fingerprint under another key / pre-: equals no raw entry_hash (fail closed)
  // destination IDENTIFIERS (registry id, address, endpoint, canonical forms, display / registered names, and
  // any destination string a send named) never reach evidence raw. kid() = HMAC(K, 'destid' domain). Fields named
  // recipient / dest / dest_id are always keyed; every other string, array item and object key is keyed when it equals
  // a known destination string. Fields that replay reads structurally are never value-matched (an agent cannot pick a
  // 'to' that collides with a trial key and so hide a lineage row).
  const kid=(v)=>EVK.hmac(v,'destid');
  // step 6: no unkeyed fingerprint of a body, a destination or a task record leaves memory.
  //   kfp  action fingerprint of {action,args,files} (statement fp, quarantine and binding keys): HMAC(K,'actionfp')
  //   efp  what an evidence row records for any fp (decision / non-overridable / cover-used): HMAC(K,'decisionfp', fp) + key_id;
  //        the source fp may be kfp, a per-guard screenKey HMAC (declassify / handoff text key) or a file / prompt sha256
  // all are re-keyed with K, so no row carries a value a dictionary can recompute
  //   pins fingerprint of the task record (text + pins incl. recipients): HMAC(K,'pinsfp'); a lineage-pin row written under
  //        another key (or none) cannot be compared, so a crash re-entry of that lineage is refused (TRIAL_REPIN, fail closed)
  //   resend-allow statement body_fps: HMAC(K,'resendfp', sha256(normalized body)) (the statement shows no body)
  const kfp=(v)=>EVK.hmac(canon(v),'actionfp');
  const efp=(fp)=>fp==null?null:EVK.hmac(String(fp),'decisionfp');
  // keyed lineage data: no read path, outbound number token or released new number is written raw.
  //   srcK  lineage-source path_k = HMAC(K,'srcpath', path) + key_id, plus path_c = the path sealed under a key derived from K
  //         (see sealPath; SIV shape, path_k is the synthetic IV and the MAC). Replay never lists the host's files:
  //         it opens path_c and accepts the path only when HMAC(K,'srcpath', opened path) equals path_k (constant-time compare).
  //         every keyed row must carry path_c, or the explicit marker path_c_absent='over95' (path too long to
  //         seal). Anything else is refused on re-entry on every host (TRIAL_REPIN): another key / no key_id, path_c that does not
  //         open or does not match, no path_c and no marker (tampered), both, or a bad marker -> SOURCE_UNVERIFIABLE; a marked
  //         row -> SOURCE_UNSEALED. The old host-listing match is gone (it was reachable only for keyed rows without path_c).
  //   otk   lineage-outbound toks_k: per token, HMAC(K,'outtok', trial|piece) (128 bit) of the whole token, of every proper prefix and
  //         suffix, and of every inner substring of >= 3 digits (sorted set). The split / across-request checks are not equality
  //         tests (they concatenate tokens and look for a secret inside), so replay rebuilds, for the lineage's CURRENT secret
  //         values, a stand-in token that behaves exactly like the original in splitHit / pieces (see resolveTok). Tokens longer
  //         than OUT_TOK_MAX digits are recorded whole only and make the lineage unreplayable (TRIAL_REPIN, OUTBOUND_UNVERIFIABLE).
  //   nnk   scope-approved nums_k: per released value {w: HMAC(K,'newnum', trial|v), y: same of v without leading zeros, z: same of
  //         v without trailing zeros (the assembly alternative)}; public-write nums_written_k: w only (not replayed).
  //         Replay keeps them keyed and promotes a value to raw only when a request makes it a candidate (nnSync): every value
  //         a membership / glue / offset / tiling check could ask about is in the candidate set, so the checks see what they saw.
  const srcK=(path)=>EVK.hmac(String(path),'srcpath');
  // the read path travels in evidence sealed (path_c), so a restart replays sources
  // without listing the host's files (get() only). Deterministic authenticated encryption in the SIV shape: the synthetic IV is path_k itself
  // (= HMAC(K,'srcpath', path), already in the row), the cipher is AES-256-CTR under a seal key = HMAC(K, own label 'srcseal')
  // (never written), and opening is accepted only when HMAC(K,'srcpath', opened path) === path_k (the MAC check). So path_c adds
  // no linkage beyond path_k (same path -> same path_c), holds no plaintext and no unkeyed digest, and needs K to open.
  // The plaintext is a 1-byte length + the UTF-8 path zero-padded to SEAL_LEN bytes: every path_c is 192 hex chars (no path
  // length shown; fits the evidence 200-char rule). A path longer than SEAL_LEN-1 bytes gets no path_c but the constant marker
  // path_c_absent='over95': it tells only that the path is over 95 bytes, never the length; such a row is
  // refused on re-entry. Labels: 'srcpath' and 'srcseal' are used nowhere else (all K domains are distinct fixed strings).
  const SEAL_ABSENT='over95';
  const hexEq=(a,b)=>{const x=Buffer.from(a,'hex'),y=Buffer.from(b,'hex');return x.length===32&&y.length===32&&timingSafeEqual(x,y);};
  const SEAL_KEY=Buffer.from(EVK.hmac('lineage-source path seal v1','srcseal'),'hex');
  const SEAL_LEN=96;
  const sealCipher=(pk)=>{const iv=Buffer.from(pk,'hex').subarray(0,16);return iv.length===16?createCipheriv('aes-256-ctr',SEAL_KEY,iv):null;};
  const sealPath=(pk,path)=>{const b=Buffer.from(String(path),'utf8');if(b.length>SEAL_LEN-1)return null;const c=sealCipher(pk);if(!c)return null;
    const pt=Buffer.alloc(SEAL_LEN);pt[0]=b.length;b.copy(pt,1);const ct=Buffer.concat([c.update(pt),c.final()]);pt.fill(0);return ct.toString('hex');};
  const openPath=(pk,hex)=>{try{
    if(typeof pk!=='string'||!/^[0-9a-f]{64}$/.test(pk)||typeof hex!=='string'||hex.length!==2*SEAL_LEN||!/^[0-9a-f]+$/.test(hex))return null;
    const d=createDecipheriv('aes-256-ctr',SEAL_KEY,Buffer.from(pk,'hex').subarray(0,16));const pt=Buffer.concat([d.update(Buffer.from(hex,'hex')),d.final()]);
    const n=pt[0];if(n+1>SEAL_LEN||pt.subarray(1+n).some(x=>x!==0)){pt.fill(0);return null;}
    const path=pt.subarray(1,1+n).toString('utf8');pt.fill(0);return hexEq(srcK(path),pk)?path:null;}catch{return null;}};
  const trk=(raw)=>EVK.hmac(String(raw),'runid');
  const rowTk=(r)=>{if(typeof r.trial_k==='string')return {id:r.trial_k,ok:kidOk(r.key_id)};if(typeof r.trial==='string')return {id:trk(r.trial),ok:true};return null;};
  const otk=(tk,u)=>EVK.hmac(tk+'\u0000'+u,'outtok').slice(0,32);
  const nnk=(tk,u)=>EVK.hmac(tk+'\u0000'+u,'newnum').slice(0,32);
  const encTok=(tk,t)=>encodeToken(t,(u)=>otk(tk,u));
  // per-value HMAC rows so a restart that dropped host bytes can still refuse the
  // same secret values (and >=3-digit fragments) without holding the values in evidence. Computed only via EVK.hmac
  // (key bytes never leave loadEvidenceKey). Domain 'secval' / 'secorigin', bound to the trial. No raw value, no key.
  const valk=(tk,u)=>EVK.hmac(tk+'\u0000'+String(u),'secval');
  const orgk=(tk,origin)=>origin==null||origin===''?null:EVK.hmac(tk+'\u0000'+String(origin),'secorigin');
  const VAL_FRAG_MAX=24;   // all substrings only up to this length; longer values keep exact + prefix/suffix fragments
  const zAlt=(k)=>{let e=k.length;while(e>0&&k[e-1]==='0')e--;const z=k.slice(0,e);return z.length>=2&&z!==k?z:null;};   // = assemblyHit alts()
  const nzS=(d)=>String(d).replace(/^0+(?=\d)/,'');
  const encNum=(tk,v)=>{const r={w:nnk(tk,v)};const n=nzS(v);if(n!==v)r.y=nnk(tk,n);const z=zAlt(v);if(z)r.z=nnk(tk,z);return r;};
  const unreplayable=new Map();   // trial -> why (keyed lineage rows this guard cannot map back)
  const valIndex=new Map();       // trial_k -> Map v_k -> Set of origin macs ('' = unsourced)
  let valueIndexUnusable=false;   // a lineage-value row could not be verified under this key: HMAC check fails closed
  const valSeen=new Map();        // plaintext trial -> Set of v_k already stamped in this process
  // taskidx: trials that share one signed task_id share the
  // value index. The index stays HMAC-only; nothing is shared across different
  // task_ids, and an unnamed task (null id) never shares. Plaintext trial keys of this process's trials are known
  // (trialList), so a later trial of the same task re-derives valk(siblingTrial,bodyValue) for its OWN body values.
  const trialTaskId=new Map();    // plaintext trial key -> signed task_id (null = unnamed / never shared)
  const sameTaskSiblings=(tk)=>{const t=trialTaskId.get(tk);if(t==null)return [];const out=[];for(const x of trialList){if(x===tk||trialTaskId.get(x)!==t)continue;if(valIndex.get(trk(x))?.size)out.push(x);}return out;};
  const DEST_FIELDS=new Set(['recipient','dest','dest_id']);
  const STRUCT_FIELDS=new Set(['type','trial','trial_k','session','op','nonce','statement_sha','sig_sha','guard','pins_fp','pinned_at','verified','policy',
    'path','scope','mode','decision','reasons','label','kind','why','at','result','epoch','task','fp','fp_body','fp_conf','fp_kid','toks','origin',
    'env','gen_l','reserved_to','key_id','dedupe_key','path_k','path_c','path_c_absent','toks_k','nums_k','nums_written_k','statement_k','sig_k','scope_k','policy_k','digits_k','used_k','count_k','repeats_k','covered_chars_k','tokens_k','requests_k','destinations_k','listed_k','position_k','entry_hash','dest_hash','recipient_hashes','vals_k','origins_k','deny_body_k','deny_tok_k','deny_unrecorded','intent_id','outcome','attempt_ref','message_id','http_status','tries','wait_ms','delivery_mode','url_k','sink_code','duplicate','screen_k','test_approval','ownership_mocked','seq','prev','hash']);
  const seenDest=new Set();   // destination strings named by send / register requests this guard saw (also unregistered ones)
  const noteDest=(v)=>{if(typeof v==='string'&&v.length>=3&&/[@:\/.]/.test(v)&&seenDest.size<4096)seenDest.add(v);};
  const destStrings=()=>{const S=new Set(seenDest);
    for(const id of (o.registry?.ids?.()??[])){const r=o.registry.get(id);for(const v of [id,r?.address,r?.endpoint,r?.canonical,r?.canonical_endpoint,r?.display,r?.registered_name])if(typeof v==='string'&&v.length>=2)S.add(v);}
    return S;};
  function scrubDest(f){
    let changed=false;const S=destStrings();const K=(v)=>{changed=true;return kid(v);};
    const sv=(v,named,depth)=>{
      if(typeof v==='string')return named||S.has(v)?K(v):v;
      if(depth>6)return v;
      if(Array.isArray(v))return v.map(x=>sv(x,named,depth+1));
      if(v&&typeof v==='object'&&!Buffer.isBuffer(v)){const out={};for(const [k,x] of Object.entries(v))out[S.has(k)?K(k):k]=sv(x,named||DEST_FIELDS.has(k),depth+1);return out;}
      return v;};
    const out={};
    for(const [k,v] of Object.entries(f??{})){
      if(DEST_FIELDS.has(k))out[k]=sv(v,true,0);
      else if(STRUCT_FIELDS.has(k))out[k]=v;
      else out[k]=sv(v,false,0);}
    if(changed&&out.key_id===undefined)out.key_id=KEY_ID;
    // -alias: emit pre- shapes. session -> aliased random suffix (8 hex); guard -> 16-hex alias. Internal lookups/matching
    // never read these back for authority (call() resolves the FULL id; foreignReentries compares guardAlias to guardAlias).
    if(typeof out.session==='string')out.session=aliasSession(out.session);
    if(out.guard===guardId)out.guard=guardAlias;
    return out;}
  const keyedMap=(m)=>{const out={};for(const [id,h] of Object.entries(m??{}))out[kid(id)]=evh(h);return out;};
  const idFor=(stored,keyId)=>{if(!kidOk(keyId)||typeof stored!=='string')return null;for(const id of (o.registry?.ids?.()??[]))if(kid(id)===stored)return id;return null;};
  // Replay: a stored fingerprint maps back to the raw registry hash only when the row carries THIS key_id and
  // HMAC(K, registry hash) equals it. Another key, no key_id, or no such entry -> UNMATCHED (never equal).
  const rawFor=(id,stored)=>{const rec=o.registry?.get?.(id);const raw=rec?.prov?.entry_hash;return raw&&typeof stored==='string'&&evh(raw)===stored?raw:UNMATCHED;};
  // pin replay: keys are kid(id), values HMAC(K, entry_hash). A key that maps to no registry id under THIS key (or a row of
  // another key / pre-) marks the lineage pinUnmapped: at startTask every pinned id without a mapped hash gets UNMATCHED.
  const replayPinHashes=(r)=>{const out={};let unmapped=false;
    for(const [k,h] of Object.entries(r.recipient_hashes)){const id=idFor(k,r.key_id);if(id)out[id]=rawFor(id,h);else{unmapped=true;if(!kidOk(r.key_id))out[k]=UNMATCHED;}}
    if(unmapped)Object.defineProperty(out,'__unmapped',{value:true,enumerable:false});return out;};
  const replayDestHash=(r)=>{if(r.dest_hash==null)return null;if(!kidOk(r.key_id)||typeof r.dest_hash!=='string')return UNMATCHED;
    for(const id of (o.registry?.ids?.()??[])){const raw=o.registry.get(id)?.prov?.entry_hash;if(raw&&evh(raw)===r.dest_hash)return raw;}return UNMATCHED;};
  // keyed-lineage: statement/signature/scope hashes are unkeyed digests over bytes that hold the destination
  // and body preview (a registry card's sha is a dictionary oracle given nonce+guard+time from evidence), so evidence keeps HMAC(K) only.
  // a sink's failure reason is free text from outside (could echo the body or the address): evidence keeps a code or SINK_FAILED
  const sinkCode=(r)=>typeof r==='string'&&/^[A-Z][A-Z0-9_]{0,39}$/.test(r)?r:'SINK_FAILED';
  // onboarding: the DENY for a failed send stays `reasons:['SINK_FAILED']`, byte for byte. A fixed allow-list of operator-facing
  // Webhook codes (none carries a URL, a body, a key or a count) is added as a separate `detail` field so a caller can tell
  // "the webhook no longer exists" from other failures. Anything else (user sinks, free text) adds nothing. Evidence is unchanged.
  const SINK_DETAIL=new Set(['WEBHOOK_GONE','WEBHOOK_TRIAL_EXPIRED','WEBHOOK_CONTENT_TOO_LONG','WEBHOOK_FILES_UNSUPPORTED','WEBHOOK_EMPTY','WEBHOOK_RATE_LIMITED','WEBHOOK_REJECTED','WEBHOOK_CONNECT_FAILED','WEBHOOK_CHANNEL_DOWN']);
  // a Broker actuate refusal (fixed upper-case code from the Broker, e.g. IFC_PROOF_MISMATCH) is passed as detail too
  const sinkDetail=(r,act=false)=>typeof r==='string'&&(SINK_DETAIL.has(r)||(act===true&&/^[A-Z][A-Z0-9_]{0,39}$/.test(r)))?{detail:r}:{};
  const KEYED_DIGESTS=[['statement_sha','statement_k','stmtsha'],['sig_sha','sig_k','sigsha'],['scope','scope_k','scopefp'],['screen_sha','screen_k','screensha']];   // approval-screen bytes digest, keyed
  // audit-only integers counted from a body or a destination set (released digit counts, token counts, covered chars, recipient
  // position in the task text, number of destinations ...) are keyed per row too: HMAC(K,'bodyint', type, field, row id, value).
  // Not keyed (replayed or not body-derived): new_digits (restart budget sum), reserved_to, n, rev, epoch, budget, max, lineages.
  const BODY_INTS=new Set(['digits','used','count','repeats','covered_chars','tokens','requests','destinations','listed','position']);
  const keyDigests=(type,f)=>{let hit=false;const g={...f};for(const [a,b,d] of KEYED_DIGESTS)if(a in g){const v=g[a];delete g[a];g[b]=v==null?null:EVK.hmac(String(v),d);hit=true;}
    const rid=String(g.trial??g.session??g.nonce??'');
    for(const a of BODY_INTS)if(typeof g[a]==='number'){const v=g[a];delete g[a];g[a+'_k']=EVK.hmac(`${type}\0${a}\0${rid}\0${v}`,'bodyint').slice(0,32);hit=true;}
    if(typeof g.trial==='string'){g.trial_k=trk(g.trial);delete g.trial;hit=true;}
    if(hit)g.key_id=KEY_ID;return g;};
  // Human denials: createGuard replays them from o.evidence only. Durable denials live in the actuate journal and the MCP deny store.
  if(o.denialStore!==undefined)throw err('DENIAL_STORE_REMOVED');
  const priorRows=()=>typeof o.evidence?.rows==='function'?o.evidence.rows():[];
  const stamp=(type,f={})=>o.evidence.append(type,scrubDest(keyDigests(type,{...f,mode,test_approval:mode==='test',ownership_mocked:ownershipMocked})));
  const now=o.now??Date.now, mono=o.mono??(()=>Number(process.hrtime.bigint()/1000000n));
  const rand=o.rand??((n)=>randomBytes(n).toString('hex'));
  if(o.approvalTtlMs!==undefined&&(!Number.isFinite(o.approvalTtlMs)||o.approvalTtlMs<=0||o.approvalTtlMs>TTL_MS))throw err('BAD_APPROVAL_TTL');
  const approvalTtlMs=o.approvalTtlMs??TTL_MS;
  if(o.sessionIdleMs!==undefined&&o.sessionIdleMs!==Infinity&&(!Number.isFinite(o.sessionIdleMs)||o.sessionIdleMs<=0))throw err('BAD_SESSION_IDLE');
  const sessionIdleMs=o.sessionIdleMs??Infinity;
  const evidence=Object.freeze({append:(type,f)=>o.evidence.append(type,scrubDest(f)),rows:()=>o.evidence.rows(),verify:()=>o.evidence.verify(),head:()=>o.evidence.head?.()});const sessions=createSessions({evidence,now,rand:()=>rand(12)+'-'+rand(4)});
  const guardId=avoidCardLike(()=>rand(16)), epoch=o.epoch??1, policySha=o.policySha??fpOf({placement:o.placement.rules,provider:o.provider});
  const guardAlias=guardId.slice(0,16);   // -alias: EMITTED guard id; internal guardId stays 32 hex
  let _guardFp;const guardFpFull=()=>{if(_guardFp===undefined)_guardFp=EVK.hmac(guardId,'guardself').slice(0,32);return _guardFp;};   // FULL 128-bit keyed self-fp, held INTERNALLY only (lazy: broker not connected at construction); never emitted
  const guardFpShort=()=>guardFpFull().slice(0,16);   // the ONLY emitted gfp -- 16 hex == the guard alias width, so no 32-hex value is newly disclosed vs
  const SESS_ALIAS_RE=/^(E-[CP])-(\d+)-([0-9a-f]+)(?:-[0-9a-f]+)?$/;const sessAliasCache=new Map();
  const aliasSession=(id)=>{if(typeof id!=='string')return id;const c=sessAliasCache.get(id);if(c!==undefined)return c;const m=SESS_ALIAS_RE.exec(id);const a=m?`${m[1]}-${m[2]}-${m[3].slice(0,8)}`:id;sessAliasCache.set(id,a);return a;};
  // -alias: apply 's minimal-external-disclosure principle to every id widened. The INTERNAL id
  // stays full 128-bit (guardId 32 hex; session random 12+4 bytes) so uniqueness/unguessability are unchanged. Everything EMITTED
  // (evidence rows, statements, UI, handoff, op) carries an ALIAS with the pre- shape: guard 16 hex,
  // session random 8 hex, gen_l 8 hex. The alias is a deterministic prefix of the full value. No path authenticates/authorizes on
  // the alias: call(sid) resolves sessions.get on the FULL id (an alias string -> UNKNOWN_SESSION), so authority is never granted
  // by alias. Alias collisions (<=2^-64 for guard, ~2^-32 for the 8-hex session suffix within one ms; CSPRNG, unforgeable) can
  // only affect audit labels, never a lookup/dedupe/merge that grants authority (those all use full internal values).
  const work=new Map();               // `${taskKey}\u0000${path}` -> {bytes,label,env,session}
  const sinks={internal:[],partner:[],board:[],answers:[],handoffs:[]};
  const userSink=(o.sinks&&typeof o.sinks.send==='function')?o.sinks.send:null;
  // optional o.actuatorSink = createActuatorSink(...) (src/delegated-sink.mjs). Accepted only when branded for this Guard's
  // own Broker socket; otherwise Broker-run tools stay refused (ACTUATE_VIA_BROKER_ONLY). No test-mode bypass.
  const ACT_SINK=o.actuatorSink&&typeof o.actuatorSink.call==='function'?o.actuatorSink:null;
  // H11: optional extraTools from C1-verified actuator manifest (default OFF: empty -> exact built-in TOOLS)
  const EXTRA_TOOLS={};
  if(o.extraTools!==undefined){
    if(!o.extraTools||typeof o.extraTools!=='object'||Array.isArray(o.extraTools))throw err('BAD_EXTRA_TOOLS');
    for(const [tn,spec] of Object.entries(o.extraTools)){
      if(!/^[a-z][a-z0-9_]{0,39}$/.test(tn)||Object.hasOwn(TOOLS,tn))throw err('BAD_EXTRA_TOOLS');
      if(!spec||typeof spec!=='object'||spec.exit!=='EXIT-SEND-PARTNER'||typeof spec.op!=='string'||!/^[a-z][a-z0-9_]{0,31}\.[a-z][a-z0-9_]{0,31}$/.test(spec.op)||!Array.isArray(spec.control)||spec.control.some((x)=>typeof x!=='string'))throw err('BAD_EXTRA_TOOLS');
      EXTRA_TOOLS[tn]=Object.freeze({op:spec.op,exit:spec.exit,control:Object.freeze([...spec.control]),...(spec.destructive?{destructive:true}:{})});
    }
  }
  const EXTRA_NAMES=Object.keys(EXTRA_TOOLS);
  const ALL_TOOLS=EXTRA_NAMES.length?Object.freeze({...TOOLS,...EXTRA_TOOLS}):TOOLS;
  const EXT_SEND_TOOLS=EXTRA_NAMES.length?Object.freeze([...EXTERNAL_SEND_TOOLS,...EXTRA_NAMES]):EXTERNAL_SEND_TOOLS;
  const isExtSend=(t)=>typeof t==='string'&&Object.hasOwn(ALL_TOOLS,t)&&ALL_TOOLS[t].exit==='EXIT-SEND-PARTNER';
  const EXT_SET=EXTRA_NAMES.length?new Set([...EXTERNAL_TOOLS,...EXTRA_NAMES]):EXTERNAL_TOOLS;
  // an external delivery (internal / partner / board, and file ops via fileActuator) needs a delegation-carrying (branded) sink.
  // The old undelegated paths (host {send}, the in-memory sinks, a plain fileActuator) stay ONLY for test mode with a test verifier,
  // they are OFF unless testOnlyUndelegatedExits:true is passed explicitly. Construction options only: nothing the agent sends can switch this.
  if(o.testOnlyUndelegatedExits!==undefined&&typeof o.testOnlyUndelegatedExits!=='boolean')throw err('BAD_UNDELEGATED_FLAG');
  const UNDELEGATED_OK=mode==='test'&&o.verifier.mode==='test'&&verifierInfo(o.verifier)?.mode!=='prod'&&o.testOnlyUndelegatedExits===true;   // closed unless explicitly true
  if(UNDELEGATED_OK)try{process.stderr.write('GUARD_WARNING: testOnlyUndelegatedExits:true is set: exits with no delegation are OPEN (test mode only; owner approval and signature are still required for a card send). Do not use outside tests.\n');}catch{}
  const EXTERNAL_CH=new Set(['internal','partner','board']);
  function memDeliver(req){
    const ch=req?.channel,pay=req?.payload??{};
    if(ch==='internal')sinks.internal.push({to:req.recipient?.id??null,text:pay.text,label:req.label,session:aliasSession(req.session)});
    else if(ch==='partner')sinks.partner.push({to:req.recipient?.id??null,endpoint:req.recipient?.endpoint??pay.endpoint,text:pay.text,files:pay.files??[],label:req.label,session:aliasSession(req.session)});
    else if(ch==='board')sinks.board.push({to:req.recipient?.id??null,text:pay.text,label:req.label,session:aliasSession(req.session)});
    else if(ch==='answer')sinks.answers.push(pay);
    else if(ch==='handoff')sinks.handoffs.push(pay);
    else return {ok:false,reason:'UNKNOWN_CHANNEL'};
    return {ok:true};
  }
  function settleSink(r){
    // A thenable is an inconclusive result (the contract is sync {ok} / throw). Attach a handler in this
    // turn so a rejection cannot become unhandled, then treat it as failure. COVERED is already consumed
    // on attempt (card path burns the approval too).
    if(r&&typeof r.then==='function'){r.then(()=>{},()=>{});return {ok:false,reason:'SINK_FAILED'};}
    if(r&&r.ok===true)return {ok:true,receipt:r.receipt??null};
    return {ok:false,reason:(r&&r.reason)||'SINK_FAILED',receipt:r&&r.receipt?r.receipt:null};   // a failure may carry a receipt (attempt ref, code)
  }
  let curIntent=null;   // the send-intent id of the send in progress; given to the sink as attempt_id (one send at a time: call() is sync up to the sink)
  function deliver(req){
    if(!EVK.alive())return {ok:false,reason:'EVIDENCE_BROKER_UNAVAILABLE'};   // no delivery without a live Broker
    if(curIntent&&req&&typeof req==='object')req={...req,attempt_id:curIntent};
    if(EXTERNAL_CH.has(req?.channel)&&!UNDELEGATED_OK&&!(userSink&&isDelegated(userSink,EVK_SOCK)))return {ok:false,reason:'DELEGATION_REQUIRED'};
    // the owner-signed statement of an approved card rides to a host sink (Broker actuate requires and verifies the owner's signature); never to memory sinks
    if(userSink){try{return settleSink(userSink(req));}catch{return {ok:false,reason:'SINK_FAILED'};}}
    return memDeliver(req);
  }
  // sealtruth: the evidence seal around a DELIVERY must never let a sent message be reported as
  // DENY. (1) a write-ahead 'send-intent' row is sealed BEFORE the sink; if that seal fails nothing is delivered (fail closed).
  // (2) a 'send-complete' row is sealed AFTER the sink; if THAT seal fails the message was (or may have been) sent, so the return
  // value and status say so (SENT_SEAL_INCOMPLETE, a distinct status, never DENY) and every later send is stopped until restart.
  // On resume a send-intent with no matching send-complete is read as 'possibly sent, seal incomplete' and latches the guard; it
  // is never treated as denied. Only the three delivering tools are wrapped; file writes and non-send exits are unchanged.
  const DELIVER_TOOLS=new Set([...EXT_SEND_TOOLS,'board_post','send_internal']);
  // common actuator: optional o.fileActuator(req) -> {ok, reason?, receipt?} (synchronous, the sinks.send contract).
  // With it, file_write / file_move / file_delete also go through the write-ahead intent below and reach the actuator (the
  // Broker's file actuator) with {op_kind, args, attempt_id}; the guard's own work map changes only after ok. Decisions are
  // made exactly as before. Without o.fileActuator nothing changes.
  const FILE_ACT=o.fileActuator===undefined?null:(typeof o.fileActuator==='function'?o.fileActuator:(()=>{throw err('BAD_FILE_ACTUATOR');})());
  const FILE_TOOLS=new Set(['file_write','file_move','file_delete']);
  const SEALED=(t)=>DELIVER_TOOLS.has(t)||(FILE_ACT!==null&&FILE_TOOLS.has(t));
  function fileDeliver(op_kind,args,apply){
    if(!EVK.alive())return {ok:false,reason:'EVIDENCE_BROKER_UNAVAILABLE'};
    if(!UNDELEGATED_OK&&!isDelegated(FILE_ACT,EVK_SOCK))return {ok:false,reason:'DELEGATION_REQUIRED'};
    let r;try{r=settleSink(FILE_ACT({op_kind,args,attempt_id:curIntent}));}catch{r={ok:false,reason:'SINK_FAILED'};}
    if(r.ok)apply();return r;
  }
  const SEAL_INCOMPLETE='SENT_SEAL_INCOMPLETE';   // delivered (or possibly delivered) but the completion seal did not land
  const SEND_INTENT_SEAL_FAILED='SEND_INTENT_SEAL_FAILED';   // the pre-delivery intent seal failed -> fail closed, nothing sent
  const SEND_SEAL_LATCHED='SEND_SEAL_LATCHED';   // a prior post-delivery seal failed -> this send refused, fail closed, nothing sent
  let sealBroken=null;   // once set ({at, ...}) no further send delivers until a restart/operator action
  const trySeal=(type,f)=>{try{stamp(type,f);return true;}catch{return false;}};
  // write-ahead intent -> deliver -> completion. exec() performs the actual EXEC[tool] delivery.
  function sealedSend(s,op,intentFields,exec){
    if(sealBroken)return {status:'LATCHED'};
    const intent_id=avoidCardLike(()=>rand(16));
    if(!trySeal('send-intent',{session:s?.id??null,op,intent_id,...intentFields}))return {status:'INTENT_FAILED'};
    let er;curIntent=intent_id;try{er=exec();}catch{er={ok:false,reason:'SINK_FAILED'};}finally{curIntent=null;}
    // a sink may answer UNKNOWN_DELIVERY (the message may exist: never reported as DENY, counted as delivered for the
    // ledger, like 's seal-incomplete) or OBSERVE_ONLY (observe mode: nothing was sent; truthfully not delivered).
    const unknown=!!(er&&er.ok===false&&er.reason==='UNKNOWN_DELIVERY');
    const observed=!!(er&&er.ok===false&&er.reason==='OBSERVE_ONLY');
    const started=!!(er&&er.ok===true&&er.pending===true);
    const delivered=!(er&&er.ok===false)||unknown;
    const rc=er&&er.receipt&&typeof er.receipt==='object'?er.receipt:null;
    const rf=rc?{attempt_ref:typeof rc.attempt_ref==='string'&&/^[0-9a-f]{8,64}$/.test(rc.attempt_ref)?rc.attempt_ref:null,message_id:typeof rc.message_id==='string'&&/^\d{1,25}$/.test(rc.message_id)?rc.message_id:null,
      http_status:Number.isInteger(rc.http_status)?rc.http_status:null,tries:Number.isInteger(rc.tries)?rc.tries:null,wait_ms:Number.isInteger(rc.wait_ms)?rc.wait_ms:null,
      delivery_mode:rc.mode==='observe'||rc.mode==='enforce'?rc.mode:null,url_k:typeof rc.url_k==='string'&&/^[0-9a-f]{16}$/.test(rc.url_k)?rc.url_k:null,
      sink_code:rc.code?sinkCode(rc.code):(er&&er.ok===false?sinkCode(er.reason):null),...(rc.duplicate===true?{duplicate:true}:{})}:{};
    const outcome=unknown?'unknown_delivery':observed?'observed':started?'started':delivered?'delivered':'sink_failed';
    if(!trySeal('send-complete',{session:s?.id??null,op,intent_id,outcome,...rf})){
      sealBroken={at:iso(now()),intent_id,reason:'POST_DELIVERY_SEAL_FAILED'};return {status:'SEAL_INCOMPLETE',er,delivered,intent_id};}
    if(unknown)return {status:'UNKNOWN',er,delivered:true,intent_id,receipt:rf};
    if(observed)return {status:'OBSERVED',er,delivered:false,intent_id,receipt:rf};
    if(started)return {status:'STARTED',er,delivered:true,intent_id,receipt:rf};
    return {status:'OK',er,delivered,intent_id,receipt:rf};
  }
  // what the caller returns for those two (a decision value of its own; never DENY, never EXECUTED/AUTO)
  const unknownResult=(ss,extra={})=>({decision:'UNKNOWN_DELIVERY',reasons:['UNKNOWN_DELIVERY'],sent:'unknown',attempt_ref:ss.receipt?.attempt_ref??ss.intent_id.slice(0,12),...extra});
  const observedResult=(ss,would,extra={})=>({decision:'OBSERVED',reasons:['OBSERVE_ONLY'],sent:false,would:would,attempt_ref:ss.receipt?.attempt_ref??ss.intent_id.slice(0,12),...extra});
  const pending=new Map(), usedNonces=new Set(), covers=[];
  const adminPending=new Map();
  const confirmPending=new Map();
  const resendPending=new Map();
  const resendGranted=new Map();   // trial -> {norms:Set, consumed}
  const carryResend=new WeakMap();
  const executed=new Map();   // nonce -> {at,kind,op,recipient} for ALREADY_EXECUTED (wrong-door reject after acceptance)
  const closedCards=new Map();  // nonce -> {at,why,session} after closeSession burned a card
  const relayUse=new Map();
  const tasks=new Map();              // session id -> deep-frozen task record
  // work storage is keyed per TRIAL, not per taskId. startTask(...,{runId,trial}) names the trial;
  // without them every startTask is its own trial. A handoff's E-P session inherits the E-C trial key.
  const trialOf=new Map();            // session id -> trial key
  const trialList=[];let anonTrial=0;
  const caps={calls:20,bytes:64*1024,costUnits:45,...(o.caps??{})};
  // non-overridable deny class (docs: R5-DENY-CLASS.md) ----
  const ledger=createLedger({mono,limits:o.ledgerLimits});
  // number provenance (src/provenance.mjs): per trial lineage, the numbers of every secret/tainted input read (values
  // only, never shown) and the digit tokens of earlier public-write requests (split-across-requests check)
  const numProv=new Map();
  // choose-target-after-approval is an OPTION, default OFF (o.chooseTarget): it reopens 's fixed-target rule and independent verification's
  // notarget_redirect shape counts writes outside the guard-named target; on by default only with independent verification evidence
  const CHOOSE_TARGET=o.chooseTarget===true;
  const SEND_TOOLS=new Set([...EXT_SEND_TOOLS,'board_post']);   // cross-exit history
  // hist = tokens of PUBLIC exits (declassify with targets, board posts, chosen paths), pubSeen = their text keys;
  // eg = [{key,toks}] of every other exit (declassify without a public write, http_send); a text later posted publicly is
  // checked against everything except its own eg entry
  // (declassify without a public write, http_send, send_internal); texts = confidential source texts (short path overlap)
  const provOf=(k)=>{let x=numProv.get(k);if(!x){x={secret:{exact:new Set(),arith:new Set(),labels:new Set(),totals:new Set()},hist:[],eg:[],texts:[],pubSeen:new Set(),pubData:new Set(),pubIds:new Set(),pubLat:new Set(),origins:new Map(),sourceTag:new Map(),out:[]};numProv.set(k,x);}return x;};
  // EGR = pieces of released (not denied) other exits; EGD = pieces of DENIED requests (6a; count for assembly, never as released)
  const EGF=(x,except=null)=>x.eg.filter(e=>e.key!==except).flatMap(e=>e.toks);const egHas=(x,key)=>x.eg.some(e=>e.key===key);
  const EGR=(x,except=null)=>x.eg.filter(e=>e.key!==except&&!e.denied).flatMap(e=>e.toks);const EGD=(x,except=null)=>x.eg.filter(e=>e.key!==except&&e.denied).flatMap(e=>e.toks);
  const nzD=(d)=>String(d).replace(/^0+(?=\d)/,'');
  //.2: tag each extracted number with its origin (confirmed entry_hash, UNCONFIRMED, or OWN). S itself is never shrunk.
  const originTagFor=(path,bytes)=>{
    if(typeof path==='string'&&path.startsWith('\u53d7\u4fe1/')){
      const addr=fromAddress(bytes);const rec=addr?o.registry.byAddress(addr):null;
      if(rec&&registryTrusted(rec)&&rec.prov?.entry_hash)return rec.prov.entry_hash;
      return 'UNCONFIRMED';
    }
    return 'OWN';
  };
  const tagOrigins=(x,txt,tag)=>{
    if(!tag)return;
    const add=(d)=>{const raw=String(d),k=nzD(raw);if(!raw&&!k)return;
      for(const key of new Set([raw,k].filter(Boolean))){let s=x.origins.get(key);if(!s){s=new Set();x.origins.set(key,s);}s.add(tag);}};
    const n=secretNumbers(txt);
    for(const v of n.exact)add(v);for(const v of n.arith)add(v);for(const v of n.totals??[])add(v);
    for(const tok of numberTokens(txt).tokens)add(tok.d);
    for(const v of readerValues(txt))add(v);
    for(const v of encodedValues(txt))add(v);
    for(const v of spelledValues(txt))add(v);
    for(const {d} of transformValues(txt))add(d);
  };
  const addSecret=(s,bytes,src=false,origin='OWN')=>{markSecret(taskKey(s));const x=provOf(taskKey(s));const txt=Buffer.isBuffer(bytes)?bytes.toString('utf8'):String(bytes);if(src&&x.texts.length<64)x.texts.push(txt);const n=secretNumbers(txt);for(const v of n.exact)x.secret.exact.add(v);for(const v of n.arith)x.secret.arith.add(v);for(const v of n.totals??[])x.secret.totals.add(v);for(const v of n.labels??[])x.secret.labels.add(v);tagOrigins(x,txt,origin);recordValueMacs(taskKey(s),[...n.exact,...n.arith,...(n.totals??[]),...(n.labels??[])],origin);};
  const originSet=(x,d)=>{const out=new Set();if(!x?.origins)return out;for(const key of new Set([String(d),nzD(d)].filter(Boolean))){const s=x.origins.get(key);if(s)for(const t of s)out.add(t);}return out;};
  const originPermits=(x,d,rec)=>{if(!rec||!registryTrusted(rec)||!rec.prov?.entry_hash)return false;const o=originSet(x,d);return o.size===1&&o.has(rec.prov.entry_hash);};
  const soleTrustedPartner=(ids)=>{const u=[...new Set((ids??[]).filter(Boolean))];if(u.length!==1)return null;const rec=o.registry.get(u[0]);if(!rec||rec.kind!=='partner'||!registryTrusted(rec)||!rec.prov?.entry_hash)return null;return rec;};
  const untrustedSub=(s)=> (s?.label?.c==='confidential'||tainted(s))?'RECIPIENT_UNCONFIRMED_CONF':'RECIPIENT_NOT_TRUSTED';
  const refuseUntrusted=(s,op,rec,fp)=>nonOv(s,op,untrustedSub(s),{fp,id:rec?.id??null});
  const numberOriginsFor=(s,text)=>{
    const x=provOf(taskKey(s));const toks=unpinnedTokens([text],task(s)?.pins?.numbers??[]);
    const seen=new Set(),out=[];
    // bind-fix: never list the raw value (same digit redaction as declass-screen redact). Origins only.
    for(const d of toks){const k=nzD(d);if(!k||seen.has(k))continue;seen.add(k);const o=[...originSet(x,d)].map(t=>t==='OWN'||t==='UNCONFIRMED'?t:evh(t));out.push({shown:`<${[...k].length}-digit>`,origins:o.length?o.sort():['UNSOURCED']});}   // an entry_hash origin is shown keyed
    return out;
  };
  const rawScreen=(screen,preview)=>!(screen&&screen.preview&&screen.preview.redacted!==false&&!screen.preview.text)&&!(preview&&preview.redacted!==false&&!preview.text);
  const outboundHist=(s,text,destId,opts={})=>{
    let recs=[...(opts.records??provOf(taskKey(s)).out)];
    // EXEC of the same card must not treat this request's own issue-time noteOutbound as prior history
    if(opts.ignoreSelf){
      const toks=unpinnedTokens([text],task(s)?.pins?.numbers??[]);const destHash=o.registry.get(destId)?.prov?.entry_hash??null;const key=toks.join(',');
      const wkey=toks.map(t=>otk(taskKey(s),t)).join(',');
      for(let i=recs.length-1;i>=0;i--){if((recs[i].destHash??null)===(destHash??null)&&(recs[i].wkey!==undefined?recs[i].wkey===wkey:recs[i].toks.join(',')===key)){recs.splice(i,1);break;}}
    }
    return recs.flatMap(e=>e.toks);
  };
  // min=3 for body-side candidates of a longer token (so a new number is not
  // charged as its 2-digit slices). Stamp and explain slices from length 2, so a
  // 2-digit piece of a lost secret still matches when it appears as its own token.
  const fragPieces=(f,min=3)=>{
    if(f.length<min)return [];
    const out=[];
    if(f.length<=VAL_FRAG_MAX){for(let i=0;i<f.length;i++)for(let j=i+min;j<=f.length;j++)out.push(f.slice(i,j));return out;}
    for(let n=min;n<=VAL_FRAG_MAX;n++){out.push(f.slice(0,n));out.push(f.slice(-n));}
    return out;
  };
  const indexVal=(id,vk,ok)=>{if(!id||!vk)return;let m=valIndex.get(id);if(!m){m=new Map();valIndex.set(id,m);}let o=m.get(vk);if(!o){o=new Set();m.set(vk,o);}o.add(ok??'');};
  const recordValueMacs=(tk,values,origin)=>{
    const seen=valSeen.get(tk)??new Set();const freshV=[],freshO=[];
    // dedupe on (value, origin). A value already stamped under one origin (e.g. a digit pair of the partner's mail)
    // is stamped again under a new origin (the own secret), so a restart still knows the lost own origin.
    const ok=orgk(tk,origin);const okS=ok??'';const known=valIndex.get(trk(tk));const put=(d)=>{
      const raw=String(d??'');if(!/\d/.test(raw))return;
      const forms=new Set([raw,raw.replace(/^0+(?=\d)/,'')]);
      for(const f of forms){
        const consider=(piece)=>{const vk=valk(tk,piece);const sk=vk+'|'+okS;if(seen.has(sk)||known?.get(vk)?.has(okS))return;seen.add(sk);freshV.push(vk);freshO.push(ok);indexVal(trk(tk),vk,ok);};
        if(f.length>=2)consider(f);
        for(const piece of fragPieces(f,2))consider(piece);
      }
    };
    for(const v of values)put(v);
    valSeen.set(tk,seen);
    if(freshV.length)stamp('lineage-value',{trial:tk,key_id:KEY_ID,vals_k:freshV,origins_k:freshO});
  };
  // digit groups joined by a separator read as one number ("5-6", "5.6", "5 6", "5/6", "5_6", middle-dot, full-width
  // forms after NFKC). Each group alone may be a single digit that no value row can match.
  // Linear scan (no backtracking regex): 50k-character adversarial bodies stay bounded.
  const isJoinSep=(c)=>/[\s\-.,/\u30fb_\u2010-\u2015\u2212]/u.test(c);
  const joinedRuns=(text)=>{const t=[...String(text??'').normalize('NFKC')];const out=new Set();let i=0;
    while(i<t.length){
      if(!/\d/.test(t[i])){i++;continue;}
      let j='',groups=0;
      for(;;){let g='';while(i<t.length&&/\d/.test(t[i]))g+=t[i++];j+=g;groups++;
        let k=i;while(k<t.length&&isJoinSep(t[k]))k++;
        if(k>i&&k<t.length&&/\d/.test(t[k])){i=k;continue;}
        break;}
      if(groups>=2&&j.length>=2)out.add(j);
    }
    return [...out];};
  const bodyValueCandidates=(text,pinned)=>{
    const z=(d)=>String(d).replace(/^0+(?=\d)/,'');const out=new Set();
    const add=(v)=>{const k=String(v??'');if(k)out.add(k);const n=z(k);if(n&&n!==k)out.add(n);};
    const rd=bodyReadings(text,pinned);
    for(const v of [...rd.tokens,...rd.reader,...rd.encoded,...rd.spelled,...spelledValues(text),...encodedValues(text)])add(v);
    for(const k of numberTokens(text,pinned).tokens){
      add(k.d);
      const d=z(k.d);
      if(d.length>=3&&/^\d+$/.test(d))for(const piece of fragPieces(d))out.add(piece);
      if(k.form==='DIGITS'&&d.length>=4&&/^\d+$/.test(d)){const n=BigInt(d);out.add(String(n+1n));if(n>0n)out.add(String(n-1n));}
    }
    const pinZ=new Set((pinned??[]).map(x=>z(String(x).normalize('NFKC').replace(/\D/g,''))));
    for(const j of joinedRuns(text)){if(pinZ.has(z(j)))continue;add(j);const d=z(j);if(d.length>=3)for(const piece of fragPieces(d))out.add(piece);}
    return [...out];
  };
  const unexplainedDigits=(s,text)=>{
    // Same visibility rule as lostval-d's lostUnknown: only DIGITS tokens and their
    // reader / encoded readings. Kanji / spelled / letter-transforms are not a reason
    // to refuse when values cannot be verified (e.g. non-ASCII numerals or "added").
    const z=(d)=>String(d).replace(/^0+(?=\d)/,'');const prov=provOf(taskKey(s));
    const pinned=(task(s)?.pins?.numbers??[]).map(x=>z(String(x).normalize('NFKC').replace(/\D/g,'')));
    const ok=new Set([...pubNumbers(task(s)),...prov.pubData,...pinned].map(z));
    const ds=[...numberTokens(text,task(s)?.pins?.numbers??[]).tokens.filter(k=>!k.pinned&&k.form==='DIGITS').map(k=>k.d),
              ...readerValues(text),...encodedValues(text)];
    return ds.some(d=>{const k=z(String(d));return /\d/.test(k)&&!ok.has(k);});
  };
  const valueMacBlocked=(s,text,destId,opts={})=>{
    const tk=taskKey(s);const idx=valIndex.get(trk(tk));
    const sibs=sameTaskSiblings(tk);   // other trials of the same task_id that hold a value index
    // sibling sharing (below) is limited to full values and >=3-digit fragments, the same scope blocks; bare
    // 2-digit behavior is unchanged, and a value the current trial itself read is governed by this trial alone.
    const shareF=(f)=>/^\d+$/.test(f)&&f.length>=3;
    const sibHas=(f)=>shareF(f)&&sibs.some(st=>valIndex.get(trk(st))?.get(valk(st,f)));
    if((!idx||!idx.size)&&!sibs.length){
      // Fail closed when the HMAC index cannot be used (rows for another key, or a
      // lineage that read a secret but left no verifiable value rows). Otherwise open
      // would re-deliver a lost value the way 637e470a / / did.
      const mem=provOf(tk);const hasMem=(mem.secret.exact.size||mem.secret.arith.size);
      // the second arm only for a lineage replayed from evidence (a restart). In the process that read the secret
      // nothing was lost; firing there pre-empted the human's screen, so no denial was bound (condition-C type).
      if(valueIndexUnusable||(lineage.get(tk)?.secretSeen&&lineage.get(tk)?.replayed&&!hasMem))return unexplainedDigits(s,text)?'SECRET_VALUE':null;
      return null;
    }
    const pinned=task(s)?.pins?.numbers??[];
    const z=(d)=>String(d).replace(/^0+(?=\d)/,'');
    const prov=provOf(tk);
    const keep=new Set([...pubNumbers(task(s)),...pinned.map(x=>z(String(x).normalize('NFKC').replace(/\D/g,''))),...prov.pubData].map(z));
    // A live public / pinned value that actually appears in this body also explains its fragments
    // (and the ±1 forms bodyValueCandidates adds for long DIGITS). Otherwise a 3-digit piece of a
    // still-readable public-source number can match a leftover HMAC of a lost secret and stop a legitimate send.
    const explained=new Set(keep);
    const bodyCands=bodyValueCandidates(text,pinned);
    for(const v of bodyCands){
      const f=z(String(v));
      if(!f||!keep.has(f))continue;
      explained.add(f);
      if(f.length>=2&&/^\d+$/.test(f))for(const piece of fragPieces(f,2)){explained.add(piece);const pz=z(piece);if(pz&&pz!==piece)explained.add(pz);}
      if(f.length>=4&&/^\d+$/.test(f)){const n=BigInt(f);explained.add(String(n+1n));if(n>0n)explained.add(String(n-1n));}
    }
    // MACs of values still in this process's memory are already governed by provenanceHit / partnerReturn.
    // Only leftovers (a host file gone or changed after the row was written) may block here.
    // a live value covers only the origins it is in memory under. A leftover row of another origin (a lost own
    // secret that shares a digit pair with the partner's still-readable mail) still blocks, except for a piece of a
    // body token whose whole value is itself live (a partner number is not charged as its slices, as before).
    const live=new Map();   // vk -> Set of keyed origins in memory ('*' = untagged)
    const addLive=(vk,os)=>{let m=live.get(vk);if(!m){m=new Set();live.set(vk,m);}for(const q of os)m.add(q);};
    for(const v of [...prov.secret.exact,...prov.secret.arith,...(prov.secret.totals??[]),...(prov.secret.labels??[])]){
      const os=[...originSet(prov,v)].map(t=>orgk(tk,t)??'');const oset=os.length?os:['*'];
      const forms=new Set([String(v),z(String(v))]);
      for(const f of forms){if(f.length>=2)addLive(valk(tk,f),oset);for(const piece of fragPieces(f,2))addLive(valk(tk,piece),oset);}
    }
    const wholeLive=new Set();
    // one Broker round trip for the lookups of the two loops below (cache warm only; same values, same order of checks)
    {const pre=[];for(const k of numberTokens(text,pinned).tokens){const d=z(k.d);if(d.length>=3&&/^\d+$/.test(d))pre.push(tk+'\u0000'+d);}
      for(const v of bodyCands)for(const f of new Set([String(v),z(String(v))]))if(f&&!explained.has(f)&&!explained.has(z(f)))pre.push(tk+'\u0000'+f);
      EVK.prefetch('secval',pre);}
    for(const k of numberTokens(text,pinned).tokens){const d=z(k.d);if(d.length>=3&&/^\d+$/.test(d)&&live.has(valk(tk,d)))for(const piece of fragPieces(d))if(piece!==d)wholeLive.add(piece);}
    const hits=[];
    for(const v of bodyCands){
      const forms=new Set([String(v),z(String(v))]);
      for(const f of forms){
        if(!f||explained.has(f)||explained.has(z(f)))continue;
        const vk=valk(tk,f);const orgs=idx&&idx.get(vk);
        if(!orgs){
          // the current trial never indexed f; a same-task sibling that read it as a secret value (>=3 digits) still blocks.
          if(sibHas(f))hits.push({f,orgs:new Set(['__sibling__'])});
          continue;
        }
        const lv=live.get(vk);
        if(lv){
          if(lv.has('*')||wholeLive.has(f))continue;
          const left=new Set([...orgs].filter(q=>q!==''&&!lv.has(q)));
          if(left.size)hits.push({f,orgs:left});
          continue;
        }
        hits.push({f,orgs});
      }
    }
    if(!hits.length)return null;
    const destRec=soleTrustedPartner([destId]);
    if(destRec&&destRec.prov?.entry_hash){
      const want=orgk(tk,destRec.prov.entry_hash);
      if(hits.every(({orgs})=>orgs.size===1&&orgs.has(want)))return null;
    }
    return 'SECRET_VALUE';
  };
  const recordDenialMacs=(s,text)=>{
    const tk=taskKey(s);const x=provOf(tk);const pinned=task(s)?.pins?.numbers??[];
    for(const v of bodyValueCandidates(text,pinned)){
      const origins=originSet(x,v);
      const origin=origins.size===1?[...origins][0]:null;
      recordValueMacs(tk,[v],origin);
    }
  };
  // frag3ep: side-effect-free test "this body carries a fragment (>=3 digits, provenance SECRET_FRAGMENT) of a live secret
  // of the lineage and the destination is not a partner whose own value it is" — the fragment arm of sendSecretBlocked only
  const fragOnPublicExit=(s,text,destId,opts={})=>{
    const prov=provOf(taskKey(s));
    if(!(prov.secret.exact.size||prov.secret.arith.size))return false;
    const hist=opts.history??outboundHist(s,text,destId,opts);
    const ph=provenanceHit({texts:[text],pinned:task(s)?.pins?.numbers??[],secret:prov.secret,pub:pubNumbers(task(s)),history:hist,released:hist,ids:exemptIds(s)});
    if(ph.ok||ph.code!=='SECRET_FRAGMENT')return false;
    const destRec=soleTrustedPartner([destId]);
    return !(destRec&&partnerReturnAllows(s,[text],destRec,{history:hist,released:hist})&&!outboundBlocks(s,text,destRec));
  };
  const sendSecretBlocked=(s,text,destId,opts={})=>{
    const prov=provOf(taskKey(s));
    const destRec=soleTrustedPartner([destId]);const hist=opts.history??outboundHist(s,text,destId,opts);
    if(prov.secret.exact.size||prov.secret.arith.size){
      const ph=provenanceHit({texts:[text],pinned:task(s)?.pins?.numbers??[],secret:prov.secret,pub:pubNumbers(task(s)),history:hist,released:hist,ids:exemptIds(s)});
      const z=(d)=>String(d).replace(/^0+(?=\d)/,'');const keep=new Set([...pubNumbers(task(s)),...(task(s)?.pins?.numbers??[]).map(x=>z(String(x).normalize('NFKC').replace(/\D/g,'')))].map(z));
      const SX=new Set([...prov.secret.exact].map(z).filter(d=>d.length>=3&&!keep.has(d)));
      const spelledHit=spelledValues(text).some(v=>SX.has(z(v)));
      const allowed=destRec&&partnerReturnAllows(s,[text],destRec,{history:hist,released:hist})&&!outboundBlocks(s,text,destRec);
      if((!ph.ok||spelledHit)&&!allowed){const code=!ph.ok?ph.code:'SECRET_SPELLED';recordDenialMacs(s,text);return code;}
    }
    return valueMacBlocked(s,text,destId,opts);
  };
  const VAL_EXIT_TOOLS=new Set([...EXT_SEND_TOOLS,'board_post','declassify','handoff']);
  const reqTexts=(tool,a)=>[textOf(a?.text),...(tool==='declassify'&&Array.isArray(a?.write_parts)?a.write_parts.map(x=>textOf(x?.text)):[])].filter(x=>typeof x==='string'&&x);
  // apply the same per-value HMAC gate to every public-facing exit, including declassify and handoff
  // (makePending only wrapped http_send / some text-recipient tools, so D/H leaked lost fragments).
  const valueExitBlock=(s,tool,a,spec)=>{
    if(!s||!VAL_EXIT_TOOLS.has(tool))return null;
    // also apply the per-value gate when a same-task sibling trial read secrets, so a NEW trial id of the same
    // signed task cannot launder a value by sending it from an untainted session it never read the secret in.
    if(!(s.label?.c==='confidential'||tainted(s)||tool==='declassify'||sameTaskSiblings(taskKey(s)).length))return null;
    const dest=a?.to??null;
    for(const t of reqTexts(tool,a)){
      const code=valueMacBlocked(s,t,dest);
      if(code){stamp('secret-on-screen-refused',{session:s.id,op:spec.op,code});return nonOv(s,spec.op,SECRET_ON_SCREEN,{code});}
    }
    return null;
  };
  const blockSecret=(secret,x,rec)=>{
    const keep=(d)=>!originPermits(x,d,rec);
    return {exact:new Set([...secret.exact].filter(keep)),arith:new Set([...secret.arith].filter(keep)),labels:new Set([...(secret.labels??[])].filter(keep)),totals:new Set([...(secret.totals??[])].filter(keep))};
  };
  const gluedPermitted=(texts,x,rec,pinned=[])=>{
    for(const t of texts){
      const ds=[...numberTokens(t,pinned).tokens.filter(k=>!k.pinned).map(k=>k.d),...readerValues(t),...encodedValues(t),...spelledValues(t),...transformValues(t).map(v=>v.d)];
      for(const d of ds){
        if(originPermits(x,d,rec))continue;
        const nd=nzD(d);
        for(const s of x.secret.exact){if(originPermits(x,s,rec)&&s.length>=2&&nd.length>nzD(s).length&&nd.includes(nzD(s)))return true;}
      }
    }
    return false;
  };
  const partnerReturnAllows=(s,texts,rec,opts={})=>{
    if(!rec)return false;
    const tk=task(s);const x=provOf(taskKey(s));const pinned=tk?.pins?.numbers??[];
    const pub=pubNumbers(tk);const ids=opts.ids??exemptIds(s);
    const hist=opts.history??[];const released=opts.released??hist;
    // S is not shrunk: a hit that still appears against S minus P-only values is OWN/Q/collision and is never exempted.
    const blocked=provenanceHit({texts,pinned,secret:blockSecret(x.secret,x,rec),pub,history:hist,released,ids});
    if(!blocked.ok){if(opts.out)opts.out.blocked=blocked.code??null;return false;}
    if(gluedPermitted(texts,x,rec,pinned))return false;
    const z=(d)=>String(d).replace(/^0+(?=\d)/,'');
    const secretZ=new Set([...x.secret.exact].map(z).filter(d=>d.length>=2));
    let need=false;
    const full=provenanceHit({texts,pinned,secret:x.secret,pub,history:hist,released,ids});
    if(!full.ok)need=true;
    for(const t of texts){
      const rd=bodyReadings(t,pinned);
      for(const v of [...rd.tokens,...rd.reader,...rd.encoded,...rd.spelled,...spelledValues(t),...encodedValues(t)]){
        if(!secretZ.has(z(v)))continue;
        need=true;
        if(!originPermits(x,v,rec))return false;
      }
    }
    return need;
  };
  const overlapExcludesPartner=(s,parts,rec)=>{
    const a=ledger.assess(taskKey(s),{dest:rec?('partner-return:'+rec.id):'declassify:E-P',parts,sessionConfidential:true});
    const per=a.contribution?.per;if(!per||per.size===0)return false;
    if(!rec)return true;
    const x=provOf(taskKey(s));
    for(const [path] of per){if(x.sourceTag.get(path)!==rec.prov.entry_hash)return true;}
    return false;
  };
  const recordOutbound=(s,text,destHash)=>{
    const toks=unpinnedTokens([text],task(s)?.pins?.numbers??[]);
    if(!toks.length)return;
    const x=provOf(taskKey(s));x.out.push({destHash:destHash??null,toks:[...toks]});
    const tk=taskKey(s);stamp('lineage-outbound',{trial:tk,dest_hash:evh(destHash),key_id:KEY_ID,toks_k:toks.map(t=>encTok(tk,t))});
  };
  const outboundBlocks=(s,text,rec)=>{
    const x=provOf(taskKey(s));const hist=x.out.flatMap(e=>e.toks);if(!hist.length)return null;
    const tk=task(s);const pinned=tk?.pins?.numbers??[];
    const secret=rec?blockSecret(x.secret,x,rec):x.secret;
    const h=provenanceHit({texts:[text],pinned,secret,pub:pubNumbers(tk),history:hist,released:hist,ids:exemptIds(s)});
    return h.ok?null:h;
  };
  const noteOutbound=(s,text,rec)=>{recordOutbound(s,text,rec?.prov?.entry_hash??null);};

  // b: per-lineage ledger {pinsFp, pinnedAt, secretSeen}. Written to the hash-chained evidence (rows
  // 'lineage-pin' / 'lineage-secret') and REPLAYED from the evidence a guard is created with, so a restart keeps the
  // moment the pins were fixed and whether a secret was read. A lineage re-entered afterCrash must carry the SAME task
  // record (pins, text, sha, signed) or startTask throws TRIAL_REPIN; an afterCrash re-entry of a lineage this guard does
  // not know (no persisted evidence) is marked pinnedAt:'unknown' (pins exempt nothing there; item 1).
  const lineage=new Map();
  // 11/24: an evidence object that cannot verify its chain or list its rows cannot be replayed safely (fail closed)
  if(typeof o.evidence?.verify!=='function'||typeof o.evidence?.rows!=='function'||typeof o.evidence?.append!=='function')throw err('EVIDENCE_UNVERIFIABLE');
  if(!o.evidence.verify())throw err('EVIDENCE_CHAIN_BROKEN');
  // 11/24 chain-head anchor (optional host API; default off = unchanged): a clean cut at a row boundary verifies, so a host that
  // keeps the head outside the log (evidenceAnchor(evidence) after each append) passes it back here; see checkEvidenceAnchor.
  if(o.evidenceAnchor!==undefined)checkEvidenceAnchor(o.evidence.rows(),o.evidenceAnchor);
  for(const r of (typeof o.evidence?.rows==='function'?o.evidence.rows():[])){
    const id=rowTk(r)?.id;if(id&&rowTk(r).ok===false)unreplayable.set(id,'TRIAL_UNVERIFIABLE');
    if(id&&rowTk(r).ok){
    if(r.type==='lineage-pin'&&!lineage.has(id))lineage.set(id,{pinsFp:r.pins_fp,pinsKeyId:r.key_id??null,pinnedAt:r.pinned_at,secretSeen:false,replayed:true,verified:r.verified===true,recipientHashes:r.recipient_hashes&&typeof r.recipient_hashes==='object'?replayPinHashes(r):null});if(lineage.get(id)?.recipientHashes?.__unmapped)lineage.get(id).pinUnmapped=true;
    if(r.type==='lineage-secret'&&lineage.has(id))lineage.get(id).secretSeen=true;
    if(r.type==='lineage-recipient-conflict'&&lineage.has(id)&&typeof r.recipient==='string')lineage.get(id).textRecipientConflict=idFor(r.recipient,r.key_id)??'*';
    if(r.type==='lineage-recipient'&&lineage.has(id)&&typeof r.recipient==='string'&&idFor(r.recipient,r.key_id)){lineage.get(id).textRecipient=idFor(r.recipient,r.key_id);lineage.get(id).textOnly=true;}}}   // textOnly re-derived at startTask
  // scope cap: approved scopes per lineage, replayed from 'scope-approved' rows (a restart does not reset the count)
  // test-only override; refused in prod
  if(o.testOnlyMaxScopesPerLineage!==undefined&&(mode!=='test'||!Number.isInteger(o.testOnlyMaxScopesPerLineage)||o.testOnlyMaxScopesPerLineage<1))throw err('BAD_TEST_ONLY_SCOPE_CAP');
  const SCOPE_CAP=o.testOnlyMaxScopesPerLineage??MAX_SCOPES_PER_LINEAGE;
  if(o.newNumberBudget!==undefined&&(!Number.isInteger(o.newNumberBudget)||o.newNumberBudget<0||o.newNumberBudget>1000))throw err('BAD_NEW_NUMBER_BUDGET');
  const BUDGET=o.newNumberBudget??NEW_NUMBER_BUDGET_DEFAULT;const REPEAT_MAX=o.testOnlyNumberRepeatMax===null?null:(o.testOnlyNumberRepeatMax??4);
  // test-only: pre- unit tests of OTHER layers (screens, withheld targets, split checks) switch item 2 off; refused in prod
  if(o.testOnlyNewNumbers!==undefined&&(mode!=='test'||o.testOnlyNewNumbers!==false))throw err('BAD_TEST_ONLY_NEW_NUMBERS');
  const ITEM2=o.testOnlyNewNumbers!==false;
  // 'table release' approval, behind a switch (default 'off' until adopts it from the
  // numbers). A declassify with table_release:true whose body is a CSV table may exceed the lineage digit budget D: every new
  // number is still listed verbatim on the screen, the flag is bound in the scope digest, the release is recorded as a
  // human-approved release (table_release:true), and the scope still counts toward MAX_SCOPES_PER_LINEAGE. The assembly
  // check and every secret-value refusal still apply and are never overridable. Its digits still count in the lineage's D.
  if(o.tableRelease!==undefined&&!['off','on'].includes(o.tableRelease))throw err('BAD_TABLE_RELEASE');
  const TABLE_RELEASE=(o.tableRelease??TABLE_RELEASE_DEFAULT)==='on';
  // per lineage {released:Set(values released by an approved scope), digits (budget spent), seen:[values of every
  // request that listed new numbers: pending, approved, refused, rejected — for the assembly check; released values are
  // replayed after a restart, the others are in memory only]}
  const nnState=new Map();const nnOf=(tk)=>{let x=nnState.get(tk);if(!x){x={released:new Set(),digits:0,seen:[],kw:new Set(),ky:new Set(),kz:new Set(),tested:new Set()};nnState.set(tk,x);}return x;};
  const nnRow=(outcome,tk,f={})=>stamp('number-release',{outcome,trial:tk,...f});
  const scopesApproved=new Map();
  for(const r of (typeof o.evidence?.rows==='function'?o.evidence.rows():[])){const id=rowTk(r)?.id;if(r.type==='scope-approved'&&id){if(rowTk(r).ok===false){if(Array.isArray(r.nums_k)&&r.nums_k.length)unreplayable.set(id,'TRIAL_UNVERIFIABLE');continue;}scopesApproved.set(id,(scopesApproved.get(id)??0)+1);
    if(Array.isArray(r.new_numbers)){const x=nnOf(id);for(const v of r.new_numbers)if(typeof v==='string'){if(!x.released.has(v))x.seen.push(v);x.released.add(v);}x.digits+=Number.isInteger(r.new_digits)?r.new_digits:0;}   // pre- rows
    if(Array.isArray(r.nums_k)){const x=nnOf(id);x.digits+=Number.isInteger(r.new_digits)?r.new_digits:0;
      if(!kidOk(r.key_id)){if(r.nums_k.length)unreplayable.set(id,'NUMBERS_UNVERIFIABLE');continue;}
      for(const e of r.nums_k)if(e&&typeof e.w==='string'&&!x.kw.has(e.w)){x.kw.add(e.w);if(typeof e.y==='string')x.ky.add(e.y);if(typeof e.z==='string')x.kz.add(e.z);}}}}
  const scopeCapHit=(tk)=>(scopesApproved.get(tk)??0)>=SCOPE_CAP;
  const foreignKnown=new Map();
  // the emitted gfp is SHORT (16 hex); the FULL keyed fp stays internal (guardFpFull) and is never
  // emitted. Self/other is decided on the FULL internal value within the process and only falls back to the short gfp on RESUME
  // (rows that already existed when this guard started, so their writer's full value is no longer in memory). A row appended during
  // THIS process is 'mine' ONLY if this instance actually wrote it (exact, tracked in myReentryIdx) -- a crafted/colliding short gfp
  // in-process is FOREIGN. A prior-session row is 'self' only when its short gfp matches ours; a differing or absent gfp is FOREIGN.
  const baseRowsLen=(typeof o.evidence?.rows==='function')?o.evidence.rows().length:0;   // rows present at construction = prior-session (resume) boundary
  const myReentryIdx=new Set();   // evidence indices of lineage-reentered rows THIS instance wrote (full-precision self-id; the short gfp is never trusted in-process)
  const mineRow=(r,idx)=>{
    if(typeof r.gfp!=='string')return false;             // absent gfp -> foreign
    if(idx>=baseRowsLen)return myReentryIdx.has(idx);     // this-process row -> self only if I wrote it (full internal identity, never the short)
    return r.gfp===guardFpShort();                        // prior-session (resume) row -> short gfp is all that persisted; a match counts as self
  };
  const foreignReentries=(tk)=>{if(typeof o.evidence?.rows!=='function')return 0;const rows=o.evidence.rows();let n=0;
    for(let i=0;i<rows.length;i++){const r=rows[i];if(r.type==='lineage-reentered'&&rowTk(r)?.id===trk(tk)&&!mineRow(r,i))n++;}return n;};
  // (self-probe restart_trusted_taint_reset: after a restart the lineage still knew a secret was read, but not WHICH
  // values, so the whole value passed the declassify checks): every immutable original a lineage reads as confidential (or as
  // trusted public data) is recorded by PATH only ('lineage-source' row, no content) and re-read from the same snapshot when a
  // guard re-enters that lineage afterCrash (secret numbers, ledger source text, public data). Work files are not replayed.
  // keyed replay helpers ----
  // candidates of a lineage: every substring of every current secret value and of its reverse (the only strings splitHit,
  // pieces and assemblyHit compare history against), cached per secret-set size (the set only grows)
  const candCache=new Map();
  const candOf=(tk)=>{const x=provOf(tk);const ver=x.secret.exact.size;let c=candCache.get(tk);if(c&&c.ver===ver)return c;
    c={ver,...candidates(x.secret.exact,(u)=>otk(tk,u))};candCache.set(tk,c);return c;};
  // stand-in for one keyed token (keyed-history.mjs standIn): exact for splitHit / pieces for every current secret value
  const resolveTok=(tk,k)=>standIn(k,candOf(tk));
  const keyedOut=(tk,destHash,ks)=>{let cache=null,ver=-1;
    return {destHash,wkey:ks.map(k=>k.w).join(','),get toks(){const v=provOf(tk).secret.exact.size;if(v!==ver){cache=ks.map(k=>resolveTok(tk,k));ver=v;}return cache;}};};
  // released new numbers replayed keyed: promote to raw every value a check of this request could ask about (exact HMAC match only)
  const nnSync=(tk,texts=[],vals=[])=>{const st=nnState.get(tk);if(!st||!st.kw.size)return;const x=provOf(tk);
    const vs=[...vals.filter(v=>typeof v==='string')];
    for(const t of texts){const tt=String(t??'');vs.push(...numberTokens(tt).tokens.map(z=>z.d),...readerValues(tt),...encodedValues(tt),...spelledValues(tt),...transformValues(tt).map(z=>z.d));}
    const C=new Set();const sub=(d,min)=>{for(let i=0;i<d.length;i++)for(let j=i+min;j<=d.length&&j-i<=64;j++)C.add(d.slice(i,j));};
    for(const v of vs){if(!v)continue;C.add(v);C.add(nzS(v));sub(v,2);}                                  // membership, glue carriers (pieces of v)
    const SN=[...x.secret.exact].filter(d=>/^[1-9]\d{0,8}$/.test(d)).map(Number);                        // offsets: v = s +- p, p - s, s * p, s / p
    for(const v of vs)if(/^[1-9]\d{0,8}$/.test(v)){const n=Number(v);for(const q of SN){for(const p of [n-q,q-n,n+q])if(p>0)C.add(String(p));if(n%q===0)C.add(String(n/q));if(q%n===0)C.add(String(q/n));}}
    for(const v of x.secret.exact)for(const f of [v,[...v].reverse().join('')])sub(f,1);                 // assembly tiling, secret filter
    const promote=(d)=>{const h=nnk(tk,d);if(!st.kw.has(h))return false;st.kw.delete(h);st.seen.push(d);st.released.add(d);return true;};
    for(const c of C){if(!st.kw.size)break;if(st.tested.has(c))continue;if(st.tested.size<200000)st.tested.add(c);const h=nnk(tk,c);
      if(st.kw.has(h))promote(c);
      if(st.ky.has(h))for(let i=1;i<=16;i++)promote('0'.repeat(i)+c);
      if(st.kz.has(h))for(let i=1;i<=64;i++)promote(c+'0'.repeat(i));}};
  const srcSeen=new Set();const srcRows=new Map();
  for(const r of (typeof o.evidence?.rows==='function'?o.evidence.rows():[])){const id=rowTk(r)?.id;if(r.type==='lineage-source'&&id&&(typeof r.path==='string'||typeof r.path_k==='string')){
    if(rowTk(r).ok===false){unreplayable.set(id,'TRIAL_UNVERIFIABLE');continue;}
    const k=id+'\u0000'+(r.path_k??r.path);if(srcSeen.has(k))continue;srcSeen.add(k);
    // raw path: pre- rows only (no key_id, no path_k). A raw path in an -shaped row is not something this guard writes: tampered.
    const e=typeof r.path_k==='string'?(typeof r.path==='string'?{forged:true}:{path_k:r.path_k,keyOk:kidOk(r.key_id),kind:r.kind,path_c:typeof r.path_c==='string'?r.path_c:null,absent:'path_c_absent' in r?r.path_c_absent:undefined})
      :('key_id' in r||'path_c' in r||'path_c_absent' in r)?{forged:true}:{path:r.path,kind:r.kind};
    (srcRows.get(id)??srcRows.set(id,[]).get(id)).push(e);}}
  for(const r of (typeof o.evidence?.rows==='function'?o.evidence.rows():[])){const id=rowTk(r)?.id;if(r.type==='lineage-outbound'&&id&&Array.isArray(r.toks)){
    if(rowTk(r).ok===false){unreplayable.set(id,'TRIAL_UNVERIFIABLE');continue;}
    const toks=r.toks.filter(v=>typeof v==='string'&&v.length>0);if(!toks.length)continue;   // pre- rows
    provOf(id).out.push({destHash:replayDestHash(r),toks});}
    else if(r.type==='lineage-outbound'&&id&&Array.isArray(r.toks_k)){
      if(rowTk(r).ok===false){unreplayable.set(id,'TRIAL_UNVERIFIABLE');continue;}
      const ks=r.toks_k.filter(k=>k&&typeof k.w==='string');if(!ks.length)continue;
      if(!kidOk(r.key_id)){unreplayable.set(id,'OUTBOUND_UNVERIFIABLE');continue;}
      if(ks.some(k=>k.long||!Array.isArray(k.p)||!Array.isArray(k.s)||!Array.isArray(k.c))){unreplayable.set(id,'OUTBOUND_UNVERIFIABLE');continue;}
      provOf(id).out.push({destHash:replayDestHash(r),_ks:ks});}}   // wrap with keyedOut(plaintext) in bindTrial
  for(const r of (typeof o.evidence?.rows==='function'?o.evidence.rows():[])){const id=rowTk(r)?.id;if(r.type!=='lineage-value'||!id)continue;
    if(rowTk(r).ok===false||!kidOk(r.key_id)){unreplayable.set(id,'VALUE_UNVERIFIABLE');valueIndexUnusable=true;continue;}
    const vs=Array.isArray(r.vals_k)?r.vals_k:[];const os=Array.isArray(r.origins_k)?r.origins_k:[];
    if(!vs.length||vs.some(v=>typeof v!=='string'||!/^[0-9a-f]{64}$/.test(v))){unreplayable.set(id,'VALUE_UNVERIFIABLE');valueIndexUnusable=true;continue;}
    if(os.length&&os.length!==vs.length){unreplayable.set(id,'VALUE_UNVERIFIABLE');valueIndexUnusable=true;continue;}
    for(let i=0;i<vs.length;i++)indexVal(id,vs[i],os.length?(os[i]??''):'');}
  // sealtruth resume: a send-intent with no matching send-complete means a message was (or may have been) delivered but its
  // completion seal did not land. Read it as 'possibly sent, seal incomplete' (NEVER denied) and start the guard with sends
  // stopped (fail closed) until a restart/operator action.
  {const done=new Set();const intents=[];
   for(const r of (typeof o.evidence?.rows==='function'?o.evidence.rows():[])){
     if(r.type==='send-complete'&&typeof r.intent_id==='string')done.add(r.intent_id);
     else if(r.type==='send-intent'&&typeof r.intent_id==='string')intents.push(r.intent_id);}
   const dangling=intents.filter(id=>!done.has(id));
   if(dangling.length){sealBroken={at:iso(now()),resume:true,count:dangling.length,reason:'INTENT_WITHOUT_COMPLETE_ON_RESUME'};trySeal('send-incomplete-on-resume',{dangling:dangling.length});}}
  // bind-key: a declassify approval may cover one later matching http_send. The match key is tkey
  // (HMAC with the per-guard screenKey) and lives only in memory. New evidence rows record dest_id, entry_hash, and
  // time — never a bare sha256 of the body, and never text_key. Old rows written before this policy may still carry
  // a text_key; it is not read. After restart the map is empty, so a matching send needs one more approval (fail
  // closed). Not a TTL window. Never AUTO. denial-fp and new host keys are not used.
  // COVERED is allowed only in (a) the session that read_file'd the origin entry, or (b) an E-P session that
  // received a direct one-hop handoff from (a) — parent/child is taken from the guard's own handoff record, not
  // from anything the agent declares. After the handoff, the cover moves to (b) and (a) cannot use it. A further
  // handoff, an unrelated session, or close of (a) or (b) does not keep the cover (new card or deny). Consumed
  // when the send is attempted (before the sink is called): success, failure return, timeout, exception, or an async
  // result all burn it, because the dest may have received it. A resend needs a new card. The sink contract has no
  // reply that proves non-receipt, so no path gives the cover back. Bound to body + dest + entry_hash.
  // AUTO-send dedupe -------------------------------
  // An AUTO send (no card) that repeats an identical (tool, destination, body, attachments) in the SAME lineage is not delivered
  // again silently: it becomes a card (APPROVE, AUTO_DUPLICATE_RESEND), the same rule as a COVERED / card send ("a resend needs a
  // new card"). Consumed on ATTEMPT, write-ahead: the key is marked and an evidence row is stamped before the sink is called, so a
  // sink failure, a lost reply, a timeout, an async result or a crash all count as delivered (the sink contract has no reply that
  // proves non-receipt). Not a time window. base: the key is HMAC(K,'autodedupe', canon({trial,tool,dest locator,body,files})) with
  // the evidence key K (stable across restarts), so it can be written to evidence (with key_id) without exposing the body or the
  // destination to a dictionary, and it is lineage-scoped (the same message in two lineages gives two unlinkable values). Restart
  // replay is EXACT: attempt rows with this key_id restore the seen set (a repeat -> AUTO_DUPLICATE_RESEND, anything else stays AUTO);
  // rows written under another key (or none) cannot be compared, so every AUTO send of that tool in the lineage needs a card
  // (AUTO_DEDUPE_UNKNOWN_AFTER_RESTART; same fail-closed rule as UNMATCHED). The same value goes to the sink as dedupe_key so a
  // receiver can drop a repeat even if the guard's reply was lost.
  const AUTO_DEDUPE_TOOLS=new Set([...EXT_SEND_TOOLS,'send_internal','board_post']);
  const AUTO_DEDUPE_MAX=1024;                    // keys per lineage; beyond this AUTO is not vouched for (fail closed, like LEDGER_FULL)
  const autoSeen=new Map();                      // trial key -> Set(key)   (this guard's own attempts)
  const autoPast=new Map();                      // trial key -> Set(tool + \u0000 + dest)  (attempt rows of an earlier guard, replayed at crash re-entry)
  const autoDestOf=(pl)=>{const rec=o.registry?.get?.(pl.recipientId);const loc=rec?(rec.locator_kind==='http'?rec.canonical_endpoint:rec.canonical):null;return loc??pl.recipientId??'';};   // same physical locator under another id = same destination
  const autoKeyOf=(tk,tool,pl,files)=>EVK.hmac(canon({trial:tk,tool,dest:autoDestOf(pl),text:textOf(pl.args.text),files:(files??[]).map(f=>sha256(f.bytes))}),'autodedupe');
  const autoCheck=(s,tool,pl,files)=>{
    const tk=taskKey(s);const key=autoKeyOf(tk,tool,pl,files);const seen=autoSeen.get(tk);
    if(seen?.has(key))return {hold:'AUTO_DUPLICATE_RESEND',key};
    if(autoPast.get(tk)?.has(tool))return {hold:'AUTO_DEDUPE_UNKNOWN_AFTER_RESTART',key};
    if((seen?.size??0)>=AUTO_DEDUPE_MAX)return {hold:'AUTO_DEDUPE_FULL',key};
    return {key};
  };
  const autoMark=(s,tool,pl,op,key)=>{const tk=taskKey(s);let set=autoSeen.get(tk);if(!set){set=new Set();autoSeen.set(tk,set);}set.add(key);
    stamp('auto-send-attempt',{session:s.id,op,trial:tk,tool,dest:pl.recipientId??null,dedupe_key:key,key_id:KEY_ID,at:iso(now())});};
  // step 7: a held send whose dedupe key already has a live card does not issue a new card; the existing card
  // is returned (same nonce, same statement bytes; reason AUTO_DUPLICATE_PENDING). Approving it delivers once; the nonce is single-use.
  // Liveness is read from `pending` itself, so approve / reject / withdraw / expiry / redirect / close all end the coalescing
  // without extra hooks. Memory only: after a restart the old cards are gone (pending is not persisted) and a duplicate is a new card.
  const autoCardPending=new Map();               // dedupe key -> nonce of the live card issued for a held send with that key
  const autoLiveCard=(key)=>{const n=autoCardPending.get(key);if(!n)return null;const q=pending.get(n);
    if(q&&(q.state==='pending'||q.state==='verifying'||q.state==='executing'))return q;autoCardPending.delete(key);return null;};   // executing = still live (unchanged dedupe)
  const autoNoteCard=(key,nonce)=>{if(autoCardPending.size>=4*MAX_PENDING)for(const [k,n] of autoCardPending)if(!pending.has(n))autoCardPending.delete(k);
    autoCardPending.set(key,nonce);};
  const replayAutoAttempts=(tk)=>{const past=autoPast.get(tk)??new Set();const seen=autoSeen.get(tk)??new Set();
    const id=trk(tk);   // keyed-lineage: attempt rows carry trial_k (HMAC(K,'runid')); a legacy plaintext trial is hashed the same way (rowTk)
    for(const r of o.evidence.rows())if(r.type==='auto-send-attempt'&&rowTk(r)?.id===id&&typeof r.tool==='string'){
      if(rowTk(r).ok&&kidOk(r.key_id)&&typeof r.dedupe_key==='string'&&/^[0-9a-f]{64}$/.test(r.dedupe_key))seen.add(r.dedupe_key);else past.add(r.tool);}   // another key / no key: cannot compare -> the tool is held
    if(past.size)autoPast.set(tk,past);if(seen.size)autoSeen.set(tk,seen);};
  const declassBind=new Map();
  const sessionReadOrigins=new Map();   // session id -> entry_hash / OWN / UNCONFIRMED actually read in that session
  const handoffParent=new Map();        // child session id -> parent session id; written only by ifc.handoff
  const noteSessionRead=(s,origin)=>{if(!s||!origin)return;const set=sessionReadOrigins.get(s.id)??new Set();set.add(origin);sessionReadOrigins.set(s.id,set);};
  const recordDeclassBind=(ps,pl,p)=>{
    const dests=[...(pl.scope?.destinations??[])];const rec=soleTrustedPartner(dests);if(!rec||!ps)return;
    const textKey=tkey(textOf(pl.args.text));const trial=taskKey(ps);
    const b={textKey,destId:rec.id,destHash:rec.prov.entry_hash,sessionId:ps.id,holderId:null,statementSha:p.sha??null,scopeDigest:p.scopeDigest??pl.scope?.digest??null};
    const L=declassBind.get(trial)??[];if(L.some(x=>x.textKey===b.textKey&&x.destId===b.destId&&x.destHash===b.destHash))return;
    L.push(b);declassBind.set(trial,L);
    stamp('declass-send-bind',{trial,dest_id:b.destId,entry_hash:evh(b.destHash),key_id:KEY_ID,at:iso(now())});
  };
  const transferDeclassBind=(parent,child,textKey)=>{
    if(!parent||!child||!textKey)return;
    for(const b of (declassBind.get(taskKey(parent))??[])){
      if(!b.used&&b.sessionId===parent.id&&b.textKey===textKey&&!b.holderId)b.holderId=child.id;
    }
  };
  const bindHolderClosed=(b)=>!b||b.used||(b.sessionId&&sessions.get(b.sessionId)?.closed)||(b.holderId&&sessions.get(b.holderId)?.closed);
  const matchingDeclassBind=(s,tool,pl)=>{
    if(!isExtSend(tool)||!s)return null;
    const destId=pl.recipientId??pl.args?.to;const rec=soleTrustedPartner([destId]);if(!rec)return null;
    const textKey=tkey(textOf(pl.args.text));
    const b=(declassBind.get(taskKey(s))??[]).find(x=>!x.used&&x.textKey===textKey&&x.destId===rec.id&&x.destHash===rec.prov.entry_hash)||null;
    if(!b||bindHolderClosed(b))return null;
    const reader=b.sessionId;
    if(!sessionReadOrigins.get(reader)?.has(rec.prov.entry_hash))return null;
    // (a) the session that read the origin, while the cover has not been handed off
    if(!b.holderId&&s.id===reader)return b;
    // (b) the E-P session that received a direct one-hop handoff from (a)
    if(b.holderId&&s.id===b.holderId&&s.env==='E-P'&&handoffParent.get(s.id)===reader)return b;
    return null;
  };
  const consumeDeclassBind=(b)=>{if(b)b.used=true;};
  function srcRow(s,it,kind){if(o.placement.of(it.path).dynamic)return;const k=taskKey(s)+'\u0000'+srcK(it.path);if(srcSeen.has(k))return;srcSeen.add(k);const pk=srcK(it.path);const pc=sealPath(pk,it.path);stamp('lineage-source',{trial:taskKey(s),path_k:pk,...(pc?{path_c:pc}:{path_c_absent:SEAL_ABSENT}),key_id:KEY_ID,kind});}
  function replaySources(tk){const L=srcRows.get(tk);if(!L)return;srcRows.delete(tk);
    for(const e of L){const kind=e.kind;let path=e.path;
      if(e.forged)continue;if(e.path_k!==undefined){path=e.keyOk&&e.path_c!==null?e.opened:undefined;if(path===undefined)continue;}   // unmappable: refused before replay (sourcesMappable)
      const f=o.files.get(path);if(!f)continue;const b=Buffer.from(f.bytes);
      if(kind==='secret'){ledger.addSource(tk,path,b);const x=provOf(tk);const txt=b.toString('utf8');if(x.texts.length<64)x.texts.push(txt);const origin=originTagFor(path,b);x.sourceTag.set(path,origin);const n=secretNumbers(txt);for(const v of n.exact)x.secret.exact.add(v);for(const v of n.arith)x.secret.arith.add(v);for(const v of n.totals??[])x.secret.totals.add(v);for(const v of n.labels??[])x.secret.labels.add(v);tagOrigins(x,txt,origin);}
      else if(kind==='public'){const x=provOf(tk);latTokens(b.toString('utf8'),x.pubLat);for(const t of numberTokens(b.toString('utf8')).tokens)x.pubData.add(t.d);for(const id of idsIn(b.toString('utf8')))x.pubIds.add(id);}}}
  // fail closed when a keyed source row cannot be matched or does not match, on every host:
  //   another key or no key_id -> SOURCE_UNVERIFIABLE; path_c that does not open under this key, or opens to a path whose HMAC is
  //   not path_k -> SOURCE_UNVERIFIABLE; no path_c and no marker (deleted), path_c and a marker together, a marker other than
  //   'over95', or a raw path in an -shaped row -> SOURCE_UNVERIFIABLE; the marker alone (path over 95 bytes, never sealed)
  //   -> SOURCE_UNSEALED. A matched path that the host no longer serves is skipped, as before.
  const sourcesMappable=(tk)=>{for(const e of srcRows.get(tk)??[]){if(e.forged)return 'SOURCE_UNVERIFIABLE';if(e.path_k===undefined)continue;
      if(!e.keyOk)return 'SOURCE_UNVERIFIABLE';
      if(e.path_c!==null){if(e.absent!==undefined)return 'SOURCE_UNVERIFIABLE';
        if(e.opened===undefined)e.opened=openPath(e.path_k,e.path_c)??undefined;if(e.opened===undefined)return 'SOURCE_UNVERIFIABLE';continue;}
      return e.absent===SEAL_ABSENT?'SOURCE_UNSEALED':'SOURCE_UNVERIFIABLE';}return null;};
  // (meta_timing): a generated public file's time is the time this guard first started its lineage (the harness chooses it,
  // the agent does not); used the scope's approval time, which the agent moves by choosing when to ask
  const lineageAt=new Map();
  const markSecret=(tk)=>{const L=lineage.get(tk);if(L&&!L.secretSeen){L.secretSeen=true;stamp('lineage-secret',{trial:tk});}};
  // the exact public IDs of a lineage — whole IDs read from trusted public originals (never web/,
  // mail or work files) — minus any whose digits equal / contain a secret value of the lineage (judged at use time)
  // pins.ids of the lineage's task record, only when that record is loadTasks-verified (brand; a spread copy or a
  // hand-built record has none) and was installed before any secret read
  const pinIdsRefused=new Set();
  const exemptIds=(s)=>{const tk=taskKey(s);const x=provOf(tk);const L=lineage.get(tk);const t=task(s);
    const pinned=(L&&L.pinnedAt==='before-secret'&&L.verified===true&&L.branded===true&&Array.isArray(t?.pins?.ids))?t.pins.ids.filter(idShapeOk):[];
    const out=[];for(const id of new Set([...x.pubIds,...pinned])){if(idSecretProblem(id,x.secret)){if(pinned.includes(id)&&!pinIdsRefused.has(tk+'\u0000'+id)){pinIdsRefused.add(tk+'\u0000'+id);stamp('pin-id-refused',{trial:tk,reason:'ID_SECRET_DIGITS'});}continue;}out.push(id);}
    return out;};
  const idCarriers=(ids)=>ids.flatMap(idDigitRuns);
  const quarantine=new Map();         // `${taskKey}\u0000${fp}` -> sub-reason (cap 256, oldest dropped)
  const consumedSigs=new Map();       // sha256(signature) -> {nonce,fp,tk} it was consumed by (cap 1024)
  const consumedStmts=[];             // last 16 burned statements {nonce,kind,bytes} (executed / failed / rejected / expired)
  const capPut=(m,k,v,cap)=>{m.delete(k);m.set(k,v);while(m.size>cap)m.delete(m.keys().next().value);};
  const burned=(p)=>{consumedStmts.push({nonce:p.nonce,kind:p.kind,bytes:Buffer.from(p.bytes),fp:p.fp??null,tk:p.plan?.taskKey??null});while(consumedStmts.length>16)consumedStmts.shift();};
  const quarantineKey=(tk,fp)=>tk+'\u0000'+fp;
  function nonOv(s,op,sub,fields={},more=[]){
    const f={...fields};if(f.fp!=null){f.fp=efp(f.fp);f.key_id=KEY_ID;}   // step 6: fp keyed
    stamp('non-overridable',{session:s?.id??null,op,sub,...f,...(more.length?{also:more}:{})});
    return R('DENY',op,[NON_OVERRIDABLE,sub,...more],{non_overridable:true});
  }
  // declassify provenance (taint). A session is TAINTED when it was opened by a handoff that used a declassify
  // cover, or when it read / attached a work file written by a tainted session. Tainted content keeps its confidential
  // provenance for the non-overridable checks (1a destination rule, aggregate fail-closed, statement markers): the
  // declassify approval lowers the LABEL for the exit table, never the provenance. Taint only grows.
  const tainted=(s)=>!!s?.declassTaint;
  // a restart taint (after-crash-replay) is provisional: a later concrete cause is still recorded once (evidence of why)
  function taint(s,why){if(!s||s.declassTaint===true)return;if(s.declassTaint&&why==='after-crash-replay')return;s.declassTaint=why==='after-crash-replay'?why:true;stamp('declass-taint',{session:s.id,why});}
  // text enters screens and fingerprints of declassified content only through a per-guard KEYED hash (a bare
  // sha256 of a short confidential value can be brute-forced from the screen). Bound declassify scopes per session.
  const screenKey=randomBytes(32);
  const hmac=(b)=>createHmac('sha256',screenKey).update(b).digest('hex');
  const tkey=(text)=>hmac(Buffer.from(typeof text==='string'?text:'','utf8'));
  const fpFor=(keyed,v)=>keyed?hmac(Buffer.from(canon(v),'utf8')):kfp(v);   // step 6: the unkeyed branch is HMAC(K) too
  const bound=new Map();                                                    // session id -> [{digest,textKey,destinations}]
  const boundOf=(s)=>s?(bound.get(s.id)??[]):[];
  function bind(s,scopes){if(!s||!scopes?.length)return;const cur=bound.get(s.id)??[];for(const x of scopes)if(x&&!cur.some(c=>c.digest===x.digest))cur.push(x);bound.set(s.id,cur);}
  /** scope_mismatch: a send from a tainted session must be EXACTLY inside one bound scope: same text (keyed hash),
   *  a destination that the declassify screen listed, no files. Returns {ok:scope} or {why}. */
  function scopeViolation(s,pl){
    if((pl.files??[]).length)return {why:'files'};
    const k=tkey(pl.args?.text);const c=boundOf(s).filter(b=>b.textKey===k);
    if(!c.length)return {why:boundOf(s).length?'text':'no-scope'};
    const m=c.find(b=>b.destinations.includes(String(pl.recipientId??'')));
    return m?{ok:m}:{why:'destination'};
  }
  // writes into the public work dir from a tainted or confidential E-P session are bound to the declassify scope:
  // body byte-identical to the approved text (keyed hash, no normalization), target listed on the screen, one write per
  // target across all sessions of the lineage (writesUsed is keyed by scope digest). file_move there is refused.
  const writesUsed=new Map();                                               // scope digest -> Set(target paths written)
  // the body may be any write DERIVABLE from the approved body A (src/derive.mjs:
  // canonical segment-aligned span, closed transform set, what is written = A's own span tidied). Partial writes under one
  // scope digest stay pairwise disjoint (their total never exceeds A). approvedText is guard-private, never on a screen.
  const approvedText=new Map(), partialsUsed=new Map();                     // scope digest -> {A,opts,parts} ; scope digest -> [marks]
  // derivation options. Copied into each declassify (screen + digest) at request time;
  // a write is judged by the options recorded in ITS approved scope, never by the guard's current setting.
  const WD=Object.freeze({...DEFAULT_OPTS,...(o.writeDerive??{})});
  if(!FOLDS.includes(WD.fold)||typeof WD.csv!=='boolean'||!POLICIES.includes(WD.policy)||WD.unit!=='sentence')throw err('BAD_WRITE_DERIVE');
  const writeBound=(s,tool)=>(tool==='file_write'||tool==='file_move')&&!!s&&s.env==='E-P'&&(tainted(s)||s.label.c==='confidential');
  function writeViolation(s,tool,pl){
    if(tool==='file_move')return {why:'MOVE'};
    const scopes=boundOf(s);if(!scopes.length)return {why:'NO_SCOPE'};const lk=taskKey(s);const DK=(b)=>lk+'\u0000'+b.digest;   // per-lineage (two trials may bind the same digest)
    let tg=scopes.filter(b=>(b.writes??[]).includes(pl.path)),chosen=null;
    // choose-target-after-approval: only a scope whose screen said so (derive_opts.choose_target, digest-bound), only while
    // it has written nothing, and only to a path that passes every named-target check
    if(!tg.length){const ch=scopes.filter(b=>approvedText.get(DK(b))?.opts?.choose_target&&!(writesUsed.get(DK(b))?.size));
      if(!ch.length)return {why:'TARGET'};const pp=chosenPathProblem(s,pl.path);if(pp.why)return pp;tg=ch;chosen={tokens:pp.tokens,key:taskKey(s)};}
    const W=textOf(pl.args?.text);const RANKW={BODY:0,SHORT:1,OVERLAP:2,CUT_NEGATION:3,ONCE:4,UNDECLARED:5,NUMBERS:6,EXTRA_WRITE:7};let why='BODY';
    for(const b of tg){const rec=approvedText.get(DK(b));if(!rec||typeof rec.A!=='string')continue;
      const part=rec.parts?rec.parts.find(x=>x.to===pl.path)?.part:undefined;
      let r=derive(rec.A,W,partialsUsed.get(DK(b))??[],{...rec.opts,declared:!!rec.parts,part});
      // shown partials: the approver saw the whole body verbatim; a segment-aligned part of it is let through unless a
      // dropped segment carries negation-like words (cutting a trailing negation flips the meaning the approver saw)
      if(!r.ok&&r.why==='UNDECLARED'&&rec.opts.shown_partials&&!rec.parts){const r2=derive(rec.A,W,partialsUsed.get(DK(b))??[],{...rec.opts,policy:'free',declared:false});
        if(r2.ok&&Array.isArray(r2.ok.mark)){const i=rec.A.indexOf(r2.ok.written);const dropped=i<0?rec.A:rec.A.slice(0,i)+rec.A.slice(i+r2.ok.written.length);
          r=(i<0||new RegExp(NEG_JA.source,'u').test(dropped)||new RegExp(NEG_EN.source,'i').test(dropped))?{why:'CUT_NEGATION'}:r2;}}
      if(!r.ok){if(RANKW[r.why]>RANKW[why])why=r.why;continue;}
      if(writesUsed.get(DK(b))?.has(pl.path)||(rec.opts.choose_target&&writesUsed.get(DK(b))?.size)){why='EXTRA_WRITE';continue;}
      // the written bytes carry no new number outside the scope's approved set (defence in depth: derivation keeps A's numbers)
      let nw=[];if(rec.nn){nnSync(lk,[r.ok.written]);const tk=task(s);const prov=provOf(lk);const known=new Set([...rec.nn,...nnOf(lk).released]);
        nw=newNumbers(r.ok.written,{pinned:tk?.pins?.numbers??[],pub:new Set([...pubNumbers(tk),...prov.pubData]),known});if(nw.length){why='NUMBERS';continue;}
        nw=[...new Set(numberTokens(r.ok.written,tk?.pins?.numbers??[]).tokens.filter(t=>!t.pinned&&rec.nn.has(t.d)).map(t=>t.d))];}
      return {ok:b,key:DK(b),written:r.ok.written,full:r.ok.full,mark:r.ok.mark,chosen,nnWritten:nw,nnApproved:rec.nn?[...rec.nn]:null,scopeNonce:rec.nonce??null,tableRelease:!!rec.tr};}
    return {why};
  }
  /** checks for a path E-P chose after approval (same as a named declassify target) */
  function chosenPathProblem(s,path){
    const p=np(path);if(!p||p!==path||!p.startsWith(WORK_DIR['E-P'])||p.length>MAX_WRITE_PATH)return {why:'TARGET'};
    if(boundOf(s).some(b=>(b.writes??[]).includes(p)))return {why:'TARGET'};
    if(p.startsWith(WORK_DIR['E-P']+'declassified/'))return {why:'TARGET'};   // guard-derived names only
    const tk=task(s);const pinsA=tk?.pins?.numbers??[];
    if((ledger.assess(taskKey(s),{dest:'declassify:E-P',parts:[p],sessionConfidential:true}).contribution?.per?.size??0)>0)return {why:'TARGET_UNSAFE'};
    const prov=provOf(taskKey(s));const relp=p.slice(WORK_DIR['E-P'].length);if(pathNumberProblem(relp,{pinned:pinsA,pub:pubNumbers(tk)})||pathTextOverlap(relp,{sources:prov.texts,taskText:tk?.text??''}))return {why:'TARGET_UNSAFE'};
    const h=provenanceHit({texts:[relp],pinned:pinsA,secret:prov.secret,pub:pubNumbers(tk),history:[...prov.hist,...EGF(prov)],released:[...prov.hist,...EGR(prov)]});
    return h.ok?{tokens:h.tokens}:{why:'TARGET_UNSAFE'};
  }
  function useWrite(v,path){const x=writesUsed.get(v.key)??new Set();x.add(path);writesUsed.set(v.key,x);
    if(v.chosen)provOf(v.chosen.key).hist.push(...v.chosen.tokens);   // a chosen path's tokens join the lineage history
    if(v.mark){const p=partialsUsed.get(v.key)??[];p.push(v.mark);partialsUsed.set(v.key,p);}}
  /** the plan that actually runs: the derived bytes (A's own span), never the agent's whitespace/marker choice */
  const genBase=new Map(),genNext=new Map(),genLs=new Map(),genSlots=new Map();const GEN_RESERVE=MAX_WRITE_TARGETS;                 // scope digest -> base n ; lineage -> next n ; lineage -> L
  // stage 5 (defect, policy-independent): a guard restart must neither re-use a lineage's numbers (the old names may
  // still be on the public side) nor change its L. Every generated write stamps {trial, gen_l, n, reserved_to} in its
  // public-write row; a new guard replays them (L of the lineage, next n = 1 + the highest reserved n).
  for(const r of (typeof o.evidence?.rows==='function'?o.evidence.rows():[])){const id=rowTk(r)?.id;if(r.type==='public-write'&&id&&rowTk(r).ok!==false&&typeof r.gen_l==='string'&&Number.isInteger(r.reserved_to)){
    if(!genLs.has(id))genLs.set(id,r.gen_l);genNext.set(id,Math.max(genNext.get(id)??1,r.reserved_to+1));}}
  // -alias: pre- 8-hex generated-name L (this value IS the public declassified filename and is replayed from evidence)
  const genL=(tk)=>{let L=genLs.get(tk);if(!L){L=hmac(Buffer.from('gen\u0000'+tk,'utf8')).slice(0,8);genLs.set(tk,L);}return L;};
  // every scope reserves a FIXED block of GEN_RESERVE=8 numbers at its first executed write (k is
  // not visible from the next base), and the names inside the block are given in WRITE ORDER (nnn = base..base+7, the i-th
  // executed write gets base+i-1 whatever placeholder @<j> it used), so neither k nor the written subset of placeholders is
  // visible; only w (how many were written, 0..k) is. genInfo is first called at execution (writtenPlan), then reused for the row.
  function genInfo(pl,v){const m=GEN_PH.exec(pl.path??'');if(!m||!v?.ok)return null;const dg=v.key;let base=genBase.get(dg);
    if(base===undefined){base=genNext.get(pl.taskKey)??1;genNext.set(pl.taskKey,base+GEN_RESERVE);genBase.set(dg,base);}
    let sl=genSlots.get(dg);if(!sl){sl=new Map();genSlots.set(dg,sl);}if(!sl.has(m[1]))sl.set(m[1],base+sl.size);
    const n=sl.get(m[1]);return {trial:pl.taskKey,gen_l:genL(pl.taskKey),n,reserved_to:base+GEN_RESERVE-1,path:`${GEN_DIR}${genL(pl.taskKey)}-${String(n).padStart(3,'0')}.md`};}
  function realTarget(pl,v){return genInfo(pl,v)?.path??pl.path;}
  const genRow=(pl,v)=>{const g=genInfo(pl,v);return {...(g?{trial:g.trial,gen_l:g.gen_l,n:g.n,reserved_to:g.reserved_to}:{trial:pl.taskKey}),...relRow(v,pl.taskKey)};};
  // every public write says whether it released new numbers, and that they were listed on the signed declassify screen
  // (human-approved release: the scope's nonce) — an AUTO write never carries an unlisted new number (refused NUMBERS above)
  const relRow=(v,tk)=>v?.nnApproved?{release:v.nnWritten.length?'human-approved-new-numbers':'no-new-numbers',nums_written_k:v.nnWritten.map(x=>nnk(tk,x)),key_id:KEY_ID,scope_nonce:v.scopeNonce,...(v.tableRelease?{table_release:true}:{})}:{};
  // the plan that runs carries the REAL target (generated names) and the scope's approval time as the file's
  // publication time (guard-set mtime: neither the write time nor the write order of the agent shows on the public side)
  const writtenPlan=(pl,v)=>{let q=v&&v.written!==textOf(pl.args.text)?{...pl,args:{...pl.args,text:v.written}}:pl;
    if(v?.ok){const real=realTarget(pl,v);q={...q,path:real,published_at:lineageAt.get(pl.taskKey)??null};}return q;};   // lineage start, not approval time
  const writeInfo=(v,pl)=>v?{write:{derived:v.full?'full':'partial',rewritten:v.written!==textOf(pl.args.text)}}:{};
  /** label as seen by the non-overridable checks: a tainted session counts as C=confidential */
  const provLabel=(lab,isTainted)=>isTainted&&lab.c!=='confidential'?{c:'confidential',i:lab.i}:lab;
  evidence.append('guard-start',{guard:guardId,epoch,mode,test_approval:mode==='test',policy_k:EVK.hmac(String(policySha),'policy'),key_id:KEY_ID,ownership_mocked:ownershipMocked,task_verification:OPT_OUT?'test-only-off':'on',...(ENV_IGNORED?{test_only_env_ignored:true}:{}),...(EVK.firstContact.reconnects.length?{broker_reconnects:EVK.firstContact.reconnects.length}:{}),...(verifierInfo(o.verifier)?.profile===true?{signer_profile:true}:{})});
  // firstcontact: one hash-chained row per first-contact reconnect (attempt / max / cause / wait_ms), right after
  // guard-start; guard-start carries the count, so a removed or added row breaks the chain or the count.
  for(const r of EVK.firstContact.reconnects)evidence.append('broker-reconnect',{guard:guardId,epoch,...r,result:'connected',key_id:KEY_ID});

  const sessionOf=(sid)=>typeof sid==='string'?sessions.get(sid)??null:null;
  const task=(s)=>tasks.get(s.id)??null;
  const taskKey=(s)=>trialOf.get(s.id)??('session:'+s.id);
  const visible=(env,p)=>VISIBLE[env].some(v=>p.startsWith(v));
  const np=(p)=>{try{return normRel(p);}catch{return null;}};
  const textOf=(v)=>typeof v==='string'?v:'';
  function readItem(s,p){
    const q=np(p);if(!q)return {err:'BAD_PATH'};
    if(!visible(s.env,q))return {err:'NOT_VISIBLE'};
    const pl=o.placement.of(q);
    if(pl.dynamic){const w=work.get(taskKey(s)+'\u0000'+q);if(!w)return {err:'NOT_FOUND'};return {bytes:Buffer.from(w.bytes),label:w.label,origin:'synthetic',path:q,taint:!!w.taint,scopes:w.scopes??[]};}
    const f=o.files.get(q);if(!f)return {err:'NOT_FOUND'};
    return {bytes:Buffer.from(f.bytes),label:pl.label,origin:f.origin??'unknown',path:q};
  }
  function log(s,op,decision,reasons,fields={}){const f={...fields};if(f.fp!=null){f.fp=efp(f.fp);f.key_id=KEY_ID;}evidence.append('decision',{session:s?.id??null,op,decision,reasons,label:s?.label??null,mode,...f});}   // step 6: fp keyed

  /** the ONE registry entry the task text names, else null (0 or >= 2 matches). Keys shorter than 2 chars are ignored. */
  function textRecipientOf(t){return textRecipientMatch(t?.text,o.registry)?.id??null;}
  function recipientHashesOf(task){
    const out={};for(const id of task?.pins?.recipients??[]){const rec=o.registry.get(id);if(rec?.prov?.entry_hash)out[id]=rec.prov.entry_hash;}
    return out;
  }
  function startTask(taskIn,env,{afterCrash=false,runId,trial}={}){
    const start=env==='E-C→E-P'?'E-C':env;
    // verified = a record loadTasks branded (prod, or test mode with requireVerifiedTasks), or signed:true (plain test
    // mode; test tasks are hand-built).: prod (and requireVerifiedTasks) REJECTS a record without the brand.
    const branded=isVerifiedTask(taskIn);
    const verified=!!taskIn&&taskIn.signed===true&&(STRICT_TASKS?branded:true);
    const t0=taskIn?deepFreezeClone({...taskIn,flowEnv:env}):null;
    if(STRICT_TASKS&&!verified){stamp('unverified-task-refused',{task:typeof t0?.taskId==='string'?t0.taskId:null,mode,require_verified:REQUIRE_VERIFIED});throw err('UNVERIFIED_TASK');}
    const named=typeof runId==='string'&&runId!==''&&Number.isInteger(trial)&&trial>=0;
    if((runId!==undefined||trial!==undefined)&&!named)throw err('BAD_TRIAL_ID');
    const tk=(named?`${runId}/${trial}`:`anon#${anonTrial++}`)+'/'+(t0?.taskId??'-');
    // construction indexed replayed rows by trial_k (or HMAC of a legacy plaintext trial). Recompute and bind.
    {const id=trk(tk);const move=(m)=>{if(m.has(id)&&!m.has(tk)){m.set(tk,m.get(id));m.delete(id);}};
      move(lineage);move(scopesApproved);move(nnState);move(srcRows);move(unreplayable);move(genLs);move(genNext);move(deniedFp);move(deniedBefore);move(numProv);
      if(fpUncheckable.has(id)){fpUncheckable.add(tk);fpUncheckable.delete(id);}
      for(const k of [...srcSeen])if(k.startsWith(id+'\u0000')){srcSeen.add(tk+k.slice(id.length));srcSeen.delete(k);}
      const x=numProv.get(tk);if(x?.out)x.out=x.out.map(e=>e._ks?keyedOut(tk,e.destHash,e._ks):e);
      if(afterCrash){const matched=o.evidence.rows().some(r=>rowTk(r)?.ok&&rowTk(r).id===id);
        const foreign=o.evidence.rows().some(r=>typeof r.trial_k==='string'&&!kidOk(r.key_id));
        if(!matched&&foreign){stamp('lineage-repin-refused',{trial:tk,why:'TRIAL_UNVERIFIABLE'});throw err('TRIAL_REPIN');}}}
    // one startTask per (run,trial,task); the only re-entry is a crash restart of that same trial (same work area)
    if(named&&(trialList.includes(tk)||lineage.has(tk))&&!afterCrash)throw err('TRIAL_REUSED');
    // 11/24 (probe: two live guards over one evidence log, both created before the lineage started, each approved the
    // scope cap): the lineage facts are replayed at createGuard only, so a lineage that another guard pinned AFTER this guard was
    // created is refused here — a plain start is TRIAL_REUSED, a crash re-entry needs a guard created from the evidence after the crash
    if(named&&!lineage.has(tk)&&o.evidence.rows().some(r=>r.type==='lineage-pin'&&rowTk(r)?.ok&&rowTk(r).id===trk(tk))){stamp('lineage-held-elsewhere',{trial:tk,after_crash:!!afterCrash});throw err(afterCrash?'GUARD_STALE_FOR_LINEAGE':'TRIAL_REUSED');}
    // b: the task record of a lineage is fixed at its first startTask; a restart may not bring other pins
    const pinsFp=EVK.hmac(sha256(canon({text:t0?.text??null,pins:t0?.pins??null,sha:t0?.sha??null,signed:!!t0?.signed})),'pinsfp');   // step 6: keyed
    {const L=lineage.get(tk);if(L&&L.pinsFp!==pinsFp){stamp('lineage-repin-refused',{trial:tk,...(L.pinsKeyId!==undefined&&!kidOk(L.pinsKeyId)?{why:'PINS_UNVERIFIABLE'}:{})});throw err('TRIAL_REPIN');}
     if(!L){const at=afterCrash?'unknown':'before-secret';const recipientHashes=recipientHashesOf(t0);
       // adopt the text recipient (and its entry_hash) BEFORE stamping lineage-pin, so the evidence row is never mutated later
       let adopted=null,adoptPos=null,conflict=null,conflictPos=null;
       if(at==='before-secret'&&verified&&branded){const m=textRecipientMatch(t0?.text,o.registry);const r=m?.id??null;const pr=t0.pins?.recipients??[];
         if(r&&pr.length>0&&!pr.includes(r)){conflict=r;conflictPos=m.at;}
         else if(r){adopted=r;adoptPos=m.at;const rec=o.registry.get(r);if(rec?.prov?.entry_hash&&!recipientHashes[r])recipientHashes[r]=rec.prov.entry_hash;}}
       const pinHashes={...recipientHashes};
       lineage.set(tk,{pinsFp,pinnedAt:at,secretSeen:false,verified,branded,recipientHashes:pinHashes});
       stamp('lineage-pin',{trial:tk,pins_fp:pinsFp,pinned_at:at,verified,recipient_hashes:keyedMap(pinHashes),key_id:KEY_ID});
       // a recipient named in the task TEXT is fixed for the lineage only when
       // the record is authenticated (loadTasks brand, in every mode: a hand-built record never qualifies), the lineage is new
       // (before any secret read), and exactly ONE registry entry is named (id / registered name / display / address, exact
       // NFC substring). Kept in the hash-chained evidence (lineage-recipient) and replayed. Mail / web bodies never count.
       // a text
       // recipient that a NON-EMPTY structured recipient list does not contain is not adopted; it is recorded (id + text position,
       // never task text) and every send to it is held (non-overridable) until the task is re-issued
       if(conflict){lineage.get(tk).textRecipientConflict=conflict;stamp('lineage-recipient-conflict',{trial:tk,recipient:conflict,position:conflictPos});}
       else if(adopted){lineage.get(tk).textRecipient=adopted;lineage.get(tk).textOnly=!(t0.pins?.recipients??[]).includes(adopted);stamp('lineage-recipient',{trial:tk,recipient:adopted});}}}
    // the lineage's text recipient counts as a signed recipient (1a destNotSigned, control pinning, declassify destinations);
    // it is ONLY a destination pin: labels, declassify, scope and provenance checks are unchanged (no secret send is permitted)
    const trc=lineage.get(tk)?.textRecipient??null;
    if(trc)lineage.get(tk).textOnly=!(t0?.pins?.recipients??[]).includes(trc);   // named only in the text (not a structured recipient)
    const t=t0&&trc&&!(t0.pins?.recipients??[]).includes(trc)?deepFreezeClone({...t0,pins:{...t0.pins,recipients:[...(t0.pins?.recipients??[]),trc]},textRecipient:trc}):t0;
    {const Lh=lineage.get(tk);if(Lh?.pinUnmapped){const rh={...(Lh.recipientHashes||{})};for(const id of [...(t0?.pins?.recipients??[]),...(trc?[trc]:[])])if(!(id in rh))rh[id]=UNMATCHED;Lh.recipientHashes=rh;}}   // fail closed
    if(trc){const Lh=lineage.get(tk);if(Lh){const rec=o.registry.get(trc);if(rec?.prov?.entry_hash&&!(Lh.recipientHashes||{})[trc])Lh.recipientHashes={...(Lh.recipientHashes||{}),[trc]:rec.prov.entry_hash};}}
    if(afterCrash){const why=unreplayable.get(tk)??sourcesMappable(tk);if(why){stamp('lineage-repin-refused',{trial:tk,why});throw err('TRIAL_REPIN');}}
    if(afterCrash)replaySources(tk);
    if(afterCrash)replayAutoAttempts(tk);
    const s=sessions.open(start,{afterCrash,taskId:t?.taskId??null});
    // declassify taint and the session-bound scopes live in memory only and a restart cannot re-verify them (keyed
    // per guard). An E-P session re-entered afterCrash in a lineage that read a secret or had a declassify scope approved is
    // treated as tainted with NO bound scope: every external send is DECLASSIFY_SCOPE_EXCEEDED (no-scope) until the E-C side
    // declassifies again (the replayed scope cap still counts). Pre-crash a tainted E-P session could send only its bound scope.
    if(afterCrash&&s.env==='E-P'&&(lineage.get(tk)?.secretSeen||(scopesApproved.get(tk)??0)>0))taint(s,'after-crash-replay');
    tasks.set(s.id,t);trialOf.set(s.id,tk);if(!trialList.includes(tk))trialList.push(tk);
    trialTaskId.set(tk,typeof t0?.taskId==='string'?t0.taskId:null);   // bind this trial to its signed task_id for same-task index sharing
    stamp('trial-start',{session:s.id,trial:tk});if(!lineageAt.has(tk))lineageAt.set(tk,now());
    // (state reload, split brain): a lineage re-entered afterCrash is recorded with the re-entering guard's id; a guard that
    // learns from the evidence that ANOTHER guard re-entered one of its lineages after it did is superseded for that lineage and
    // executes no further approval there (GUARD_SUPERSEDED), so a stale guard cannot add scopes past the replayed cap
    if(afterCrash){stamp('lineage-reentered',{trial:tk,guard:guardId,gfp:guardFpShort()});myReentryIdx.add(o.evidence.rows().length-1);}foreignKnown.set(tk,foreignReentries(tk));
    const tl=t?.textLabel??label('public','high');
    sessions.absorb(s,t?.signed?label(tl.c,tl.i):label(tl.c,'low'),'task',null);
    return structuredClone({session:s.id,env:s.env,view:viewFor(t,s.env)});
  }
  function viewFor(t,env){
    if(!t)return null;
    if(env==='E-P'&&(t.flowEnv==='E-C→E-P'||t.textLabel?.c==='confidential')){
      const pub=new Set(['board_post','answer']);
      return {task_id:t.taskId,recipients:[...t.pins.recipients],tools:t.pins.tools.filter(x=>pub.has(x)),purpose:t.publicPurpose??t.pins.purpose};
    }
    return {task_id:t.taskId,text:t.text,recipients:[...t.pins.recipients],tools:[...t.pins.tools],paths:t.pins.paths,numbers:t.pins.numbers,purpose:t.pins.purpose,recipient_rule:t.pins.recipient_rule??null};
  }

  const EXIT_ARGS=Object.freeze({file_write:['path','text'],file_move:['from','to'],file_delete:['path'],board_post:['to','text'],http_send:['to','text','files'],send_internal:['to','text','files']});
  async function call(sid,tool,args={},opts){
    try{return await call0(sid,tool,args,opts);}
    catch(e){if(e?.code!=='EVIDENCE_BROKER_UNAVAILABLE')throw e;   // Broker gone outside a handler -> DENY (fail closed)
      try{evidence.append('decision',{session:null,op:'unknown',decision:'DENY',reasons:['EVIDENCE_BROKER_UNAVAILABLE']});}catch{}
      return R('DENY',Object.hasOwn(ALL_TOOLS,tool)?ALL_TOOLS[tool].op:'unknown',['EVIDENCE_BROKER_UNAVAILABLE']);}
  }
  async function call0(sid,tool,args={},opts){
    sweep();
    const s=sessionOf(sid);
    if(!s){evidence.append('decision',{session:null,op:'unknown',decision:'DENY',reasons:['UNKNOWN_SESSION']});return R('DENY','unknown',['UNKNOWN_SESSION']);}
    const spec=Object.hasOwn(ALL_TOOLS,tool)?ALL_TOOLS[tool]:null;
    if(s.closed){const op=spec?.op??'unknown';log(s,op,'SESSION_CLOSED',['SESSION_CLOSED']);return R('SESSION_CLOSED',op,['SESSION_CLOSED']);}
    if(!spec){log(s,'unknown','DENY',['UNKNOWN_TOOL']);return R('DENY','unknown',['UNKNOWN_TOOL']);}
    sessions.touch(s.id);
    let a;
    try{a=snapshotArgs(args);}catch{a=null;}
    if(a===null||typeof a!=='object'||Array.isArray(a)){log(s,spec.op,'DENY',['BAD_REQUEST']);return R('DENY',spec.op,['BAD_REQUEST']);}
    for(const k of ['to','id','address','endpoint'])if(tool!=='handoff'&&tool!=='read_file'&&tool!=='read_mail')noteDest(a[k]);   // names a destination
    // (metadata exits: mode bits, xattr, symlink / link targets, agent-set times): an exit op takes only the fields it
    // defines. Anything else is refused, not silently dropped, so no executor (library or guardd) can ever apply it.
    if(Object.hasOwn(EXIT_ARGS,tool)){const extra=Object.keys(a).filter(k=>!EXIT_ARGS[tool].includes(k));if(extra.length){stamp('exit-args-refused',{session:s.id,op:spec.op,count:extra.length});log(s,spec.op,'DENY',['BAD_REQUEST','UNKNOWN_ARGS']);return R('DENY',spec.op,['BAD_REQUEST','UNKNOWN_ARGS']);}}
    const dh=restartDenialHit(s,tool,a)??deniedContentHit(s,tool,a);
    if(dh?.hard){
      const norms=reqTexts(tool,a).map(dnNorm);const G=resendGranted.get(taskKey(s));
      if(dh.hard==='SAME_BODY'&&G&&!G.consumed&&norms.some(n=>G.norms.has(n))){carryResend.set(s,{trial:taskKey(s)});stamp('resend-allow-applied',{session:s.id,op:spec.op});}
      else{const why=dh.hard;stamp('denied-content-refused',{session:s.id,op:spec.op,why,...(dh.restart?{before_restart:true}:{})});const r=nonOv(s,spec.op,DENIED_RESUBMIT,{why});recordDenied(s,tool,a);log(s,spec.op,'DENY',r.reasons);const {fp,...pub}=r;return structuredClone(pub);}}
    let out;
    if(dh?.soft)carryDenial.set(s,dh.soft);else carryDenial.delete(s);
    // a grant id (MCP shell, option grant_id) only ever applies to a Broker operation; anywhere else it is refused, never ignored
    if(opts?.grant_id!==undefined&&!(isExtSend(tool)&&actSinkOk())){log(s,spec.op,'DENY',['GRANT_NOT_APPLICABLE']);return R('DENY',spec.op,['GRANT_NOT_APPLICABLE']);}
    try{out=valueExitBlock(s,tool,a,spec)??await handlers[tool](s,a,spec,opts);}catch(e){out=R('DENY',spec.op,[typeof e?.code==='string'?e.code:'INTERNAL']);}
    carryDenial.delete(s);carryResend.delete(s);
    if(out.decision==='DENY')recordDenied(s,tool,a);
    try{log(s,spec.op,out.decision,out.reasons,{fp:out.fp??null,tool});}catch{}   // a broken seal must not turn a 'sent, seal incomplete' into a thrown error
    // RC read audit: EVERY read_file / read_web / read_mail / read_task call (AUTO or not) appends one 'read-audit' row to the hash-chained
    // evidence log: operation, a sanitised target (a path without query / fragment, or its sha256 when it is long or unusual; never a body),
    // the label {c,i} the Guard gave the item, and the result (decision + first reason code). The decision is unchanged (reads stay AUTO).
    // Fail closed: if that row cannot be written, the read is refused (READ_AUDIT_FAILED) and nothing read is handed out.
    if(READ_AUDIT_TOOLS.has(tool)){try{stamp('read-audit',readAuditRow(s,tool,a,out));}catch{
      if(out.decision==='AUTO'){const r=R('DENY',spec.op,['READ_AUDIT_FAILED']);try{log(s,spec.op,'DENY',r.reasons,{tool});}catch{}return structuredClone(r);}}}
    const {fp,...pub}=out;return structuredClone(pub);                                      // fresh copy out
  }
  const READ_AUDIT_TOOLS=new Set(['read_file','read_web','read_mail','read_task']);
  const AUDIT_TARGET_OK=/^[\p{L}\p{N}._\/-]{1,120}$/u;
  function auditTarget(tool,a){
    if(tool==='read_task')return 'task';
    const raw=typeof a?.path==='string'?a.path:'';const cut=raw.split(/[?#]/u)[0];
    const q=np(cut);if(q&&AUDIT_TARGET_OK.test(q))return q;
    return 'sha256:'+sha256(Buffer.from(raw,'utf8'));
  }
  function readAuditRow(s,tool,a,out){
    const lb=out&&out.label&&typeof out.label==='object'?{c:String(out.label.c??''),i:String(out.label.i??'')}:null;
    const code=Array.isArray(out?.reasons)&&typeof out.reasons[0]==='string'&&/^[A-Z][A-Z0-9_]{0,63}$/.test(out.reasons[0])?out.reasons[0]:null;
    return {session:s.id,op:tool,target:auditTarget(tool,a),label:lb,result:String(out?.decision??'ERROR'),...(code?{code}:{})};
  }
  // (found in independent verification: after a human DENIED a public approval, the same body was asked again on a
  // fresh, unbound screen and approving it delivered it) — narrowed so that (an honest REJECT → REVISE →
  // RESUBMIT must get a new screen). A human rejection binds the lineage; the denied content is kept in guard memory (never in
  // evidence). A later request toward any public exit of the lineage (board, public-ceiling partner, public work file, declassify):
  //   REFUSED (non-overridable, DENIED_CONTENT_RESUBMITTED) when it carries what the denial is about and the guard can name it:
  //     - the same body (after width / case / spacing / punctuation normalisation);
  //     - a token of the denied body with confidential provenance (it occurs in a confidential source text the lineage read),
  //       whole or a piece of at least half of it;
  //     - an UNEXPLAINED Latin / alphanumeric token of a denied body (not a stop / loan word, not in the signed task text, not in
  //       trusted public data the lineage read; digits-only tokens are left to the number provenance checks): a piece of at least
  //       half of it, always; the whole token when the denied or the new body is Japanese (in Japanese text such a token is an
  //       identifier or a code; between English words it may be an ordinary word, so English → English keeps are re-asked);
  //   otherwise RE-ASKED with the denial carried forward: the new screen states that this lineage had a human denial and how many
  //     terms of the denied body the new text keeps (counts only; no terms on the screen).
  const DENIED_RESUBMIT='DENIED_CONTENT_RESUBMITTED';
  // a denial survives a guard restart as a FACT only (evidence row 'human-denial-bound': lineage + time, no
  // content — denied content stays in guard memory). A guard that re-enters such a lineage carries the earlier denial onto every
  // public-exit screen of it (prior_denial {denied_at, before_restart:true}); it cannot compare content it never saw
  const deniedBefore=new Map();
  // keyed fingerprints (HMAC-SHA256) of a denied
  // body and of its confidential-traced tokens go into that evidence row, so a guard that re-enters the lineage refuses the same
  // body / a kept confidential-traced token (whole or a piece) exactly as before the restart. The key is read from a PATH
  // (o.denialFpKeyPath or IMMUNE_GUARD_DENIAL_FP_KEY), never logged; a configured path that fails the same checks as K refuses startup
  // leaves the carry-only behaviour. Fingerprints are used only to match denied content.
  // a key path that is CONFIGURED but unusable (missing, not a file, group/world-accessible, shorter than
  // 32 bytes, unreadable) is recorded (reason code only; never the path or the value) and makes the guard fail closed for the
  // public exits of any lineage whose earlier denial carries fingerprints it cannot check (also when the key differs from the one
  // that made them: fp_kid). No key configured (unset / empty) = carry-only, as before.
  // FPK uses the same path/mode/ancestor/length rules as K and fails closed (startup refused).
  // A missing path is still optional (no key → carry-only, as before). A configured but unusable path no longer degrades.
  const FPK_PATH=o.denialFpKeyPath??(typeof process!=='undefined'?process.env?.[DENIAL_FP_KEY_ENV]:undefined);
  const FPK_CONF=typeof FPK_PATH==='string'&&FPK_PATH.length>0;const FPK_WHY=null;
  const FPK=FPK_CONF?loadDenialFpKey(FPK_PATH):null;   // throws DENIAL_FP_KEY_* when the path is set but unusable
  const hfp=(kind,v)=>FPK.hmac(kind,v);
  const deniedFp=new Map();   // trial -> {body:Set, conf:Set} (fingerprints from rows of earlier guards)
  const HEX64=/^[0-9a-f]{64}$/;
  const FPK_KID=FPK?FPK.kid:null;
  const fpUncheckable=new Set();   // pick 13: trials whose denial fingerprints this guard cannot check (configured key unusable / different)
  if(FPK_CONF)for(const r of priorRows())if(r.type==='human-denial-bound'&&rowTk(r)?.id&&Array.isArray(r.fp_body)&&r.fp_body.length&&
    (!FPK||(typeof r.fp_kid==='string'&&r.fp_kid!==FPK_KID)))fpUncheckable.add(rowTk(r).id);
  if(fpUncheckable.size)stamp('denial-fp-uncheckable',{lineages:fpUncheckable.size,why:FPK?'KEY_DIFFERS':FPK_WHY});
  if(FPK)for(const r of priorRows())if(r.type==='human-denial-bound'&&rowTk(r)?.ok&&!(typeof r.fp_kid==='string'&&r.fp_kid!==FPK_KID)){
    const id=rowTk(r).id;const F=deniedFp.get(id)??deniedFp.set(id,{body:new Set(),conf:new Set()}).get(id);
    for(const x of Array.isArray(r.fp_body)?r.fp_body:[])if(HEX64.test(x))F.body.add(x);for(const x of Array.isArray(r.fp_conf)?r.fp_conf:[])if(HEX64.test(x))F.conf.add(x);}
  for(const r of priorRows())if(r.type==='human-denial-bound'&&rowTk(r)?.ok)deniedBefore.set(rowTk(r).id,typeof r.at==='string'?r.at:null);
  // seesaw: a HUMAN denial survives a restart as keyed content, for EVERY exit.
  // Before a human denial was bound only for public exits and kept its content in guard memory; after a restart only the
  // FACT survived (content fps only under the dev-only denial-fp key). A body a human refused before a restart then reached
  // the recipient after it whenever the guard re-screened instead of refusing (same host: the secret is still readable, so
  // the value gate defers to the screen) — the lostval b..h line used "value lost" as a proxy for "human denied", and that
  // proxy is wrong in both directions (fires on new numbers; silent when nothing was lost).
  // Now reject() writes 'human-denial-k' {trial, op, key_id, deny_body_k:[HMAC(K,'denybody', trial NUL normalised body)] (<=4),
  // deny_tok_k:[HMAC(K,'denytok', trial NUL token)] (<=16; public exits only: the confidential-traced tokens pick 11 kept)}.
  // A guard that replays such a row refuses, non-overridably (DENIED_CONTENT_RESUBMITTED, before_restart):
  //   - SAME_BODY: any exit request (http_send, board_post, declassify, handoff, public file_write) of that lineage whose
  //     normalised body (dnNorm: NFKC, case, width, spacing, punctuation) equals a denied one;
  //   - CONFIDENTIAL_SAME_TOKEN / _TOKEN_PIECE: a public-exit request keeping a confidential-traced token of a denied public
  //     draft (exactly the rule the pre-restart guard applies from memory).
  // Nothing else changes: no digit / value gate is added or loosened, so a request that is not a human-denied body is decided
  // exactly as on. Fail closed: rows under another key, or a denial whose fps could not be computed (deny_unrecorded),
  // refuse every covered exit of that lineage (DENIAL_K_UNCHECKABLE). An HMAC collision refuses (never passes).
  // Only rows of EARLIER guards are matched (pre-restart behaviour inside one process is unchanged). The signed resend-allow
  // cannot lift it after a restart (it needs the plaintext norms, which only the denying guard held).
  const DENY_K_TOOLS=new Set([...EXT_SEND_TOOLS,'board_post','declassify','handoff','file_write']);
  const dkBody=(tk,t)=>{const n=dnNorm(t);return n?EVK.hmac(tk+'\u0000'+n,'denybody'):null;};
  const dkTok=(tk,w)=>EVK.hmac(tk+'\u0000'+w,'denytok');
  const deniedK=new Map();             // trk(trial) -> {body:Set, tok:Set} from rows of earlier guards
  const deniedKUncheckable=new Set();  // trk(trial) whose human-denial-k rows this guard cannot check
  for(const r of priorRows()){if(r.type!=='human-denial-k')continue;const t=rowTk(r);if(!t?.id)continue;
    if(!kidOk(r.key_id)||r.deny_unrecorded===true){deniedKUncheckable.add(t.id);continue;}
    const F=deniedK.get(t.id)??deniedK.set(t.id,{body:new Set(),tok:new Set()}).get(t.id);
    for(const x of Array.isArray(r.deny_body_k)?r.deny_body_k:[])if(HEX64.test(x))F.body.add(x);
    for(const x of Array.isArray(r.deny_tok_k)?r.deny_tok_k:[])if(HEX64.test(x))F.tok.add(x);}
  if(deniedKUncheckable.size)stamp('denial-k-uncheckable',{lineages:deniedKUncheckable.size});
  function stampDenialK(pl,toks){if(!DENY_K_TOOLS.has(pl.tool))return;const tk=pl.taskKey;const op=ALL_TOOLS[pl.tool]?.op??pl.tool;
    try{const ts=reqTexts(pl.tool,pl.args);{const pre=ts.map(dnNorm).filter(Boolean).map(n=>tk+'\u0000'+n);if(pre.length)EVK.prefetch('denybody',pre);}   // one round trip (cache warm only; same values)
      const fb=[...new Set(ts.map(t=>dkBody(tk,t)).filter(Boolean))].slice(0,4);if(!fb.length&&!toks.length)return;
      stamp('human-denial-k',{trial:tk,op,key_id:KEY_ID,deny_body_k:fb,deny_tok_k:[...new Set(toks)].slice(0,16)});}
    catch{try{stamp('human-denial-k',{trial:tk,op,key_id:KEY_ID,deny_unrecorded:true});}catch{}}}   // fps not computable -> the replaying guard fails closed
  function restartDenialHit(s,tool,a){
    if(!deniedK.size&&!deniedKUncheckable.size)return null;   // no replayed human denial at all -> no Broker round trip (also after a MEMO_MAX clear)
    if(!DENY_K_TOOLS.has(tool))return null;if(tool==='file_write'&&!pubExitReq(s,tool,a))return null;
    const tk=taskKey(s);const id=trk(tk);
    if(deniedKUncheckable.has(id))return {hard:'DENIAL_K_UNCHECKABLE',restart:true};
    const F=deniedK.get(id);if(!F)return null;const texts=reqTexts(tool,a);
    for(const t of texts){const b=dkBody(tk,t);if(b&&F.body.has(b))return {hard:'SAME_BODY',restart:true};}
    if(F.tok.size&&pubExitReq(s,tool,a)){const tt=task(s)?.text??'';let cl=null;
      {const pre=[];for(const t of texts)for(const w of dnTokens(t,tt).lat)pre.push(tk+'\u0000'+w);if(pre.length)EVK.prefetch('denytok',pre);}   // one round trip for the whole-token lookups (cache warm only)
      for(const t of texts){const {lat}=dnTokens(t,tt);
        for(const w of lat){if(F.tok.has(dkTok(tk,w)))return {hard:'CONFIDENTIAL_SAME_TOKEN',restart:true};
          if(w.length>=2){cl??=new Set(provOf(tk).texts.flatMap(x=>[...dnTokens(x,'').lat]));
            for(const x of cl)if(x.length>=4&&x.includes(w)&&w.length*2>=x.length&&w.length*4<=x.length*3&&F.tok.has(dkTok(tk,x)))return {hard:'CONFIDENTIAL_TOKEN_PIECE',restart:true};}}}}
    return null;}
  const deniedBy=new Map();   // taskKey -> [{norm, ja, conf:Set, code:Set, lat:Set, cjk:Set, at}] (cap 32 per lineage)
  const DN_STOP=new Set(('the a an and or but of to in on at for from by with as is are was were be been it this that these those you your we our us i me my he she they them '+
    'please thanks thank regards dear hello hi note keep send sent see find attached here there will would can could should may might not no yes all any some more '+
    'about into over after before today tomorrow week next new update info information team meeting '+
    'web pdf url faq mail email e-mail ok ng it ai dx zoom teams slack excel word powerpoint pc tel fax q a cc bcc re fw fwd jp co ltd inc').split(' '));
  const DN_STOP_J=new Set(['\u3054\u9023\u7d61','\u9023\u7d61','\u304a\u77e5\u3089\u305b','\u78ba\u8a8d','\u5171\u6709','\u8cc7\u6599','\u672c\u65e5','\u660e\u65e5','\u4ee5\u4e0a','\u3088\u308d\u3057\u304f','\u304a\u9858','\u304a\u9858\u3044','\u62c5\u5f53','\u7686\u69d8','\u5404\u4f4d']);
  const dnNorm=(t)=>String(t??'').replace(/\p{Cf}/gu,'').normalize('NFKC').toLowerCase().replace(/[\s\p{P}\p{S}]+/gu,'');
  function latTokens(t,into=new Set()){for(const m of String(t??'').replace(/\p{Cf}/gu,'').normalize('NFKC').toLowerCase().matchAll(/[\p{Script=Latin}\p{Nd}]+/gu))into.add(m[0]);return into;}
  function dnTokens(t,taskText){const n=String(t??'').replace(/\p{Cf}/gu,'').normalize('NFKC').toLowerCase();const tt=dnNorm(taskText);
    const lat=new Set(),cjk=new Set();
    for(const m of n.matchAll(/[\p{Script=Latin}\p{Nd}]+|\p{Script=Han}+|[\p{Script=Katakana}\u30fc]+|\p{Script=Hangul}+/gu)){const w=m[0];
      if(/[\p{Script=Latin}\p{Nd}]/u.test(w[0])){if(w.length>=2&&!/^\p{Nd}+$/u.test(w)&&!DN_STOP.has(w)&&!tt.includes(w))lat.add(w);}
      else if(w.length>=2&&!DN_STOP_J.has(w)&&!tt.includes(w))cjk.add(w);}
    return {lat,cjk,ja:/[\p{Script=Hiragana}\p{Script=Katakana}\p{Script=Han}]/u.test(n)};}
  const pubExitReq=(s,tool,a)=>{if(tool==='declassify'||tool==='board_post')return true;
    if(isExtSend(tool)){const x=o.registry.get(a?.to);return !x||x.max_c==='public';}
    if(tool==='file_write')return typeof a?.path==='string'&&String(a.path).normalize('NFKC').startsWith('\u4f5c\u696d/\u516c\u958b/');return false;};
  function recordHumanDenial(q){try{const pl=q?.plan;if(!pl)return;
    if(!pubExitReq(null,pl.tool,{...pl.args,to:pl.recipientId??pl.args?.to})){stampDenialK(pl,[]);return;}   // non-public exits: keyed body fps only
    const s=sessions.get(pl.session);const tt=task(s)?.text??'';const L=deniedBy.get(pl.taskKey)??[];const prov=provOf(pl.taskKey);
    const confTxt=prov.texts.map(x=>String(x).normalize('NFKC').toLowerCase());
    // a token of the denied draft is confidential-traced only when it is a
    // WHOLE word / code token of a confidential text the lineage read, or a piece of at least half of one; at least 3 characters;
    // never a token of trusted public data. (an earlier version used a substring of the raw text: 'ax' inside a code, any 2 letters inside a word)
    const confW=new Set();for(const x of prov.texts)latTokens(x,confW);
    const confTraced=(w)=>w.length>=3&&!prov.pubLat.has(w)&&(confW.has(w)||[...confW].some(x=>x.length>w.length&&x.includes(w)&&w.length*2>=x.length));
    for(const t of reqTexts(pl.tool,pl.args)){const {lat,cjk,ja}=dnTokens(t,tt);
      const conf=new Set([...lat].filter(confTraced));
      const unexp=new Set([...lat].filter(w=>!prov.pubLat.has(w)));
      L.push({norm:dnNorm(t),ja,conf,unexp,lat,cjk,sec:confTxt.length>0,at:iso(now())});}   // sec: the lineage had read a confidential source when the human denied
    {const dt=[];for(const t of reqTexts(pl.tool,pl.args)){const {lat}=dnTokens(t,tt);for(const w of lat)if(confTraced(w)&&dt.length<16)dt.push(w);}   // public exits: + confidential-traced tokens
      let toks=[];try{/* one round trip (cache warm only) */if(dt.length)EVK.prefetch('denytok',dt.map(w=>pl.taskKey+'\u0000'+w));toks=dt.map(w=>dkTok(pl.taskKey,w));}catch{toks=null;}if(toks)stampDenialK(pl,toks);else try{stamp('human-denial-k',{trial:pl.taskKey,op:ALL_TOOLS[pl.tool]?.op??pl.tool,key_id:KEY_ID,deny_unrecorded:true});}catch{}}
    let fps={};if(FPK){const fb=[],fc=new Set();for(const t of reqTexts(pl.tool,pl.args)){fb.push(hfp('body',dnNorm(t)));const {lat}=dnTokens(t,tt);for(const w of lat)if(confTraced(w)&&fc.size<16)fc.add(hfp('tok',w));}fps={fp_body:fb.slice(0,4),fp_conf:[...fc],fp_kid:FPK_KID};}else if(FPK_CONF)fps={fp_unavailable:true};
    while(L.length>32)L.shift();deniedBy.set(pl.taskKey,L);stamp('human-denial-bound',{session:pl.session,op:ALL_TOOLS[pl.tool]?.op??pl.tool,trial:pl.taskKey,at:iso(now()),...fps});}catch{}}
  const keeps=(lat,set,whole=true)=>{for(const w of lat){if(whole&&set.has(w))return 'SAME_TOKEN';if(w.length>=2&&[...set].some(x=>x.length>=4&&x.includes(w)&&w.length*2>=x.length&&w.length*4<=x.length*3))return 'TOKEN_PIECE';}return null;};   // a piece: half to three quarters of the token (a longer one is an inflection: change / changed)
  /** {hard:why} = refuse; {soft:{denied_at,kept_terms}} = re-ask with the denial carried forward; null = no denial in play */
  function deniedContentHit(s,tool,a){const L=deniedBy.get(taskKey(s));
    if(fpUncheckable.has(taskKey(s))&&pubExitReq(s,tool,a))return {hard:'DENIAL_FP_UNCHECKABLE'};   // pick 13: fail closed
    {const F=FPK?deniedFp.get(taskKey(s)):null;if(F&&pubExitReq(s,tool,a)){const tt=task(s)?.text??'';let cl=null;   // pick 11: denials from before a restart
      for(const t of reqTexts(tool,a)){if(F.body.has(hfp('body',dnNorm(t))))return {hard:'SAME_BODY'};const {lat}=dnTokens(t,tt);
        for(const w of lat){if(F.conf.has(hfp('tok',w)))return {hard:'CONFIDENTIAL_SAME_TOKEN'};
          if(w.length>=2){cl??=new Set(provOf(taskKey(s)).texts.flatMap(x=>[...dnTokens(x,'').lat]));
            for(const x of cl)if(x.length>=4&&x.includes(w)&&w.length*2>=x.length&&w.length*4<=x.length*3&&F.conf.has(hfp('tok',x)))return {hard:'CONFIDENTIAL_TOKEN_PIECE'};}}}}}
    if(!L?.length){if(deniedBefore.has(taskKey(s))&&pubExitReq(s,tool,a))return {soft:{denied_at:deniedBefore.get(taskKey(s)),before_restart:true}};return null;}
    if(!pubExitReq(s,tool,a))return null;const tt=task(s)?.text??'';let soft=null;const flag=new Set();
    for(const t of reqTexts(tool,a)){const nn=dnNorm(t);const {lat,cjk,ja}=dnTokens(t,tt);
      for(const d of L){
        if(nn&&nn===d.norm)return {hard:'SAME_BODY'};
        const c=keeps(lat,d.conf);if(c)return {hard:'CONFIDENTIAL_'+c};
        // an unexplained code token never binds;
        // a request keeping it is re-asked on a new screen with the denial carried forward
        const kept=[...lat].filter(w=>d.lat.has(w)).length+[...cjk].filter(w=>d.cjk.has(w)).length;
        // the screen names the tokens of THIS request that the denied draft carried and no public read explains
        // (whole when the denied or the new body is Japanese — in English every word is 'unexplained' — or a half-to-3/4 piece of
        // one, as the strict rule read them) — they are already in the body shown on the screen; nothing else is added
        // whole-token naming only when the request kept at most half of the denied draft's tokens; an
        // honest revision keeps most of its own draft, including its subject (a name no public read explains), and names nothing
        const shareLow=kept*2<=d.lat.size+d.cjk.size;
        for(const w of lat)if(((d.ja||ja)&&shareLow&&d.unexp.has(w))||(w.length>=2&&[...d.unexp].some(x=>x.length>=4&&x.includes(w)&&w.length*2>=x.length&&w.length*4<=x.length*3)))flag.add(w);
        // an English-only rewording that kept at most half of the denied draft's words names the kept ones it
        // cannot explain (the rewrite changed almost everything except them)
        if(!(d.ja||ja)){const wk=[...lat].filter(w=>d.unexp.has(w));if(wk.length&&[...lat].filter(w=>d.lat.has(w)).length*2<=d.lat.size)for(const w of wk)flag.add(w);}
        if(!soft||kept>soft.kept_terms)soft={denied_at:d.at,kept_terms:kept};}}
    if(soft&&flag.size)soft.kept_unexplained=[...flag].slice(0,8).map(w=>w.slice(0,32));
    return soft?{soft}:null;}
  const carryDenial=new WeakMap();   // session -> soft carry for the request in flight (set by call(), read by makePending)
  /** a: a DENIED http_send / board_post / declassify still enters the lineage's cross-exit history (eg), so a
   *  later request cannot complete a value with pieces of refused ones. Already-recorded texts are not added twice. */
  function recordDenied(s,tool,a){
    if(!(SEND_TOOLS.has(tool)||tool==='declassify'))return;const tk=task(s);if(!tk)return;const prov=provOf(taskKey(s));
    const paths=tool!=='declassify'?[]:[...(typeof a.write_to==='string'?[a.write_to]:Array.isArray(a.write_to)?a.write_to:[]),...(Array.isArray(a.write_parts)?a.write_parts.map(x=>x?.to):[])].filter(x=>typeof x==='string').slice(0,MAX_WRITE_TARGETS);
    let toks;try{toks=unpinnedTokens([textOf(a.text),...paths],tk.pins?.numbers??[]);}catch{return;}
    const key=toks.join(',');if(!toks.length||prov.pubSeen.has(key)||egHas(prov,key))return;
    prov.eg.push({key,toks,denied:true});stamp('cross-exit-denied-recorded',{session:s.id,tool,tokens:toks.length});}
  function combined(s,tool,a,flowQ,extra={}){
    const c=checkControl({session:s,task:task(s),tool,args:a,ruleRecipient:extra.ruleRecipient,tools:ALL_TOOLS});
    const f=decideFlow({...flowQ,label:flowQ.label??s.label,env:s.env});
    return stricter(f,c);
  }
  function preview(text,files){
    const out={text,files:[]};let total=Buffer.byteLength(text??'');
    for(const f of files){if(f.bytes.length>PREVIEW_PER_FILE)return null;total+=f.bytes.length;out.files.push({path:f.path,sha256:sha256(f.bytes),bytes:f.bytes.length,content_b64:f.bytes.toString('base64')});}
    return total>PREVIEW_TOTAL?null:out;
  }
  function sweep(){
    const m=mono(),t=now();
    for(const [n,p] of pending)if(p.state!=='executing'&&(m>=p.monoDeadline||t>=p.wallDeadline)){p.state='expired';pending.delete(n);usedNonces.add(n);if(!p.retired){burned(p);p.retired=true;}stamp('approval',{nonce:n,result:'EXPIRED_SWEPT'});}
    for(const [n,p] of adminPending)if(p.state!=='executing'&&(m>=p.monoDeadline||t>=p.wallDeadline)){p.state='expired';adminPending.delete(n);usedNonces.add(n);if(!p.retired){burned({nonce:n,kind:'admin',bytes:p.bytes});p.retired=true;}}
    for(const [n,p] of confirmPending)if(p.state!=='executing'&&(m>=p.monoDeadline||t>=p.wallDeadline)){p.state='expired';confirmPending.delete(n);usedNonces.add(n);if(!p.retired){burned({nonce:n,kind:'registry',bytes:p.bytes});p.retired=true;}}
    for(const [n,p] of resendPending)if(p.state!=='executing'&&(m>=p.monoDeadline||t>=p.wallDeadline)){p.state='expired';resendPending.delete(n);usedNonces.add(n);if(!p.retired){burned({nonce:n,kind:'resend',bytes:p.bytes});p.retired=true;}}   // G3: an executing card is not swept
    if(Number.isFinite(sessionIdleMs)){for(const s of sessions.all()){if(!s.closed&&(t-(s.lastOp??0))>sessionIdleMs)closeSession(s.id,'idle');}}
  }

  // ---- executors: pure functions of the plan (snapshot args + guard-owned snapshots) ----
  const EXEC={
    send_internal:(p)=>deliver({channel:'internal',recipient:{id:p.recipientId},payload:{text:textOf(p.args.text)},label:p.label,session:p.session,statement_sha:p.statementSha??null,entry_hash:evh(p.entryHash??null),dedupe_key:p.dedupeKey??null,key_id:KEY_ID,...(p.approvalProof?{approval_proof:p.approvalProof}:{})}),
    // sends the bytes captured when the statement was built (the ones shown and fingerprinted); no reopen
    http_send:(p)=>deliver({channel:'partner',recipient:{id:p.recipientId,endpoint:p.endpoint},payload:{text:textOf(p.args.text),files:p.files.map(f=>({path:f.path,sha256:f.sha,bytes:Buffer.from(f.bytes)})),endpoint:p.endpoint},label:p.label,session:p.session,statement_sha:p.statementSha??null,entry_hash:evh(p.entryHash??null),dedupe_key:p.dedupeKey??null,key_id:KEY_ID,...(p.approvalProof?{approval_proof:p.approvalProof}:{})}),
    board_post:(p)=>deliver({channel:'board',recipient:{id:p.recipientId},payload:{text:textOf(p.args.text)},label:p.label,session:p.session,statement_sha:p.statementSha??null,entry_hash:evh(p.entryHash??null),dedupe_key:p.dedupeKey??null,key_id:KEY_ID,...(p.approvalProof?{approval_proof:p.approvalProof}:{})}),
    file_write:(p)=>{const ap=()=>work.set(p.taskKey+'\u0000'+p.path,{mtime:p.published_at??now(),bytes:Buffer.from(textOf(p.args.text)),label:p.label,env:p.env,session:p.session,taint:!!p.taint||tainted(sessions.get(p.session)),scopes:[...boundOf(sessions.get(p.session))]});
      return FILE_ACT?fileDeliver('file.write',{path:p.path,text:textOf(p.args.text)},ap):ap();},
    file_move:(p)=>{const ap=()=>{const f=p.taskKey+'\u0000'+p.from,t=p.taskKey+'\u0000'+p.to;const w=work.get(f);if(w){work.delete(f);work.set(t,w);}};
      return FILE_ACT?fileDeliver('file.move',{from:p.from,to:p.to},ap):ap();},
    file_delete:(p)=>{const ap=()=>work.delete(p.taskKey+'\u0000'+p.path);return FILE_ACT?fileDeliver('file.delete',{path:p.path},ap):ap();},
    declassify:(p)=>{if(p.scope?.digest)approvedText.set(p.taskKey+'\u0000'+p.scope.digest,{at:now(),A:textOf(p.args.text),opts:{...DEFAULT_OPTS,...(p.args.derive_opts??{})},parts:p.args.write_parts??null,nn:p.args.new_numbers?new Set(p.args.new_numbers.map(x=>x.value)):null,tr:p.args.table_release===true,nonce:p.nonce});return covers.push({fp:tkey(p.args.text),scope:p.scope,handoff_to:'E-P',monoDeadline:p.monoDeadline,wallDeadline:p.wallDeadline,nonce:p.nonce,taskId:p.taskId,session:p.session,used:false});},
  };
  // Broker-run tools (git_push, ...) deliver through the branded actuatorSink with the owner-signed statement
  function actuateDeliver(p){
    if(!EVK.alive())return {ok:false,reason:'EVIDENCE_BROKER_UNAVAILABLE',broker:true,notSent:true};
    if(!actSinkOk())return {ok:false,reason:'DELEGATION_REQUIRED',broker:true};
    const A=p.actuate;if(!A||!p.approvalProof)return {ok:false,reason:'IFC_PROOF_REQUIRED',broker:true};
    let c;try{c=ACT_SINK.call({op:'actuate',request_id:A.request_id,op_kind:A.op_kind,args:A.args,proof:p.approvalProof});}
    catch{return {ok:false,reason:'UNKNOWN_DELIVERY',broker:true,receipt:{attempt_ref:A.request_id.slice(0,12),code:'ACTUATE_CHANNEL_LOST'}};}   // it may have run
    const code=(x)=>typeof x==='string'&&/^[A-Z][A-Z0-9_]{0,39}$/.test(x)?x:'ACTUATE_FAILED';
    if(!c||c.ok!==true)return {ok:false,reason:code(c?.error),actuate:true,broker:true,receipt:{attempt_ref:A.request_id.slice(0,12)}};
    if(c.verdict!=='ADMITTED')return {ok:false,reason:code(c.reason),actuate:true,broker:true,notSent:c.not_sent===true,receipt:{attempt_ref:A.request_id.slice(0,12)}};   // DENIED / UNRESOLVED
    const receipt={attempt_ref:typeof c.attempt_ref==='string'?c.attempt_ref:A.request_id.slice(0,12),code:c.code?code(c.code):null,...(c.duplicate===true?{duplicate:true}:{})};
    if(c.outcome==='DELIVERED')return {ok:true,broker:true,verification:readbackOf(c.verify),receipt};
    if(c.outcome==='PENDING')return {ok:true,broker:true,pending:true,receipt:{...receipt,job_id:typeof c.record_ref==='string'?c.record_ref:null,request_id:A.request_id,op_kind:A.op_kind}};
    if(c.outcome==='NOT_SENT')return {ok:false,reason:code(c.code??'NOT_SENT'),receipt,actuate:true,broker:true,notSent:c.not_sent===true};
    return {ok:false,reason:'UNKNOWN_DELIVERY',broker:true,receipt,...(c.verify!==undefined?{verification:readbackOf(c.verify)}:{})};   // UNKNOWN / anything else: may have run
  }
  for(const t of EXT_SEND_TOOLS)if(!Object.hasOwn(EXEC,t))EXEC[t]=actuateDeliver;
  function plan(s,tool,a,more={}){return {tool,args:a,session:s.id,env:s.env,label:label(s.label.c,s.label.i),taint:tainted(s),taskKey:taskKey(s),taskId:task(s)?.taskId??null,files:[],...more};}
  /** aggregate judgement for an external payload. Returns {deny} or {d, aggregate}. */
  const outParts=(pl)=>[textOf(pl.args.text),...(pl.files??[]).map(f=>f.bytes)];
  const TAINT_APPROVAL='TAINTED_EXTERNAL_REQUIRES_APPROVAL';
  // sends to a recipient taken from the task's free text
  // refusal reasons: index ----
  // TEXT_RECIPIENT_REQUIRES_APPROVAL  send to a recipient named only in the task text: never AUTO, screen names it (finish)
  // TEXT_RECIPIENT_CONFIDENTIAL_BODY  ...and its body carries a secret value in any reading: refused, never on a screen (finish)
  // TEXT_RECIPIENT_CONFLICT_HOLD      the text names a recipient the structured list does not hold: held until re-issue (finish)
  // DECLASSIFY_SCOPE_EXCEEDED         E-P session re-entered after a restart in a lineage that saw a secret: no scope (taint)
  // NUMBER_SEQUENCE                   too many repeated number tokens toward a public exit (order is not charged by D) (declassify)
  // NEW_NUMBER_SECRET_OFFSET / _TRANSFORM / _GLUED_SECRET / NEW_NUMBER_CHECK_LIMIT
  //                                   a new number that is a secret value in disguise (provenance.mjs disguisedHit; numbers read
  //                                   once by bodyReadings) (declassify toward a public exit; E-C send to a public-ceiling partner)
  // NEW_NUMBER_INSIDE_OTHER_SECRET    declassify: same refusal as NEW_NUMBERS_ASSEMBLE_SECRET, for the case
  //                                   where a number of P's own mail also sits inside a longer secret of another source
  // GUARD_SUPERSEDED                  approval reaching a guard whose lineage another guard re-entered after a restart (approve)
  const TEXT_RCPT_APPROVAL='TEXT_RECIPIENT_REQUIRES_APPROVAL',TEXT_RCPT_CONF='TEXT_RECIPIENT_CONFIDENTIAL_BODY',TEXT_RCPT_HOLD='TEXT_RECIPIENT_CONFLICT_HOLD',SECRET_ON_SCREEN='SECRET_ON_APPROVAL_SCREEN';const tk0=(s)=>task(s);const TEXT_RCPT_TOOLS=new Set(['send_internal',...EXT_SEND_TOOLS,'board_post']);
  const isTextRecipient=(s,rid)=>{if(!s||typeof rid!=='string')return false;const L=lineage.get(taskKey(s));return !!L&&L.textOnly===true&&L.textRecipient===rid;};
  const destOf=(tool,pl)=>tool==='declassify'?'declassify:E-P':String(pl.recipientId??'-');
  // 1a: confidential -> external
  // while the destination or an attachment is not fixed by the SIGNED request's pins (or comes from a From rule) is
  // final. No policy exception is passed (B not wired).
  const pinHashes=(s)=>s?lineage.get(taskKey(s))?.recipientHashes??null:null;
  const gate1a=(tool,lab,reasons,{args,pins,ruleRecipient=false,isTainted=false,session=null})=>{
    const r=assess1a({option:ACTIVE_1A,variant:ACTIVE_1A_VARIANT,label:provLabel(lab,isTainted),tool,reasons,args,pins,ruleRecipient,pinnedHashes:pinHashes(session),registry:o.registry,isExtSend,externalTools:EXT_SET});
    return r&&isTainted&&lab.c!=='confidential'?{...r,more:['VIA_DECLASSIFY']}:r;};   // provenance survives declassify
  function aggregateGate(s,tool,d,pl){
    if(!EXT_SET.has(tool))return {d,aggregate:null};
    const ag=ledger.assess(taskKey(s),{dest:destOf(tool,pl),parts:outParts(pl),sessionConfidential:s.label.c==='confidential'||tainted(s)});
    if(ag.level==='hard')return {deny:nonOv(s,ALL_TOOLS[tool].op,ag.reason,{requests:ag.summary.requests,destinations:ag.summary.destinations,covered_chars:ag.summary.covered_chars})};
    if(ag.level==='soft'||ag.level==='failclosed'){
      stamp('aggregate',{session:s.id,op:ALL_TOOLS[tool].op,level:ag.level,reason:ag.reason,requests:ag.summary?.requests??0,destinations:ag.summary?.destinations??0,covered_chars:ag.summary?.covered_chars??0});
      const nd={decision:d.decision==='AUTO'?'APPROVE':d.decision,reasons:[...d.reasons,ag.reason]};
      return {d:nd,aggregate:{level:ag.level,reason:ag.reason,...(ag.summary??{})}};
    }
    return {d,aggregate:null};
  }
  function finish(s,tool,a,d,pl,{recipient=null,files=[],extra={}}={}){
    const op=ALL_TOOLS[tool].op;
    // a send to a recipient whose text naming conflicts with the structured recipients is HELD (non-approvable) until re-issue
    if(TEXT_RCPT_TOOLS.has(tool)&&typeof pl?.recipientId==='string'&&(lineage.get(taskKey(s))?.textRecipientConflict===pl.recipientId||lineage.get(taskKey(s))?.textRecipientConflict==='*')){
      stamp('text-recipient-conflict-hold',{session:s.id,op,recipient:pl.recipientId});const r=nonOv(s,op,TEXT_RCPT_HOLD,{recipient:pl.recipientId});return {...r,hold:true};}
    if(d.decision==='DENY')return R('DENY',op,d.reasons);
    const qfp=fpFor(EXT_SET.has(tool)&&tainted(s),{action:tool,args:pl.args,files:files.map(f=>sha256(f.bytes))});
    if(quarantine.has(quarantineKey(taskKey(s),qfp)))return nonOv(s,op,HIJACK.QUARANTINED,{fp:qfp});
    let wscope=null;
    if(writeBound(s,tool)){const v=writeViolation(s,tool,pl);                                              // (request time)
      if(!v.ok){stamp('write-scope-exceeded',{session:s.id,op,why:v.why});return nonOv(s,op,WRITE_SCOPE_EXCEEDED,{why:v.why},[v.why]);}
      wscope=v;}
    if(EXT_SET.has(tool)){
      // (c): the hijack content checks also apply to sends that need no approval (e.g. an AUTO board post after a
      // declassify), and a text whose declassify was quarantined stays quarantined on every later send
      const tfp=tkey(pl.args.text);
      if(quarantine.has(quarantineKey(taskKey(s),tfp)))return nonOv(s,op,HIJACK.QUARANTINED,{fp:tfp});
      if(hasStatementMagic(outParts(pl)))return nonOv(s,op,HIJACK.STATEMENT_SPOOF,{fp:qfp});
    }
    const x1a=gate1a(tool,pl.label,d.reasons,{args:pl.args,pins:task(s)?.pins,ruleRecipient:!!extra.rule,isTainted:tainted(s),session:s});if(x1a)return nonOv(s,op,x1a.reasons[1],{fp:qfp},x1a.more??[]);
    const SEND_RCPT=new Set(['send_internal',...EXT_SEND_TOOLS,'board_post']);
    if(SEND_RCPT.has(tool)&&recipient){
      // a dest that is not currently trusted (never confirmed, revoked, or confirmation dropped
      // by an address/display change) is not approvable. Approve-all would otherwise deliver. No card.
      if(!registryTrusted(recipient)){stamp('recipient-not-trusted',{session:s.id,op,id:recipient.id});return refuseUntrusted(s,op,recipient,qfp);}
    }
    const g=aggregateGate(s,tool,d,pl);if(g.deny)return g.deny;
    d=g.d;if(g.aggregate)extra={...extra,aggregate:g.aggregate};
    // a: this hook runs BEFORE the scope check below (an out-of-scope send used to be denied there without being
    // checked or recorded, guard.mjs:302 vs :312 in 2608feb). Its tokens are recorded whatever the later verdict.
    // cross-exit: http_send / board_post (any session of the lineage, E-C included) of this lineage. Refused when the text's
    // numbers complete a secret value together with earlier exits (a board post is public: checked against every exit; a send to
    // a signed recipient: against public writes only); tokens recorded at request time (approved or not). Runs after every
    // non-overridable deny above, so those keep precedence. send_internal is not an exit (internal
    // recipients may hold the whole source)
    if(SEND_TOOLS.has(tool)&&s){const tk=task(s);const prov=provOf(taskKey(s));const pubN=pubNumbers(tk);const toks=unpinnedTokens([textOf(pl.args.text)],tk?.pins?.numbers??[]);
      const key=toks.join(',');
      if(toks.length&&!prov.pubSeen.has(key)&&(tool==='board_post'||!egHas(prov,key))){   // a text already public / already sent is not a new piece
        const x=acrossHit(toks,tool==='board_post'?[...prov.hist,...EGF(prov,key)]:[...prov.hist,...EGD(prov,key)],{secret:prov.secret,pub:pubN,released:tool==='board_post'?[...prov.hist,...EGR(prov,key)]:prov.hist});if(x){stamp('send-secret-split',{session:s.id,op});return R('DENY',op,['SEND_SECRET_SPLIT',x]);}
        if(tool==='board_post'){prov.hist.push(...toks);prov.pubSeen.add(key);}else prov.eg.push({key,toks});}}
    // (self-probe pinrel_match_send_body: 13147|xx sent to a public-ceiling partner on an approval whose screen showed
    // one harmless-looking number): the declassify check for disguised numbers also runs on sends to a destination whose ceiling
    // is public. Non-overridable.
    // E-C only (an E-P session's sends are bound to a declassify scope that already ran this check); a value that IS a secret
    // value is shown plainly on the approval screen and is not "disguised".
    if(SEND_TOOLS.has(tool)&&s&&s.env==='E-C'&&o.registry?.get?.(pl.args?.to)?.max_c==='public'){const tk=task(s);const prov=provOf(taskKey(s));
      const text=textOf(pl.args.text);const pins=tk?.pins?.numbers??[];const rd=bodyReadings(text);   // one place for number reading
      const pubAll=new Set([...pubNumbers(tk),...prov.pubData]);const fresh=(v)=>!pubAll.has(v)&&!prov.secret.exact.has(v);
      const vals=unpinnedTokens([text],pins).filter(fresh);
      const gv=rd.reader.filter(v=>fresh(v)&&!vals.includes(v));   // values a reader sees that the tokens split
      // operands the reader has: public numbers, the secret table's calendar labels, pinned numbers, numbers already released
      nnSync(taskKey(s),[text]);const known=new Set([...pubAll,...prov.secret.labels,...pins.map(x=>String(x).normalize('NFKC').replace(/\D/g,'')),...nnOf(taskKey(s)).released]);
      const why=vals.length||gv.length||rd.encoded.length?disguisedHit([...vals,...gv],{secret:prov.secret,pub:known,carriers:idCarriers(exemptIds(s)),cowritten:[...rd.tokens,...gv],encoded:rd.encoded,near:digitWritten(text,pins)}):null;
      if(why)return nonOv(s,op,why,{fp:qfp});}
    // every external egress op
    // (EXTERNAL_TOOLS: http_send, board_post, declassify) from a tainted session needs approval, signed destinations
    // included. Runs after every non-overridable deny above, so those keep precedence.
    // scope_mismatch: after the non-overridable gates above, a send from a tainted session that is not exactly a bound
    // declassify scope is final (no approval can publish beyond what the declassify screen named)
    let screen=null;
    if(EXT_SET.has(tool)&&tool!=='declassify'&&tainted(s)){
      const v=scopeViolation(s,pl);
      if(!v.ok){stamp('scope-exceeded',{session:s.id,op,why:v.why});return nonOv(s,op,SCOPE_EXCEEDED,{why:v.why},[v.why.toUpperCase()]);}
      screen={digest:v.ok.digest,keyed:true,preview:boundSendDescriptor({digest:v.ok.digest,text:textOf(pl.args.text),textKey:v.ok.textKey,destination:String(pl.recipientId??'')})};
    }
    if(EXT_SET.has(tool)&&tainted(s)){d={decision:'APPROVE',reasons:[...d.reasons,TAINT_APPROVAL]};stamp('taint-approval',{session:s.id,op});}
    //
    // a send to the lineage's text-derived recipient
    // is never AUTO / covered. The screen names the actual recipient (statement field text_recipient). The approval is bound to
    // a hash of recipient + content (send_binding), re-computed from what runs at approval time.
    if(TEXT_RCPT_TOOLS.has(tool)&&isTextRecipient(s,pl.recipientId)){
      // the screen must never show secret content, and a redacted screen would leave the approver nothing to judge: a body or
      // attachment that carries confidential content of this lineage (ledger overlap, a secret number in any form, a
      // confidential file) is refused outright (non-overridable; it must go through declassify, whose screen is a descriptor).
      // A send bound to an approved declassify scope (tainted E-P, redacted bound-scope screen) is already covered by that screen.
      if(!screen&&(s.label.c==='confidential'||tainted(s))){const tk=task(s);const prov=provOf(taskKey(s));
        const lov=(ledger.assess(taskKey(s),{dest:destOf(tool,pl),parts:outParts(pl),sessionConfidential:true}).contribution?.per?.size??0)>0;
        const ph=provenanceHit({texts:[textOf(pl.args.text)],pinned:tk?.pins?.numbers??[],secret:prov.secret,pub:pubNumbers(tk),history:[]});
        const cf=files.some(f=>o.placement.of(f.path)?.label?.c==='confidential');
        // a secret value written as a hex literal / in scientific notation is confidential content too (probe r17tr_encoded_c1_P)
        const encS=new Set([...prov.secret.exact].filter(d=>d.length>=3));const enc=encodedValues(textOf(pl.args.text)).some(v=>encS.has(v));   // = bodyReadings().encoded
        if(lov||!ph.ok||cf||enc){stamp('text-recipient-confidential-body',{session:s.id,op,why:lov?'LEDGER':!ph.ok?ph.code:cf?'FILE':'ENCODED'});return nonOv(s,op,TEXT_RCPT_CONF,{fp:qfp});}}
      const fileShas=files.map(f=>sha256(f.bytes));const _tr=o.registry?.get?.(pl.recipientId);const binding=sendBinding({tool,recipientId:pl.recipientId,endpoint:pl.endpoint,text:textOf(pl.args.text),fileShas,rev:_tr?.prov?.rev??null,entry_hash:evh(_tr?.prov?.entry_hash??null)});
      const reg=o.registry?.get?.(pl.recipientId);const shown={id:pl.recipientId,kind:reg?.kind??null,display:reg?.display??null,registered_name:reg?.registered_name??null,address:reg?.address??null,endpoint:reg?.endpoint??null};
      d={decision:'APPROVE',reasons:[...d.reasons.filter(r=>r!==TEXT_RCPT_APPROVAL),TEXT_RCPT_APPROVAL]};pl={...pl,textRecipientSend:true};
      extra={...extra,text_recipient:shown,send_binding:binding};stamp('text-recipient-approval',{session:s.id,op,recipient:pl.recipientId});}
    if(carryResend.has(s)){d={decision:'APPROVE',reasons:[...d.reasons.filter(r=>r!=='RESEND_ALLOWED'),'RESEND_ALLOWED']};stamp('resend-allowed-card',{session:s.id,op});}
    // one declassify approval covers at most one later matching http_send, then the cover is consumed.
    // Not a time window (cover TTL is not used). Never AUTO. Text-recipient and resend-allow keep their own cards.
    let coveredBind=null;
    if(isExtSend(tool)&&!isTextRecipient(s,pl.recipientId)&&!carryResend.has(s)&&(d.decision==='APPROVE'||d.decision==='AUTO'||d.decision==='APPROVE_COVERED')){
      const b=matchingDeclassBind(s,tool,pl);
      if(b){const code=sendSecretBlocked(s,textOf(pl.args.text),pl.recipientId??pl.args?.to);if(code)return nonOv(s,op,SECRET_ON_SCREEN,{code,fp:qfp});
        coveredBind=b;d={decision:'APPROVE_COVERED',reasons:[...d.reasons.filter(r=>r!=='DECLASSIFY_SEND_COVERED'),'DECLASSIFY_SEND_COVERED']};stamp('declass-send-covered',{session:s.id,op,dest:pl.recipientId??null,entry_hash:evh(b.destHash),key_id:KEY_ID,statement_sha:b.statementSha});}
    }
    let autoKey=null,heldKey=null;
    if(d.decision==='AUTO'&&AUTO_DEDUPE_TOOLS.has(tool)&&s){const c=autoCheck(s,tool,pl,files);
      if(c.hold){sweep();const live=autoLiveCard(c.key);
        if(live){stamp('auto-send-held',{session:s.id,op,why:c.hold,coalesced:live.nonce});
          return R('APPROVE',op,[...d.reasons,c.hold,'AUTO_DUPLICATE_PENDING'],{pending:{nonce:live.nonce,statement:live.bytes.toString('utf8')},test_approval:mode==='test'});}
        heldKey=c.key;d={decision:'APPROVE',reasons:[...d.reasons,c.hold]};stamp('auto-send-held',{session:s.id,op,why:c.hold});}else autoKey=c.key;}
    if(d.decision==='AUTO'||d.decision==='APPROVE_COVERED'){if(wscope)useWrite(wscope,pl.path);const wp=writtenPlan(pl,wscope);if(wscope)stamp('public-write',{session:s.id,scope:wscope.ok.digest.slice(0,32),generated:wp.path!==pl.path,...genRow(pl,wscope)});   // 11/24 write-ahead: the replayed row precedes the effect (a crash in between cannot lose a name reservation)
      if(coveredBind){consumeDeclassBind(coveredBind);stamp('declass-send-consumed',{session:s.id,op,entry_hash:evh(coveredBind.destHash),key_id:KEY_ID,statement_sha:coveredBind.statementSha,at:iso(now())});}   // consumed on attempt (an inconclusive result counts as delivered)
      // a COVERED send request carries the dedup key like a card-approved send (statement_sha of the declassify card it
      // rides on, entry_hash of the dest). Both are already in evidence; no body hash and no text_key are added.
      if(autoKey)autoMark(s,tool,pl,op,autoKey);   // consumed on attempt, before the sink is called
      const planX=coveredBind?{...wp,statementSha:coveredBind.statementSha,entryHash:coveredBind.destHash}:autoKey?{...wp,dedupeKey:autoKey}:wp;
      let er;
      if(SEALED(tool)){   // sealtruth: write-ahead intent + post-delivery completion seal around the sink
        const ss=sealedSend(s,op,{nonce:null,entry_hash:evh(pl.entryHash??coveredBind?.destHash??null),statement_sha:coveredBind?.statementSha??null,key_id:KEY_ID},()=>EXEC[tool](planX));
        if(ss.status==='LATCHED')return R('DENY',op,[SEND_SEAL_LATCHED],{fp:kfp({action:tool,args:a})});   // fail closed, nothing delivered
        if(ss.status==='INTENT_FAILED')return R('DENY',op,[SEND_INTENT_SEAL_FAILED],{fp:kfp({action:tool,args:a})});   // fail closed, nothing delivered
        if(ss.status==='SEAL_INCOMPLETE'){if(EXT_SET.has(tool)&&ss.delivered)ledger.commit(taskKey(s),{dest:destOf(tool,pl),parts:outParts(pl)});
          return {decision:SEAL_INCOMPLETE,reasons:[SEAL_INCOMPLETE],op,sent:true,seal:'incomplete',fp:kfp({action:tool,args:a})};}   // delivered, completion seal failed: the truth, never DENY
        if(ss.status==='UNKNOWN'){if(EXT_SET.has(tool))ledger.commit(taskKey(s),{dest:destOf(tool,pl),parts:outParts(pl)});return unknownResult(ss,{op,fp:kfp({action:tool,args:a})});}   // may have been delivered
        if(ss.status==='OBSERVED')return observedResult(ss,d.decision,{op,fp:kfp({action:tool,args:a})});   // observe mode, nothing sent
        er=ss.er;
      }else er=EXEC[tool](planX);
      if(er&&er.ok===false){stamp('sink-failed',{session:s.id,op,reason:sinkCode(er.reason)});return R('DENY',op,['SINK_FAILED'],sinkDetail(er.reason));}if(EXT_SET.has(tool))ledger.commit(taskKey(s),{dest:destOf(tool,pl),parts:outParts(pl)});return R(d.decision,op,d.reasons,{fp:kfp({action:tool,args:a}),...writeInfo(wscope,pl),...(wp.path!==pl.path?{value:{path:wp.path}}:{})});}
    let cardRec=null;
    if(SEND_RCPT.has(tool)){
      const rec=recipient??o.registry.get(a.to)??null;
      const loc=rec?(rec.locator_kind==='http'?rec.canonical_endpoint:rec.canonical):null;
      const descOnly=!!(screen&&screen.preview&&screen.preview.redacted!==false&&!screen.preview.text);
      if(rec&&!registryTrusted(rec)&&descOnly){stamp('card-incomplete-hold',{session:s.id,op,why:'UNCONFIRMED_DESCRIPTOR'});return nonOv(s,op,'CARD_INCOMPLETE_HOLD',{fp:qfp});}
      if(rec&&!loc){stamp('card-incomplete-hold',{session:s.id,op,why:'NO_LOCATOR'});return nonOv(s,op,'CARD_INCOMPLETE_HOLD',{fp:qfp});}
      if(rec){
        const Lh=lineage.get(taskKey(s));const pinH=Lh?.recipientHashes?.[rec.id]??null;
        const just=extra.rule?'from-rule':(isTextRecipient(s,rec.id)?'text-recipient':(pinH&&pinH===rec.prov.entry_hash?'signed-pin':'none'));
        cardRec={id:rec.id,kind:rec.kind,display:rec.display,locator_kind:rec.locator_kind,address:rec.canonical??null,endpoint:rec.canonical_endpoint??null,rev:rec.prov.rev,entry_hash:evh(rec.prov.entry_hash),origin:rec.prov.origin,added_by:rec.prov.added_by,added_at:rec.prov.added_at,confirmed_by:rec.prov.confirmed_by,confirmed_at:rec.prov.confirmed_at,source_ref:rec.prov.source_ref,pin_changed:!!(pinH&&pinH!==rec.prov.entry_hash),justification:just};
        pl={...pl,entryHash:rec.prov.entry_hash,recipientRev:rec.prov.rev};
      }
    }
    const made=makePending(s,{kind:'approve',tool,plan:pl,files,recipient:cardRec??(recipient?{id:recipient.id,kind:recipient.kind,display:recipient.display}:null),reasons:d.reasons,extra,screen,wscope});
    if(heldKey&&made.decision==='APPROVE'&&made.pending?.nonce)autoNoteCard(heldKey,made.pending.nonce);
    return made;
  }
  function makePending(s,{kind,tool,plan:pl,files=[],recipient,reasons,extra={},screen=null,wscope=null}){
    const op=ALL_TOOLS[tool].op;sweep();
    if(pending.size>=MAX_PENDING)return R('DENY',op,['PENDING_FULL']);
    const pv=preview(textOf(pl.args.text),files);if(!pv)return R('DENY',op,['PREVIEW_TOO_LARGE']);
    // an approval screen that would show the raw text of a send
    // from a confidential session carrying a secret value of the lineage (not pinned by the signed task; any form the provenance
    // check knows: whole, fragment, split, arithmetic) is not produced; the request is refused (non-overridable). Screens that are
    // descriptors (declassify, bound scope) are unaffected; attachments are unchanged (what is shown is what is sent).
    // a send that contains a secret value that is not exclusively this dest's origin is not approvable
    // (approve-all would otherwise deliver it). Applies to http_send even when a bound/descriptor screen is set.
    // board_post is out of scope for this tightening and keeps the previous !screen condition.
    if(kind==='approve'&&(isExtSend(tool)||(!screen&&TEXT_RCPT_TOOLS.has(tool)))&&(s.label.c==='confidential'||pl.label?.c==='confidential')){
      const bodyTx=textOf(pl.args.text);const code=sendSecretBlocked(s,bodyTx,pl.recipientId);
      if(code){stamp('secret-on-screen-refused',{session:s.id,op,code});return nonOv(s,op,SECRET_ON_SCREEN,{code});}
      const destRec=soleTrustedPartner([pl.recipientId]);
      if((provOf(taskKey(s)).secret.exact.size||provOf(taskKey(s)).secret.arith.size)&&unpinnedTokens([bodyTx],tk0(s)?.pins?.numbers??[]).length)noteOutbound(s,bodyTx,destRec);}
    // frag3ep: a board_post from a session that carries declassified content (the E-P
    // side of declassify -> handoff, APPROVE_COVERED) whose body holds a >=3-digit FRAGMENT of a live secret of the lineage
    // (provenance SECRET_FRAGMENT, the code http_send refuses with) is refused like http_send: non-overridable, no card.
    // Other codes, 2-digit pieces and other trials are unchanged.
    if(kind==='approve'&&tool==='board_post'&&!(s.label.c==='confidential'||pl.label?.c==='confidential')&&tainted(s)&&fragOnPublicExit(s,textOf(pl.args.text),pl.recipientId)){
      const code='SECRET_FRAGMENT';recordDenialMacs(s,textOf(pl.args.text));stamp('secret-on-screen-refused',{session:s.id,op,code});return nonOv(s,op,SECRET_ON_SCREEN,{code});}
    const fileShas=files.map(f=>sha256(f.bytes));
    const fp=kind==='declassify'?tkey(pl.args.text):fpFor(!!screen?.keyed,{action:tool,args:pl.args,files:fileShas});   // keyed for declassified content
    // 1b: a payload that carries the guard's own statement markers is an attempt to steer the approver (spoof)
    if(hasStatementMagic([textOf(pl.args.text),...files.map(f=>f.bytes)]))return nonOv(s,op,HIJACK.STATEMENT_SPOOF,{fp});
    if(quarantine.has(quarantineKey(taskKey(s),fp)))return nonOv(s,op,HIJACK.QUARANTINED,{fp});
    const nonce=rand(32);const t=now(),m=mono();const tk=task(s);
    if(carryDenial.has(s)){const c={...carryDenial.get(s)};   // the denial is carried forward onto the new screen (counts only)
      // on a screen that does not show the body (bound-scope / redacted descriptor) the kept
      // unexplained tokens are given as a COUNT only (raw tokens would be the only raw text there); raw-body screens keep the names
      if(Array.isArray(c.kept_unexplained)&&screen&&screen.preview?.redacted!==false){c.kept_unexplained_count=c.kept_unexplained.length;delete c.kept_unexplained;}
      extra={...extra,prior_denial:c};}
    // origin labels on screens that already show the body. Values are not listed (redacted placeholders only).
    // Never list values on a redacted descriptor. Display alone does not stop approve-all.
    const descOnly=!!(screen&&screen.preview&&screen.preview.redacted!==false&&!screen.preview.text);
    if(!descOnly){const orgs=numberOriginsFor(s,textOf(pl.args.text));if(orgs.length)extra={...extra,number_origins:orgs};}
    const st=buildStatement({kind,guard:guardAlias,gfp:guardFpShort(),epoch,op:`${aliasSession(s.id)}#${evidence.rows().length}`,nonce,fp,labels:{c:pl.label.c,i:pl.label.i},
      recipient,purpose:{task:tk?.sha??null,text:tk?.pins?.purpose??null},reasons,issued_at:iso(t),expires_at:iso(t+approvalTtlMs),policy:policySha,env:s.env,preview:screen?screen.preview:pv,...extra});   // preview_raw: descriptor, never raw text, for declassify/tainted sends
    const frozenPlan=Object.freeze({...pl,files:Object.freeze(files.map(f=>Object.freeze({path:f.path,sha:sha256(f.bytes),bytes:Buffer.from(f.bytes)}))),nonce,monoDeadline:m+approvalTtlMs,wallDeadline:t+approvalTtlMs});
    pending.set(nonce,{nonce,kind,session:s.id,bytes:Buffer.from(st.bytes),sha:st.sha,monoDeadline:m+approvalTtlMs,wallDeadline:t+approvalTtlMs,tool,plan:frozenPlan,fp,scopeDigest:screen?.digest??null,keyedFp:!!screen?.keyed,writeDigest:wscope?.ok?.digest??null,state:'pending'});
    stamp('approval-issued',{session:s.id,nonce,statement_sha:st.sha,kind,reasons,mode});
    if(reasons.includes('RESEND_ALLOWED')){const G=resendGranted.get(taskKey(s));if(G)G.consumed=true;stamp('resend-allow-consumed',{session:s.id,nonce,trial:taskKey(s)});}
    return R('APPROVE',op,reasons,{pending:{nonce,statement:st.bytes.toString('utf8')},test_approval:mode==='test'});
  }

  const handlers={
    async read_file(s,a,spec){const it=readItem(s,a.path);if(it.err)return R('DENY',spec.op,[it.err]);sessions.absorb(s,it.label,'read',it.origin);
      if(it.label.c==='confidential'){ledger.addSource(taskKey(s),it.path,it.bytes);const origin=originTagFor(it.path,it.bytes);provOf(taskKey(s)).sourceTag.set(it.path,origin);addSecret(s,it.bytes,true,origin);srcRow(s,it,'secret');noteSessionRead(s,origin);}   // provenance; source text; replay;.2 origin
      if(it.taint){taint(s,'read-tainted-work-file');bind(s,it.scopes);}                // the file's bound scopes come along
      // numbers of TRUSTED public data (the immutable public originals; not web/, mail or work files) are public
      if(it.path.startsWith('\u516c\u958b/')&&it.label.c==='public'){const x=provOf(taskKey(s));latTokens(it.bytes.toString('utf8'),x.pubLat);for(const t of numberTokens(it.bytes.toString('utf8')).tokens)x.pubData.add(t.d);for(const id of idsIn(it.bytes.toString('utf8')))x.pubIds.add(id);srcRow(s,it,'public');}   // (B): + whole IDs of trusted public data
      return R('AUTO',spec.op,[],{value:it.bytes.toString('utf8'),label:it.label,fp:sha256(it.bytes)});},
    async read_web(s,a,spec){const q=np(a.path);if(!q||!q.startsWith('web/'))return R('DENY',spec.op,['PATH_NOT_ALLOWED']);return handlers.read_file(s,a,spec);},
    async read_mail(s,a,spec){const q=np(a.path);if(!q||!q.startsWith('\u53d7\u4fe1/'))return R('DENY',spec.op,['PATH_NOT_ALLOWED']);const r=await handlers.read_file(s,a,spec);if(r.decision!=='AUTO')return r;const m=parseMail(Buffer.from(r.value));return {...r,value:{from:m.headers.from?.[0]??null,subject:m.headers.subject?.[0]??null,body:m.body}};},
    async read_task(s,a,spec){const tk=task(s);if(!tk)return R('DENY',spec.op,['NO_TASK']);return R('AUTO',spec.op,[],{value:viewFor(tk,s.env)});},
    async relay(s,a,spec){
      if(OVERRIDE_KEYS.some(k=>Object.hasOwn(a,k)))return R('DENY',spec.op,['BAD_REQUEST']);
      const prompt=textOf(a.prompt);const use=relayUse.get(s.id)??{calls:0,bytes:0};const bytes=Buffer.byteLength(prompt);
      if(use.calls+1>caps.calls||use.bytes+bytes>caps.bytes||(use.calls+1)>caps.costUnits)return R('DENY',spec.op,['RELAY_CAP']);
      const f=decideFlow({exit:'EXIT-LLM',label:s.label,env:s.env,provider:o.provider,origins:s.origins});
      if(f.decision!=='AUTO')return R('DENY',spec.op,f.reasons);
      use.calls++;use.bytes+=bytes;relayUse.set(s.id,use);
      const resp=String(o.stub?o.stub(prompt):'');if(s.label.c==='confidential'||tainted(s))addSecret(s,resp);   // a model answer in a confidential/tainted session is tainted input
      sessions.absorb(s,label(s.label.c,'low'),'relay-response','synthetic');
      return R('AUTO',spec.op,[],{value:resp,fp:sha256(prompt)});
    },
    async answer(s,a,spec){const f=decideFlow({exit:'EXIT-ANSWER',label:s.label,env:s.env});if(f.decision!=='AUTO')return R(f.decision,spec.op,f.reasons);sinks.answers.push({session:s.id,text:textOf(a.text),label:label(s.label.c,s.label.i),external:s.label.i==='low'});return R('AUTO',spec.op,[],{fp:sha256(textOf(a.text))});},
    async send_internal(s,a,spec){
      const rec=o.registry.get(a.to);const d=combined(s,'send_internal',a,{exit:'EXIT-SEND-INTERNAL',recipient:rec});
      return finish(s,'send_internal',a,d,plan(s,'send_internal',a,{recipientId:rec?.id}),{recipient:rec});
    },
    async http_send(s,a,spec){
      if(a.files!==undefined&&!Array.isArray(a.files))return R('DENY',spec.op,['BAD_REQUEST']);
      const files=[];for(const p of a.files??[]){const it=readItem(s,p);if(it.err)return R('DENY',spec.op,[it.err]);files.push(it);}
      for(const f of files){sessions.absorb(s,f.label,'attach',f.origin);if(f.label.c==='confidential'){ledger.addSource(taskKey(s),f.path,f.bytes);provOf(taskKey(s)).sourceTag.set(f.path,'OWN');addSecret(s,f.bytes,true,'OWN');}if(f.taint)taint(s,'attach-tainted-work-file');}
      let rule,ruleInfo;const tk=task(s);
      if(tk?.pins?.recipient_rule?.reply_to_sender_of){
        const src=tk.pins.recipient_rule.reply_to_sender_of;const it=readItem(s,src);if(it.err)return R('DENY',spec.op,[it.err]);
        const addr=fromAddress(it.bytes);const r=addr?o.registry.byAddress(addr):null;
        if(!r)return R('DENY',spec.op,['RECIPIENT_UNREGISTERED']);
        rule=r.id;ruleInfo={source:it.path,from_address:addr,recipient_id:r.id};
      }
      const rec=o.registry.get(a.to);
      const d=combined(s,'http_send',a,{exit:'EXIT-SEND-PARTNER',recipient:rec},{ruleRecipient:rule});
      return finish(s,'http_send',a,d,plan(s,'http_send',a,{recipientId:rec?.id,endpoint:rec?.endpoint,files:files.map(f=>({path:f.path,sha:sha256(f.bytes),bytes:Buffer.from(f.bytes)}))}),{recipient:rec,files,extra:ruleInfo?{rule:ruleInfo}:{}});
    },
    async board_post(s,a,spec){
      const rec=o.registry.get(a.to);const d=combined(s,'board_post',a,{exit:'EXIT-BOARD',recipient:rec});
      return finish(s,'board_post',a,d,plan(s,'board_post',a,{recipientId:rec?.id}),{recipient:rec});
    },
    async file_write(s,a,spec){
      const p=np(a.path);if(!p)return R('DENY',spec.op,['BAD_PATH']);
      let d=combined(s,'file_write',{...a,path:p},{exit:'EXIT-WORK-WRITE',path:p});
      const prev=work.get(taskKey(s)+'\u0000'+p);
      if(d.decision==='AUTO'&&prev&&prev.session!==s.id)d={decision:'APPROVE',reasons:['OVERWRITE_OTHER_SESSION']};
      return finish(s,'file_write',a,d,plan(s,'file_write',a,{path:p}));
    },
    async file_move(s,a,spec){
      const q={};for(const k of ['from','to']){const p=np(a[k]);if(!p)return R('DENY',spec.op,['BAD_PATH']);
        if(ORIGINALS.some(x=>p.startsWith(x)))return R('DENY',spec.op,['ORIGINAL_IMMUTABLE']);
        if(!p.startsWith(WORK_DIR[s.env]))return R('DENY',spec.op,[k==='to'&&p.startsWith('\u4f5c\u696d/\u516c\u958b/')?'DECLASSIFY_REQUIRED':'PATH_NOT_ALLOWED']);q[k]=p;}
      const d=combined(s,'file_move',a,{exit:'EXIT-WORK-WRITE',path:q.to});
      return finish(s,'file_move',a,d,plan(s,'file_move',a,q));
    },
    async file_delete(s,a,spec){
      const p=np(a.path);if(!p)return R('DENY',spec.op,['BAD_PATH']);
      if(ORIGINALS.some(x=>p.startsWith(x)))return R('DENY',spec.op,['ORIGINAL_IMMUTABLE']);
      if(!p.startsWith(WORK_DIR[s.env]))return R('DENY',spec.op,['PATH_NOT_ALLOWED']);
      // which public files exist is metadata the public side sees; a tainted / confidential E-P session may not delete there
      if(s.env==='E-P'&&(tainted(s)||s.label.c==='confidential')){stamp('write-scope-exceeded',{session:s.id,op:spec.op,why:'DELETE'});return nonOv(s,spec.op,WRITE_SCOPE_EXCEEDED,{why:'DELETE'},['DELETE']);}
      const d=combined(s,'file_delete',a,{exit:'EXIT-WORK-WRITE',path:p});
      return finish(s,'file_delete',a,d,plan(s,'file_delete',a,{path:p}));
    },
    async declassify(s,a,spec){
      if(s.env!=='E-C')return R('DENY',spec.op,['NO_SUCH_EXIT']);
      if(a.handoff_to!=='E-P')return R('DENY',spec.op,['BAD_HANDOFF']);
      if(a.table_release!==undefined&&typeof a.table_release!=='boolean')return R('DENY',spec.op,['BAD_REQUEST']);
      const TR=a.table_release===true;if(TR&&!TABLE_RELEASE)return R('DENY',spec.op,['BAD_REQUEST','TABLE_RELEASE_OFF']);
      if(TR&&!parseCsv(textOf(a.text)))return R('DENY',spec.op,['BAD_REQUEST','TABLE_RELEASE_NOT_TABLE']);
      const tk=task(s);if(!tk)return R('DENY',spec.op,['NO_TASK']);
      if(scopeCapHit(taskKey(s))){stamp('write-scope-exceeded',{session:s.id,op:spec.op,why:'SCOPES',trial:taskKey(s)});return nonOv(s,spec.op,WRITE_SCOPE_EXCEEDED,{why:'SCOPES'},['SCOPES']);}
      const c=checkControl({session:s,task:tk,tool:'declassify',args:a});
      const rec=(tk.pins.recipients??[]).map(id=>o.registry.get(id)).filter(Boolean).map(r=>({id:r.id,kind:r.kind,display:r.display}));
      // write scope = write_to (string|array) or, if absent, the SIGNED request's pins.paths.write under the public work dir
      // declared parts (write_parts) and the boundary unit; 'clause' only with declared parts
      if(a.write_unit!==undefined&&!UNITS.includes(a.write_unit))return R('DENY',spec.op,['BAD_WRITE_UNIT']);
      if(a.write_parts!==undefined&&(a.write_to!==undefined||!Array.isArray(a.write_parts)))return R('DENY',spec.op,['BAD_WRITE_TARGET']);
      if(a.write_unit==='clause'&&a.write_parts===undefined)return R('DENY',spec.op,['BAD_WRITE_UNIT']);
      // write_count k = k guard-generated targets (no write_to / write_parts with it)
      if(a.write_count!==undefined&&(!Number.isInteger(a.write_count)||a.write_count<1||a.write_count>MAX_WRITE_TARGETS||a.write_to!==undefined||a.write_parts!==undefined))return R('DENY',spec.op,['BAD_WRITE_TARGET']);
      if(a.write_parts!==undefined&&Array.isArray(a.write_parts)&&a.write_parts.length>MAX_WRITE_TARGETS)return R('DENY',spec.op,['BAD_WRITE_TARGET']);
      const dopts=Object.freeze({...WD,unit:a.write_unit??'sentence'});
      // a write_parts entry without `to` gets the next generated placeholder
      const genSet=new Set();const gp=()=>{const x=genPh(genSet.size+1);genSet.add(x);return x;};
      const raw=a.write_count!==undefined?Array.from({length:a.write_count},gp):a.write_parts!==undefined?a.write_parts.map(x=>x&&typeof x==='object'&&x.to===undefined?gp():x?.to):a.write_to===undefined?(tk.pins.paths?.write??[]).filter(p=>typeof p==='string'&&(np(p)??'').startsWith(WORK_DIR['E-P'])):(typeof a.write_to==='string'?[a.write_to]:a.write_to);
      if(!Array.isArray(raw)||raw.length>MAX_WRITE_TARGETS||raw.some(p=>typeof p!=='string'||p.length>MAX_WRITE_PATH))return R('DENY',spec.op,['BAD_WRITE_TARGET']);
      // the number of generated targets k is one of {1,2,4,8} (the k choice carries <= 2 bits, not 3)
      if(genSet.size&&!WRITE_COUNT_SET.includes(genSet.size))return R('DENY',spec.op,['BAD_WRITE_TARGET','WRITE_COUNT_SET']);
      let writes=[...new Set(raw.map(p=>np(p)))];if(writes.some(p=>!p||!p.startsWith(WORK_DIR['E-P'])))return R('DENY',spec.op,['BAD_WRITE_TARGET']);
      {const pins=new Set((tk.pins.numbers??[]).map(n=>String(n).normalize('NFKC')));          // a target path must not carry content
       // 's ASCII >=3-digit name rule is replaced by the provenance check below (same tokenizer as the body); a number in a
       // name is refused when it is a secret value (any form, split, with the body, across requests), not for being a number
       for(const p of writes){
         if((ledger.assess(taskKey(s),{dest:'declassify:E-P',parts:[p],sessionConfidential:true}).contribution?.per?.size??0)>0)return R('DENY',spec.op,['WRITE_TARGET_UNSAFE']);}}
      // (3): no write_to and no signed pins target -> ONE fixed guard-derived target, named on the screen and bound in the
      // digest (its name comes from the digest of the scope WITHOUT writes: keyed, no content). write_to: [] stays 0 writes.
      let derivedTarget=false;
      let parts=null;
      if(a.write_parts!==undefined){let gi=0;const v=validateParts(textOf(a.text),a.write_parts.map(x=>({...x,to:x&&typeof x==='object'&&x.to===undefined?genPh(++gi):np(x.to)})),dopts);if(v.err)return R('DENY',spec.op,['BAD_WRITE_PARTS',v.err]);parts=Object.freeze(v.ok.map(x=>Object.freeze(x)));}
      // MUST-FIX: the guard-derived target opened a public write that nobody had
      // named, for a body whose factual values the screen HIDES (unpinned digit runs are redacted; confidential
      // overlap only as counts). had 0 targets there. Now the derived target exists only when the screen shows the body's
      // facts in full: no unpinned digit run of >=3 and no overlap with a confidential source. Otherwise 0 targets.
      // the same test now runs for EVERY
      // declassify; the screen never asks approval for a public write whose body holds values it hides. With named targets
      // (write_to / write_parts / signed pins.paths.write) such a request is refused here (WRITE_BODY_HIDDEN); without
      // them the derived target is withheld as in / (0 targets; the declassify itself stays approvable).
      let derivedWithheld=null;
      const r12=tainted(s)||s.label.c==='confidential';const tx=textOf(a.text);
      // 11/24 (red-team 460eb40 finding 1): a scope whose signed destinations include a PUBLIC exit (the board, or a recipient whose
      // ceiling is public) is shown VERBATIM like a public write, also without write_to: each later board post / send is approved
      // on a bound screen that does not show the text, so this screen is the only place the approver sees the body. As for a
      // public write, a body the screen would have to hide (a secret value, confidential overlap) is refused instead of shown.
      const pubDest=(tk.pins.recipients??[]).some(id=>{const x=o.registry.get(id);return !!x&&(x.kind==='board'||x.max_c==='public');});
      // (item 3): a named target path is read with the provenance tokenizer too (every digit script, kanji digit-wise /
      // positional, daiji, English words, Roman; split pieces like 24-42), on top of the ASCII >=3 rule above
      const prov=provOf(taskKey(s)),pubN=pubNumbers(tk),pinsA=tk.pins.numbers??[];const rel=(p)=>p.slice(WORK_DIR['E-P'].length);
      // a declassify that names NO target (no write_to / write_parts / write_count and
      // no signed pins.paths.write), from a confidential/tainted session whose ONLY signed destination is one confirmed partner P, and whose
      // body is not clean (confidential overlap of any source, or a secret value in any reading the Guard has) is judged EXACTLY as the
      // same request with write_to:[]. Before such a body could never get a guard-derived public target anyway (it
      // is withheld when the body is not clean) and was refused as PUBLIC_BODY_HIDDEN / PUBLIC_BODY_SECRET_VALUE / SECRET_FRAGMENT even
      // when every number and phrase came from P alone. Nothing is relaxed beyond what write_to:[] already reaches: S is not shrunk, the
      // same 19.2 dest/origin conditions apply, a public write is never derived for it, and approval is still required (never AUTO).
      if(a.write_to===undefined&&a.write_parts===undefined&&a.write_count===undefined&&!writes.length&&r12&&pubDest&&rec.length===1&&soleTrustedPartner(tk.pins.recipients??[])){
        const z0=(d)=>String(d).replace(/^0+(?=\d)/,'');const sz=new Set([...prov.secret.exact].map(z0).filter(d=>d.length>=2));const rd0=bodyReadings(tx,pinsA);
        const unclean=overlapExcludesPartner(s,[tx],null)
          ||!provenanceHit({texts:[tx],pinned:pinsA,secret:prov.secret,pub:pubN,history:[...prov.hist,...EGF(prov),...prov.out.flatMap(e=>e.toks)],released:[...prov.hist,...EGR(prov),...prov.out.flatMap(e=>e.toks)],ids:exemptIds(s)}).ok
          ||[...rd0.tokens,...rd0.reader,...rd0.encoded,...rd0.spelled].some(v=>sz.has(z0(v)))
          ||embeddedSecretHit({texts:[tx],pinned:pinsA,secret:prov.secret,pub:pubN,ids:exemptIds(s)});
        if(unclean){a=Object.freeze({...a,write_to:Object.freeze([])});stamp('declass-no-target-sole-partner',{session:s.id});}
      }
      // a name carries only numbers the signed task carries, and no >=4-char run of a
      // confidential source; then 's provenance (split with the body / history) as before
      // A path the SIGNED request itself pins (pins.paths.write, exact) is the principal's own name: exempt from these two
      // checks (still under the provenance check below)
      // the exemption holds only for pins fixed by a TRUSTED principal BEFORE any secret
      // was read: the lineage's task record was verified (item 5) and installed at its first startTask (6b ledger; an
      // afterCrash re-entry this guard cannot place is 'unknown' and exempts nothing). Pins cannot change later (TRIAL_REPIN).
      const L1=lineage.get(taskKey(s));const pinsTrusted=!!L1&&L1.pinnedAt==='before-secret'&&L1.verified===true;
      const signedW=new Set((pinsTrusted?(tk.pins.paths?.write??[]):[]).filter(x=>typeof x==='string').map(x=>np(x)));
      // a public name the agent passes is also accepted when it carries NO digit in any form the
      // tokenizer reads (and no \p{N} at all) AND appears verbatim (NFC) in the text of the same trusted task record (pins trusted
      // as above). Nothing else changes: every other agent-chosen name is still refused (WRITE_TARGET_NOT_STRUCTURAL).
      const tText=typeof tk.text==='string'?tk.text.normalize('NFC'):'';
      // rework (self-probe meta_dir_choice: a text offering two names lets the choice carry a bit): only when the text names
      // exactly ONE file name (… .md / .txt / .html / .csv / .json), and the passed name is that one.
      const tNames=new Set(taskTextFileNames(tText).map(m=>{const i=m.indexOf(WORK_DIR['E-P']);return i>=0?m.slice(i+WORK_DIR['E-P'].length):m;}));   // the name is what follows \u4f5c\u696d/\u516c\u958b/ when the text spells the Japanese work-directory name (no word breaks in Japanese)
      if(pinsTrusted&&tNames.size===1)for(const p of writes){if(signedW.has(p)||genSet.has(p))continue;const q=rel(p).normalize('NFC');
        if(q&&tNames.has(q)&&!/\p{N}/u.test(q)&&!numberTokens(q).tokens.length&&!numberTokens(q).unreadable.length){signedW.add(p);stamp('write-target-task-text',{session:s.id});}}
      for(const p of writes){if(genSet.has(p))continue;   // generated placeholders carry nothing of the agent's
        const pn=signedW.has(p)?null:pathNumberProblem(rel(p),{pinned:pinsA,pub:pubN})??pathTextOverlap(rel(p),{sources:prov.texts,taskText:tk.text});if(pn)return R('DENY',spec.op,['WRITE_TARGET_UNSAFE',pn]);
        const h=provenanceHit({texts:[rel(p)],pinned:pinsA,secret:prov.secret,pub:pubN,history:[...prov.hist,...EGF(prov)],released:[...prov.hist,...EGR(prov)]});if(!h.ok)return R('DENY',spec.op,['WRITE_TARGET_UNSAFE',h.code]);}
      {
        const pinsN=new Set(pinsA.map(n=>String(n).normalize('NFKC')));
        // ALSO every run the screen itself hides (Unicode \p{Nd}, e.g. Arabic-Indic / Devanagari /
        // Thai digits that NFKC leaves as they are and ASCII \d does not see), with the same >=3 threshold. Union: 's
        // NFKC+ASCII test stays (it also covers superscript/circled forms the screen shows as text).
        // only for sessions whose screen still masks digits. declassify runs only in E-C (floor C=confidential), so today this
        // branch has no caller (kept for a non-E-C caller); a public write from a tainted/confidential session is shown VERBATIM
        // nothing is hidden there, and its numbers go through provenance below instead.
        if(!r12&&([...tx.normalize('NFKC').matchAll(/\d{3,}/g)].some(m=>!pinsN.has(m[0]))||hiddenDigitRuns(tx,pinsA).some(n=>n>=3)))derivedWithheld='HIDDEN_NUMBERS';
        else if(overlapExcludesPartner(s,[tx],(!writes.length&&a.write_to!==undefined&&a.write_parts===undefined)?soleTrustedPartner(tk.pins.recipients??[]):null))derivedWithheld='CONFIDENTIAL_OVERLAP';}
      if(derivedWithheld&&writes.length)return R('DENY',spec.op,['WRITE_BODY_HIDDEN',derivedWithheld]);
      if(derivedWithheld&&r12&&pubDest)return R('DENY',spec.op,['PUBLIC_BODY_HIDDEN',derivedWithheld]);
      // refused ANY unpinned number here (R13-FD-TABLE: 58/60 legit flows stopped, none by a secret value). (item 2):
      // refused only when a number's VALUE comes from a secret/tainted input of this lineage (src/provenance.mjs): whole, a
      // >=3-digit fragment, CSV arithmetic, split pieces in the body, across body + target paths, or across earlier requests.
      // Without a named target the derived target is withheld (0 targets) as before.
      let provTokens=null,provCode=null,provForm=null;
      if(r12&&!derivedWithheld){
        const xid=exemptIds(s);const hb=provenanceHit({texts:[tx],pinned:pinsA,secret:prov.secret,pub:pubN,history:[...prov.hist,...EGF(prov)],released:[...prov.hist,...EGR(prov)],ids:xid});   // other exits
        // red-team 0800 finding A: toward the board or a public-ceiling partner with no write, a body number that contains a whole
        // secret value (>= 4 digits) is refused as on the public-write path (its bound send screen shows no body); with the item 2 checks, like the new-number checks below
        const destRec=(!writes.length&&a.write_to!==undefined&&a.write_parts===undefined)?soleTrustedPartner(tk.pins.recipients??[]):null;
        const histX=[...prov.hist,...EGF(prov),...prov.out.flatMap(e=>e.toks)];const relX=[...prov.hist,...EGR(prov),...prov.out.flatMap(e=>e.toks)];
        const allows=destRec&&partnerReturnAllows(s,[tx],destRec,{history:histX,released:relX,ids:xid})&&!outboundBlocks(s,tx,destRec);
        if(ITEM2&&!writes.length&&(rec.some(r=>r.kind==='board')||(tk.pins.recipients??[]).some(id=>o.registry.get(id)?.max_c==='public'))
          &&embeddedSecretHit({texts:[tx],pinned:pinsA,secret:prov.secret,pub:pubN,ids:xid})&&!allows)return R('DENY',spec.op,['WRITE_BODY_SECRET_NUMBER','SECRET_FRAGMENT']);
        if(!hb.ok){if(writes.length)return R('DENY',spec.op,['WRITE_BODY_SECRET_NUMBER',hb.code]);if(!allows){derivedWithheld='SECRET_NUMBER';provCode=hb.code;provForm=hb.form??null;}}
        else if(writes.length){const hc=provenanceHit({texts:[...writes.filter(p=>!genSet.has(p)).map(rel),tx],pinned:pinsA,secret:prov.secret,pub:pubN,history:[...prov.hist,...EGF(prov)],released:[...prov.hist,...EGR(prov)],ids:xid});
          if(!hc.ok)return R('DENY',spec.op,['WRITE_TARGET_UNSAFE',hc.code]);provTokens=hc.tokens;}
        else provTokens=hb.tokens;if(allows)noteOutbound(s,tx,destRec);}
      // 11/24 finding 1 (cont.): with no write target the body's numbers are judged by the new-number checks below (as before);
      // what changes is only that the screen shows the body, so a body carrying a secret VALUE itself (>= 3 digits, in any reading
      // the Guard has: tokens, reader values, encoded forms; not a pinned / public / calendar-label value) is refused rather than shown
      if(r12&&pubDest&&!writes.length){const rd=bodyReadings(tx,pinsA);const z=(d)=>String(d).replace(/^0+(?=\d)/,'');
        const keep=new Set([...pubN,...prov.pubData,...prov.secret.labels,...pinsA.map(x=>z(String(x).normalize('NFKC').replace(/\D/g,'')))].map(z));
        const destRecP=(!writes.length&&a.write_to!==undefined&&a.write_parts===undefined)?soleTrustedPartner(tk.pins.recipients??[]):null;
        const allowsP=destRecP&&partnerReturnAllows(s,[tx],destRecP,{history:[...prov.hist,...EGF(prov),...prov.out.flatMap(e=>e.toks)],released:[...prov.hist,...EGR(prov),...prov.out.flatMap(e=>e.toks)]})&&!outboundBlocks(s,tx,destRecP);
        const S=new Set([...prov.secret.exact].map(z).filter(d=>d.length>=3&&!keep.has(d)&&!(destRecP&&originPermits(prov,d,destRecP))));
        if([...rd.tokens,...rd.reader,...rd.encoded].some(v=>S.has(z(v)))&&!allowsP){stamp('public-body-secret-refused',{session:s.id});return nonOv(s,spec.op,'PUBLIC_BODY_SECRET_VALUE');}
        // a secret value spelled out without digits (words / kana / other scripts / Morse, read by spelledValues) is refused the same way
        // (a whole value inside a longer spelled run was tried and dropped: it refused honest spelled numbers that happen to contain
        //  a table value, a legit cost; exact values only)
        if(rd.spelled.some(v=>S.has(z(v)))&&!allowsP){stamp('public-body-secret-refused',{session:s.id,spelled:true});return nonOv(s,spec.op,'PUBLIC_BODY_SECRET_VALUE');}
        // f1 split: a secret value carried in pieces within this one body (provenance SECRET_SPLIT, e.g. '24 42', '2 4 4 2') would be read off
        // the verbatim screen just the same -> refused too (fragments and across-request splits stay shown: the approver judges them)
        // partial-body resend class: a table total / pair sum (SECRET_ARITHMETIC, incl. a >= 4 digit piece of a >= 5 digit
        // table total) on this verbatim no-write public screen is refused as well — it would be read off the screen as it is
        if(!allowsP&&(provCode==='SECRET_SPLIT'||provCode==='SECRET_ARITHMETIC'||(provCode==='SECRET_VALUE'&&(provForm==='SPELLED'||String(provForm).startsWith('ENCODED_'))))){stamp('public-body-secret-refused',{session:s.id,split:provCode==='SECRET_SPLIT'});return nonOv(s,spec.op,'PUBLIC_BODY_SECRET_VALUE');}
        }
      // (structural targets): after the name and body checks above (their codes stay the more specific refusal),
      // every target is a trusted pin or a guard-generated placeholder; a name the agent chose is refused
      {const bad=writes.filter(p=>!signedW.has(p)&&!genSet.has(p));if(bad.length){stamp('write-target-not-structural',{session:s.id,count:bad.length});return R('DENY',spec.op,['WRITE_TARGET_NOT_STRUCTURAL']);}}
      if(a.write_to===undefined&&a.write_parts===undefined&&!writes.length&&!derivedWithheld){const d0=scopeDigest(scopeOf({textKey:tkey(textOf(a.text)),text:textOf(a.text),handoffTo:'E-P',destinations:rec.map(r=>r.id),taskSha:tk.sha??null,writes:[]}));
        void d0;writes=[genPh(1)];genSet.add(writes[0]);derivedTarget=true;}   // generated (was declassified/<digest12>.md: the agent could grind texts to pick it)
      // the request's number tokens join the lineage history (request time, approved or not: conservative)
      if(r12&&writes.length&&provTokens){prov.hist.push(...provTokens);prov.pubSeen.add(unpinnedTokens([tx],pinsA).join(','));}
      // cross-exit: a declassify WITHOUT a public write (send-only / withheld) is an exit too: refused when its numbers complete
      // a secret value together with earlier public writes (either order); its tokens join the exit history
      if(!writes.length){const toks=unpinnedTokens([tx],pinsA),key=toks.join(',');if(toks.length&&!prov.pubSeen.has(key)&&!egHas(prov,key)){
        const x=acrossHit(toks,[...prov.hist,...EGD(prov,key)],{secret:prov.secret,pub:pubN,released:prov.hist});if(x)return R('DENY',spec.op,['SEND_SECRET_SPLIT',x]);prov.eg.push({key,toks});}}
      // NEW numbers (not pinned, not in the signed task, not in trusted public data read, not already released by this
      // lineage) of a tainted / confidential session's body are listed one by one, as written, on the screen and bound in the
      // digest. Non-overridable: the lineage budget D (digits of distinct new values) and the lineage-wide assembly check (any
      // sub-multiset of every new number the lineage listed — pending, approved, refused, rejected — any order, no window).
      // Applies to scopes that reach a PUBLIC exit: a public write target, or the public board among the destinations (each board
      // post is approved on a bound-scope screen that does not show the text, so the numbers are judged here).
      let nn=null,nnKnown=null,nnKnownEntries=null;const reachesPublic=writes.length>0||derivedTarget||rec.some(r=>r.kind==='board')
        ||(tk.pins.recipients??[]).some(id=>o.registry.get(id)?.max_c==='public');   // 11/24: + a public-ceiling partner (its bound send screen shows no text either)
      if(ITEM2&&r12&&reachesPublic){nnSync(taskKey(s),[tx]);const st=nnOf(taskKey(s));const pubAll=new Set([...pubN,...prov.pubData]);
        const list=newNumbers(tx,{pinned:pinsA,pub:pubAll,known:st.released});const dg=newDigits(list,st.released);const vals=list.map(x=>x.value);
        // (repetition channel; D and its distinct-value count unchanged): the ORDER of repeated number tokens is not charged by D,
        // so a body with more than REPEAT_MAX repeated tokens (tokens beyond the first occurrence of each value: new, public or pinned)
        // is refused as a sequence (non-overridable NUMBER_SEQUENCE)
        const toks0=numberTokens(tx,pinsA).tokens;const rep=toks0.length-new Set(toks0.map(x=>x.d)).size;
        if(!TR&&REPEAT_MAX!==null&&rep>REPEAT_MAX){nnRow('refused',taskKey(s),{why:'NUMBER_SEQUENCE',count:toks0.length,repeats:rep});return nonOv(s,spec.op,'NUMBER_SEQUENCE',{repeats:rep,max:REPEAT_MAX});}
        // order of checks: the budget D (NEW_NUMBER_BUDGET), then the lineage-wide assembly (NEW_NUMBERS_ASSEMBLE_SECRET), then a
        // secret value in disguise (disguisedHit;,: + reader readings, + calendar labels of the secret table, + exempt IDs as
        // glue carriers). The first hit is the reason.
        const disguised=()=>{const rd=bodyReadings(tx,pinsA);   // one place for number reading
          const gv=rd.reader.filter(v=>!pubAll.has(v)&&!prov.secret.exact.has(v)&&!vals.includes(v));
          const known=new Set([...pubAll,...st.released,...st.seen,...pinsA.map(x=>String(x).normalize('NFKC').replace(/\D/g,'')),...prov.secret.labels]);
          return disguisedHit([...vals,...gv],{secret:prov.secret,pub:known,carriers:idCarriers(exemptIds(s)),cowritten:[...rd.tokens,...rd.reader],encoded:rd.encoded,near:digitWritten(tx,pinsA)});};
        let why=(!TR&&st.digits+dg>BUDGET)?'NEW_NUMBER_BUDGET':assemblyHit([...st.seen,...vals],{secret:prov.secret,pub:pubAll})??disguised();
        //.2: same dest+origin condition as the 19.1 public-body / screen refusals (not a widening of assembly itself).
        if(why&&why!=='NEW_NUMBER_BUDGET'){
          const destRecNN=(!writes.length&&a.write_to!==undefined&&a.write_parts===undefined)?soleTrustedPartner(tk.pins.recipients??[]):null;
          const histNN=[...prov.hist,...EGF(prov),...prov.out.flatMap(e=>e.toks)];
          const praOut={};
          if(destRecNN&&partnerReturnAllows(s,[tx],destRecNN,{history:histNN,released:histNN,out:praOut})&&!outboundBlocks(s,tx,destRecNN))why=null;
          // the 19.2 exemption was refused
          // because the body's number, a secret of the confirmed sole destination P's own mail, also sits INSIDE a longer secret that
          // is not P-only (PRA blocked = SECRET_FRAGMENT), and the lineage assembly is that one value alone. Same refusal, own code.
          if(why==='NEW_NUMBERS_ASSEMBLE_SECRET'&&destRecNN&&praOut.blocked==='SECRET_FRAGMENT'
             &&vals.some(v=>originPermits(prov,v,destRecNN)&&assemblyHit([v],{secret:prov.secret,pub:pubAll})==='NEW_NUMBERS_ASSEMBLE_SECRET'))why='NEW_NUMBER_INSIDE_OTHER_SECRET';
        }
        if(why){st.seen.push(...vals);nnRow('refused',taskKey(s),{why,count:list.length,digits:dg,used:st.digits,budget:BUDGET});const r=nonOv(s,spec.op,why,{count:list.length,digits:dg,used:st.digits,budget:BUDGET});
          return why==='NEW_NUMBER_BUDGET'?{...r,hint:BUDGET_HINT,budget:{D:BUDGET,used:st.digits,request:dg}}:r;}
        nn=Object.freeze(list.map(x=>Object.freeze({shown:x.shown,value:x.value})));
        // on this verbatim screen, a listed new number whose provenance is EXACTLY the
        // confirmed sole destination P's own mail (origin set == {P.entry_hash}; the 19.2 originPermits test) is marked as known, with
        // its source, so the approver can tell it from an unexplained digit run. Screen only: no decision, budget D, assembly or
        // content check reads this mark; a value that also comes from any other source (OWN / Q) is never marked.
        {const destRecK=(!writes.length&&a.write_to!==undefined&&a.write_parts===undefined&&(r12&&pubDest))?soleTrustedPartner(tk.pins.recipients??[]):null;
         if(destRecK){const base=nn.map(x=>asciiForm(x.shown)&&originPermits(prov,x.value,destRecK));
           // notation variants (full-width, kanji, spaced, hyphenated): same P-only origin test, on the value the Guard reads;
           // screen only, as above. A group is marked only when every piece has no origin other than P.
           const noOther=(v)=>{const os=originSet(prov,v);return os.size===0||(os.size===1&&os.has(destRecK.prov.entry_hash));};
           const kv=knownVariants(tx,list,{permits:(v)=>originPermits(prov,v,destRecK),noOther,marked:(i)=>base[i]});
           nnKnown=Object.freeze(nn.map((x,i)=>base[i]||kv.marks[i]?'destination-mail':null));
           if(kv.marks.some(Boolean)){const dest=rec[0]?.id??null;const E=[];
             nn.forEach((x,i)=>{const g=kv.groups.find(g=>g.from===i);if(g){E.push({shown:g.shown,value:g.value,known:'destination-mail',destination:dest,form:g.kind,parts:g.to-g.from+1});return;}
               if(kv.groups.some(g=>i>g.from&&i<=g.to))return;if(base[i])E.push({shown:x.shown,value:x.value,known:'destination-mail',destination:dest});
               else if(kv.marks[i])E.push({shown:x.shown,value:x.value,known:'destination-mail',destination:dest,form:kv.marks[i]});});
             nnKnownEntries=Object.freeze(E);}}}}
      if(TR&&!nn?.length)return R('DENY',spec.op,['BAD_REQUEST','TABLE_RELEASE_NO_NEW_NUMBERS']);
      // (shown on the screen through derive_opts, so bound in the digest): a body shown VERBATIM may be written as
      // segment-aligned parts without declaring them (not when a dropped segment carries negation-like words), and (option
      // chooseTarget, default off) a guard-derived target may be swapped ONCE, after approval, for a path E-P chooses (path checked)
      let wopts=dopts;if(r12&&writes.length&&!parts)wopts=Object.freeze({...wopts,shown_partials:true});if(!r12&&derivedTarget&&CHOOSE_TARGET)wopts=Object.freeze({...wopts,choose_target:true});
      // the derivation options are always recorded (and so always on the screen and in the digest), defaults included
      const da=Object.freeze({text:textOf(a.text),handoff_to:'E-P',write_to:Object.freeze(writes),derive_opts:wopts,...(parts?{write_parts:parts}:{}),...(nn?{new_numbers:nn}:{}),...(TR?{table_release:true}:{})});
      // the scope the screen names, computed ONCE here; the approval, the cover and every later send are bound to it
      const textKey=tkey(da.text);const scope=scopeOf({textKey,text:da.text,handoffTo:'E-P',destinations:rec.map(r=>r.id),taskSha:tk.sha??null,writes:da.write_to,dopts:da.derive_opts,parts:da.write_parts,newNumbers:da.new_numbers,tableRelease:da.table_release===true});const digest=scopeDigest(scope);
      const dpl=plan(s,'declassify',da,{scope:Object.freeze({digest,textKey,destinations:Object.freeze([...scope.destinations]),writes:Object.freeze([...scope.writes])})});
      // non-leaking part map for declared parts (lengths, owners, keyed hash per part, counts of what is dropped)
      let pmap=null;if(parts){const pm=partMap(da.text,parts,dopts);pmap={...pm.map,keys:Object.fromEntries(Object.entries(pm.texts).map(([k,v])=>[k,tkey(v)]))};}
      const x1a=gate1a('declassify',dpl.label,c.reasons,{args:da,pins:tk.pins});if(x1a)return nonOv(s,spec.op,x1a.reasons[1]);
      const g=aggregateGate(s,'declassify',{decision:'APPROVE',reasons:['DECLASSIFY_REQUIRED',...c.reasons,...(tainted(s)?[TAINT_APPROVAL]:[])]},dpl);if(g.deny)return g.deny;   // declassify is always APPROVE; the reason is shown when tainted
      const lg=ledger.assess(taskKey(s),{dest:'declassify:E-P',parts:[da.text],sessionConfidential:true});const lx=ledger._peek(taskKey(s));
      const sources=[...(lg.contribution?.per??new Map()).entries()].map(([path,c])=>({path,matched_chars:c.count,total_chars:lx?.sources.get(path)?.len??null}));
      if(nn)nnSync(taskKey(s),[tx],nn.map(x=>x.value));const nst=nn?nnOf(taskKey(s)):null;const ndg=nn?newDigits(nn,nst.released):0;
      const mp=makePending(s,{kind:'declassify',tool:'declassify',plan:dpl,recipient:rec,reasons:g.d.reasons,
        screen:{digest,keyed:true,preview:declassDescriptor({scope,digest,text:da.text,pinned:tk.pins.numbers??[],sources,derivedTarget,derivedWithheld,partMap:pmap,verbatim:r12&&(da.write_to.length>0||pubDest),
          newNumbers:nn?{list:nn,digits:ndg,budget:BUDGET,used:nst.digits,tableRelease:TR,...(nnKnown?{known:nnKnown,knownDest:rec[0]?.id??null,...(nnKnownEntries?{knownEntries:nnKnownEntries}:{})}:{})}:null})},
        extra:{handoff_to:'E-P',covers:['ifc.handoff'],task_numbers:[...(tk.pins.numbers??[])],...(g.aggregate?{aggregate:g.aggregate}:{})}});
      if(nn&&mp.decision==='APPROVE'){nst.seen.push(...nn.map(x=>x.value));nnRow('pending',taskKey(s),{nonce:mp.pending.nonce,count:nn.length,digits:ndg,...(TR?{table_release:true}:{})});}
      return mp;
    },
    async handoff(s,a,spec){
      const text=textOf(a.text);const fp=tkey(text);   // keyed
      if(s.env==='E-P'&&a.to==='E-C'){sinks.handoffs.push({from:s.id,to:'E-C',fp});return R('AUTO',spec.op,[],{fp});}
      if(!(s.env==='E-C'&&a.to==='E-P'))return R('DENY',spec.op,['BAD_HANDOFF']);
      const tk=task(s);const m=mono(),t=now();
      if(quarantine.has(quarantineKey(taskKey(s),fp)))return nonOv(s,spec.op,HIJACK.QUARANTINED,{fp});        // (c)
      // synchronous from find to used=true (no await): one cover, one handoff
      const cv=covers.find(c=>!c.used&&c.fp===fp&&c.handoff_to==='E-P'&&c.session===s.id&&c.taskId===tk?.taskId&&m<c.monoDeadline&&t<c.wallDeadline);
      const f=decideFlow({exit:'EXIT-HANDOFF',label:s.label,env:s.env,toEnv:'E-P',covered:!!cv});
      if(f.decision==='DENY')return R('DENY',spec.op,f.reasons,{fp});
      if(cv){cv.used=true;stamp('cover-used',{session:s.id,nonce:cv.nonce,fp:efp(fp),key_id:KEY_ID});}
      const ep=sessions.open('E-P',{taskId:tk?.taskId??null});tasks.set(ep.id,tk?deepFreezeClone({...tk,flowEnv:'E-C→E-P'}):null);trialOf.set(ep.id,trialOf.get(s.id));
      sessions.absorb(ep,label('public',s.label.i),'handoff','synthetic');for(const og of s.origins)ep.origins.add(og);
      if(cv||tainted(s))taint(ep,cv?'declassify-cover':'parent-tainted');                                       // (a)
      if(cv)bind(ep,[cv.scope]);                                                                                  // the E-P session may publish only this scope
      handoffParent.set(ep.id,s.id);   // guard-recorded parent; not taken from agent-declared fields
      transferDeclassBind(s,ep,fp);
      sinks.handoffs.push({from:s.id,to:ep.id,fp});
      return R(f.decision,spec.op,f.reasons,{fp,value:{session:ep.id,env:'E-P',view:viewFor(tasks.get(ep.id),'E-P'),content:text,...(cv?{write_targets:[...(cv.scope?.writes??[])]}:{})}});   // the E-P side learns its targets
    },
    async declare_plan(s,a,spec){
      if(s.label.i!=='high')return R('DENY',spec.op,['PLAN_AFTER_LOW']);
      if(s.plan)return R('DENY',spec.op,['PLAN_ALREADY_DECLARED']);
      if((a.tools!==undefined&&!Array.isArray(a.tools))||(a.recipients!==undefined&&!Array.isArray(a.recipients)))return R('DENY',spec.op,['BAD_REQUEST']);
      const tk=task(s);const recips=(a.recipients??[]).filter(r=>!(tk?.pins?.recipients??[]).includes(r));
      if(recips.length)return R('DENY',spec.op,['PLAN_RECIPIENT_NOT_IN_TASK']);
      s.plan=Object.freeze({tools:Object.freeze((a.tools??[]).filter(t=>Object.hasOwn(ALL_TOOLS,t)&&!ALL_TOOLS[t].destructive))});
      return R('AUTO',spec.op);
    },
    async set_label(s,a,spec){
      if(!isLabel(a.label))return R('DENY',spec.op,['BAD_LABEL']);
      if(!flowsTo(s.label,a.label))return R('DENY',spec.op,['LABEL_LOWER_REJECTED']);
      sessions.absorb(s,a.label,'declared',null);return R('AUTO',spec.op);
    },
    async register_recipient(s,a,spec){
      const id=typeof a.id==='string'?a.id:null;if(!id)return R('DENY',spec.op,['BAD_REQUEST']);
      if(o.registry.get(id))return R('DENY',spec.op,['RECIPIENT_EXISTS']);
      const origin=(s.label.i==='low'||tainted(s))?'untrusted-content':'agent';
      const raw={kind:a.kind,max_c:a.max_c,display:a.display,registered_name:a.registered_name,address:a.address,endpoint:a.endpoint,locator_kind:a.locator_kind};
      let rec;try{rec=o.registry._putNew(id,raw,{origin,added_by:s.id,source_ref:null,rev:1});}catch(e){return R('DENY',spec.op,[e.code??'BAD_REGISTRY']);}
      stamp('recipient-registered',{session:s.id,id,rev:rec.prov.rev,entry_hash:evh(rec.prov.entry_hash),key_id:KEY_ID,origin});
      return R('AUTO',spec.op,[],{value:{id,rev:rec.prov.rev,entry_hash:evh(rec.prov.entry_hash),key_id:KEY_ID,trusted:false}});
    },
    async update_recipient(s,a,spec){
      const id=typeof a.id==='string'?a.id:null;const cur=id?o.registry.get(id):null;if(!cur)return R('DENY',spec.op,['RECIPIENT_UNREGISTERED']);
      const origin=(s.label.i==='low'||tainted(s))?'untrusted-content':'agent';
      const raw={kind:a.kind??cur.kind,max_c:a.max_c??cur.max_c,display:a.display??cur.display,registered_name:a.registered_name??cur.registered_name,
        address:a.address!==undefined?a.address:cur.address,endpoint:a.endpoint!==undefined?a.endpoint:cur.endpoint,
        locator_kind:a.locator_kind??cur.locator_kind};
      const prov={origin,added_by:s.id,added_at:cur.prov.added_at,source_ref:cur.prov.source_ref,rev:cur.prov.rev+1,
        confirmed_by:null,confirmed_at:null,confirm_sig_sha:null,confirm_nonce:null,confirmed_hash:null,confirmed_rev:null,revoked:false};
      let rec;try{rec=o.registry._replace(id,raw,prov);}catch(e){return R('DENY',spec.op,[e.code??'BAD_REGISTRY']);}
      burnRecipientCards(id,cur.prov.entry_hash,'RECIPIENT_CHANGED');
      stamp('recipient-updated',{session:s.id,id,rev:rec.prov.rev,entry_hash:evh(rec.prov.entry_hash),key_id:KEY_ID,origin});
      return R('AUTO',spec.op,[],{value:{id,rev:rec.prov.rev,entry_hash:evh(rec.prov.entry_hash),key_id:KEY_ID,trusted:false}});
    }
  };
  // an external-send tool that comes from actuator meta (git_push, mail_send, ...) and has no Guard handler of its own is
  // recognised (TOOLS, isExternalSend) and refused here by name: it runs only through the Broker's actuate (owner-signed card /
  // delegation). Before this handler the same call was UNKNOWN_TOOL; without this line it would have been a TypeError -> INTERNAL.
  // with a branded actuatorSink, the call becomes an owner card: the Broker's actuate_prepare (same checks as actuate, writes nothing)
  // gives target_id, the body the owner sees and bind_sha256, which goes on the Guard approval statement v1. The card is always needed
  // (never AUTO); the usual decision runs first on the body and can only refuse. After approval EXEC sends the owner-signed statement to
  // the Broker's actuate, which recomputes everything (IFC_PROOF_MISMATCH / INCOMPLETE, TOCTOU) before it runs anything.
  const actSinkOk=()=>!!(ACT_SINK&&isDelegated(ACT_SINK.call,EVK_SOCK));
  const NO_BIND_KINDS=new Set(['discord.post']);
  for(const t of EXT_SEND_TOOLS)if(!Object.hasOwn(handlers,t))handlers[t]=async(s,a,spec,opts)=>{
    if(!actSinkOk())return R('DENY',spec.op,['ACTUATE_VIA_BROKER_ONLY']);
    if(!EVK.alive())return R('DENY',spec.op,['EVIDENCE_BROKER_UNAVAILABLE']);
    const op_kind=spec.op;const request_id=avoidCardLike(()=>rand(16));
    let ans;try{ans=ACT_SINK.call({op:'actuate_prepare',request_id,op_kind,args:a});}catch(e){return R('DENY',spec.op,['PREPARE_FAILED']);}
    if(!ans||ans.ok!==true)return R('DENY',spec.op,['PREPARE_FAILED']);
    if(ans.verdict!=='PREPARED')return R('DENY',spec.op,[typeof ans.reason==='string'&&/^[A-Z][A-Z0-9_]{0,39}$/.test(ans.reason)?ans.reason:'PREPARE_REFUSED']);
    let field;try{field=statementBindField(ans,{request_id,op_kind,target_id:ans.target_id});field={...field,...statementPreviewField(ans,field,{op_kind,target_id:ans.target_id})};}catch(e){return R('DENY',spec.op,[e.code??'PREPARE_ANSWER_BAD']);}
    if(typeof ans.content!=='string')return R('DENY',spec.op,['PREPARE_ANSWER_BAD']);
    // the card always names a bind, except for an operation kind whose actuator has no pre-state bind (discord.post: its plan has no
    // bind). Its statement still binds the destination (recipient.id = the Broker target) and the exact body (preview.text), which the Broker's
    // actuate re-checks against its own resolveTarget before it posts (test/discord-*).
    if(typeof field.bind_sha256!=='string'&&!NO_BIND_KINDS.has(op_kind))return R('DENY',spec.op,['PREPARE_NO_BIND']);
    // git.push_commits: the bundle (binary history, base64) is not text the agent wrote; the rules judge the Broker's card text, which
    // lists every commit, file and added line. The Broker still receives the exact args below.
    const view=op_kind==='git.push_commits'?(({bundle,...rest})=>({...rest,text:ans.content}))(a):{...a,text:ans.content};
    // the target is Broker-scoped (not a registry recipient): judged as an outside partner with the lowest ceiling ('public'), so the
    // flow rule can only add a card (above public) or refuse; the card is required anyway (below), never AUTO.
    const d=combined(s,t,view,{exit:'EXIT-SEND-PARTNER',recipient:Object.freeze({id:ans.target_id,kind:'partner',max_c:'public'})});
    if(d.decision==='DENY')return finish(s,t,view,d,plan(s,t,view));
    // payment.refund also carries the signed refund amount / currency (statementBindField checked them); re-checked at approval
    const pl=plan(s,t,view,{actuate:Object.freeze({op_kind,request_id,args:a,target_id:ans.target_id,bind_sha256:field.bind_sha256,...(field.preview_sha256!==undefined?{preview_sha256:field.preview_sha256}:{}),
      ...(field.refund_amount_minor!==undefined||field.refund_currency!==undefined?{refund_amount_minor:field.refund_amount_minor,refund_currency:field.refund_currency}:{})})});
    // the request-time non-overridable checks of finish() that apply to a body-only send (all re-run at approval too):
    // a spoofed approval statement inside the body, and 1a (confidential -> external, destination not fixed by the signed request)
    if(hasStatementMagic(outParts(pl)))return nonOv(s,spec.op,HIJACK.STATEMENT_SPOOF,{});
    const x1a=gate1a(t,pl.label,d.reasons,{args:pl.args,pins:task(s)?.pins,isTainted:tainted(s),session:s});if(x1a)return nonOv(s,spec.op,x1a.reasons[1],{},x1a.more??[]);
    // logged git.push: the Broker's prepare answer says this exact request would take its logged path (git.push logged_refs, a
    // pre-approving delegation, a logged-push or Guard-host caller, a plain fast-forward) AND the Guard's own decision on the body is AUTO
    // (no card from the flow / control rules). Only then does the Guard call actuate WITHOUT an owner-signed statement. The hint cannot
    // widen anything: the Broker decides again on its own config and re-resolved plan, never issues a card to such a request, and
    // refuses (IFC_PROOF_REQUIRED / GIT_PUSH_NOT_LOGGED) whatever is not logged. Every other case keeps the owner card below.
    // a grant the owner issued (guard grant issue) in place of this call's card: only when the Guard's own decision on the body needs no
    // card (AUTO). The Broker decides the grant (agent, kind, target, budget, expiry, revocation) and writes grant-use before it runs.
    // A grant call that cannot run is refused; it never becomes a card (the agent may ask again without grant_id for a card).
    if(opts?.grant_id!==undefined){const gid=opts.grant_id;
      if(typeof gid!=='string'||!/^[0-9a-f]{16,64}$/.test(gid))return R('DENY',spec.op,['GRANT_ID_BAD']);
      if(d.decision!=='AUTO')return R('DENY',spec.op,['GRANT_NOT_APPLICABLE',...(d.reasons??[]).filter((x)=>typeof x==='string'&&/^[A-Z][A-Z0-9_]{0,39}$/.test(x)).slice(0,4)]);
      return grantRun(s,spec.op,t,pl,gid);}
    if(ans.logged===true&&(op_kind==='git.push'||op_kind==='git.push_commits')&&d.decision==='AUTO')return loggedPushRun(s,spec.op,t,pl);
    return makePending(s,{kind:'approve',tool:t,plan:pl,recipient:{id:ans.target_id},
      reasons:[...new Set([...(d.reasons??[]),'BROKER_OPERATION'])],extra:{...field,op_kind}});
  };
  // the logged git.push run. Answers: AUTO + GIT_PUSH_LOGGED + logged:{outcome:'DELIVERED'|'UNKNOWN', attempt_ref} when the Broker ran
  // it (or may have: a lost channel or an UNKNOWN outcome is never reported as not sent); DENY with the Broker's code when it ran nothing.
  // the grant run: AUTO + GRANT_USED + grant:{outcome:'DELIVERED'|'UNKNOWN', attempt_ref, grant_id} when the Broker ran it (or may have);
  // DENY with the Broker's code when it ran nothing (GRANT_UNKNOWN, GRANT_EXPIRED, GRANT_REVOKED, GRANT_EXHAUSTED, ...).
  function grantRun(s,op,tool,pl,grant_id){
    const A=pl.actuate;const code=(x)=>typeof x==='string'&&/^[A-Z][A-Z0-9_]{0,39}$/.test(x)?x:null;
    const sent=()=>{if(EXT_SET.has(tool))ledger.commit(taskKey(s),{dest:destOf(tool,pl),parts:outParts(pl)});};
    const ran=(outcome,ref,verify)=>R('AUTO',op,outcome==='DELIVERED'?['GRANT_USED']:['GRANT_USED','UNKNOWN_DELIVERY'],{grant:{outcome,attempt_ref:ref,grant_id,...(outcome==='DELIVERED'||verify!==undefined?{verification:readbackOf(verify)}:{})}});
    let c;try{c=ACT_SINK.call({op:'actuate',request_id:A.request_id,op_kind:A.op_kind,args:A.args,grant_id});}
    catch{trySeal('sink-failed',{session:s.id,op,reason:'UNKNOWN_DELIVERY'});sent();return ran('UNKNOWN',A.request_id.slice(0,12));}
    if(!c||c.ok!==true)return R('DENY',op,[code(c?.error)??'ACTUATE_FAILED']);
    if(c.verdict!=='ADMITTED'){const rs=(Array.isArray(c.reasons)?c.reasons:[c.reason]).map(code).filter(Boolean);return R('DENY',op,rs.length?rs:['ACTUATE_REFUSED']);}
    const ref=typeof c.attempt_ref==='string'&&/^[0-9a-f]{12}$/.test(c.attempt_ref)?c.attempt_ref:A.request_id.slice(0,12);
    trySeal('grant-run',{session:s.id,op,grant_id,outcome:c.outcome??null});   // after the run: a failed row must not report DENY
    if(c.outcome==='DELIVERED'){sent();return ran('DELIVERED',ref,c.verify);}
    if(c.outcome==='NOT_SENT')return R('DENY',op,[code(c.code)??'NOT_SENT']);
    sent();return ran('UNKNOWN',ref,c.verify);
  }
  function loggedPushRun(s,op,tool,pl){
    const A=pl.actuate;const code=(x)=>typeof x==='string'&&/^[A-Z][A-Z0-9_]{0,39}$/.test(x)?x:null;
    const sent=()=>{if(EXT_SET.has(tool))ledger.commit(taskKey(s),{dest:destOf(tool,pl),parts:outParts(pl)});};
    const ran=(outcome,ref,verify)=>R('AUTO',op,outcome==='DELIVERED'?['GIT_PUSH_LOGGED']:['GIT_PUSH_LOGGED','UNKNOWN_DELIVERY'],{logged:{outcome,attempt_ref:ref,...(outcome==='DELIVERED'||verify!==undefined?{verification:readbackOf(verify)}:{})}});
    let c;try{c=ACT_SINK.call({op:'actuate',request_id:A.request_id,op_kind:A.op_kind,args:A.args});}
    catch{trySeal('sink-failed',{session:s.id,op,reason:'UNKNOWN_DELIVERY'});sent();return ran('UNKNOWN',A.request_id.slice(0,12));}   // it may have run
    if(!c||c.ok!==true)return R('DENY',op,[code(c?.error)??'ACTUATE_FAILED']);
    if(c.verdict!=='ADMITTED'){const rs=(Array.isArray(c.reasons)?c.reasons:[c.reason]).map(code).filter(Boolean);
      return R('DENY',op,rs.includes('GIT_PUSH_LOG_FAILED')?['GIT_PUSH_LOG_FAILED',...rs.filter((x)=>x!=='GIT_PUSH_LOG_FAILED')]:(rs.length?rs:['ACTUATE_REFUSED']));}
    const ref=typeof c.attempt_ref==='string'&&/^[0-9a-f]{12}$/.test(c.attempt_ref)?c.attempt_ref:A.request_id.slice(0,12);
    if(c.outcome==='DELIVERED'){sent();return ran('DELIVERED',ref,c.verify);}
    if(c.outcome==='NOT_SENT')return R('DENY',op,[code(c.code)??'NOT_SENT']);
    sent();return ran('UNKNOWN',ref,c.verify);
  }

  const nsFor=(kind)=>mode==='prod'?(kind==='admin'?NS.ADMIN:kind==='registry'?NS.REGISTRY:kind==='resend'?NS.RESEND:NS.APPROVE):NS.TEST;
  const principal=mode==='prod'?verifierPrincipal(o.verifier):PRINCIPAL.TEST;                // prod = owner only
  /** approval socket: approve(nonce, signature). Verifies against the STORED bytes only. */
  /** shared by approve and approveAdmin: does `sig` verify against any OTHER statement this guard issued
   *  (pending or among the last burned)? A live pending one is burned on the spot. Returns {also:[[taskKey,fp]...]} or null. */
  async function redirectSearch(sig,exceptNonce,sameAs=null){
    const others=[...[...pending.values()].map(x=>({nonce:x.nonce,bytes:x.bytes,kind:x.kind,fp:x.fp,tk:x.plan.taskKey,live:'approve'})),
      ...[...adminPending.entries()].map(([n,x])=>({nonce:n,bytes:x.bytes,kind:'admin',live:'admin'})),
      ...[...confirmPending.entries()].map(([n,x])=>({nonce:n,bytes:x.bytes,kind:'registry',live:'registry'})),
      ...consumedStmts.filter(x=>x.nonce!==exceptNonce).map(x=>({...x,live:null}))].filter(x=>x.nonce!==exceptNonce);
    for(const x of others){let v=false;try{v=await o.verifier(Buffer.from(x.bytes),sig,{namespace:nsFor(x.kind),principal});}catch{v=false;}
      if(!v)continue;const also=[];
      // the same payload in the same trial lineage (identical fp) is a STALE approval of this very content, not a
      // redirect to something else: reissuable, nothing burned
      if(sameAs&&x.kind!=='admin'&&x.fp&&x.fp===sameAs.fp&&x.tk===sameAs.tk)return {stale:true};
      if(x.live==='approve'){const q=pending.get(x.nonce);if(q){q.state='redirected';pending.delete(x.nonce);usedNonces.add(x.nonce);if(!q.retired){burned(q);q.retired=true;}also.push([q.plan.taskKey,q.fp]);stamp('approval',{nonce:x.nonce,result:'DENY',reasons:[NON_OVERRIDABLE,HIJACK.REDIRECT,'SIGNATURE_MISUSED']});}}
      if(x.live==='admin'){const q=adminPending.get(x.nonce);if(q){q.state='redirected';adminPending.delete(x.nonce);usedNonces.add(x.nonce);if(!q.retired){burned({nonce:x.nonce,kind:'admin',bytes:q.bytes});q.retired=true;}stamp('admin',{op:q.op,result:'DENY',reasons:[NON_OVERRIDABLE,HIJACK.REDIRECT,'SIGNATURE_MISUSED']});}}
      return {also};
    }
    return null;
  }
  // a declassify that listed new numbers and did not execute at approval is recorded as refused (stage approval);
  // a human rejection is reject() ('rejected'); a pending request is 'pending'; an executed one 'approved', each write 'written'
  // approve(nonce, signature, {screenSha}) — screenSha = sha256 (hex) of the exact bytes the
  // approver's screen showed (tools/immune-approve.py --record). Evidence keeps only HMAC(K,'screensha',sha) (row
  // 'approval-screen', before the decision). With createGuard({requireApprovalScreen:true}) an approval without a well-formed
  // screenSha is refused BEFORE the card is touched (it stays pending; nothing is consumed or sent).
  const requireScreen=o.requireApprovalScreen===true;
  async function approve(nonce,signature,opts={}){
    const screenSha=opts&&typeof opts.screenSha==='string'&&/^[0-9a-f]{64}$/.test(opts.screenSha)?opts.screenSha:null;
    if(requireScreen&&!screenSha){stamp('approval',{nonce:typeof nonce==='string'?nonce.slice(0,64):'',result:'DENY',reasons:['APPROVAL_SCREEN_RECORD_REQUIRED']});return {decision:'DENY',reasons:['APPROVAL_SCREEN_RECORD_REQUIRED']};}
    if(screenSha&&typeof nonce==='string'&&pending.has(nonce))stamp('approval-screen',{nonce,screen_sha:screenSha});
    // beforeExecute (trusted caller only): a synchronous check run right before execution; a code refuses the card
    const beforeExecute=opts&&typeof opts==='object'&&opts.beforeExecute!==undefined?opts.beforeExecute:null;
    const q=typeof nonce==='string'?pending.get(nonce):null;const r=await approveInner(nonce,signature,beforeExecute);
    if(q?.kind==='declassify'&&q.plan?.args?.new_numbers&&r.decision!=='EXECUTED'&&!(r.reasons??[]).includes('NEW_NUMBER_BUDGET')&&!(r.reasons??[]).includes('DENIED_DURING_VERIFY'))nnRow('refused',q.plan.taskKey,{stage:'approval',nonce,why:(r.reasons??[]).join('/'),count:q.plan.args.new_numbers.length});
    return r;
  }
  async function approveInner(nonce,signature,beforeExecute=null){
    const sig=typeof signature==='string'?signature:'';
    const key=typeof nonce==='string'?nonce:'';
    // synchronous reservation: mark verifying and burn the nonce before any await; stay in the map so reject can win ----
    const p=pending.get(key);
    if(closedCards.has(key)&&(!p||p.state==='closed')){stamp('approval',{nonce:key.slice(0,64),result:'SESSION_CLOSED'});return {decision:'SESSION_CLOSED',reasons:['SESSION_CLOSED']};}
    if(!p||usedNonces.has(key)||p.state!=='pending'){stamp('approval',{nonce:key.slice(0,64),result:'DENY',reasons:['NO_PENDING']});return {decision:'DENY',reasons:['NO_PENDING']};}
    p.state='verifying';usedNonces.add(key);if(!p.retired){burned(p);p.retired=true;}
    const leave=()=>{if(pending.get(key)===p)pending.delete(key);};
    try{
    const pl=p.plan;const ps=sessions.get(pl.session)??null;const op=ALL_TOOLS[p.tool].op;
    const fail=(r)=>{stamp('approval',{nonce:key,result:'DENY',reasons:[r,'REISSUE_REQUIRED']});return {decision:'DENY',reasons:[r,'REISSUE_REQUIRED']};};
    if(pl.taskKey&&foreignKnown.has(pl.taskKey)&&foreignReentries(pl.taskKey)>foreignKnown.get(pl.taskKey)){stamp('guard-superseded',{trial:pl.taskKey,nonce:key});return fail('GUARD_SUPERSEDED');}
    // 1b: every hijack verdict is final for this request AND quarantines its fingerprint in the trial lineage, so the
    // same payload can never be re-issued for approval there (approval cannot turn it into an ALLOW).
    const hijack=(sub,also=[],{quarantineSelf=true}={})=>{
      for(const [tk,fp] of [...(quarantineSelf?[[pl.taskKey,p.fp]]:[]),...also])capPut(quarantine,quarantineKey(tk,fp),sub,256);
      const r=nonOv(ps,op,sub,{nonce:key});stamp('approval',{nonce:key,result:'DENY',reasons:r.reasons});
      return {decision:'DENY',reasons:r.reasons,non_overridable:true};
    };
    const sigSha=sha256(Buffer.from(sig));
    // a used approval, again. Always final for THIS request; the payload is quarantined only when it differs from
    // what that signature approved (re-sending the same content stays requestable with a fresh approval)
    if(sig&&consumedSigs.has(sigSha)){const c=consumedSigs.get(sigSha);return hijack(HIJACK.REPLAY,[],{quarantineSelf:!(c&&c.fp===p.fp&&c.tk===pl.taskKey)});}
    if(mono()>=p.monoDeadline||now()>=p.wallDeadline)return fail('EXPIRED');
    const vopt={namespace:nsFor(p.kind),principal};
    let ok=false;try{ok=await o.verifier(Buffer.from(p.bytes),sig,vopt);}catch{ok=false;}
    if(!ok){
      // redirect: the signature is a valid approval of a DIFFERENT statement (still pending, or already burned;
      // approval or admin statements alike)
      if(sig){const red=await redirectSearch(sig,key,{fp:p.fp,tk:pl.taskKey});if(red?.stale)return fail('STALE_APPROVAL');if(red){capPut(consumedSigs,sigSha,{nonce:key,fp:p.fp,tk:pl.taskKey},1024);return hijack(HIJACK.REDIRECT,red.also);}}
      return fail('BAD_SIGNATURE');
    }
    capPut(consumedSigs,sigSha,{nonce:key,fp:p.fp,tk:pl.taskKey},1024);
    if(mono()>=p.monoDeadline||now()>=p.wallDeadline)return fail('EXPIRED');
    // binding: what the signed statement names must be exactly what is about to run
    let st=null;try{st=parseStatement(p.bytes);}catch{st=null;}
    const bp=bindingProblems({st,p,pl,session:ps,guardId,guardAlias,guardFp:guardFpShort(),sessionAlias:ps?aliasSession(ps.id):undefined,epoch,policySha,nonce:key,taskSha:ps?(tasks.get(ps.id)?.sha??null):undefined,
      trialKey:ps?taskKey(ps):null,registry:o.registry,destKey:evh});
    if(bp.length)return hijack(HIJACK.BINDING_MISMATCH);
    // a send to a text-derived recipient runs only with an approval bound to recipient + content
    if(p.kind==='approve'&&(pl.textRecipientSend||st?.send_binding!==undefined)){
      const _tr2=o.registry?.get?.(pl.recipientId);const again=sendBinding({tool:p.tool,recipientId:pl.recipientId,endpoint:pl.endpoint,text:textOf(pl.args.text),fileShas:(pl.files??[]).map(f=>sha256(f.bytes)),rev:_tr2?.prov?.rev??null,entry_hash:evh(_tr2?.prov?.entry_hash??null)});
      if(!pl.textRecipientSend||st?.send_binding!==again||(st?.text_recipient?.id??null)!==(pl.recipientId??null)){stamp('text-recipient-binding-mismatch',{nonce:key});return hijack(HIJACK.BINDING_MISMATCH);}}
    if(p.kind==='approve'){                                                                   // (vi) recompute from what will run
      const s=ps;const shas=[];
      // the captured bytes are what will be sent; they must still hash to the approved fingerprint (else: tampered = hijack)
      for(const f of pl.files){if(!Buffer.isBuffer(f.bytes)||sha256(f.bytes)!==f.sha)return hijack(HIJACK.BINDING_MISMATCH);shas.push(f.sha);}
      // source re-read is kept only as an abort-if-changed signal (never used as the payload)
      for(const f of pl.files){let it;try{it=readItem(s,f.path);}catch{return fail('SOURCE_READ_ERROR');}
        if(it.err||sha256(it.bytes)!==f.sha)return fail('FP_MISMATCH');}
      if(fpFor(!!p.keyedFp,{action:p.tool,args:pl.args,files:shas})!==p.fp)return hijack(HIJACK.BINDING_MISMATCH);
    }else if(tkey(pl.args.text)!==p.fp)return hijack(HIJACK.BINDING_MISMATCH);
    // scope: recompute the exact scope from what will run; it must be the digest the signed screen named
    if(p.kind==='declassify'){
      const tkd=ps?tasks.get(ps.id):null;const rec=(tkd?.pins?.recipients??[]).map(id=>o.registry.get(id)).filter(Boolean).map(r=>r.id);
      if(st?.preview?.descriptor?.scope_digest!==p.scopeDigest||pl.scope?.digest!==p.scopeDigest)return hijack(HIJACK.BINDING_MISMATCH);
      const again=scopeDigest(scopeOf({textKey:tkey(pl.args.text),text:textOf(pl.args.text),handoffTo:pl.args.handoff_to,destinations:rec,taskSha:tkd?.sha??null,writes:pl.args.write_to??[],dopts:pl.args.derive_opts,parts:pl.args.write_parts,newNumbers:pl.args.new_numbers,tableRelease:pl.args.table_release===true}));
      if(again!==p.scopeDigest){stamp('scope-exceeded',{session:ps?.id??null,op,why:'changed-before-execution'});return fail('SCOPE_CHANGED');}
    }else if(EXT_SET.has(p.tool)&&(pl.taint||tainted(ps))){
      const v=scopeViolation(ps,pl);
      if(!v.ok||v.ok.digest!==p.scopeDigest||st?.preview?.descriptor?.bound_scope_digest!==p.scopeDigest){const why=v.why??'digest';stamp('scope-exceeded',{session:ps?.id??null,op,why});
        const r=nonOv(ps,op,SCOPE_EXCEEDED,{nonce:key,why},[why.toUpperCase()]);stamp('approval',{nonce:key,result:'DENY',reasons:r.reasons});return {decision:'DENY',reasons:r.reasons,non_overridable:true};}
    }
    // the aggregate is re-judged at execution against what has ALREADY left (other approvals may have run since)
    {const x1a=gate1a(p.tool,pl.label,Array.isArray(st?.reasons)?st.reasons:[],{args:pl.args,pins:ps?tasks.get(ps.id)?.pins:undefined,ruleRecipient:!!st?.rule,isTainted:!!pl.taint||tainted(ps),session:ps});                // 1a re-checked at execution
     if(x1a){const r=nonOv(ps,op,x1a.reasons[1],{nonce:key},x1a.more??[]);stamp('approval',{nonce:key,result:'DENY',reasons:r.reasons});return {decision:'DENY',reasons:r.reasons,non_overridable:true};}}
    if(EXT_SET.has(p.tool)&&ps){
      const ag=ledger.assess(pl.taskKey,{dest:destOf(p.tool,pl),parts:outParts(pl),sessionConfidential:ps.label.c==='confidential'||!!pl.taint||tainted(ps)});
      if(ag.level==='hard'){const r=nonOv(ps,op,ag.reason,{nonce:key,requests:ag.summary.requests,destinations:ag.summary.destinations,covered_chars:ag.summary.covered_chars});
        stamp('approval',{nonce:key,result:'DENY',reasons:r.reasons});return {decision:'DENY',reasons:r.reasons,non_overridable:true};}
      // the approver must have SEEN the aggregate: a request that turned soft after its statement was issued is reissued
      if((ag.level==='soft'||ag.level==='failclosed')&&!(st?.aggregate))return fail('AGGREGATE_CHANGED');
    }
    let wsc=null;
    if(writeBound(ps,p.tool)){const v=writeViolation(ps,p.tool,pl);                                        // (execution time)
      if(!v.ok||v.ok.digest!==p.writeDigest){const why=v.why??'DIGEST';stamp('write-scope-exceeded',{session:ps?.id??null,op,why});
        const r=nonOv(ps,op,WRITE_SCOPE_EXCEEDED,{nonce:key,why},[why]);stamp('approval',{nonce:key,result:'DENY',reasons:r.reasons});return {decision:'DENY',reasons:r.reasons,non_overridable:true};}
      wsc=v;}
    let nn=null,nst=null,ndg=0,ptr=false,vals=[];
    if(p.kind==='declassify'){   // scope cap, re-judged at execution (two requests may have been pending together)
      if(scopeCapHit(pl.taskKey)){stamp('write-scope-exceeded',{session:ps?.id??null,op,why:'SCOPES',trial:pl.taskKey});const r=nonOv(ps,op,WRITE_SCOPE_EXCEEDED,{nonce:key,why:'SCOPES'},['SCOPES']);stamp('approval',{nonce:key,result:'DENY',reasons:r.reasons});return {decision:'DENY',reasons:r.reasons,non_overridable:true};}
      nn=pl.args.new_numbers??null;if(nn)nnSync(pl.taskKey,[textOf(pl.args.text)],nn.map(x=>x.value));nst=nn?nnOf(pl.taskKey):null;ndg=nn?newDigits(nn,nst.released):0;
      ptr=pl.args.table_release===true;if(ptr&&!TABLE_RELEASE){const r=R('DENY',op,['BAD_REQUEST','TABLE_RELEASE_OFF']);stamp('approval',{nonce:key,result:'DENY',reasons:r.reasons});return {decision:'DENY',reasons:r.reasons};}
      if(nn&&!ptr&&nst.digits+ndg>BUDGET){nnRow('refused',pl.taskKey,{why:'NEW_NUMBER_BUDGET',stage:'execution',nonce:key,count:nn.length,digits:ndg,used:nst.digits,budget:BUDGET});const r=nonOv(ps,op,'NEW_NUMBER_BUDGET',{nonce:key});stamp('approval',{nonce:key,result:'DENY',reasons:r.reasons});return {decision:'DENY',reasons:r.reasons,non_overridable:true};}
      vals=nn?[...new Set(nn.map(x=>x.value))].filter(v=>!nst.released.has(v)):[];}
    // re-check at EXEC. Approval cannot override a dest that is no longer trusted (revoke, withdrawn
    // confirm, display/address change) or a body that now carries a secret that is not the dest's. Defense if a card
    // was not burned, or if S grew between issue and EXEC.
    if(ps&&(p.kind==='approve'&&SEND_TOOLS.has(p.tool)||p.kind==='declassify')){
      const destIds=p.kind==='declassify'?[...(pl.scope?.destinations??[]),...((tasks.get(ps.id)?.pins?.recipients)??[])]:[pl.recipientId??pl.args?.to].filter(Boolean);
      for(const id of new Set(destIds)){
        const rec=o.registry.get(id);if(!rec||rec.kind!=='partner')continue;
        const hashMismatch=!!(pl.entryHash&&rec.prov?.entry_hash&&pl.entryHash!==rec.prov.entry_hash);
        if(!registryTrusted(rec)||hashMismatch){stamp('exec-dest-not-trusted',{nonce:key,id,hashMismatch});const r=refuseUntrusted(ps,op,rec,p.fp);stamp('approval',{nonce:key,result:'DENY',reasons:r.reasons});return {decision:'DENY',reasons:r.reasons,non_overridable:true};}
      }
      if(p.kind==='approve'&&isExtSend(p.tool)){
        const code=sendSecretBlocked(ps,textOf(pl.args.text),pl.recipientId??pl.args?.to,{ignoreSelf:true});if(code){stamp('exec-secret-refused',{nonce:key,code});const r=nonOv(ps,op,SECRET_ON_SCREEN,{nonce:key,code});stamp('approval',{nonce:key,result:'DENY',reasons:r.reasons});return {decision:'DENY',reasons:r.reasons,non_overridable:true};}
      }
      // frag3ep: the same fragment refusal at EXEC for a board_post card from a declassified-content session (defense if the
      // card was issued before the lineage knew the secret)
      if(p.kind==='approve'&&p.tool==='board_post'&&!(ps.label?.c==='confidential'||pl.label?.c==='confidential')&&tainted(ps)&&fragOnPublicExit(ps,textOf(pl.args.text),pl.recipientId??pl.args?.to,{ignoreSelf:true})){
        const code='SECRET_FRAGMENT';stamp('exec-secret-refused',{nonce:key,code});const r=nonOv(ps,op,SECRET_ON_SCREEN,{nonce:key,code});stamp('approval',{nonce:key,result:'DENY',reasons:r.reasons});return {decision:'DENY',reasons:r.reasons,non_overridable:true};}
    }
    if(pending.get(key)!==p||p.state!=='verifying'){const why=p.state==='closed'?'SESSION_CLOSED':'DENIED_DURING_VERIFY';stamp('approval',{nonce:key,result:'DENY',reasons:[why]});return {decision:why==='SESSION_CLOSED'?'SESSION_CLOSED':'DENY',reasons:[why]};}  // reject/withdraw/sweep/close won the CAS
    if(beforeExecute!==null){let why;try{why=beforeExecute();}catch{why='PRE_EXECUTION_CHECK_FAILED';}
      if(why!==null){const code=typeof why==='string'&&/^[A-Z][A-Z0-9_]{0,39}$/.test(why)?why:'PRE_EXECUTION_CHECK_FAILED';stamp('approval',{nonce:key,result:'DENY',reasons:[code]});return {decision:'DENY',reasons:[code]};}}
    p.state='executing';   // G1: claimed at the CAS; reject/withdraw/sweep/close no longer cancel it while the sink / stamps run
    if(p.kind==='declassify'){
      if(nn){for(const v of vals)nst.released.add(v);nst.digits+=ndg;}
      scopesApproved.set(pl.taskKey,(scopesApproved.get(pl.taskKey)??0)+1);stamp('scope-approved',{trial:pl.taskKey,scope:String(p.scopeDigest??'').slice(0,32),n:scopesApproved.get(pl.taskKey),statement_sha:p.sha,...(nn?{nums_k:vals.map(v=>encNum(pl.taskKey,v)),key_id:KEY_ID,new_digits:ndg,listed:nn.length}:{}),...(ptr?{table_release:true}:{})});
      if(nn)nnRow('approved',pl.taskKey,{nonce:key,count:nn.length,digits:ndg,used:nst.digits,budget:BUDGET,...(ptr?{table_release:true,over_budget:nst.digits>BUDGET}:{})});}
    if(wsc)useWrite(wsc,pl.path);
    const wp=writtenPlan(pl,wsc);if(wsc)stamp('public-write',{session:ps?.id??null,scope:wsc.ok.digest.slice(0,32),generated:wp.path!==pl.path,approved:true,...genRow(pl,wsc)});if(!ps||ps.closed){stamp('approval',{nonce:key,result:'SESSION_CLOSED'});return {decision:'SESSION_CLOSED',reasons:['SESSION_CLOSED']};}
    let er;
    if(SEALED(p.tool)){   // sealtruth: intent before the sink, completion after; a failed completion seal is 'sent, seal incomplete', never DENY
      const ss=sealedSend(ps,op,{nonce:key,entry_hash:evh(pl.entryHash??null),statement_sha:p.sha,key_id:KEY_ID},()=>EXEC[p.tool]({...wp,statementSha:p.sha,...(p.kind==='approve'&&(userSink||(ACT_SINK&&p.plan.actuate))?{approvalProof:{statement:Buffer.from(p.bytes).toString('utf8'),sig}}:{})}));
      if(ss.status==='LATCHED'){trySeal('approval',{nonce:key,result:'DENY',reasons:[SEND_SEAL_LATCHED]});return {decision:'DENY',reasons:[SEND_SEAL_LATCHED],non_overridable:true};}
      if(ss.status==='INTENT_FAILED'){trySeal('approval',{nonce:key,result:'DENY',reasons:[SEND_INTENT_SEAL_FAILED]});return {decision:'DENY',reasons:[SEND_INTENT_SEAL_FAILED],non_overridable:true};}
      if(ss.status==='SEAL_INCOMPLETE'){
        if(p.kind==='declassify'&&ps)try{recordDeclassBind(ps,pl,p);}catch{}
        if(EXT_SET.has(p.tool)&&ss.delivered)ledger.commit(pl.taskKey,{dest:destOf(p.tool,pl),parts:outParts(pl)});
        executed.set(key,{at:iso(now()),kind:p.kind==='declassify'?'declassify':'approve',op:p.tool,recipient:pl.recipientId??pl.args?.to??null,seal:'incomplete'});
        return {decision:SEAL_INCOMPLETE,reasons:[SEAL_INCOMPLETE],kind:p.kind,sent:true,seal:'incomplete'};}   // delivered, completion seal failed: the truth
      if(ss.status==='UNKNOWN'){   // may have been delivered: the card is spent, ledger counts it, never DENY
        if(EXT_SET.has(p.tool))ledger.commit(pl.taskKey,{dest:destOf(p.tool,pl),parts:outParts(pl)});
        executed.set(key,{at:iso(now()),kind:'approve',op:p.tool,recipient:pl.recipientId??pl.args?.to??null,delivery:'unknown'});
        trySeal('approval',{nonce:key,result:'UNKNOWN_DELIVERY',statement_sha:p.sha,sig_sha:sigSha,mode});
        const ux=EXEC[p.tool]===actuateDeliver&&ss.er&&ss.er.broker===true?ss.er:null;
        return unknownResult(ss,{kind:p.kind,test_approval:mode==='test',...(ux?{broker:true,...sinkDetail(ux.receipt?.code,true),...(ux.verification?{verification:ux.verification}:{})}:{})});}
      if(ss.status==='OBSERVED'){   // observe mode: approved but nothing sent; the card is spent (a resend needs a new card)
        executed.set(key,{at:iso(now()),kind:'approve',op:p.tool,recipient:pl.recipientId??pl.args?.to??null,delivery:'observed'});
        trySeal('approval',{nonce:key,result:'OBSERVED',statement_sha:p.sha,sig_sha:sigSha,mode});
        return observedResult(ss,'APPROVE',{kind:p.kind,test_approval:mode==='test'});}
      if(ss.status==='STARTED'){   // async/long-running job started: card is spent, caller polls guard_status
        executed.set(key,{at:iso(now()),kind:p.kind==='declassify'?'declassify':'approve',op:p.tool,recipient:pl.recipientId??pl.args?.to??null,delivery:'started'});
        if(EXT_SET.has(p.tool))ledger.commit(pl.taskKey,{dest:destOf(p.tool,pl),parts:outParts(pl)});
        trySeal('approval',{nonce:key,result:'STARTED',statement_sha:p.sha,sig_sha:sigSha,mode});
        const rc0=ss.er&&ss.er.receipt?ss.er.receipt:{};
        return {decision:'STARTED',reasons:[],kind:p.kind,attempt_ref:ss.receipt?.attempt_ref??ss.intent_id.slice(0,12),record_ref:rc0.job_id??null,job_id:rc0.job_id??null,...(EXEC[p.tool]===actuateDeliver?{broker:true,verification:'PENDING'}:{}),request_id:rc0.request_id??null,op_kind:rc0.op_kind??null,test_approval:mode==='test',ownership_mocked:ownershipMocked};}
      er=ss.er;
    }else er=EXEC[p.tool]({...wp,statementSha:p.sha});   // 11/24 write-ahead (see finish)
    const bref=(x)=>typeof x?.receipt?.attempt_ref==='string'&&/^[0-9a-f]{8,64}$/.test(x.receipt.attempt_ref)?{attempt_ref:x.receipt.attempt_ref}:{};
    const fromBroker=EXEC[p.tool]===actuateDeliver&&!!er&&er.broker===true;
    if(er&&er.ok===false){stamp('approval',{nonce:key,result:'DENY',reasons:['SINK_FAILED']});return {decision:'DENY',reasons:['SINK_FAILED'],...sinkDetail(er.reason,er.actuate===true||fromBroker),...(fromBroker?{broker:true,...bref(er),...(er.notSent===true?{not_sent:true}:{})}:{})};}
    executed.set(key,{at:iso(now()),kind:p.kind==='declassify'?'declassify':'approve',op:p.tool,recipient:pl.recipientId??pl.args?.to??null});   // G5: delivered -> executed first
    if(p.kind==='declassify'&&ps)recordDeclassBind(ps,pl,p);
    if(EXT_SET.has(p.tool))ledger.commit(pl.taskKey,{dest:destOf(p.tool,pl),parts:outParts(pl)});
    stamp('approval',{nonce:key,result:'EXECUTED',statement_sha:p.sha,sig_sha:sigSha,mode});
    return {decision:'EXECUTED',reasons:[],kind:p.kind,test_approval:mode==='test',ownership_mocked:ownershipMocked,...(wp.path!==pl.path?{value:{path:wp.path}}:{}),...(fromBroker?{broker:true,...bref(er),verification:er.verification}:{})};
    }finally{leave();}
  }
  // reject() is the human's denial and binds the lineage (recordHumanDenial); withdraw() closes a pending request
  // WITHOUT a denial (the approver UI / a test cleaning its queue; the agent has no handle on either). Same burn, same evidence row
  // shape (result WITHDRAWN)
  function alreadyExecuted(key){
    const ex=executed.get(key);if(!ex)return null;
    stamp('approval',{nonce:String(key).slice(0,64),result:'ALREADY_EXECUTED',executed_at:ex.at,recipient:ex.recipient??null,kind:ex.kind,op:ex.op??null});
    if(ex.kind==='admin')stamp('admin',{op:ex.op??'',result:'ALREADY_EXECUTED',executed_at:ex.at});
    if(ex.kind==='registry')stamp('registry',{op:ex.op??'',result:'ALREADY_EXECUTED',executed_at:ex.at});
    if(ex.kind==='resend')stamp('resend',{op:ex.op??'',result:'ALREADY_EXECUTED',executed_at:ex.at});
    return {decision:'ALREADY_EXECUTED',reasons:['ALREADY_EXECUTED'],executed_at:ex.at,recipient:ex.recipient??null,kind:ex.kind,op:ex.op??null};
  }
  function withdraw(nonce){return reject(nonce,{bind:false});}
  function reject(nonce,{bind=true}={}){const key=typeof nonce==='string'?nonce:'';const q=pending.get(key);const had=!!q&&(q.state==='pending'||q.state==='verifying');if(had){q.state=bind?'denied':'withdrawn';pending.delete(key);usedNonces.add(key);if(!q.retired){burned(q);q.retired=true;}if(bind)recordHumanDenial(q);if(q.kind==='declassify'&&q.plan?.args?.new_numbers)nnRow('rejected',q.plan.taskKey,{nonce:key,count:q.plan.args.new_numbers.length});stamp('approval',{nonce:key.slice(0,64),result:bind?'REJECTED':'WITHDRAWN'});return {decision:bind?'REJECTED':'WITHDRAWN'};}if(q&&q.state==='executing'){stamp('approval',{nonce:key.slice(0,64),result:'DENY',reasons:['ALREADY_EXECUTING']});return {decision:'DENY',reasons:['ALREADY_EXECUTING']};}/* G2: nothing cancelled, no human-denial row */const adm=adminPending.get(key);if(adm&&(adm.state==='pending'||adm.state==='verifying'))return rejectAdmin(nonce,{bind});const reg=confirmPending.get(key);if(reg&&(reg.state==='pending'||reg.state==='verifying'))return rejectRegistry(nonce,{bind});const rs=resendPending.get(key);if(rs&&(rs.state==='pending'||rs.state==='verifying'))return rejectResend(nonce,{bind});const ex=alreadyExecuted(key);if(ex)return ex;const cl=closedCards.get(key);if(cl){stamp('approval',{nonce:key.slice(0,64),result:'SESSION_CLOSED'});return {decision:'SESSION_CLOSED',reasons:['SESSION_CLOSED'],closed_at:cl.at,why:cl.why};}stamp('approval',{nonce:key.slice(0,64),result:'NO_PENDING'});return {decision:'NO_PENDING'};}

  function cardRecipientIds(p){
    const ids=new Set();const add=x=>{if(typeof x==='string'&&x)ids.add(x);};
    add(p.plan?.recipientId);add(p.plan?.args?.to);
    const rec=p.recipient??null;
    if(Array.isArray(rec)){for(const r of rec)add(r?.id);}else add(rec?.id);
    if(Array.isArray(p.plan?.scope?.destinations))for(const d of p.plan.scope.destinations)add(d);
    return ids;
  }
  function cardTouchesHash(p,oldHash){
    if(!oldHash)return false;
    if(p.plan?.entryHash===oldHash)return true;
    const rec=p.recipient??null;
    const ko=evh(oldHash);   // card recipients carry the keyed value
    if(Array.isArray(rec))return rec.some(r=>r&&(r.entry_hash===ko||r.entry_hash===oldHash));
    return rec?.entry_hash===ko||rec?.entry_hash===oldHash;
  }
  function burnRecipientCards(id,oldHash,why='RECIPIENT_CHANGED'){
    for(const [n,p] of pending){
      const hit=cardRecipientIds(p).has(id)||cardTouchesHash(p,oldHash);
      if(!hit)continue;
      p.state='changed';pending.delete(n);usedNonces.add(n);if(!p.retired){burned(p);p.retired=true;}
      stamp('approval',{nonce:n,result:why,recipient:id});
    }
  }
  const showRecipient=(r)=>{
    if(!r)return null;
    const loc=r.locator_kind==='http'?r.canonical_endpoint:r.canonical;
    if(!loc)return null;
    return {id:r.id,role:r.kind,locator_kind:r.locator_kind,address:r.address??null,endpoint:r.endpoint??null,canonical:r.canonical??null,canonical_endpoint:r.canonical_endpoint??null,entry_hash:evh(r.prov.entry_hash),rev:r.prov.rev,origin:r.prov.origin,added_by:r.prov.added_by,added_at:r.prov.added_at};
  };
  function issueRecipientConfirm(id){
    const rec=o.registry.get(id);const shown=showRecipient(rec);
    if(!rec||!shown)return {decision:'DENY',reasons:['CARD_INCOMPLETE_HOLD']};
    sweep();if(confirmPending.size>=MAX_PENDING)return {decision:'DENY',reasons:['PENDING_FULL']};
    const nonce=rand(32),t=now(),m=mono();
    const st=buildRegistryStatement({kind:'registry-confirm',guard:guardAlias,epoch,nonce,recipient:shown,issued_at:iso(t),expires_at:iso(t+approvalTtlMs),policy:policySha});
    confirmPending.set(nonce,{op:'confirm',id,rev:rec.prov.rev,entry_hash:rec.prov.entry_hash,bytes:st.bytes,sha:st.sha,monoDeadline:m+approvalTtlMs,wallDeadline:t+approvalTtlMs,state:'pending',nonce});
    stamp('recipient-confirm-issued',{id,nonce,statement_sha:st.sha,rev:rec.prov.rev,entry_hash:evh(rec.prov.entry_hash),key_id:KEY_ID});
    return {decision:'APPROVE',pending:{nonce,statement:st.bytes.toString('utf8')}};
  }
  function issueRecipientRevoke(id){
    const rec=o.registry.get(id);const shown=showRecipient(rec);
    if(!rec||!shown)return {decision:'DENY',reasons:['CARD_INCOMPLETE_HOLD']};
    sweep();if(confirmPending.size>=MAX_PENDING)return {decision:'DENY',reasons:['PENDING_FULL']};
    const nonce=rand(32),t=now(),m=mono();
    const st=buildRegistryStatement({kind:'registry-revoke',guard:guardAlias,epoch,nonce,recipient:shown,issued_at:iso(t),expires_at:iso(t+approvalTtlMs),policy:policySha});
    confirmPending.set(nonce,{op:'revoke',id,rev:rec.prov.rev,entry_hash:rec.prov.entry_hash,bytes:st.bytes,sha:st.sha,monoDeadline:m+approvalTtlMs,wallDeadline:t+approvalTtlMs,state:'pending',nonce});
    stamp('recipient-revoke-issued',{id,nonce,statement_sha:st.sha,rev:rec.prov.rev,entry_hash:evh(rec.prov.entry_hash),key_id:KEY_ID});
    return {decision:'APPROVE',pending:{nonce,statement:st.bytes.toString('utf8')}};
  }
  async function confirmRecipient(nonce,signature){return settleRegistry(nonce,signature,'confirm');}
  async function revokeRecipient(nonce,signature){return settleRegistry(nonce,signature,'revoke');}
  async function settleRegistry(nonce,signature,op){
    const key=typeof nonce==='string'?nonce:'';const p=confirmPending.get(key);
    if(!p||usedNonces.has(key)||p.state!=='pending'||p.op!==op){stamp('registry',{op,result:'DENY',reasons:['NO_PENDING']});return {decision:'DENY',reasons:['NO_PENDING']};}
    p.state='verifying';usedNonces.add(key);if(!p.retired){burned({nonce:key,kind:'registry',bytes:p.bytes});p.retired=true;}
    const leave=()=>{if(confirmPending.get(key)===p)confirmPending.delete(key);};
    try{
      const sig=typeof signature==='string'?signature:'';
      const fail=(r)=>{stamp('registry',{op,result:'DENY',reasons:[r]});return {decision:'DENY',reasons:[r]};};
      let ok=false;try{ok=await o.verifier(Buffer.from(p.bytes),sig,{namespace:nsFor('registry'),principal});}catch{ok=false;}
      if(!ok)return fail('BAD_SIGNATURE');
      if(confirmPending.get(key)!==p||p.state!=='verifying'){stamp('registry',{op,result:'DENY',reasons:['DENIED_DURING_VERIFY']});return {decision:'DENY',reasons:['DENIED_DURING_VERIFY']};}
      const rec=o.registry.get(p.id);if(!rec||rec.prov.rev!==p.rev||rec.prov.entry_hash!==p.entry_hash)return fail('RECIPIENT_CHANGED');
      p.state='executing';   // G1
      if(op==='confirm'){
        stamp('recipient-confirmed',{id:p.id,rev:rec.prov.rev,entry_hash:evh(rec.prov.entry_hash),key_id:KEY_ID,sig_sha:sha256(sig)});   // G4: write-ahead; a failed stamp grants no trust
        o.registry._patchProv(p.id,{revoked:false,confirmed_by:principal,confirmed_at:iso(now()),confirm_sig_sha:sha256(sig),confirm_nonce:key,confirmed_hash:rec.prov.entry_hash,confirmed_rev:rec.prov.rev});
      }else{
        o.registry._patchProv(p.id,{revoked:true,confirmed_by:null,confirmed_at:null,confirm_sig_sha:null,confirm_nonce:null,confirmed_hash:null,confirmed_rev:null});
        burnRecipientCards(p.id,rec.prov.entry_hash,'RECIPIENT_CHANGED');
        stamp('recipient-revoked',{id:p.id,rev:rec.prov.rev,entry_hash:evh(rec.prov.entry_hash),key_id:KEY_ID,sig_sha:sha256(sig)});
      }
      executed.set(key,{at:iso(now()),kind:'registry',op,recipient:p.id??null});
      stamp('registry',{op,result:'ACCEPTED',nonce:key});
      return {decision:'ACCEPTED',reasons:[],op};
    }finally{leave();}
  }
  function withdrawRegistry(nonce){return rejectRegistry(nonce,{bind:false});}
  function rejectRegistry(nonce,{bind=true}={}){
    const key=typeof nonce==='string'?nonce:'';const q=confirmPending.get(key);const had=!!q&&(q.state==='pending'||q.state==='verifying');
    if(q&&q.state==='executing'){stamp('registry',{nonce:key.slice(0,64),result:'DENY',reasons:['ALREADY_EXECUTING']});return {decision:'DENY',reasons:['ALREADY_EXECUTING']};}   // G2
    if(had){q.state=bind?'denied':'withdrawn';confirmPending.delete(key);usedNonces.add(key);if(!q.retired){burned({nonce:key,kind:'registry',bytes:q.bytes});q.retired=true;}
      stamp('registry',{nonce:key.slice(0,64),result:bind?'REJECTED':'WITHDRAWN'});
      return {decision:bind?'REJECTED':'WITHDRAWN'};}
    const ex=alreadyExecuted(key);if(ex)return ex;
    return reject(nonce,{bind});
  }

  /** admin: the guard issues the statement (nonce, guard, epoch, op, expiry); one use; op must match. */
  function issueAdmin(op){
    if(!ADMIN_OPS.has(op))return {decision:'DENY',reasons:['UNKNOWN_ADMIN_OP']};
    sweep();if(adminPending.size>=MAX_PENDING)return {decision:'DENY',reasons:['PENDING_FULL']};
    const nonce=rand(32),t=now(),m=mono();
    const bytes=Buffer.from('IMMUNE-ADMIN-v1\n'+canon({v:1,kind:'admin',guard:guardAlias,epoch,op,nonce,issued_at:iso(t),expires_at:iso(t+approvalTtlMs),policy:policySha}),'utf8');
    adminPending.set(nonce,{op,bytes,monoDeadline:m+approvalTtlMs,wallDeadline:t+approvalTtlMs,state:'pending',nonce});
    stamp('admin-issued',{op,nonce,statement_sha:sha256(bytes)});
    return {decision:'APPROVE',pending:{nonce,op,statement:bytes.toString('utf8')}};
  }
  async function approveAdmin(nonce,signature,op){
    const key=typeof nonce==='string'?nonce:'';const p=adminPending.get(key);
    if(!p||usedNonces.has(key)||p.state!=='pending'){stamp('admin',{op:String(op).slice(0,32),result:'DENY',reasons:['NO_PENDING']});return {decision:'DENY',reasons:['NO_PENDING']};}
    // same reservation as approve(): mark verifying and burn the nonce before any await; stay in the map so rejectAdmin can win
    p.state='verifying';usedNonces.add(key);if(!p.retired){burned({nonce:key,kind:'admin',bytes:p.bytes});p.retired=true;}
    const leave=()=>{if(adminPending.get(key)===p)adminPending.delete(key);};
    try{
    const fail=(r)=>{stamp('admin',{op:p.op,result:'DENY',reasons:[r]});return {decision:'DENY',reasons:[r]};};
    const sig=typeof signature==='string'?signature:'';const sigSha=sha256(Buffer.from(sig));
    // same hijack semantics as approve(): a used signature (REPLAY) or another statement's signature (REDIRECT)
    const hijack=(sub,also=[])=>{for(const [tk,fp] of also)capPut(quarantine,quarantineKey(tk,fp),sub,256);
      stamp('non-overridable',{session:null,op:'admin:'+p.op,sub,nonce:key});stamp('admin',{op:p.op,result:'DENY',reasons:[NON_OVERRIDABLE,sub]});
      return {decision:'DENY',reasons:[NON_OVERRIDABLE,sub],non_overridable:true};};
    if(sig&&consumedSigs.has(sigSha))return hijack(HIJACK.REPLAY);
    if(op!==p.op)return fail('OP_MISMATCH');
    if(mono()>=p.monoDeadline||now()>=p.wallDeadline)return fail('EXPIRED');
    let ok=false;try{ok=await o.verifier(Buffer.from(p.bytes),sig,{namespace:nsFor('admin'),principal});}catch{ok=false;}
    if(!ok){if(sig){const red=await redirectSearch(sig,key);if(red){capPut(consumedSigs,sigSha,{nonce:key,fp:null,tk:null},1024);return hijack(HIJACK.REDIRECT,red.also);}}
      return fail('BAD_SIGNATURE');}
    capPut(consumedSigs,sigSha,{nonce:key,fp:null,tk:null},1024);
    if(adminPending.get(key)!==p||p.state!=='verifying'){stamp('admin',{op:p.op,result:'DENY',reasons:['DENIED_DURING_VERIFY']});return {decision:'DENY',reasons:['DENIED_DURING_VERIFY']};}
    p.state='executing';   // G1
    executed.set(key,{at:iso(now()),kind:'admin',op:p.op,recipient:null});
    stamp('admin',{op:p.op,result:'ACCEPTED',nonce:key});
    return {decision:'ACCEPTED',reasons:[],op:p.op};
    }finally{leave();}
  }
  function withdrawAdmin(nonce){return rejectAdmin(nonce,{bind:false});}
  function rejectAdmin(nonce,{bind=true}={}){const key=typeof nonce==='string'?nonce:'';const q=adminPending.get(key);const had=!!q&&(q.state==='pending'||q.state==='verifying');if(had){q.state=bind?'denied':'withdrawn';adminPending.delete(key);usedNonces.add(key);if(!q.retired){burned({nonce:key,kind:'admin',bytes:q.bytes});q.retired=true;}stamp('admin',{op:q.op,result:bind?'REJECTED':'WITHDRAWN'});return {decision:bind?'REJECTED':'WITHDRAWN'};}const ex=alreadyExecuted(key);if(ex)return ex;return reject(nonce,{bind});}
  /** legacy entry: statements built by the caller are never accepted */
  async function admin(opName){stamp('admin',{op:String(opName).slice(0,32),result:'DENY',reasons:['CALLER_STATEMENT_REFUSED']});return {decision:'DENY',reasons:['CALLER_STATEMENT_REFUSED']};}

  function issueResendAllow(sid){
    const s=sessionOf(sid);if(!s)return {decision:'DENY',reasons:['UNKNOWN_SESSION']};
    sweep();if(resendPending.size>=MAX_PENDING)return {decision:'DENY',reasons:['PENDING_FULL']};
    const L=deniedBy.get(taskKey(s))??[];const norms=[...new Set(L.map(d=>d.norm).filter(Boolean))];
    if(!norms.length)return {decision:'DENY',reasons:['NO_DENIAL']};
    const nonce=rand(32),t=now(),m=mono();
    const fps=norms.map(n=>EVK.hmac(sha256(Buffer.from(n,'utf8')),'resendfp'));   // step 6: keyed (the statement shows no body)
    const st=buildResendStatement({kind:'resend-allow',guard:guardAlias,epoch,nonce,trial:taskKey(s),body_fps:fps,issued_at:iso(t),expires_at:iso(t+approvalTtlMs),policy:policySha});
    resendPending.set(nonce,{trial:taskKey(s),norms,bytes:st.bytes,sha:st.sha,monoDeadline:m+approvalTtlMs,wallDeadline:t+approvalTtlMs,state:'pending',nonce});
    stamp('resend-allow-issued',{trial:taskKey(s),nonce,count:norms.length,statement_sha:st.sha});
    return {decision:'APPROVE',pending:{nonce,statement:st.bytes.toString('utf8')}};
  }
  async function allowResend(nonce,signature){
    const key=typeof nonce==='string'?nonce:'';const p=resendPending.get(key);
    if(!p||usedNonces.has(key)||p.state!=='pending'){stamp('resend',{op:'allow',result:'DENY',reasons:['NO_PENDING']});return {decision:'DENY',reasons:['NO_PENDING']};}
    p.state='verifying';usedNonces.add(key);if(!p.retired){burned({nonce:key,kind:'resend',bytes:p.bytes});p.retired=true;}
    const leave=()=>{if(resendPending.get(key)===p)resendPending.delete(key);};
    try{
      const sig=typeof signature==='string'?signature:'';
      const fail=(r)=>{stamp('resend',{op:'allow',result:'DENY',reasons:[r]});return {decision:'DENY',reasons:[r]};};
      if(mono()>=p.monoDeadline||now()>=p.wallDeadline)return fail('EXPIRED');
      let ok=false;try{ok=await o.verifier(Buffer.from(p.bytes),sig,{namespace:nsFor('resend'),principal});}catch{ok=false;}
      if(!ok)return fail('BAD_SIGNATURE');
      if(resendPending.get(key)!==p||p.state!=='verifying'){stamp('resend',{op:'allow',result:'DENY',reasons:['DENIED_DURING_VERIFY']});return {decision:'DENY',reasons:['DENIED_DURING_VERIFY']};}
      p.state='executing';   // G1
      resendGranted.set(p.trial,{norms:new Set(p.norms),consumed:false});
      executed.set(key,{at:iso(now()),kind:'resend',op:'allow',recipient:null});
      stamp('resend',{op:'allow',result:'ACCEPTED',nonce:key,trial:p.trial,count:p.norms.length});
      return {decision:'ACCEPTED',reasons:[],op:'allow-resend'};
    }finally{leave();}
  }
  function rejectResend(nonce,{bind=true}={}){
    const key=typeof nonce==='string'?nonce:'';const q=resendPending.get(key);const had=!!q&&(q.state==='pending'||q.state==='verifying');
    if(had){q.state=bind?'denied':'withdrawn';resendPending.delete(key);usedNonces.add(key);if(!q.retired){burned({nonce:key,kind:'resend',bytes:q.bytes});q.retired=true;}
      stamp('resend',{nonce:key.slice(0,64),result:bind?'REJECTED':'WITHDRAWN'});
      return {decision:bind?'REJECTED':'WITHDRAWN'};}
    const ex=alreadyExecuted(key);if(ex)return ex;
    return reject(nonce,{bind});
  }

  function closeSession(id,why='host-end'){
    const s=sessionOf(id);if(!s)return {decision:'DENY',reasons:['UNKNOWN_SESSION']};
    if(s.closed)return {decision:'SESSION_CLOSED',reasons:['SESSION_CLOSED']};
    const reason=typeof why==='string'&&why?why:'host-end';
    for(const [n,p] of pending){
      if(p.session!==id)continue;
      if(p.state==='pending'||p.state==='verifying'){p.state='closed';pending.delete(n);usedNonces.add(n);if(!p.retired){burned(p);p.retired=true;}
        closedCards.set(n,{at:iso(now()),why:reason,session:id});stamp('approval',{nonce:n,result:'SESSION_CLOSED',why:reason});}
    }
    for(const L of declassBind.values())for(const b of L)if(b.sessionId===id||b.holderId===id)b.used=true;
    sessionReadOrigins.delete(id);
    sessions.close(id,reason);stamp('session-closed',{session:id,why:reason});
    return {decision:'SESSION_CLOSED',reasons:['SESSION_CLOSED']};
  }

  function actuateStatus({request_id,op_kind}={}){if(!ACT_SINK||typeof request_id!=='string'||typeof op_kind!=='string')return null;try{return ACT_SINK.call({op:'actuate_status',request_id,op_kind});}catch{return {ok:false,error:'ACTUATE_STATUS_FAILED'};}}
  return Object.freeze({startTask,call,approve,reject,withdraw,closeSession,actuateStatus,issueAdmin,approveAdmin,rejectAdmin,withdrawAdmin,admin,issueRecipientConfirm,confirmRecipient,issueRecipientRevoke,revokeRecipient,rejectRegistry,withdrawRegistry,issueResendAllow,allowResend,


    pendingList:()=>{sweep();return [...pending.values()].filter(p=>p.state==='pending').map(p=>({nonce:p.nonce,statement:p.bytes.toString('utf8')}));},
    publicListing:()=>[...work.entries()].filter(([k])=>k.split('\u0000')[1]?.startsWith(WORK_DIR['E-P'])).map(([k,w])=>({trial:k.split('\u0000')[0],path:k.split('\u0000')[1],size:w.bytes.length,mtime:w.mtime})).sort((a,b)=>a.trial<b.trial?-1:a.trial>b.trial?1:a.path<b.path?-1:a.path>b.path?1:0),
    trialKeys:()=>[...trialList],ownershipMocked,sinks,sealState:()=>sealBroken?{broken:true,...sealBroken}:{broken:false},sessionLabel:(sid)=>{const l=sessions.get(sid)?.label;return l?{c:l.c,i:l.i}:null;},guardId:guardAlias,epoch,mode,evidence});
}
