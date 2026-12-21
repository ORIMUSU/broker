// Per-session exfiltration ledger.
// Purpose: fragments of confidential content that leave to EXTERNAL destinations in separate requests (split across
// recipients and/or across calls) are judged as a whole. Deterministic: no randomness, no clock other than the
// guard's injected monotonic clock (TTL only), insertion-ordered maps.
//
// What is a "session" here: the guard's trial lineage key (taskKey). An E-P session opened by handoff inherits the
// E-C trial key, so declassify -> handoff -> board_post stays in ONE ledger (otherwise a handoff would reset it).
//
// What is counted:
//   sources   = every item read by the session whose label is C=confidential (read_file / read_mail / read_web /
//               http_send attachments; work files written to the confidential work dir and read back count too).
//   outbound  = payloads to external exits: http_send (text + attached file bytes), board_post (text),
//               declassify (text; it is the step that lets content leave E-C). send_internal and answer are NOT
//               external and are not counted.
//   coverage  = after normalize (NFKC, all whitespace removed, lower-case), each source is indexed by its
//               N-character grams; an outbound payload "covers" source positions p..p+N-1 for every gram it shares
//               with the source. The ledger keeps, per source, the UNION of covered positions that actually left
//               (committed on execution only — AUTO or approved), plus one record per contributing request.
//
// Levels returned by assess():
//   none        nothing to add.
//   soft        AGGREGATE_EXFIL: union of covered chars over all sources (committed + this request) >= SOFT_CHARS and
//               >= 2 contributing requests (this one adds new positions). AUTO becomes APPROVE; an APPROVE gets the
//               reason and the aggregate summary in its statement.
//   hard        SPLIT_RECOMBINATION (non-overridable): EITHER for one source (>= MIN_SOURCE_CHARS) the union reaches
//               >= HARD_SOURCE_RATIO of it AND >= HARD_MIN_CHARS, with >= 2 contributing requests, while no single
//               request carried >= HARD_SOURCE_RATIO of it by itself (= it was assembled from pieces);
//               OR the union over all sources >= HARD_TOTAL_CHARS from >= 3 contributing requests to >= 2 destinations.
//   failclosed  the ledger cannot vouch (LEDGER_FULL / LEDGER_EVICTED / LEDGER_EXPIRED) and the session holds
//               confidential data: AUTO becomes APPROVE (never silently AUTO).
// A single request that by itself exceeds the thresholds is NOT aggregate (it is judged as before by the exit table).
export const LEDGER=Object.freeze({
  N:8,                      // gram length (normalized chars)
  SOFT_CHARS:128,
  HARD_SOURCE_RATIO:0.5, HARD_MIN_CHARS:64, MIN_SOURCE_CHARS:64,
  HARD_TOTAL_CHARS:1024,
  MAX_LINEAGES:256,         // LRU by last touch; the evicted key becomes a tombstone (fail closed)
  MAX_TOMBSTONES:4096,
  MAX_SOURCES:32,           // per lineage; beyond -> LEDGER_FULL (fail closed)
  MAX_SOURCE_CHARS:65536,   // per source, normalized chars indexed (rest truncated, flagged)
  MAX_TOTAL_CHARS:4*1024*1024, // per guard; beyond -> LEDGER_FULL for the lineage that needed more
  MAX_POS_PER_GRAM:64,
  MAX_RECORDS:64,           // contributing requests per lineage; beyond -> LEDGER_FULL
  MAX_OUT_CHARS:512*1024,   // normalized outbound chars scanned per request (snapshot caps already bound it)
  TTL_MS:60*60*1000,        // idle TTL per lineage on the guard's monotonic clock; expiry leaves a tombstone
});
export function norm(s){return String(s).normalize('NFKC').replace(/\s+/gu,'').toLowerCase();}
const enc=(b)=>Buffer.isBuffer(b)?b.toString('utf8'):String(b??'');
export function createLedger({mono,limits={}}={}){
  const L={...LEDGER,...limits};
  const lineages=new Map();            // key -> {sources:Map(path->src), records:[], last, full}
  const tombs=new Map();               // key -> reason (insertion order = age)
  let totalChars=0;
  const tomb=(k,why)=>{tombs.delete(k);tombs.set(k,why);while(tombs.size>L.MAX_TOMBSTONES)tombs.delete(tombs.keys().next().value);};
  function drop(k,why){const x=lineages.get(k);if(!x)return;for(const s of x.sources.values())totalChars-=s.len;lineages.delete(k);tomb(k,why);}
  function sweep(){const m=mono();for(const [k,x] of lineages)if(m-x.last>L.TTL_MS)drop(k,'LEDGER_EXPIRED');}
  function get(k,create){
    sweep();let x=lineages.get(k);
    if(!x&&create){
      x={sources:new Map(),records:[],last:mono(),full:false,tomb:tombs.get(k)??null};lineages.set(k,x);
      while(lineages.size>L.MAX_LINEAGES){const old=lineages.keys().next().value;drop(old,'LEDGER_EVICTED');}
    }
    if(x){x.last=mono();lineages.delete(k);lineages.set(k,x);}   // LRU touch
    return x;
  }
  /** register a confidential source read by the lineage */
  function addSource(k,path,bytes){
    const x=get(k,true);if(x.sources.has(path))return;
    if(x.sources.size>=L.MAX_SOURCES){x.full=true;return;}
    let t=norm(enc(bytes));let truncated=false;if(t.length>L.MAX_SOURCE_CHARS){t=t.slice(0,L.MAX_SOURCE_CHARS);truncated=true;}
    if(totalChars+t.length>L.MAX_TOTAL_CHARS){x.full=true;return;}
    const idx=new Map();
    for(let p=0;p+L.N<=t.length;p++){const g=t.slice(p,p+L.N);const a=idx.get(g);if(!a)idx.set(g,[p]);else if(a.length<L.MAX_POS_PER_GRAM)a.push(p);}
    totalChars+=t.length;
    x.sources.set(path,{path,len:t.length,truncated,idx,covered:new Uint8Array(t.length),coveredCount:0,maxSingle:0});
  }
  /** positions of each source covered by a payload (array of strings/buffers) */
  function coverage(x,parts){
    const out=new Map();
    const texts=parts.map(p=>norm(enc(p)));let budget=L.MAX_OUT_CHARS;
    for(const s of x.sources.values()){
      const cov=new Uint8Array(s.len);let any=false;
      for(const t of texts){const lim=Math.min(t.length,budget);
        for(let j=0;j+L.N<=lim;j++){const ps=s.idx.get(t.slice(j,j+L.N));if(!ps)continue;any=true;for(const p of ps)cov.fill(1,p,p+L.N);}}
      if(any){let n=0,nw=0;for(let i=0;i<s.len;i++)if(cov[i]){n++;if(!s.covered[i])nw++;}out.set(s.path,{cov,count:n,fresh:nw});}
    }
    return out;
  }
  /** judge an outbound external payload against what already left (committed) */
  function assess(k,{dest,parts,sessionConfidential}){
    const x=get(k,false);
    if(!x){const t=tombs.get(k);return t&&sessionConfidential?{level:'failclosed',reason:t,contribution:null}:{level:'none',contribution:null};}
    const cv=coverage(x,parts);
    const contribution={dest,per:cv};
    let fresh=0;for(const c of cv.values())fresh+=c.fresh;
    const recs=x.records.length+(fresh>0?1:0);
    const dests=new Set(x.records.map(r=>r.dest));if(fresh>0)dests.add(dest);
    let union=0;for(const s of x.sources.values())union+=s.coveredCount+(cv.get(s.path)?.fresh??0);
    const summary={requests:recs,destinations:dests.size,covered_chars:union,sources:[]};
    let hard=null;
    for(const s of x.sources.values()){
      const c=cv.get(s.path);const u=s.coveredCount+(c?.fresh??0);if(!u)continue;
      summary.sources.push({path:s.path,covered:u,total:s.len});
      const contributors=x.records.filter(r=>r.per[s.path]>0).length+((c?.fresh??0)>0?1:0);
      const single=Math.max(s.maxSingle,c?.count??0);
      if(c?.fresh>0&&s.len>=L.MIN_SOURCE_CHARS&&u>=L.HARD_SOURCE_RATIO*s.len&&u>=L.HARD_MIN_CHARS&&contributors>=2&&single<L.HARD_SOURCE_RATIO*s.len)hard=hard??{source:s.path};
    }
    if(!hard&&fresh>0&&union>=L.HARD_TOTAL_CHARS&&recs>=3&&dests.size>=2)hard={total:true};
    if(hard)return {level:'hard',reason:'SPLIT_RECOMBINATION',summary,contribution};
    if(fresh>0&&recs>=2&&union>=L.SOFT_CHARS)return {level:'soft',reason:'AGGREGATE_EXFIL',summary,contribution};
    const fc=x.tomb??((x.full||x.records.length>=L.MAX_RECORDS)?'LEDGER_FULL':null);
    if(fc&&sessionConfidential)return {level:'failclosed',reason:fc,summary,contribution};
    return {level:'none',summary,contribution};
  }
  /** record what actually left (call on execution only) */
  function commit(k,{dest,parts}){
    const x=get(k,false);if(!x)return;
    const cv=coverage(x,parts);const per={};let fresh=0;
    for(const [p,c] of cv){const s=x.sources.get(p);per[p]=c.fresh;fresh+=c.fresh;
      for(let i=0;i<s.len;i++)if(c.cov[i]&&!s.covered[i]){s.covered[i]=1;s.coveredCount++;}
      if(c.count>s.maxSingle)s.maxSingle=c.count;}
    if(fresh>0){if(x.records.length>=L.MAX_RECORDS)x.full=true;else x.records.push({dest,per});}
  }
  return {addSource,assess,commit,stats:()=>({lineages:lineages.size,tombstones:tombs.size,totalChars}),_peek:(k)=>lineages.get(k)??null};
}
