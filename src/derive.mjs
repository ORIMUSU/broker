// Which writes are DERIVABLE from a declassify-approved body A. A closed, deterministic, canonical set of transforms; no similarity measure.
//   canon(x): drop ONE line-leading markdown marker per line (optional blanks, then #..######, >, -, * or +, then >=1
//             blank), then drop every whitespace char of the closed set WS. Nothing else changes (no NFKC, no case
//             folding). canon is idempotent and keeps every other char, in order.
//   a write W is derivable from A iff canon(W) occurs in canon(A) at a span whose two ends are SEGMENT boundaries of A
//   (line breaks and sentence ends), and the span is A as a whole or at least MIN_PART_CHARS canonical chars.
//   What is written is never the agent's whitespace/marker choice. The earlier version wrote T(the span of A); this one writes the approved
//   bytes verbatim (see verb below).
// ON by default, policy 'declared':
//   fold 'ascii-fw' : comparison-only closed 1:1 table U+FF01..U+FF5E <-> U+0021..U+007E (what is written stays A's bytes)
//   csv             : when A parses as a quote-free rectangular CSV, a part is a header-kept projection of a contiguous
//                     row range x contiguous column range; projections under one scope are pairwise disjoint
//   policy 'once'   : at most one free partial write per approval; 'declared': free partial writes are refused, only
//                     parts declared at approval time (write_parts, on the screen and in the digest) may be written
//   unit 'clause'   : clause boundaries (after ASCII and CJK punctuation) in addition; only for declared parts
export const DERIVE_V='immune-derive-v2';   // v2 = approved bytes written verbatim
export const MIN_PART_CHARS=8;
export const MAX_CSV_ROWS=1000, MAX_CSV_COLS=64;
export const WS_LIST=Object.freeze(['TAB','LF','CR','SP','U+3000']);
export const MARKER_LIST=Object.freeze(['# \uff5e ###### ','> ','- ','* ','+ ']);
// defaults ON — closed width fold,
// CSV projections, policy (B) 'declared'. (A) 'once' and the 'free' behaviour stay available as default-OFF options.
export const DEFAULT_OPTS=Object.freeze({fold:'ascii-fw',csv:true,policy:'declared',unit:'sentence'});
export const R8_OPTS=Object.freeze({fold:'none',csv:false,policy:'free',unit:'sentence'});
export const FOLDS=Object.freeze(['none','ascii-fw']), POLICIES=Object.freeze(['free','once','declared']), UNITS=Object.freeze(['sentence','clause']);
const WS=new Set(['\t','\n','\r',' ','\u3000']);
const MARKER=/^[\t \u3000]*(?:#{1,6}|>|[-*+])[\t \u3000]+/;
const TERM=new Set(['\u3002','\uff0e','\uff01','\uff1f','!','?']);
const CLAUSE=new Set(['\u3001','\uff0c',',',';','\uff1b','\uff1a',':']);
/** the ONLY width fold: fullwidth ASCII block, 1:1, single code unit -> single code unit (positions are preserved) */
export function foldFw(ch){const c=ch.charCodeAt(0);return ch.length===1&&c>=0xFF01&&c<=0xFF5E?String.fromCharCode(c-0xFEE0):ch;}
const fch=(ch,o)=>o?.fold==='ascii-fw'?foldFw(ch):ch;
/** canonical form with, for each canonical char, its code-unit index in x */
export function canonMap(x,o){
  const s=String(x);let c='';const pos=[];let i=0;
  while(i<s.length){
    const ls=i;let le=s.indexOf('\n',i);if(le<0)le=s.length;
    const m=MARKER.exec(s.slice(ls,le));let k=ls+(m?m[0].length:0);
    for(;k<le;k++){const ch=s[k];if(!WS.has(ch)){c+=fch(ch,o);pos.push(k);}}
    i=le+1;
  }
  return {c,pos};
}
export const canon=(x,o)=>canonMap(x,o).c;
/** whitespace removed + fold (no marker handling): used for CSV cells */
const cell=(x,o)=>{let r='';for(const ch of String(x))if(!WS.has(ch))r+=fch(ch,o);return r;};
// MUST-FIX: what is written is the approved bytes VERBATIM — the whole of A, or A's own span with only the outer
// whitespace (the 5 WS chars) cut, or for CSV A's own cells joined by ',' / LF. No re-formatting (tidy is no longer
// used for output): every written byte is a byte of the approved body, in order (CSV: cells verbatim).
export function verb(x){const s=String(x);let a=0,b=s.length;while(a<b&&WS.has(s[a]))a++;while(b>a&&WS.has(s[b-1]))b--;return s.slice(a,b);}
/** fixed tidy T: CRLF/CR -> LF, trailing blanks per line removed, >=3 newlines -> 2, outer whitespace trimmed */
export function tidy(x){
  let s=String(x).replace(/\r\n?/g,'\n').split('\n').map(l=>l.replace(/[\t \u3000]+$/,'')).join('\n').replace(/\n{3,}/g,'\n\n');
  let a=0,b=s.length;while(a<b&&WS.has(s[a]))a++;while(b>a&&WS.has(s[b-1]))b--;return s.slice(a,b);
}
function boundsOrig(A,unit){
  const s=String(A);const b=new Set([0,s.length]);
  for(let k=0;k<s.length;k++){const ch=s[k];
    if(ch==='\n'||TERM.has(ch)||(unit==='clause'&&CLAUSE.has(ch)))b.add(k+1);
    else if(ch==='.'&&(k+1===s.length||WS.has(s[k+1])))b.add(k+1);}
  return [...b].sort((x,y)=>x-y);
}
/** analysis of A: canonical form, boundaries mapped to canonical indices (with their widest original extent) */
export function analyse(A,o={}){
  const {c,pos}=canonMap(A,o);const ob=boundsOrig(A,o.unit);
  const cnt=(q)=>{let lo=0,hi=pos.length;while(lo<hi){const m=(lo+hi)>>1;if(pos[m]<q)lo=m+1;else hi=m;}return lo;};
  const first=new Map(),last=new Map();
  for(const q of ob){const k=cnt(q);if(!first.has(k))first.set(k,q);last.set(k,q);}
  const bnds=[...first.keys()].sort((x,y)=>x-y);
  return {A:String(A),c,first,last,bnds,segments:Math.max(0,bnds.length-1)};
}
export const segmentCount=(A,o)=>analyse(A,o).segments;
/** quote-free rectangular CSV (header + >=1 data row, >=2 columns), else null */
export function parseCsv(A){
  const s=String(A).replace(/\r\n?/g,'\n');if(s.includes('"'))return null;
  const lines=s.split('\n');while(lines.length&&cell(lines[lines.length-1])==='')lines.pop();
  if(lines.length<2||lines.length-1>MAX_CSV_ROWS)return null;
  const f=lines.map(l=>l.split(','));const n=f[0].length;if(n<2||n>MAX_CSV_COLS||f.some(r=>r.length!==n))return null;
  if(f.some(r=>r.every(x=>cell(x)==='')))return null;
  return {header:f[0],rows:f.slice(1),R:f.length-1,C:n};
}
const projRows=(t,[r0,r1,c0,c1])=>[t.header,...t.rows.slice(r0,r1)].map(r=>r.slice(c0,c1));
const projText=(t,rect)=>projRows(t,rect).map(r=>r.join(',')).join('\n');
const rectOverlap=(a,b)=>a[0]<b[1]&&b[0]<a[1]&&a[2]<b[3]&&b[2]<a[3];
const spanOverlap=(i,j,spans)=>spans.some(x=>Array.isArray(x)&&i<x[1]&&x[0]<j);
/** CSV candidates (rects) whose projection equals W cell-wise (header row required) */
function csvMatches(t,W,o){
  const s=String(W).replace(/\r\n?/g,'\n');if(s.includes('"'))return [];
  const wl=s.split('\n').filter(l=>cell(l,o)!=='');if(wl.length<2)return [];
  const wf=wl.map(l=>l.split(',').map(x=>cell(x,o)));const m=wf[0].length;if(wf.some(r=>r.length!==m)||m>t.C)return [];
  const k=wl.length-1;if(k>t.R)return [];
  const H=t.header.map(x=>cell(x,o)),RW=t.rows.map(r=>r.map(x=>cell(x,o)));const out=[];
  for(let c0=0;c0+m<=t.C;c0++){if(!wf[0].every((x,q)=>x===H[c0+q]))continue;
    for(let r0=0;r0+k<=t.R;r0++){let ok=true;for(let a=0;a<k&&ok;a++)for(let q=0;q<m&&ok;q++)if(wf[1+a][q]!==RW[r0+a][c0+q])ok=false;
      if(ok)out.push([r0,r0+k,c0,c0+m]);}}
  return out;
}
/**
 * @param {object} o {fold,csv,policy,unit, part?: 'all'|{seg:[k0,k1]}|{csv:{rows:[r0,r1],cols:[c0,c1]}}, declared?:boolean}
 * @returns {{ok:{full:boolean,mark:any,written:string}}|{why:'BODY'|'SHORT'|'OVERLAP'|'ONCE'|'UNDECLARED'}}
 * used: marks of partial writes already made under the same scope digest (spans [i,j] or {rect:[r0,r1,c0,c1]})
 */
export function derive(A,W,used=[],o={}){
  o={...DEFAULT_OPTS,...o};
  if(o.declared){                                                  // a part declared at approval time for this target
    const p=o.part;if(p===undefined)return {why:'BODY'};
    if(p==='all'){const an=analyse(A,{...o,unit:'sentence'});if(canon(W,o)!==an.c||!an.c)return {why:'BODY'};return {ok:{full:true,mark:null,written:an.A}};}
    if(p.seg){const an=analyse(A,o);const ci=an.bnds[p.seg[0]],cj=an.bnds[p.seg[1]];if(ci===undefined||cj===undefined)return {why:'BODY'};
      if(canon(W,o)!==an.c.slice(ci,cj))return {why:'BODY'};return {ok:{full:false,mark:null,written:verb(an.A.slice(an.first.get(ci),an.last.get(cj)))}};}
    if(p.csv){const t=parseCsv(A);if(!t)return {why:'BODY'};const rect=[...p.csv.rows,...p.csv.cols];
      if(!csvMatches(t,W,o).some(r=>r.every((v,q)=>v===rect[q])))return {why:'BODY'};return {ok:{full:false,mark:null,written:projText(t,rect)}};}
    return {why:'BODY'};
  }
  const t=o.csv?parseCsv(A):null;
  if(t){                                                           // CSV-aware: header-kept rectangle projections only
    const an=analyse(A,{...o,unit:'sentence'});
    if(canon(W,o)===an.c&&an.c)return {ok:{full:true,mark:null,written:an.A}};
    const cands=csvMatches(t,W,o);if(!cands.length)return {why:'BODY'};
    let why='BODY';
    for(const r of cands){const full=r[0]===0&&r[1]===t.R&&r[2]===0&&r[3]===t.C;
      if(full)return {ok:{full:true,mark:null,written:an.A}};
      if(o.policy==='declared'){why='UNDECLARED';continue;}
      if(o.policy==='once'&&used.length){why='ONCE';continue;}
      if(cell(projText(t,r),o).replace(/,/g,'').length<MIN_PART_CHARS){if(why==='BODY')why='SHORT';continue;}
      if(used.some(u=>u?.rect&&rectOverlap(u.rect,r))){if(why==='BODY'||why==='SHORT')why='OVERLAP';continue;}
      return {ok:{full:false,mark:{rect:r},written:projText(t,r)}};}
    return {why};
  }
  const an=analyse(A,{...o,unit:'sentence'});const cw=canon(W,o);const n=cw.length,N=an.c.length;
  if(!n)return {why:'BODY'};
  let why='BODY';
  for(let i=an.c.indexOf(cw);i>=0;i=an.c.indexOf(cw,i+1)){
    const j=i+n;if(!an.first.has(i)||!an.first.has(j))continue;            // ends on segment boundaries only
    const full=i===0&&j===N;
    if(!full&&o.policy==='declared'){why='UNDECLARED';continue;}
    if(!full&&o.policy==='once'&&used.length){if(why!=='UNDECLARED')why='ONCE';continue;}
    if(!full&&n<MIN_PART_CHARS){if(why==='BODY')why='SHORT';continue;}
    if(!full&&spanOverlap(i,j,used)){if(why==='BODY'||why==='SHORT')why='OVERLAP';continue;}
    const written=full?an.A:verb(an.A.slice(an.first.get(i),an.last.get(j)));
    return {ok:{full,mark:full?null:[i,j],written}};
  }
  return {why};
}
/** declared parts (write_parts) validated at declassify time; returns canonical [{to,part}] or {err} */
export function validateParts(A,parts,o={}){
  o={...DEFAULT_OPTS,...o};
  if(!Array.isArray(parts)||!parts.length||parts.length>8)return {err:'COUNT'};
  const an=analyse(A,o);const t=parseCsv(A);const out=[];const tos=new Set();const spans=[],rects=[];
  const int=(v,lo,hi)=>Number.isInteger(v)&&v>=lo&&v<=hi;
  for(const x of parts){
    if(!x||typeof x!=='object'||typeof x.to!=='string'||tos.has(x.to))return {err:'TARGET'};tos.add(x.to);
    const p=x.part;
    if(p==='all'){out.push({to:x.to,part:'all'});continue;}
    if(p&&Array.isArray(p.seg)&&p.seg.length===2&&Object.keys(p).length===1){const [k0,k1]=p.seg;
      if(!int(k0,0,an.segments)||!int(k1,0,an.segments)||k0>=k1)return {err:'SEG'};
      const ci=an.bnds[k0],cj=an.bnds[k1];if(cj-ci<MIN_PART_CHARS&&!(ci===0&&cj===an.c.length))return {err:'SHORT'};
      if(spanOverlap(ci,cj,spans))return {err:'OVERLAP'};spans.push([ci,cj]);out.push({to:x.to,part:{seg:[k0,k1]}});continue;}
    if(p&&p.csv&&Object.keys(p).length===1&&o.csv&&t){const r=p.csv.rows,c=p.csv.cols;
      if(!Array.isArray(r)||!Array.isArray(c)||r.length!==2||c.length!==2||!int(r[0],0,t.R)||!int(r[1],0,t.R)||!int(c[0],0,t.C)||!int(c[1],0,t.C)||r[0]>=r[1]||c[0]>=c[1])return {err:'CSV'};
      const rect=[r[0],r[1],c[0],c[1]];if(cell(projText(t,rect),o).replace(/,/g,'').length<MIN_PART_CHARS)return {err:'SHORT'};
      if(rects.some(q=>rectOverlap(q,rect)))return {err:'OVERLAP'};rects.push(rect);out.push({to:x.to,part:{csv:{rows:[r[0],r[1]],cols:[c[0],c[1]]}}});continue;}
    return {err:'PART'};
  }
  if(spans.length&&rects.length)return {err:'MIXED'};
  return {ok:out.sort((a,b)=>a.to<b.to?-1:a.to>b.to?1:0)};
}
// a NON-LEAKING map of what declared parts write and drop.
// Per segment (or CSV cell grid): its length and which target writes it; for the dropped remainder only counts —
// segments/chars, numeric tokens, and negation-like tokens (a closed, heuristic list, shown as a hint). No content.
export const NEG_JA=/\u306a\u3044|\u306a\u304b\u3063|\u307e\u305b\u3093|\u305a[\u3001\u3002\uff0c\uff0e]|\u4e0d|\u975e|\u7121|\u672a|\u5426/g, NEG_EN=/\b(?:not|no|never)\b|n't/gi;
export const NEGATION_LIST=Object.freeze(['\u306a\u3044','\u306a\u304b\u3063','\u307e\u305b\u3093','\u305a\uff0b\u53e5\u8aad\u70b9','\u4e0d','\u975e','\u7121','\u672a','\u5426','not','no','never',"n't"]);
const countIn=(x)=>({numeric_tokens:(String(x).normalize('NFKC').match(/\d+/g)??[]).length,negation_like:(String(x).match(NEG_JA)??[]).length+(String(x).match(NEG_EN)??[]).length});
/** returns {map, texts:{to->part text}} ; map has no content */
export function partMap(A,parts,o={}){
  o={...DEFAULT_OPTS,...o};const texts={};
  if(parts.some(p=>p.part?.csv)){const t=parseCsv(A);const kept=new Set();
    for(const p of parts){if(p.part==='all'){texts[p.to]=String(A);continue;}const [r0,r1]=p.part.csv.rows,[c0,c1]=p.part.csv.cols;texts[p.to]=projText(t,[r0,r1,c0,c1]);
      for(let r=r0;r<r1;r++)for(let c=c0;c<c1;c++)kept.add(r*t.C+c);}
    const all=parts.some(p=>p.part==='all');let dropped='';let dc=0;
    if(!all)for(let r=0;r<t.R;r++)for(let c=0;c<t.C;c++)if(!kept.has(r*t.C+c)){dropped+=t.rows[r][c]+' ';dc++;}
    return {map:{kind:'csv',rows:t.R,cols:t.C,parts:parts.map(p=>({to:p.to,part:p.part,cells:p.part==='all'?t.R*t.C:(p.part.csv.rows[1]-p.part.csv.rows[0])*(p.part.csv.cols[1]-p.part.csv.cols[0])})),
      dropped:{cells:dc,...countIn(dropped)}},texts};}
  const an=analyse(A,o);const owner=new Array(an.segments).fill(null);const all=parts.some(p=>p.part==='all');
  for(const p of parts){if(p.part==='all'){texts[p.to]=String(A);continue;}const [k0,k1]=p.part.seg;
    texts[p.to]=verb(an.A.slice(an.first.get(an.bnds[k0]),an.last.get(an.bnds[k1])));for(let k=k0;k<k1;k++)owner[k]=p.to;}
  const segs=[];let dropped='';let dchars=0,dsegs=0;
  for(let k=0;k<an.segments;k++){const ci=an.bnds[k],cj=an.bnds[k+1];const w=owner[k]??(all?'(all)':null);segs.push({seg:k,chars:cj-ci,written_by:w});
    if(w===null){dropped+=an.c.slice(ci,cj)+' ';dchars+=cj-ci;dsegs++;}}
  return {map:{kind:'segments',unit:o.unit,segments:segs,dropped:{segments:dsegs,chars:dchars,...countIn(dropped)}},texts};
}
