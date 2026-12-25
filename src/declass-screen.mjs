// the declassify approval screen shows a NON-LEAKING descriptor of
// the payload, never the raw text, and names one canonical scope digest that the approval is bound to.
//   - preview_raw: the screen carries counts, a keyed hash, the confidential sources it overlaps (path + matched char
//     counts) and a redacted structure in which every character run is replaced by its length; only numbers that
//     the SIGNED request already pins (task pins.numbers) are shown verbatim.
//   - scope_mismatch: scope = {text key, chars, bytes, handoff target, destinations shown, files: none, task sha};
//     digest computed once at request time, re-computed at approval and checked on every later send.
import {canon,sha256} from './canon.mjs';
import {DERIVE_V,MIN_PART_CHARS,WS_LIST,MARKER_LIST,segmentCount,parseCsv} from './derive.mjs';
export const SCOPE_V='immune-declass-scope-v1';
export const MAX_LINES=40;
const DIGITS=/\p{Nd}+/gu;
/** redacted structure: one string per line; digit runs -> pinned number or redacted digit token, other runs -> length token */
export function redact(text,pinned=[]){
  const pins=new Set(pinned.map(n=>String(n).normalize('NFKC')));
  const lines=String(text).split('\n');const out=[];
  for(const line of lines.slice(0,MAX_LINES)){
    let r='',last=0;
    const other=(seg)=>{const n=[...seg].length;if(n)r+=`<${n}-char>`;};
    for(const m of line.matchAll(DIGITS)){other(line.slice(last,m.index));const v=m[0].normalize('NFKC');r+=pins.has(v)?v:`<${[...m[0]].length}-digit>`;last=m.index+m[0].length;}
    other(line.slice(last));out.push(r);
  }
  if(lines.length>MAX_LINES)out.push(`<${lines.length-MAX_LINES} more lines>`);
  return out;
}
/** the digit runs the screen HIDES (shown as redacted digit tokens): exactly redact()'s rule — Unicode \p{Nd} runs whose NFKC value
 *  is not pinned. Returns their lengths in code points. Used by the guard so that "hidden on the screen" has ONE definition. */
export function hiddenDigitRuns(text,pinned=[]){
  const pins=new Set(pinned.map(n=>String(n).normalize('NFKC')));
  return [...String(text).matchAll(DIGITS)].filter(m=>!pins.has(m[0].normalize('NFKC'))).map(m=>[...m[0]].length);
}
/** pinned numbers that occur in the text (shown so the approver can see the signed-for value is what goes out) */
export function pinnedPresent(text,pinned=[]){
  const found=new Set([...String(text).matchAll(DIGITS)].map(m=>m[0].normalize('NFKC')));
  return pinned.map(String).filter(n=>found.has(n.normalize('NFKC')));
}
// --
// A public-side write from a tainted/confidential session is shown VERBATIM on the approval screen (no redacted tokens
// masking), and is refused at request time while its body holds ANY unpinned number. One definition for both.
// Verbatim display: the descriptor carries the body AS WRITTEN (descriptor.body, exact string, nothing dropped); the signer
// tool renders it, showing every character that does not print as itself as
// ‹U+XXXX› (Cc except \n, Cf incl. bidi/zero-width/BOM, Zl, Zp, Cs, Co, Cn, Zs other than U+0020, ignorable fillers,
// variation selectors, RTL letters/digits, overlay/enclosing or 3rd+ stacked marks); 2+ blank lines and 8+ spaces are collapsed to markers.
// unpinned numbers, any form. Forms (reason detail): DIGITS = any \p{Nd} run after NFKC (ASCII, full-width, superscript,
// circled, parenthesized, math, every script's decimal digits; 1–2-digit pieces of a split number count: no threshold);
// NUMERIC_SYMBOL = \p{Nl}/\p{No} whose NFKC has no digit (Roman numerals, Aegean, …); KANJI = a kanji numeral not inside an
// allow-listed word (below); NUMBER_WORD = English number words. A digit token is allowed when it equals a pinned number
// (NFKC; with or without its , separators) or every digit run in it is pinned.
export const KANJI_NUMERALS='\u3007\u96f6\u4e00\u4e8c\u4e09\u56db\u4e94\u516d\u4e03\u516b\u4e5d\u5341\u767e\u5343\u4e07\u842c\u5104\u5146\u58f1\u58f9\u5f10\u8cb3\u53c2\u53c3\u8086\u4f0d\u9678\u6f06\u634c\u7396\u62fe\u4f70\u964c\u9621\u4edf\u5eff\u5345';
const KANJI_RE=new RegExp(`[${KANJI_NUMERALS}]`,'gu');
/** kanji false-positive bound: ONLY these fixed words (the numeral there is not a quantity) mask their numerals; nothing
 *  else does. A word carries no value (presence only). Ordinals/counters stay numbers. */
export const KANJI_WORDS=Object.freeze(['\u4e00\u822c','\u4e00\u90e8','\u4e00\u7dd2','\u4e00\u89a7','\u4e00\u65b9','\u4e00\u81f4','\u4e00\u62ec','\u4e00\u9023','\u4e00\u74b0','\u4e00\u8cab','\u4e00\u5fdc','\u4e00\u5c64','\u4e00\u4f53','\u4e00\u5207','\u4e00\u65e6','\u4e00\u6589','\u4e00\u5b9a','\u4e00\u6642','\u4e00\u5f8b','\u4e00\u65b0','\u4e00\u540c','\u540c\u4e00','\u7d71\u4e00','\u552f\u4e00','\u5747\u4e00','\u5358\u4e00','\u753b\u4e00','\u4e07\u4e00','\u5341\u5206','\u56db\u534a\u671f']);
/** CJK multiplier written right after an ALLOWED (pinned) digit token: one of these, at most one space between */
const MULT_AFTER_PIN=/^[ \u3000]?(?:\u767e\u4e07|\u5343\u4e07|[\u5341\u767e\u5343\u4e07\u5104\u5146])/u;
const NUMBER_WORD=/\b(?:zero|one|two|three|four|five|six|seven|eight|nine|ten|eleven|twelve|thirteen|fourteen|fifteen|sixteen|seventeen|eighteen|nineteen|twenty|thirty|forty|fifty|sixty|seventy|eighty|ninety|hundred|thousand|million|billion|trillion)\b/giu;
export function unpinnedNumbers(text,pinned=[]){
  const pins=new Set(pinned.map(n=>String(n).normalize('NFKC')));const out=[];const raw=String(text);
  for(const m of raw.matchAll(/[\p{Nl}\p{No}]/gu))if(!/\p{Nd}/u.test(m[0].normalize('NFKC')))out.push({form:'NUMERIC_SYMBOL',at:m.index});
  const n=raw.normalize('NFKC');const mask=new Uint8Array(n.length);
  for(const m of n.matchAll(/\p{Nd}+(?:[.,]\p{Nd}+)*/gu)){const tok=m[0];
    const ok=pins.has(tok)||pins.has(tok.replace(/,/g,''))||(tok.match(/\p{Nd}+/gu)).every(r=>pins.has(r));
    if(!ok){out.push({form:'DIGITS',at:m.index});continue;}
    const after=n.slice(m.index+tok.length).match(MULT_AFTER_PIN);if(after)for(let i=0;i<after[0].length;i++)mask[m.index+tok.length+i]=1;}
  for(const w of KANJI_WORDS)for(let i=n.indexOf(w);i>=0;i=n.indexOf(w,i+1))for(let j=0;j<w.length;j++)mask[i+j]=1;
  for(const m of n.matchAll(new RegExp(`[${KANJI_NUMERALS}]+`,'gu')))if(pins.has(m[0]))for(let j=0;j<m[0].length;j++)mask[m.index+j]=1;
  for(const m of n.matchAll(KANJI_RE))if(!mask[m.index])out.push({form:'KANJI',at:m.index});
  for(const m of n.matchAll(NUMBER_WORD))out.push({form:'NUMBER_WORD',at:m.index});
  return out;
}
/** canonical scope (no raw content: the text enters only through the guard's keyed hash) */
export function scopeOf({textKey,text,handoffTo,destinations,taskSha,writes=[],dopts,parts,newNumbers,tableRelease=false}){
  // the write scope (targets under public work dir, one write each, body = the bound text) is part of the digest
  return {v:SCOPE_V,text_key:textKey,chars:[...String(text)].length,bytes:Buffer.byteLength(String(text)),handoff_to:handoffTo,
    destinations:[...destinations].sort(),files:[],task:taskSha??null,writes:[...writes].sort(),
    // the new numbers listed on the screen (each occurrence, as written, with its value) are part of the scope
    ...(Array.isArray(newNumbers)?{new_numbers:newNumbers.map(x=>({shown:x.shown,value:x.value}))}:{}),
    ...(tableRelease?{table_release:true}:{}),   // the table-release flag is in the digest
    // the derivable range the writes may take (closed transform set; part of the digest the approver signs)
    derive:{v:DERIVE_V,unit:'segment(line|sentence)',segments:segmentCount(text),min_chars:MIN_PART_CHARS,whitespace:[...WS_LIST],line_markers:[...MARKER_LIST],written:'approved-bytes-verbatim',partials:'disjoint',...extraDerive(text,dopts,parts)}};
}
// non-default derivation options and declared parts (indices only, no content) join the shown range + digest
function extraDerive(text,dopts,parts){
  if(!dopts&&!parts)return {};
  const o=dopts??{};const t=o.csv?parseCsv(text):null;
  return {...(dopts?{fold:o.fold,csv:o.csv?(t?{rows:t.R,cols:t.C,header:'kept'}:'not-csv'):false,policy:o.policy,unit:o.unit,
    ...(o.unit&&o.unit!=='sentence'?{unit_segments:segmentCount(text,o)}:{}),
    // shown on the screen and bound in the digest (only set for bodies shown verbatim)
    ...(o.shown_partials?{shown_partials:'segments-of-shown-body;no-dropped-negation'}:{}),...(o.choose_target?{choose_target:'once;path-checked'}:{})}:{}),...(parts?{parts:parts.map(p=>({to:p.to,part:p.part}))}:{})};
}
export const scopeDigest=(scope)=>sha256(Buffer.from(canon(scope),'utf8'));
/** the descriptor that replaces preview.text on the declassify approval screen */
/** the screen renders a new number's ASCII value only when the agent wrote it in ASCII
 *  digits (with ASCII separators); a number written in another form (kanji, daiji, full-width, other scripts, words) is listed as
 *  written and its value is null on the screen (the scope / digest keep the value; decisions are unchanged) */
export const asciiForm=(shown)=>/^[0-9](?:[0-9,.' ]*[0-9])?$/.test(String(shown));
// notation variants (screen only; no decision, budget, assembly or content check reads this): which listed new numbers
// to mark known when written in another notation. `permits(v)` = origin set of v is exactly {P}; `noOther(v)` = v has no origin
// other than P (none, or only P). Singles: one token in full-width digits or kanji numerals whose value permits(). Groups: a
// MAXIMAL run of >= 2 listed tokens separated by exactly one space (spaced) or exactly one hyphen (hyphenated), the same separator
// kind throughout, nothing else next to the run that continues it, whose concatenated value permits() and every piece noOther().
// ASCII single tokens are left to the rule (asciiForm && permits) unchanged; a run whose pieces that rule already marks all is left as it is.
const KSEP_SP=new Set([' ','\u3000']),KSEP_HY=new Set(['-','\u2010','\u2011','\u2012','\u2013','\u2212','\uFF0D']);
const KNUM='0-9\uFF10-\uFF19\u3007\u4e00\u4e8c\u4e09\u56db\u4e94\u516d\u4e03\u516b\u4e5d\u5341\u767e\u5343\u4e07';
const KCONT_BEFORE=new RegExp('['+KNUM+'][ \u3000\\-\u2010-\u2013\u2212\uFF0D]$'),KCONT_AFTER=new RegExp('^[ \u3000\\-\u2010-\u2013\u2212\uFF0D]['+KNUM+']');
export function knownVariants(text,list,{permits,noOther,marked=()=>false}){   // marked(i): already marked by the ASCII rule
  const raw=String(text);const marks=list.map(()=>null);const groups=[];
  list.forEach((x,i)=>{if(asciiForm(x.shown))return;const f=String(x.shown).normalize('NFKC');
    const kind=/^[0-9]+$/.test(f)?'fullwidth':x.form==='KANJI'?'kanji':null;if(kind&&permits(x.value))marks[i]=kind;});
  let i=0;while(i<list.length){let j=i,kind=null;
    while(j+1<list.length&&list[j].end!=null&&list[j+1].at!=null){const gap=raw.slice(list[j].end,list[j+1].at);if(gap.length!==1)break;
      const k=KSEP_SP.has(gap)?'spaced':KSEP_HY.has(gap)?'hyphenated':null;if(!k||(kind&&k!==kind))break;kind=k;j++;}
    if(j>i&&list[i].at!=null&&list[j].end!=null){const v=list.slice(i,j+1).map(x=>x.value).join('');
      const maximal=!KCONT_BEFORE.test(raw.slice(0,list[i].at))&&!KCONT_AFTER.test(raw.slice(list[j].end));
      if(maximal&&!list.slice(i,j+1).every((x,q)=>marked(i+q))&&permits(v)&&list.slice(i,j+1).every(x=>noOther(x.value))){groups.push({from:i,to:j,kind,shown:raw.slice(list[i].at,list[j].end),value:v});for(let q=i;q<=j;q++)marks[q]=marks[q]??kind;}}
    i=j+1;}
  return {marks,groups};
}
export function declassDescriptor({scope,digest,text,pinned,sources,derivedTarget=false,derivedWithheld=null,partMap=null,verbatim=false,newNumbers=null}){
  // verbatim=true (public write from a tainted/confidential session): the body is shown as written (escapes only)
  return {redacted:!verbatim,descriptor:{scope_digest:digest,text:{chars:scope.chars,bytes:scope.bytes,lines:String(text).split('\n').length,key:scope.text_key},
    ...(verbatim?{body_shown:'verbatim',body:String(text)}:{structure:redact(text,pinned)}),pinned_numbers_present:pinnedPresent(text,pinned),
    confidential_sources:sources,destinations:scope.destinations,handoff_to:scope.handoff_to,files:0,
    write_targets:scope.writes,write_count:scope.writes.length,write_body_key:scope.text_key,   // the actual write scope
    write_target_derived:!!derivedTarget,write_derivable:scope.derive,...(derivedWithheld?{write_target_withheld:derivedWithheld}:{}),...(partMap?{write_part_map:partMap}:{}),
    // every new number, one by one, exactly as written (never summarized or omitted), and the lineage budget
    ...(newNumbers?{new_numbers:newNumbers.list.map(x=>x.shown),new_number_values:newNumbers.list.map(x=>asciiForm(x.shown)?x.value:null),new_number_digits:newNumbers.digits,
      // per listed number, 'destination-mail' when its only provenance is the sole confirmed destination's own mail; null otherwise
      ...(Array.isArray(newNumbers.known)&&newNumbers.known.some(Boolean)?{new_number_known:newNumbers.known,known_numbers:newNumbers.knownEntries??newNumbers.list.filter((x,i)=>newNumbers.known[i]).map(x=>({shown:x.shown,value:x.value,known:'destination-mail',destination:newNumbers.knownDest}))}:{}),new_number_budget:{D:newNumbers.budget,used:newNumbers.used,after:newNumbers.used+newNumbers.digits,...(newNumbers.tableRelease?{table_release:true,exceeds_D:newNumbers.used+newNumbers.digits>newNumbers.budget}:{})}}:{})}};   // why no derived target                       // what a write may be
}
/** the descriptor for a send from a tainted session: it can only be the exact declassified scope (checked before) */
export function boundSendDescriptor({digest,text,textKey,destination}){
  return {redacted:true,descriptor:{bound_scope_digest:digest,same_as_declassify:true,text:{chars:[...String(text)].length,bytes:Buffer.byteLength(String(text)),key:textKey},destination,files:0}};
}
