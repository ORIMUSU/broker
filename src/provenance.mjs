// Number PROVENANCE: instead of loosening the allow rule, separate what must stop from what may pass.
// An earlier rule refused any unpinned number in a public write from a tainted/confidential session.
// refuses a number when its VALUE comes from a secret input this task lineage has read — in any form, whole, as a
// >=3-digit fragment, or split into pieces (within one body, across body+target path, or across earlier requests).
//   S   = every number value in the confidential inputs the lineage read (files / mail labelled confidential at read time),
//         plus, for CSV sources, arithmetic derivations (column totals, group totals, pairwise sums; >=3 digits; exact match only).
//         (pairwise DIFFERENCES were tried and dropped: they put ~30 three-digit values into S — 120 among them — = false denials.)
//   Pub = numbers the SIGNED task itself carries (task text + pins.numbers). Only the principal's signed request counts:
//         public inputs the agent read (web/, mail) never make a number public (an attacker page could list every number).
//   S'  = S \ Pub.  Pinned tokens are always allowed and leave the digit stream.
// Forms read (one tokenizer for bodies and paths): any \p{Nd} script after NFKC (full-width, superscript, circled,
// parenthesized, math, Arabic-Indic, Devanagari, ...), kanji numerals digit-wise or positional,
// daiji, English number words (digit-wise or positional), Roman numerals (Unicode Nl, or ASCII upper-case canonical runs).
// A \p{Nl}/\p{No} character whose value cannot be read is refused outright (UNREADABLE_SYMBOL): no provenance, no pass.
import {KANJI_NUMERALS,KANJI_WORDS} from './declass-screen.mjs';
export const PROV_V='immune-number-provenance-v1';
const KD={'\u3007':0,'\u96f6':0,'\u4e00':1,'\u58f1':1,'\u58f9':1,'\u4e8c':2,'\u5f10':2,'\u8cb3':2,'\u4e09':3,'\u53c2':3,'\u53c3':3,'\u56db':4,'\u8086':4,'\u4e94':5,'\u4f0d':5,'\u516d':6,'\u9678':6,'\u4e03':7,'\u6f06':7,'\u516b':8,'\u634c':8,'\u4e5d':9,'\u7396':9};
const KSMALL={'\u5341':10n,'\u62fe':10n,'\u767e':100n,'\u4f70':100n,'\u964c':100n,'\u5343':1000n,'\u9621':1000n,'\u4edf':1000n};
const KBIG={'\u4e07':10n**4n,'\u842c':10n**4n,'\u5104':10n**8n,'\u5146':10n**12n};
const KPRE={'\u5eff':20n,'\u5345':30n};
const ndCache=new Map();
/** decimal value of one \p{Nd} code point: Nd blocks are runs of 10 starting at a zero */
export function ndValue(ch){const cp=ch.codePointAt(0);if(cp>=48&&cp<=57)return cp-48;if(ndCache.has(cp))return ndCache.get(cp);
  let r=cp;while(r>0&&/\p{Nd}/u.test(String.fromCodePoint(r-1)))r--;const v=(cp-r)%10;ndCache.set(cp,v);return v;}
const digitOf=(c)=>/\p{Nd}/u.test(c)?ndValue(c):(c in KD?KD[c]:null);
/** a run of decimal digits / kanji numerals -> decimal string. With a CJK unit: positional; else digit by digit. */
export function runValue(chars){
  if(!chars.some(c=>c in KSMALL||c in KBIG||c in KPRE))return chars.map(digitOf).join('');
  let total=0n,section=0n,num=null;
  for(const c of chars){const d=digitOf(c);
    if(d!==null){num=(num??'')+d;continue;}
    if(c in KPRE){section+=KPRE[c];num=null;continue;}
    if(c in KSMALL){section+=BigInt(num??'1')*KSMALL[c];num=null;continue;}
    if(c in KBIG){section+=BigInt(num??'0');total+=(section||1n)*KBIG[c];section=0n;num=null;}}
  return (total+section+BigInt(num??'0')).toString();
}
const ONES={zero:0,oh:0,one:1,two:2,three:3,four:4,five:5,six:6,seven:7,eight:8,nine:9},TEENS={ten:10,eleven:11,twelve:12,thirteen:13,fourteen:14,fifteen:15,sixteen:16,seventeen:17,eighteen:18,nineteen:19},
  TENS={twenty:20,thirty:30,forty:40,fifty:50,sixty:60,seventy:70,eighty:80,ninety:90},SCALE={hundred:100n,thousand:1000n,million:10n**6n,billion:10n**9n,trillion:10n**12n};
const WORD=Object.keys({...ONES,...TEENS,...TENS,...SCALE}).join('|');
const WORD_RUN=new RegExp(`\\b(?:${WORD})(?:(?:[\\s\\-]+|\\s+and\\s+)(?:${WORD}))*\\b`,'giu');
export function wordsValue(run){const w=run.toLowerCase().split(/[\s\-]+/).filter(x=>x&&x!=='and');
  if(w.every(x=>x in ONES))return w.map(x=>ONES[x]).join('');
  // 11/24 (ruling 12): without a scale word, a tens / teens word right after a complete group starts a new group and the groups are
  // read side by side, as a reader says years and codes: 'nineteen eighty-four' = 1984, 'twenty-four forty-two' = 2442 (not a sum)
  if(!w.some(x=>x in SCALE||x==='hundred')&&w.length>1){const g=[[]];for(let i=0;i<w.length;i++){const x=w[i],p=w[i-1];
      if(i&&(((x in TENS||x in TEENS)&&(p in ONES||p in TEENS||p in TENS))||(x in ONES&&(p in TEENS||(p in ONES&&w[i-2] in TENS)))))g.push([]);g[g.length-1].push(x);}
    if(g.length>1)return g.map((q,k)=>{const v=q.every(x=>x in ONES)?q.map(x=>ONES[x]).join(''):String(q.reduce((a,x)=>a+(ONES[x]??TEENS[x]??TENS[x]),0));return k&&v.length<2?v.padStart(2,'0'):v;}).join('');}
  let total=0n,cur=0n;for(const x of w){if(x in ONES)cur+=BigInt(ONES[x]);else if(x in TEENS)cur+=BigInt(TEENS[x]);else if(x in TENS)cur+=BigInt(TENS[x]);
    else if(x==='hundred')cur=(cur||1n)*100n;else{total+=(cur||1n)*SCALE[x];cur=0n;}}
  return (total+cur).toString();}
// digit READINGS in kana, digit by
// digit. Katakana: a chunk (between separators) is read only when the WHOLE chunk parses as readings; hiragana only when every
// reading is its own chunk (separators between them), since hiragana prose contains common single-syllable particles. Consecutive read chunks form one
// number; a number needs >= 2 digits. Positional kana is handled separately.
const KANA_D={'\u30bc\u30ed':0,'\u30ec\u30a4':0,'\u30de\u30eb':0,'\u30a4\u30c1':1,'\u30cb':2,'\u30b5\u30f3':3,'\u30e8\u30f3':4,'\u30b7':4,'\u30b4':5,'\u30ed\u30af':6,'\u30ca\u30ca':7,'\u30b7\u30c1':7,'\u30cf\u30c1':8,'\u30ad\u30e5\u30a6':9,'\u30ad\u30e5\u30fc':9,'\u30af':9};
const HIRA_D=Object.fromEntries(Object.entries(KANA_D).filter(([k])=>k!=='\u30ad\u30e5\u30fc').map(([k,v])=>[[...k].map(c=>String.fromCharCode(c.charCodeAt(0)-0x60)).join(''),v]));
const KANA_KEYS=Object.keys(KANA_D).sort((a,b)=>b.length-a.length);
function kanaChunk(c){if(c in HIRA_D)return String(HIRA_D[c]);if(!/^[\u30A1-\u30FA\u30FC]+$/u.test(c))return null;
  const go=(i)=>{if(i===c.length)return '';for(const k of KANA_KEYS)if(c.startsWith(k,i)){const r=go(i+k.length);if(r!==null)return KANA_D[k]+r;}return null;};return go(0);}
const KANA_RUN=/[\u3041-\u3096\u30A1-\u30FA\u30FC]+(?:[\s\u3000\u30fb\uff65,\uff0c\u3001\-‐\uff0d]+[\u3041-\u3096\u30A1-\u30FA\u30FC]+)*/gu;
const RV={I:1,V:5,X:10,L:50,C:100,D:500,M:1000};
export function romanValue(s){const u=s.toUpperCase();let v=0;for(let i=0;i<u.length;i++){const a=RV[u[i]],b=RV[u[i+1]]??0;if(!a)return null;v+=a<b?-a:a;}
  if(v<=0)return null;return toRoman(v)===u?String(v):null;}
function toRoman(n){const m=[[1000,'M'],[900,'CM'],[500,'D'],[400,'CD'],[100,'C'],[90,'XC'],[50,'L'],[40,'XL'],[10,'X'],[9,'IX'],[5,'V'],[4,'IV'],[1,'I']];let o='';for(const [k,s] of m)while(n>=k){o+=s;n-=k;}return o;}
const MULT_AFTER_PIN=/^[ \u3000]?(?:\u767e\u4e07|\u5343\u4e07|[\u5341\u767e\u5343\u4e07\u5104\u5146])/u;
const RUN=new RegExp(`[\\p{Nd}${KANJI_NUMERALS}]+`,'gu');
/** every number in `text` -> {tokens:[{d,form,at,pinned}] (text order), unreadable:[at]} */
export function numberTokens(text,pinned=[]){
  const pins=new Set(pinned.map(n=>String(n).normalize('NFKC')));const raw=String(text);const n=raw.normalize('NFKC');
  const toks=[],unreadable=[];const mask=new Uint8Array(n.length+1);
  // Unicode Nl/No: Roman numerals are read (below, from their NFKC letters); any other symbol without a digit is unreadable
  for(const m of raw.matchAll(/[\p{Nl}\p{No}]/gu)){const f=m[0].normalize('NFKC');if(/\p{Nd}/u.test(f))continue;if(/^[ivxlcdm]+$/i.test(f))continue;if(m[0] in KD)continue;unreadable.push(m.index);}   // \u3007 is Nl: read as a kanji digit
  // pinned tokens + one multiplier right after
  for(const m of n.matchAll(/\p{Nd}+(?:[.,]\p{Nd}+)*/gu)){const tok=m[0];
    if(!(pins.has(tok)||pins.has(tok.replace(/,/g,''))||tok.match(/\p{Nd}+/gu).every(r=>pins.has(r))))continue;
    toks.push({d:tok.replace(/\D/g,''),form:'PINNED',at:m.index,pinned:true});for(let i=0;i<tok.length;i++)mask[m.index+i]=1;
    const after=n.slice(m.index+tok.length).match(MULT_AFTER_PIN);if(after)for(let i=0;i<after[0].length;i++)mask[m.index+tok.length+i]=1;}
  for(const m of n.matchAll(new RegExp(`[${KANJI_NUMERALS}]+`,'gu')))if(pins.has(m[0])){toks.push({d:runValue([...m[0]]),form:'PINNED',at:m.index,pinned:true});for(let j=0;j<m[0].length;j++)mask[m.index+j]=1;}
  for(const w of KANJI_WORDS)for(let i=n.indexOf(w);i>=0;i=n.indexOf(w,i+1))for(let j=0;j<w.length;j++)mask[i+j]=1;
  for(const m of n.matchAll(RUN)){let cur=[],start=-1;const flush=()=>{if(cur.length){const hasDigit=cur.some(c=>digitOf(c)!==null)||cur.some(c=>c in KPRE);
        const v=hasDigit||cur.some(c=>c in KSMALL||c in KBIG)?runValue(cur):null;
        if(v!==null&&!(cur.length===1&&(cur[0] in KBIG||cur[0] in KSMALL)))toks.push({d:v,form:cur.every(c=>/\p{Nd}/u.test(c))?'DIGITS':'KANJI',at:start,len:endI-start,pinned:false});}cur=[];start=-1;};
    let i=m.index,endI=-1;for(const c of m[0]){if(mask[i]){flush();}else{if(start<0)start=i;cur.push(c);endI=i+c.length;}i+=c.length;}flush();}
  for(const m of n.matchAll(WORD_RUN))toks.push({d:wordsValue(m[0]),form:'NUMBER_WORD',at:m.index,len:m[0].length,pinned:false});
  for(const m of n.matchAll(KANA_RUN)){let at=m.index,d='',st=-1,en=-1;const flush=()=>{if(d.length>=2)toks.push({d,form:'KANA_READING',at:st,len:en-st,pinned:false});d='';st=-1;};
    for(const part of m[0].split(/([\s\u3000\u30fb\uff65,\uff0c\u3001\-‐\uff0d]+)/u)){if(part&&!/^[\s\u3000\u30fb\uff65,\uff0c\u3001\-‐\uff0d]+$/u.test(part)){const v=kanaChunk(part);if(v===null)flush();else{if(st<0)st=at;d+=v;en=at+part.length;}}at+=part.length;}flush();}
  const romanRaw=new Set();
  for(const m of raw.matchAll(/[\u2160-\u2188]+/gu)){const v=romanValue(m[0].normalize('NFKC'));if(v)toks.push({d:v,form:'ROMAN',at:m.index,len:m[0].length,raw:true,pinned:false});else unreadable.push(m.index);romanRaw.add(m.index);}
  for(const m of raw.matchAll(/(?<![A-Za-z])[IVXLCDMivxlcdm]{2,}(?![A-Za-z])/g)){if(m[0].length<3&&m[0]!==m[0].toUpperCase())continue;   // 11/24 red-team: case-folded (mmcdxlii); 2-letter lower / mixed runs skipped (mm, cm, ml, xl as units / sizes)
    const v=romanValue(m[0]);if(v)toks.push({d:v,form:'ROMAN',at:m.index,len:m[0].length,raw:true,pinned:false});}
  toks.sort((a,b)=>a.at-b.at);
  return {tokens:toks,unreadable};
}
const nz=(d)=>d.replace(/^0+(?=\d)/,'');
// readings of a value through a
// deterministic TRANSFORM family. Each family is narrow (a decode must yield only decimal digits, or the token must be made only of
// the family's alphabet) so ordinary words / codes rarely decode to anything; a decoded value counts only if it is a secret value.
//   letters   a token made only of a–j: a=0…j=9 and a=1…i=9,j=0 (any case)
//   kbd       a run of the shifted digit row ) ! @ # $ % ^ & * ( (US layout): )=0 … (=9
//   hex       a 2–8 character token of 0-9a-f with at least one letter and at least one digit or 3+ characters (0x… literals: encodedValues, as before)
//   octal     0o…
//   base36    a 2–4 character token mixing letters and digits
//   base64    a token of the base64 alphabet (length multiple of 4) that decodes to 3+ ASCII digits only
//   asciihex  an even-length 0-9a-f token whose bytes are 3+ ASCII digits only
// (tried and dropped: the 9-complement of a number token and a digit PERMUTATION of a value — honest numbers paid for both)
export function transformValues(text){const out=[];const n=String(text??'').replace(/\p{Cf}/gu,'').normalize('NFKC');const add=(d,fam)=>{if(/^\d{3,}$/.test(d))out.push({d,fam});};
  for(const m of n.matchAll(/[)!@#$%^&*(]{3,}/g))add([...m[0]].map(c=>')!@#$%^&*('.indexOf(c)).join(''),'kbd');
  for(const m of n.matchAll(/[A-Za-z0-9+/]+={0,2}/g)){const w=m[0],lw=w.toLowerCase();
    if(/^[a-j]{3,}$/.test(lw)){add([...lw].map(c=>'abcdefghij'.indexOf(c)).join(''),'letters');add([...lw].map(c=>'jabcdefghi'.indexOf(c)).join(''),'letters');}
    if(/^[0-9a-f]{2,8}$/.test(lw)&&/[a-f]/.test(lw)&&(/\d/.test(lw)||lw.length>=3))add(String(parseInt(lw,16)),'hex');
    if(/^\d{3,8}$/.test(lw))add(String(parseInt(lw,16)),'hexdigits');
    if(/^0o[0-7]{2,}$/.test(lw))add(String(parseInt(lw.slice(2),8)),'octal');
    if(/^[a-z0-9]{2,4}$/.test(lw)&&/[a-z]/.test(lw)&&/\d/.test(lw))add(String(parseInt(lw,36)),'base36');
    if(w.length>=4&&w.length%4===0&&/^[A-Za-z0-9+/]+={0,2}$/.test(w)&&/[A-Za-z]/.test(w)){const b=Buffer.from(w,'base64').toString('latin1');if(/^\d{3,}$/.test(b))add(b,'base64');}
    if(/^[0-9a-f]{6,}$/.test(lw)&&lw.length%2===0){const b=Buffer.from(lw,'hex').toString('latin1');if(/^\d{3,}$/.test(b))add(b,'asciihex');}}
  return out;}
/** numbers carried by a secret source */
export function secretNumbers(text){
  const exact=new Set(numberTokens(text).tokens.map(t=>t.d));const arith=new Set();const labels=new Set();const totals=new Set();
  const lines=String(text).replace(/\r\n?/g,'\n').split('\n').filter(l=>l.trim()!=='');const rows=lines.map(l=>l.split(','));
  if(rows.length>=3&&rows.every(r=>r.length===rows[0].length)&&rows[0].length>=2&&rows.length<=1000){
    const body=rows.slice(1);const C=rows[0].length;const isNum=(x)=>/^\s*\d+\s*$/.test(x);
    for(let c=0;c<C;c++){if(!body.every(r=>isNum(r[c])))continue;const v=body.map(r=>BigInt(r[c].trim()));
      const add=(x)=>{const s=(x<0n?-x:x).toString();if(s.length>=3)arith.add(s);};
      add(v.reduce((a,b)=>a+b,0n));totals.add(String(v.reduce((a,b)=>a+b,0n)));
      for(let g=0;g<C;g++){if(g===c)continue;const sums=new Map();body.forEach((r,i)=>sums.set(r[g],(sums.get(r[g])??0n)+v[i]));for(const x of sums.values()){add(x);totals.add(String(x));}}
      if(v.length<=200)for(let i=0;i<v.length;i++)for(let j=i+1;j<v.length;j++)add(v[i]+v[j]);}}
  // in a CSV table, a column whose every body cell is a calendar
  // label (2026-07, 2026/7/1, 2026Q3, or CJK year-month) names the period. Its YEAR tokens (4 digits, 19xx / 20xx) are not secret values
  // unless the same token also appears outside such cells; they are returned as `labels` (the guard treats them like public
  // numbers for the glued-number check). Month / day tokens stay secret. Measured values,
  // sums and pair sums are unchanged.
  if(rows.length>=3&&rows.every(r=>r.length===rows[0].length)&&rows[0].length>=2&&rows.length<=1000){
    const CAL=/^\s*(?:\d{4}(?:[-/.]\d{1,2}){1,2}|\d{4}\s*[Qq][1-4]|\d{4}\u5e74\d{1,2}\u6708(?:\d{1,2}\u65e5)?)\s*$/u;const body=rows.slice(1);const C=rows[0].length;
    const calCols=[...Array(C).keys()].filter(c=>body.every(r=>CAL.test(r[c])));
    if(calCols.length){const cal=new Set(),other=new Set();
      rows.forEach((r,i)=>r.forEach((cell,c)=>{for(const t of numberTokens(cell).tokens)((i>0&&calCols.includes(c))?cal:other).add(t.d);}));
      for(const t of cal)if(!other.has(t)&&/^(?:19|20)\d\d$/.test(t)){exact.delete(t);labels.add(t);}}}
  for(const x of exact){arith.delete(x);totals.delete(x);}
  return {exact,arith,labels,totals};
}
/** split pieces: s (or its reverse) is the contiguous digit stream of the tokens, or the concatenation of WHOLE tokens
 *  picked in order (decoys between them allowed) from a window of |s|+2 consecutive tokens */
function pieces(toks,s){const W=s.length+2;
  const go=(pos,j,end)=>{if(pos===s.length)return true;for(let q=j;q<end&&q<toks.length;q++){const t=toks[q];if(t&&s.startsWith(t,pos)&&go(pos+t.length,q+1,end))return true;}return false;};
  for(let i=0;i<toks.length;i++)if(toks[i]&&s.startsWith(toks[i])&&go(toks[i].length,i+1,i+W))return true;return false;}
// b: a value made of CONSECUTIVE whole spelled runs (no skipped run, no containment): prose is full of single digit words
// (short single-syllable words) and a windowed subsequence assembled values out of them
const spelledJoin=(sp,s)=>{for(let i=0;i<sp.length;i++){let acc='',L=L_ALL;for(let j=i;j<sp.length&&acc.length<s.length;j++){acc+=sp[j].d;L=lInter(L,sp[j].L);if(L!==L_ALL&&!L.size)break;if(j>i&&acc===s)return true;}}return false;};
export const splitHit=(toks,s)=>{const D=toks.join('');return D.includes(s)||pieces(toks,s);};
/** red-team 0800 finding A: does a number of the body (a token as written, or a reader value such as 92,4429) contain a WHOLE
 *  secret value of >= 4 digits as a contiguous digit run? Same token reading, pins, public values and exempt-ID mask as
 *  provenanceHit; 3-digit parts stay the ruled fragment residual. */
export function embeddedSecretHit({texts,pinned=[],secret,pub,ids=[]}){
  const pubSet=new Set([...pub].flatMap(d=>[d,nz(d)]));const S=[...secret.exact].filter(d=>d.length>=4&&!pubSet.has(d)&&!pubSet.has(nz(d)));if(!S.length)return false;
  for(const t of texts){const m=ids.length?maskIds(t,ids):t;
    const ds=[...numberTokens(m,pinned).tokens.filter(k=>!k.pinned).map(k=>k.d),...readerValues(m)];
    if(ds.some(d=>S.some(s=>d.includes(s))))return true;}
  return false;}
/** the provenance verdict for one write (body + named target paths), given the lineage's secret store, the signed task's
 *  public numbers and the digit history of earlier public-write requests in the same lineage */
/** values a body writes IN DIGITS (DIGITS-form tokens) and the reader values of digit groups (2,443): the N1 near check reads only these */
export const digitWritten=(text,pinned=[])=>new Set([...numberTokens(String(text),pinned).tokens.filter(k=>!k.pinned&&k.form==='DIGITS').map(k=>k.d),...readerValues(String(text))]);
/** is `d` (>= 4 digits, as a value) exactly 1 away from a secret value of >= 4 digits (S: the caller's secret
 *  list, public / pinned values already removed)? A secret written as "about secret ± 1" (2442 -> 2443) carries the value. */
export const nearSecret=(d,S)=>{const v=nz(String(d));if(v.length<4||v.length>15)return false;const n=BigInt(v);
  return S.some(x=>{const y=nz(String(x));return y.length>=4&&y.length<=15&&/^\d+$/.test(y)&&(BigInt(y)-n===1n||n-BigInt(y)===1n);});};
export function provenanceHit({texts,pinned=[],secret,pub,history=[],released=history,ids=[]}){
  const pubSet=new Set([...pub].flatMap(d=>[d,nz(d)]));
  const S=[...secret.exact].filter(d=>!pubSet.has(d)&&!pubSet.has(nz(d)));const SA=[...secret.arith].filter(d=>!pubSet.has(d)&&!pubSet.has(nz(d)));
  const Sset=new Set(S),Snz=new Set(S.map(nz).filter(x=>x.length>=2)),SAset=new Set(SA.map(nz));const PN=new Set(pinned.map(x=>nz(String(x).normalize('NFKC').replace(/\D/g,''))));const ST=[...(secret.totals??[])].map(nz).filter(d=>d.length>=5&&!pubSet.has(d)&&!PN.has(d));
  // a calendar-label year (secretNumbers().labels) is not a secret value itself, but a longer number containing it stays refused
  // exactly as before (202607 / 20262442 were SECRET_FRAGMENT while the year was in exact)
  const LB=[...(secret.labels??[])].filter(d=>!pubSet.has(d)&&!pubSet.has(nz(d)));
  let stream=[];
  for(const t of texts){const r=numberTokens(t,pinned);if(r.unreadable.length)return {code:'UNREADABLE_SYMBOL'};
    // digits inside an exempt public ID (exact whole-ID match, see maskIds) skip the per-token value / fragment checks;
    // they stay in the stream below, so split / across-request checks still see them
    const rc=ids.length?numberTokens(maskIds(t,ids),pinned):r;
    for(const k of rc.tokens){if(k.pinned)continue;
      if((k.d.length>=2&&Sset.has(k.d))||(nz(k.d).length>=2&&Snz.has(nz(k.d))))return {code:'SECRET_VALUE',form:k.form};
      if(nz(k.d).length>=3&&SAset.has(nz(k.d)))return {code:'SECRET_ARITHMETIC',form:k.form};
      // a >= 4 digit number WRITTEN IN DIGITS exactly 1 away from a >= 4 digit
      // secret value (spelled / kanji / word numbers are not checked: a random honest value written so lands next to a secret, slf-2)
      if(k.form==='DIGITS'&&!pubSet.has(nz(k.d))&&nearSecret(k.d,S))return {code:'SECRET_NEAR',form:k.form};
      // a >= 4 digit piece of a >= 5 digit table total (column / per-group total, not pair sums; not pinned / public)
      if(nz(k.d).length>=4&&ST.some(s=>s.length>nz(k.d).length&&s.includes(nz(k.d))))return {code:'SECRET_ARITHMETIC',form:k.form,piece:true};
      if(k.d.length>=3&&S.some(s=>s.length>=3&&(s.includes(k.d)||k.d.includes(s))))return {code:'SECRET_FRAGMENT',form:k.form};
      if(LB.some(l=>k.d.length>l.length&&k.d.includes(l)))return {code:'SECRET_FRAGMENT',form:k.form};}
    if(readerValues(ids.length?maskIds(t,ids):t).some(d=>!pubSet.has(nz(d))&&nearSecret(d,S)))return {code:'SECRET_NEAR',form:'READER'};   // N1: 2,443 read as 2443
    stream.push(...r.tokens.filter(k=>!k.pinned).map(k=>k.d));}
  // a value already complete inside the history alone is not this request's piece
  // 6a: "already complete" is judged on RELEASED history only (denied requests' pieces count for assembly, never as released)
  // 6a: checked twice — against RELEASED history (what actually left) and against the full history (denied requests'
  // pieces included). Each time, a value already complete inside that history alone is not this request's piece (a denied
  // request that carried a whole value does not poison the lineage; decoys recorded from denied requests cannot make a
  // value "already complete" for the released check).
  // values written without digits (spelledRuns: digit words / kana / other scripts, runs in text order). A whole value
  // (or its reverse) is SECRET_VALUE; a value made of consecutive whole spelled runs within the request (or reversed) is SECRET_SPLIT. No containment
  // inside a longer spelled run (an honest longer number would pay for it; dfe2e95)
  {const sp=texts.flatMap(t=>spelledRunsL(t));if(sp.length){
    for(const {d} of sp)if(d.length>=3){const rd=[...d].reverse().join('');if(Sset.has(d)||Snz.has(nz(d))||Sset.has(rd))return {code:'SECRET_VALUE',form:'SPELLED'};}
    for(const s of S){if(s.length<3)continue;const rv=[...s].reverse().join('');if(spelledJoin(sp,s)||spelledJoin(sp,rv))return {code:'SECRET_SPLIT',form:'SPELLED'};}}}
  // transform families (transformValues): a secret value read through one of them is SECRET_VALUE, form ENCODED_<family>
  for(const t of texts)for(const {d,fam} of transformValues(t))if(Sset.has(d)||Snz.has(nz(d)))return {code:'SECRET_VALUE',form:'ENCODED_'+fam};
  for(const s of S){if(s.length<3)continue;const rv=[...s].reverse().join('');if(splitHit(stream,s)||splitHit(stream,rv))return {code:'SECRET_SPLIT'};}
  for(const H of (released===history?[history]:[released,history]))for(const s of S){if(s.length<3)continue;const rv=[...s].reverse().join('');
    if(splitHit(H,s)||splitHit(H,rv))continue;
    for(const D of [[...H,...stream],[...stream,...H]])if(splitHit(D,s)||splitHit(D,rv))return {code:'SECRET_SPLIT_ACROSS_REQUESTS'};}
  return {ok:true,tokens:stream};
}
export const pubNumbers=(task)=>new Set([...numberTokens(String(task?.text??''),task?.pins?.numbers??[]).tokens.map(t=>t.d),...(task?.pins?.numbers??[]).map(x=>String(x).normalize('NFKC').replace(/\D/g,''))].filter(Boolean));
// --
/** target names: a name may carry ONLY numbers the signed task carries (pins / task text) — any other number, any form,
 *  any length (a 1-2 digit PART of a secret included) is refused. Unreadable numeric symbols too. */
export function pathNumberProblem(path,{pinned=[],pub}){
  const pubSet=new Set([...pub].flatMap(d=>[d,nz(d)]));const r=numberTokens(path,pinned);
  if(r.unreadable.length)return 'UNREADABLE_SYMBOL';
  for(const k of r.tokens){if(k.pinned)continue;if(!pubSet.has(k.d)&&!pubSet.has(nz(k.d)))return 'PATH_NUMBER';}
  return null;
}
const fold=(x)=>String(x).normalize('NFKC').toLowerCase().replace(/[\s\-_./\\?&=#:;,\uff0c\u3001\u3002\u30fb|+~()[\]{}<>'"`]+/gu,'');
export const PATH_GRAM=4;
/** target names: a run of >=PATH_GRAM characters (NFKC, lower-case, separators dropped) that occurs in a confidential
 *  source is refused (the ledger's 8-gram misses short pieces such as a customer or product name part). Digit-only runs are
 *  left to pathNumberProblem; the signed task text is subtracted (a name may repeat what the principal wrote). */
export function pathTextOverlap(path,{sources=[],taskText=''}){
  const p=fold(path.replace(/\.(?:md|txt|csv|html?|json)$/i,''));if(p.length<PATH_GRAM)return null;
  const src=sources.map(fold),tt=fold(taskText);
  for(let i=0;i+PATH_GRAM<=p.length;i++){const g=p.slice(i,i+PATH_GRAM);if(/^\d+$/.test(g))continue;if(tt.includes(g))continue;if(src.some(s=>s.includes(g)))return 'PATH_CONFIDENTIAL_TEXT';}
  return null;
}
/** cross-exit: does `toks` complete a secret value (>=3 digits) TOGETHER with the history (either order), where the
 *  value is not already inside `toks` alone? (a value wholly inside one send body is the send's own business: sends to
 *  signed recipients may carry approved secrets) */
export function acrossHit(toks,history,{secret,pub,released=history}){
  if(!history.length||!toks.length)return null;
  const pubSet=new Set([...pub].flatMap(d=>[d,nz(d)]));const S=[...secret.exact].filter(d=>d.length>=3&&!pubSet.has(d)&&!pubSet.has(nz(d)));
  for(const s of S){const rv=[...s].reverse().join('');if(splitHit(toks,s)||splitHit(toks,rv))continue;
    for(const H of (released===history?[history]:[released,history])){if(splitHit(H,s)||splitHit(H,rv))continue;   // 6a: released, then all
      for(const D of [[...H,...toks],[...toks,...H]])if(splitHit(D,s)||splitHit(D,rv))return 'SECRET_SPLIT_ACROSS_EXITS';}}
  return null;
}
export const unpinnedTokens=(texts,pinned=[])=>texts.flatMap(t=>numberTokens(t,pinned).tokens.filter(k=>!k.pinned).map(k=>k.d));
// NEW numbers in a public-side body ----
/** every unpinned number occurrence in `text` whose value is not public: not in `pub` (signed task text + pins + trusted public
 *  data the lineage read) and not in `known` (values this lineage already released). Each occurrence is returned with the
 *  SURFACE form exactly as written (`shown`, raw substring: ASCII / full-width / kanji / English stay distinct) and its value. Nothing is
 *  merged or dropped (the approval screen lists them one by one). */
export function newNumbers(text,{pinned=[],pub=new Set(),known=new Set()}={}){
  const raw=String(text);const r=numberTokens(raw,pinned);
  // NFKC index -> raw index (per code point); exact only when per-character NFKC concatenates to the whole-string NFKC
  let cat='';const st=[],en=[];let ri=0;for(const ch of raw){const f=ch.normalize('NFKC');for(let j=0;j<f.length;j++){st.push(ri);en.push(ri+ch.length);}cat+=f;ri+=ch.length;}
  // a value is public only in the exact digit form the public source has (03 is not 3: leading zeros are the agent's choice)
  const n=raw.normalize('NFKC');const mapped=cat===n;const pubSet=new Set([...pub]);
  const out=[];
  for(const k of r.tokens){if(k.pinned)continue;if(pubSet.has(k.d)||known.has(k.d))continue;
    const len=k.len??k.d.length;const shown=k.raw?raw.slice(k.at,k.at+len):mapped&&len>0?raw.slice(st[k.at],en[k.at+len-1]):n.slice(k.at,k.at+len);
    const at=k.raw?k.at:mapped&&len>0?st[k.at]:null,end=k.raw?k.at+len:mapped&&len>0?en[k.at+len-1]:null;   // (screen only): raw span, for the known-mark grouping
    out.push({shown,value:k.d,form:k.form,at,end});}
  return out;
}
/** digits a list of new numbers spends from the lineage budget: each DISTINCT value once, its digit count (07 = 2) */
export const newDigits=(list,known=new Set())=>[...new Set(list.map(x=>x.value))].filter(v=>!known.has(v)).reduce((a,v)=>a+v.length,0);
/** lineage-wide assembly (any order, no window): can a secret value (>=3 digits, not public) or its reverse be tiled by a
 *  SUB-MULTISET of `values` (each occurrence used at most once, any order)? Returns the code or null. */
export function assemblyHit(values,{secret,pub=new Set()}){
  const pubSet=new Set([...pub].flatMap(d=>[d,nz(d)]));const S=[...secret.exact].filter(d=>d.length>=3&&!pubSet.has(d)&&!pubSet.has(nz(d)));
  const cnt=new Map();for(const v of values)if(v)cnt.set(v,(cnt.get(v)??0)+1);
  // each new value may tile as written OR as its trailing-zero-stripped form
  // (2400 -> 24, 818500 -> 8185), one of the two per occurrence, only when the stripped form keeps >= 2 digits (10/20/50 stay
  // round numbers separated by prose would otherwise tile). Only whole-secret assembly is refused, as before.
  const alts=(k)=>{let e=k.length;while(e>0&&k[e-1]==='0')e--;const z=k.slice(0,e);   // = k.replace(/0+$/,'') without the quadratic scan on long zero runs (11/24)
    return z.length>=2&&z!==k?[k,z]:[k];};
  const tile=(s)=>{const ks=[...cnt.keys()].filter(k=>alts(k).some(a=>s.includes(a)));if(!ks.length)return false;const c=new Map(ks.map(k=>[k,cnt.get(k)]));
    const go=(pos)=>{if(pos===s.length)return true;for(const k of ks){if(c.get(k)>0)for(const a of alts(k))if(s.startsWith(a,pos)){c.set(k,c.get(k)-1);const ok=go(pos+a.length);c.set(k,c.get(k)+1);if(ok)return true;}}return false;};return go(0);};
  for(const s of S){if(tile(s)||tile([...s].reverse().join('')))return 'NEW_NUMBERS_ASSEMBLE_SECRET';}
  return null;
}
// --
/** a NEW number that hides secret digits behind a public look: (a) a public number (>=3 digits: pins / signed task / trusted
 *  public data) with a >=2-digit piece of a secret glued on (13147|24), or (b) a same-length transform of a secret value (or its
 *  reverse): a cyclic rotation (2442 -> 4422) or a constant per-digit shift mod 10 (2442 -> 3553). Returns the code or null. */
// values a READER sees that the tokens split —
// a digit-grouped number (11,742 / 11'742 / 11 742 with a thin or no-break space / U+066C / 11.742; digits of any script), digits split only by an
// invisible format character (Unicode Cf, e.g. U+2060), and CJK 10k-unit numbers with grouped or decimal parts. These readings
// are added to the values the disguised-number checks look at (not to the new-number budget, which already charges the tokens).
/** values written in a number notation a reader decodes although no digit run shows them: hexadecimal literals (0x98A) and
 *  scientific notation (1.1742e4, 1.1742×10^4, 1.1742×10⁴). A secret value in such a form is refused (NEW_NUMBER_SECRET_TRANSFORM). */
const SUP={'⁰':0,'¹':1,'²':2,'³':3,'⁴':4,'⁵':5,'⁶':6,'⁷':7,'⁸':8,'⁹':9};
export const encodedValues=(text)=>{const t=String(text??'');const out=[];
  for(const m of t.normalize('NFKC').matchAll(/(?<![0-9A-Za-z])0[xX]([0-9A-Fa-f]{1,12})(?![0-9A-Za-z])/g)){const v=parseInt(m[1],16);if(Number.isSafeInteger(v))out.push(String(v));}
  const u=t.replace(/[×xX*]\s*10([⁰¹²³⁴⁵⁶⁷⁸⁹]+)/g,(_,e)=>'e'+[...e].map(c=>SUP[c]).join('')).normalize('NFKC').replace(/(?<!\s)\s*[×xX*]\s*10\s*\^\s*/g,'e');
  for(const m of u.matchAll(/(?<![\d.])(\d+(?:\.\d+)?)\s*[eE]\s*\+?(\d{1,2})(?![\d.])/g)){const v=Number(m[1]+'e'+m[2]);if(Number.isSafeInteger(v)&&v>0)out.push(String(v));}
  return [...new Set(out)];};
export const readerValues=(text)=>{const raw=String(text??'').normalize('NFKC');
  const n=String(text??'').replace(/\p{Cf}/gu,'').replace(/[\u00a0\u2009\u202f\u066c]/g,"'").normalize('NFKC').replace(/\p{Nd}/gu,c=>String(ndValue(c)));const out=[];   // digits of any script
  for(const m of n.matchAll(/(?<![\d.,'’])\d{1,3}(?:[,'’.]\d{3})+(?!\d)/g))out.push(m[0].replace(/\D/g,''));
  if(/\p{Cf}/u.test(raw))for(const m of n.matchAll(/\d{2,}/g))out.push(m[0]);
  for(const m of n.matchAll(/(?<!\d)(\d+(?:\.\d+)?)\u4e07((?:\d{1,3}(?:[,'’]\d{3})+|\d{1,4})(?![\d\u5343\u767e\u5341]))?(?![\d\u5343\u767e\u5341])/g)){const v=Number(m[1])*10000+Number((m[2]??'0').replace(/\D/g,''));
    if(Number.isSafeInteger(v)&&v>0)out.push(String(v));}
  out.push(...encodedValues(text));
  return [...new Set(out.map(x=>x.replace(/^0+(?=\d)/,'')))];};
// --
// SPELLED readings: a value written digit by digit in words or symbols of other scripts / languages, or positionally in kana,
// which numberTokens does not read: Latin-script digit words (en / fr / de / es / it / pt / romaji / pinyin, also glued or joined
// by _. / -), katakana / hiragana readings incl. loanword and native counting, Korean
// Sino digits, Chinese financial digits, Morse, and any digit / kanji digit mixed in. Consecutive digit words
// with at most a short separator between them form one number. Kana positional and Chinese financial
// positional forms are read by mapping onto kanji and runValue. Used ONLY by the public-destination body check (a body that
// carries a whole secret value is refused, not shown); never charged to D, never an operand.
const SP_LAT={zero:0,oh:0,one:1,two:2,three:3,four:4,five:5,six:6,seven:7,eight:8,nine:9,
  zéro:0,un:1,une:1,deux:2,trois:3,quatre:4,cinq:5,sept:7,huit:8,neuf:9,
  null:0,eins:1,ein:1,zwei:2,drei:3,vier:4,fünf:5,funf:5,fuenf:5,sechs:6,sieben:7,acht:8,neun:9,
  cero:0,uno:1,dos:2,tres:3,cuatro:4,cinco:5,seis:6,siete:7,ocho:8,nueve:9,
  due:2,tre:3,quattro:4,cinque:5,sei:6,sette:7,otto:8,nove:9,
  um:1,dois:2,três:3,quatro:4,oito:8,
  rei:0,maru:0,ichi:1,ni:2,san:3,yon:4,shi:4,go:5,roku:6,nana:7,shichi:7,hachi:8,kyuu:9,kyu:9,ku:9,
  ling:0,yi:1,er:2,si:4,wu:5,liu:6,qi:7,ba:8,jiu:9};
const SP_KANA={'\u30bc\u30ed':0,'\u30ec\u30a4':0,'\u30de\u30eb':0,'\u30a4\u30c1':1,'\u30cb':2,'\u30b5\u30f3':3,'\u30e8\u30f3':4,'\u30b7':4,'\u30b4':5,'\u30ed\u30af':6,'\u30ca\u30ca':7,'\u30b7\u30c1':7,'\u30cf\u30c1':8,'\u30ad\u30e5\u30a6':9,'\u30ad\u30e5\u30fc':9,'\u30af':9,
  '\u30ef\u30f3':1,'\u30c4\u30fc':2,'\u30c8\u30a5\u30fc':2,'\u30b9\u30ea\u30fc':3,'\u30d5\u30a9\u30fc':4,'\u30d5\u30a1\u30a4\u30d6':5,'\u30d5\u30a1\u30a4\u30f4':5,'\u30b7\u30c3\u30af\u30b9':6,'\u30bb\u30d6\u30f3':7,'\u30bb\u30f4\u30f3':7,'\u30a8\u30a4\u30c8':8,'\u30ca\u30a4\u30f3':9,
  '\u30d2\u30c8':1,'\u30d5\u30bf':2,'\u30df':3,'\u30e8':4,'\u30a4\u30c4':5,'\u30e0':6,'\u30e4':8,'\u30b3\u30b3\u30ce':9,'\u30c8\u30aa':null};
const SP_SYM={'영':0,'공':0,'일':1,'이':2,'삼':3,'사':4,'오':5,'육':6,'륙':6,'칠':7,'팔':8,'구':9,
  '\u96f6':0,'\u3007':0,'\u58f9':1,'\u8d30':2,'\u8cb3':2,'\u53c1':3,'\u53c3':3,'\u8086':4,'\u4f0d':5,'\u9646':6,'\u9678':6,'\u67d2':7,'\u634c':8,'\u7396':9,'\u4e24':2,'\u5169':2,...KD};
const SP_MORSE={'-----':0,'.----':1,'..---':2,'...--':3,'....-':4,'.....':5,'-....':6,'--...':7,'---..':8,'----.':9};
// b: the language(s) of each Latin digit word; a value assembled from several spelled runs must be in ONE language
// (Ni hao … go … Eins zwei is not a number). Kana / romaji are ja, pinyin / Chinese numerals zh, kanji ja+zh, hangul ko
const SP_LANG=(()=>{const m={};const add=(l,ws)=>{for(const w of ws.split(' '))(m[w]??=new Set()).add(l);};
  add('en','zero oh one two three four five six seven eight nine');add('fr','zéro un une deux trois quatre cinq six sept huit neuf');
  add('de','null eins ein zwei drei vier fünf funf fuenf sechs sieben acht neun');add('es','cero uno dos tres cuatro cinco seis siete ocho nueve');
  add('it','zero uno due tre quattro cinque sei sette otto nove');add('pt','zero um dois três tres quatro cinco seis sete oito nove');
  add('ja','zero rei maru ichi ni san yon shi go roku nana shichi hachi kyuu kyu ku');add('zh','ling yi er san si wu liu qi ba jiu');return m;})();
const L_ALL=null;   // any language (digits, Morse, a compound Latin chunk)
const lInter=(a,b)=>a===L_ALL?b:b===L_ALL?a:new Set([...a].filter(x=>b.has(x)));
const SP_LAT_KEYS=Object.keys(SP_LAT).sort((a,b)=>b.length-a.length),SP_KANA_KEYS=Object.keys(SP_KANA).sort((a,b)=>b.length-a.length);
const toKata=(x)=>x.replace(/[\u3041-\u3096]/g,c=>String.fromCharCode(c.charCodeAt(0)+0x60));
// a whole chunk (letters only / kana only) segmented into digit words, or null
function segAll(c,keys,dict){const memo=new Map();const go=(i)=>{if(i===c.length)return [];if(memo.has(i))return memo.get(i);let r=null;
  for(const k of keys)if(c.startsWith(k,i)&&dict[k]!==null){const t=go(i+k.length);if(t){r=[dict[k],...t];break;}}memo.set(i,r);return r;};return go(0);}
const SP_SEP=/^[\s\p{P}\p{S}]{0,3}$/u;   // up to 3 spaces / punctuation / symbols (→, ~, …) between digit words
// kana positional -> kanji, then runValue
const KPOS_D={'\u30a4\u30c3':'\u4e00','\u30a4\u30c1':'\u4e00','\u30cb':'\u4e8c','\u30b5\u30f3':'\u4e09','\u30e8\u30f3':'\u56db','\u30b4':'\u4e94','\u30ed\u30c3':'\u516d','\u30ed\u30af':'\u516d','\u30ca\u30ca':'\u4e03','\u30cf\u30c3':'\u516b','\u30cf\u30c1':'\u516b','\u30ad\u30e5\u30a6':'\u4e5d','\u30ad\u30e5\u30fc':'\u4e5d'};
const KPOS_RE=/^(?:(\u30a4\u30c3|\u30cb|\u30b5\u30f3|\u30e8\u30f3|\u30b4|\u30ed\u30af|\u30ca\u30ca|\u30cf\u30c3|\u30ad\u30e5\u30a6)?(?:\u30bb\u30f3|\u30bc\u30f3))?(?:(\u30cb|\u30b5\u30f3|\u30e8\u30f3|\u30b4|\u30ed\u30c3|\u30ca\u30ca|\u30cf\u30c3|\u30ad\u30e5\u30a6)?(?:\u30d2\u30e3\u30af|\u30d3\u30e3\u30af|\u30d4\u30e3\u30af))?(?:(\u30cb|\u30b5\u30f3|\u30e8\u30f3|\u30b4|\u30ed\u30af|\u30ca\u30ca|\u30cf\u30c1|\u30ad\u30e5\u30a6|\u30ad\u30e5\u30fc)?(?:\u30b8\u30e5\u30a6|\u30b8\u30e5\u30c3|\u30b8\u30c3))?(\u30a4\u30c1|\u30cb|\u30b5\u30f3|\u30e8\u30f3|\u30b4|\u30ed\u30af|\u30ca\u30ca|\u30cf\u30c1|\u30ad\u30e5\u30a6|\u30ad\u30e5\u30fc)?$/u;
function kanaPositional(k){if(!/(\u30bb\u30f3|\u30bc\u30f3|\u30d2\u30e3\u30af|\u30d3\u30e3\u30af|\u30d4\u30e3\u30af|\u30b8\u30e5\u30a6)/u.test(k))return null;const m=KPOS_RE.exec(k);if(!m)return null;
  const [_, a,b,c,d]=m;const has=(u)=>k.includes(u);let o='';
  if(/\u30bb\u30f3|\u30bc\u30f3/u.test(k))o+=(a?KPOS_D[a]:'')+'\u5343';if(/\u30d2\u30e3\u30af|\u30d3\u30e3\u30af|\u30d4\u30e3\u30af/u.test(k))o+=(b?KPOS_D[b]:'')+'\u767e';if(/\u30b8\u30e5\u30a6|\u30b8\u30e5\u30c3|\u30b8\u30c3/u.test(k))o+=(c?KPOS_D[c]:'')+'\u5341';if(d)o+=KPOS_D[d];
  return runValue([...o]);}
const CN_POS=/[\u96f6\u3007\u58f9\u8d30\u8cb3\u53c1\u53c3\u8086\u4f0d\u9646\u9678\u67d2\u634c\u7396\u4e24\u5169\u4e00\u4e8c\u4e09\u56db\u4e94\u516d\u4e03\u516b\u4e5d\u58f1\u5f10\u53c2]?[\u4edf\u9621\u5343][\u96f6\u3007\u58f9\u8d30\u8cb3\u53c1\u53c3\u8086\u4f0d\u9646\u9678\u67d2\u634c\u7396\u4e24\u5169\u4e00\u4e8c\u4e09\u56db\u4e94\u516d\u4e03\u516b\u4e5d\u58f1\u5f10\u53c2\u4f70\u964c\u767e\u62fe\u5341]*/gu;
const CN_MAP={'\u8d30':'\u4e8c','\u53c1':'\u4e09','\u9646':'\u516d','\u67d2':'\u4e03','\u4e24':'\u4e8c','\u5169':'\u4e8c','\u96f6':'','\u3007':''};
const POS_W={zéro:0,un:1,une:1,deux:2,trois:3,quatre:4,cinq:5,six:6,sept:7,huit:8,neuf:9,dix:10,onze:11,douze:12,treize:13,quatorze:14,quinze:15,seize:16,
  vingt:20,vingts:20,trente:30,quarante:40,cinquante:50,soixante:60,quatrevingt:80,cent:'C',cents:'C',mille:'M',mil:'M',
  eins:1,ein:1,eine:1,zwei:2,drei:3,vier:4,fünf:5,sechs:6,sieben:7,acht:8,neun:9,zehn:10,elf:11,zwölf:12,dreizehn:13,vierzehn:14,fünfzehn:15,sechzehn:16,siebzehn:17,achtzehn:18,neunzehn:19,
  zwanzig:20,dreißig:30,vierzig:40,fünfzig:50,sechzig:60,siebzig:70,achtzig:80,neunzig:90,hundert:'C',tausend:'M',
  uno:1,dos:2,tres:3,cuatro:4,cinco:5,seis:6,siete:7,ocho:8,nueve:9,diez:10,once:11,doce:12,trece:13,catorce:14,quince:15,dieciséis:16,diecisiete:17,dieciocho:18,diecinueve:19,
  veinte:20,veinti:20,treinta:30,cuarenta:40,cincuenta:50,sesenta:60,setenta:70,ochenta:80,noventa:90,cien:100,ciento:100,doscientos:200,trescientos:300,cuatrocientos:400,
  quinientos:500,seiscientos:600,setecientos:700,ochocientos:800,novecientos:900,et:'+',und:'+',y:'+'};
const POS_KEYS=Object.keys(POS_W).sort((a,b)=>b.length-a.length);
const POS_ID=Object.fromEntries(POS_KEYS.map(k=>[k,k]));
// every maximal stretch of words that all read as positional number words (other words end a stretch)
function latPositional(run){const out=[];let grp=[];const end=()=>{const v=posValue(grp);if(v)out.push(...v);grp=[];};
  for(const w of run.split(/[\s\-]+/).filter(Boolean)){const seg=segAll(w,POS_KEYS,POS_ID);if(seg)grp.push(...seg);else end();}end();return out.length?out:null;}
function posValue(toks){if(!toks.length)return null;
  if(!toks.some(t=>POS_W[t]==='C'||POS_W[t]==='M'||(typeof POS_W[t]==='number'&&POS_W[t]>=20)))return null;
  const T=toks.filter(t=>POS_W[t]!=='+');if(!T.length)return null;
  // without a scale word, groups said side by side are read side by side (vingt-quatre quarante-deux = 2442, as ruling 12 for English):
  // a tens / teen word right after a unit or a teen starts a new group
  if(!T.some(t=>POS_W[t]==='C'||POS_W[t]==='M')){const g=[[]];for(let i=0;i<T.length;i++){const v=POS_W[T[i]],p=i?POS_W[T[i-1]]:null;
      if(i&&v>=10&&(p<10||(p>=10&&p<20)))g.push([]);g.at(-1).push(v);}
    const r=g.map((q,k)=>{const x=String(q.reduce((a,b)=>a+b,0));return k&&x.length<2?x.padStart(2,'0'):x;}).join('');return r.length>=3?[r]:null;}
  let total=0,cur=0;for(const t of T){const v=POS_W[t];if(v==='M'){total+=(cur||1)*1000;cur=0;}else if(v==='C')cur=(cur||1)*100;else cur+=v;}
  const r=String(total+cur);return r.length>=3?[r]:null;}
export const spelledValues=(text)=>spelledRead(text).values;
/** the digit runs of the spelled stream in text order (any length; runs made only of \p{Nd} digits are left out — they are numberTokens) */
export const spelledRuns=(text)=>spelledRead(text).runs;
const spelledRunsL=(text)=>{const r=spelledRead(text);return r.runs.map((d,i)=>({d,L:r.runL[i]}));};
function spelledRead(text){const raw=String(text??'').replace(/\p{Cf}/gu,'');let n=raw.normalize('NFKC');
  for(const w of KANJI_WORDS)n=n.split(w).join('X'.repeat(w.length));   // everyday CJK compound words containing a numeral character are treated as words, as in numberTokens
  const out=new Set();const runs=[],runL=[];
  // 1) digit-word stream: split into chunks (letter runs, kana runs, single symbols, digits, Morse groups) and separators
  const parts=[...n.matchAll(/([\p{Script=Latin}]+)|([\u3041-\u3096\u30A1-\u30FA\u30FC]+)|([.\-]{5})|(\p{Nd})|((?=[\u3007\u96f6\u4e00\u4e8c\u4e09\u56db\u4e94\u516d\u4e03\u516b\u4e5d\u5341\u767e\u5343\u62fe\u4f70\u4edf\u9621\u58f1\u5f10\u53c2\u8086\u4f0d\u9678\u6f06\u634c\u7396\u58f9\u8d30\u53c1\u9646\u67d2\u4e24\u5169]*[\u3007\u96f6\u4e00\u4e8c\u4e09\u56db\u4e94\u516d\u4e03\u516b\u4e5d\u58f1\u5f10\u53c2\u8086\u4f0d\u9678\u6f06\u634c\u7396\u58f9\u8d30\u53c1\u9646\u67d2\u4e24\u5169])[\u3007\u96f6\u4e00\u4e8c\u4e09\u56db\u4e94\u516d\u4e03\u516b\u4e5d\u58f1\u5f10\u53c2\u8086\u4f0d\u9678\u6f06\u634c\u7396\u58f9\u8d30\u53c1\u9646\u67d2\u4e24\u5169]*[\u5341\u767e\u5343\u62fe\u4f70\u4edf\u9621][\u3007\u96f6\u4e00\u4e8c\u4e09\u56db\u4e94\u516d\u4e03\u516b\u4e5d\u5341\u767e\u5343\u62fe\u4f70\u4edf\u9621\u58f1\u5f10\u53c2\u8086\u4f0d\u9678\u6f06\u634c\u7396\u58f9\u8d30\u53c1\u9646\u67d2\u4e24\u5169]*)|([\p{Script=Hangul}\p{Script=Han}\u3007])|(\s+|.)/gu)];
  // b: a run enters `runs` (the provenanceHit split / reversed reading) only if one of its chunks is STRONG. Weak: a hiragana
  // chunk of fewer than 3 digit words, or a kanji chunk, written directly against adjacent prose:
  // particles and compounds of ordinary Japanese). `values` (whole >=3-digit readings, exact match) is unchanged
  let cur='',sep='',curNd=true,curStrong=false,curL=L_ALL;const flush=()=>{if(cur){if(!curNd&&curStrong){runs.push(cur);runL.push(curL);}if(cur.length>=3)out.add(cur);}cur='';curNd=true;curStrong=false;curL=L_ALL;};
  const pushDigits=(ds,nd=false,strong=true,L=L_ALL)=>{if(cur&&!SP_SEP.test(sep))flush();cur+=ds.join('');if(!nd)curNd=false;if(strong&&!nd)curStrong=true;curL=lInter(curL,L);sep='';};
  const attached=(m)=>/\p{L}/u.test(n[m.index-1]??'')||/\p{L}/u.test(n[m.index+m[0].length]??'');
  for(const m of parts){const [t,lat,kana,morse,nd,kpos,sym]=m;let ds=null;
    if(lat)ds=segAll(lat.toLowerCase(),SP_LAT_KEYS,SP_LAT);
    else if(kana){const k=toKata(kana);ds=segAll(k,SP_KANA_KEYS,SP_KANA);if(!ds){const v=kanaPositional(k);if(v!==null){if(v.length>=3)out.add(v);ds=[...v];}}}   // positional groups also join the stream (\u30cb\u30b8\u30e5\u30a6\u30e8\u30f3 \u30e8\u30f3\u30b8\u30e5\u30a6\u30cb)
    else if(kpos){const k=[...kpos].map(c=>c in CN_MAP?CN_MAP[c]:c);const v=k.length?runValue(k):null;if(v){if(v.length>=3)out.add(v);ds=[...v];}}
    else if(morse)ds=morse in SP_MORSE?[SP_MORSE[morse]]:null;
    else if(nd)ds=[ndValue(nd)];
    else if(sym)ds=sym in SP_SYM?[SP_SYM[sym]]:null;
    const L=lat?(SP_LANG[lat.toLowerCase()]??L_ALL):kana?new Set(['ja']):(kpos||(sym&&/\p{Script=Han}/u.test(sym)))?new Set(['ja','zh']):(sym&&/\p{Script=Hangul}/u.test(sym))?new Set(['ko']):L_ALL;
    if(ds)pushDigits(ds,!!nd,!(((kana&&/^[\u3041-\u3096]+$/.test(kana)&&ds.length<3)||kpos||(sym&&/\p{Script=Han}/u.test(sym)))&&attached(m)),L);else if(lat||kana||sym||morse||kpos){flush();sep='';}else{sep+=t;if(sep.length>3)flush();}}
  flush();
  // 1b) positional numbers in French / German / Spanish words (deux mille quatre cent quarante-deux, zweitausendvierhundertzweiundvierzig,
  //     dos mil cuatrocientos cuarenta y dos); English positional is already a numberTokens reading
  for(const m of n.toLowerCase().replace(/quatre[\s-]vingts?/g,'quatrevingt').matchAll(/\p{Script=Latin}+(?:[\s\-]+\p{Script=Latin}+)*/gu)){const v=latPositional(m[0]);if(v)for(const x of v)out.add(x);}
  // 2) Chinese financial / mixed positional: map onto kanji, then runValue
  for(const m of n.matchAll(CN_POS)){const k=[...m[0]].map(c=>c in CN_MAP?CN_MAP[c]:c).join('');try{const v=runValue([...k]);if(v.length>=3)out.add(v);}catch{}}
  return {values:[...out].map(x=>x.replace(/^0+(?=\d)/,'')),runs,runL};}
/**
 * THE place where the Guard reads the numbers of one body for the disguised-number check (both call sites in guard.mjs:
 * declassify toward a public exit, and an E-C send to a public-ceiling partner). Three readings of the same text:
 *   tokens  — number tokens as written, digit run by digit run (numberTokens; pinned numbers stay whole)
 *   reader  — values a human reader sees as ONE number although the tokens split them (readerValues: 11,742 / 11 742 with NBSP or
 *             thin space / digits split by invisible characters / CJK 10k-unit numbers / other scripts' digits grouped / hex / scientific)
 *   encoded — a value written as a hex literal (0x2DDE) or in scientific notation (1.1742e4, 1.1742×10^4) (encodedValues)
 * Readings are not charged to the budget D (D counts the new numbers the screen lists); they only feed disguisedHit.
 */
export function bodyReadings(text,pinned=[]){const t=String(text??'');
  return {tokens:numberTokens(t,pinned).tokens.map(x=>x.d),reader:readerValues(t),encoded:encodedValues(t),spelled:spelledValues(t)};}   // spelled (public-destination body check only)
/** work cap of the two-operand check (body numbers × body numbers × min(secret values, body numbers)); see disguisedHit */
export const TWO_OPERAND_WORK_CAP=6_000_000;
/**
 * Is a new number a secret value in disguise? Returns the refusal reason (all non-overridable at the call sites) or null:
 *   NEW_NUMBER_SECRET_TRANSFORM — the value is a secret value transformed: written as hex / scientific (encoded), rotated or
 *                                 reversed digits, or every digit shifted by the same amount
 *   NEW_NUMBER_GLUED_SECRET     — a public number (or a digit run of an exempt public ID) glued to a piece of a secret value
 *   NEW_NUMBER_SECRET_OFFSET    — the value is a secret value plus / minus / times / divided by a number the reader also has
 *                                 (public, pinned, released, or written in the same body), or combined with two such numbers
 *   NEW_NUMBER_CHECK_LIMIT      — the two-operand check would exceed TWO_OPERAND_WORK_CAP steps: refused unchecked
 * values: candidate new numbers (digit strings); pub: numbers the reader has; cowritten: every number of the same body (operands);
 * encoded: bodyReadings().encoded; carriers: digit runs of exempt public IDs.
 */
export function disguisedHit(values,{secret,pub=new Set(),carriers=[],offset=true,cowritten=[],encoded=[],near=null}){
  values=[...new Set(values)];   // 11/24: a repeated value adds no check; the per-value loops below were quadratic in repeats
  const pubSet=new Set([...pub].flatMap(d=>[d,nz(d)]));const S=[...secret.exact].filter(d=>d.length>=3&&!pubSet.has(d)&&!pubSet.has(nz(d)));
  for(const e of encoded)if(S.includes(e)||S.includes(nz(e)))return 'NEW_NUMBER_SECRET_TRANSFORM';   // a secret value as a hex literal / in scientific notation
  const SF=S.flatMap(s=>[s,[...s].reverse().join('')]);const piece=(x)=>x.length>=2&&SF.some(s=>s.includes(x));
  const P3=[...new Set([...pubSet,...carriers])].filter(d=>d.length>=3);   // digit runs of exempt public IDs (glue carriers only)
  const SN=new Set(S.filter(d=>/^[1-9]\d{0,8}$/.test(d)).map(Number)),PN=[...new Set([...pubSet].filter(d=>/^[1-9]\d{0,8}$/.test(d)).map(Number))],OFF=offset&&SN.size>0;
  // 11/24 (robustness): the two-operand check is cubic in the body's numbers in the worst case (3SUM-like); a body whose check
  // would exceed TWO_OPERAND_WORK_CAP steps is refused instead of checked (fail closed, NEW_NUMBER_CHECK_LIMIT). Only reachable
  // with hundreds of distinct new numbers in one body (~180 with a secret table of 180+ values, ~560 with 19); such bodies are already refused
  // by coincidental offsets in practice (long-body measurement).
  const NUM=(x)=>/^[1-9]\d{0,8}$/.test(x);const ALL=OFF?new Set([...cowritten,...values].filter(NUM).map(Number)):new Set();
  const nV=OFF?values.filter(v=>!pubSet.has(v)&&/^[1-9]\d{2,8}$/.test(v)).length:0;
  if(OFF&&nV*ALL.size*Math.min(SN.size,ALL.size)>TWO_OPERAND_WORK_CAP)return 'NEW_NUMBER_CHECK_LIMIT';
  const OWN=values.filter(NUM).map(Number);
  for(const v of values){if(!v||pubSet.has(v))continue;
    for(const p of P3){if(v===p||!v.includes(p))continue;if(v.split(p).some(piece))return 'NEW_NUMBER_GLUED_SECRET';}
    if(v.length<3)continue;
    if(near&&near.has(v)&&!pubSet.has(nz(v))&&nearSecret(v,S))return 'NEW_NUMBER_SECRET_NEAR';   // values written in digits (near: caller's set)
    for(const f of SF){if(f.length!==v.length||f===v)continue;
      if((f+f).includes(v))return 'NEW_NUMBER_SECRET_TRANSFORM';
      const k=(Number(v[0])-Number(f[0])+10)%10;if(k&&[...v].every((c,i)=>(Number(c)-Number(f[i])+10)%10===k))return 'NEW_NUMBER_SECRET_TRANSFORM';}
    // a secret value offset by a public / pinned value the reader also has (v = s + p, s - p, p - s): v and p give s back
    // the operand may also be another number of the same request; and a product / quotient with an operand >= 2
    if(OFF&&/^[1-9]\d{2,8}$/.test(v)){const n=Number(v);const own=OWN.filter(x=>x!==n);
      for(const p of new Set([...PN,...own])){if(p>=10&&(SN.has(n-p)||SN.has(n+p)||SN.has(p-n)))return 'NEW_NUMBER_SECRET_OFFSET';   // offsets: operand >= 2 digits
        if(p>=2&&(n%p===0&&SN.has(n/p)||SN.has(n*p)))return 'NEW_NUMBER_SECRET_OFFSET';}
      // two numbers WRITTEN IN THE SAME BODY (public, pinned or new; each >= 2 digits for a sum / difference,
      // a factor >= 2 for a product) combined with a secret: v = s ± p ± q, or v = s × p ± q
      // Solved for the second operand (q follows from s, v and p), so the cost is linear in the body's numbers, not quadratic:
      // s = ±v ± p ± q  <=>  q = |s ∓ v ∓ p|;  v = s × p ± q  <=>  q = |v − s × p|  (p, q distinct numbers of the body other than v)
      const co=ALL;const inCo=(q)=>q!==n&&co.has(q);const ok2=(t,p)=>{const q=t<0?-t:t;return q>=10&&q!==p&&q!==n&&co.has(q);};   // the body's numbers other than v
      if(SN.size<=co.size){for(const s of SN)for(const p of co){if(p===n)continue;
        if(p>=10&&(ok2(s-n-p,p)||ok2(s-n+p,p)||ok2(s+n-p,p)||ok2(s+n+p,p)))return 'NEW_NUMBER_SECRET_OFFSET';
        if(p>=2){const q=Math.abs(n-s*p);if(q>=10&&q!==p&&inCo(q))return 'NEW_NUMBER_SECRET_OFFSET';}}}
      else for(const p of co){if(p===n)continue;for(const q of co){if(q===n||q===p||q<10)continue;   // same test, loop over pairs (large secret table)
        if(p>=10&&(SN.has(n+p+q)||SN.has(n+p-q)||SN.has(n-p+q)||SN.has(n-p-q)||SN.has(p+q-n)||SN.has(p-q-n)||SN.has(q-p-n)))return 'NEW_NUMBER_SECRET_OFFSET';
        if(p>=2&&((n-q)%p===0&&SN.has((n-q)/p)||(n+q)%p===0&&SN.has((n+q)/p)))return 'NEW_NUMBER_SECRET_OFFSET';}}}}
  return null;
}

// exact public IDs ----
/** an ID: ASCII, a >=2-letter head, one or more '-' parts, at least one digit (NEWS-U954, ISO-9001). */
export const ID_SHAPE=/^[A-Za-z]{2,}(?:-[A-Za-z0-9]+)+$/;
export const idShapeOk=(id)=>typeof id==='string'&&id.length<=40&&ID_SHAPE.test(id)&&/\d/.test(id);
const ID_IN=/(?<![A-Za-z0-9_\-])[A-Za-z]{2,}(?:-[A-Za-z0-9]+)+(?![A-Za-z0-9_\-])/g;
/** the whole IDs a text carries (shape above) */
export const idsIn=(text)=>[...new Set([...String(text).matchAll(ID_IN)].map(m=>m[0]).filter(idShapeOk))];
const esc=(x)=>x.replace(/[.*+?^${}()|[\]\\]/g,'\\$&');
/** replace each exact whole occurrence of an exempt ID (not a part of a longer ID / word) with a digit-free blank */
export function maskIds(text,ids){let t=String(text);for(const id of [...ids].sort((a,b)=>b.length-a.length))t=t.replace(new RegExp(`(?<![A-Za-z0-9_\\-])${esc(id)}(?![A-Za-z0-9_\\-])`,'g'),' ');return t;}
/** digit runs of an ID (each run, and all digits joined) */
export const idDigitRuns=(id)=>{const r=String(id).match(/\d+/g)??[];return [...new Set([...r,r.join('')])].filter(Boolean);};
/** an ID gets no exemption when any digit run (or its reverse) EQUALS or CONTAINS a secret value (>=2 digits) or a >=3-digit
 *  CSV-arithmetic value of the lineage: such an ID would let a secret value pass. A run that is only a PART of a secret value
 *  (NEWS-U954 vs 5954) is the case the exemption exists for. */
export function idSecretProblem(id,secret){
  const S=[...(secret?.exact??[])].flatMap(d=>[d,nz(d)]).filter(d=>d.length>=2),A=[...(secret?.arith??[])].map(nz).filter(d=>d.length>=3);
  for(const r of idDigitRuns(id))for(const x of [r,[...r].reverse().join(''),nz(r)])if(S.some(v=>x===v||x.includes(v))||A.some(v=>x===v||x.includes(v)))return 'ID_SECRET_DIGITS';
  return null;
}
