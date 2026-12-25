// File names a signed task text spells, found by a linear hand-written scanner.
// Same matches, in the same order, as
//   matches file names separated by ASCII or CJK whitespace/punctuation ending in .md/.txt/.htm/.html/.csv/.json
// (that lazy form retries every start position of a long run without a valid extension, quadratic on signer-controlled
// text). Equivalence with that regex was checked on generated inputs.
//
// How the regex behaves, which the scanner reproduces:
//  - a match starts at the leftmost position i >= the end of the previous match whose character is a name character (not
//    whitespace or ASCII/CJK punctuation), and ends at the FIRST valid dot j > i reached without crossing a non-name character
//    (lazy +?), plus the extension;
//  - a dot is valid when an extension follows (md, txt, html, htm, csv, json; html is tried before htm) and the character after
//    it is not [A-Za-z0-9_.] (or the text ends). The dot and extension letters are themselves name characters;
//  - if no valid dot follows i inside its run of name characters, no later start in the same run has one either: skip the run.
const STOP=new Set(['\u3001','\u3002','\uff0c',',','\u300c','\u300d','\u300e','\u300f','(',')','\uff08','\uff09',':','\uff1a']);
const WS=/\s/u;
const isStop=(c)=>STOP.has(c)||WS.test(c);
const W=/[A-Za-z0-9_.]/;
const EXTS=['md','txt','html','htm','csv','json'];
/** length of the extension at a dot at index j (1 + letters), or 0 when the dot is not valid */
function dotExt(s,j){for(const e of EXTS){if(s.startsWith(e,j+1)){const k=j+1+e.length;if(k>=s.length||!W.test(s[k]))return 1+e.length;}}return 0;}
export function taskTextFileNames(text){
  const s=String(text);const out=[];const n=s.length;let i=0;
  while(i<n){
    // code point at i (astral characters are name characters; never start between the halves of a pair)
    const cp=s.codePointAt(i),w=cp>0xffff?2:1;const c=s.slice(i,i+w);
    if(isStop(c)){i+=w;continue;}
    // first valid dot strictly after i inside the run of name characters
    let j=i+w,hit=-1,len=0;
    while(j<n){const cq=s.codePointAt(j),wq=cq>0xffff?2:1;const d=s.slice(j,j+wq);if(isStop(d))break;
      if(d==='.'){const l=dotExt(s,j);if(l){hit=j;len=l;break;}}j+=wq;}
    if(hit<0){i=j;continue;}   // no match from any start in this run
    out.push(s.slice(i,hit+len));i=hit+len;
  }
  return out;
}
