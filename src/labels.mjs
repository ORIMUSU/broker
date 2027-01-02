// 2x2 labels. C: public < confidential (join = max). I: low < high (join = min).
// Unknown / malformed labels become LABEL_DEFAULT = (confidential, low).
const CR={public:0,confidential:1}, IR={low:0,high:1};
export const C=Object.freeze({PUBLIC:'public',CONFIDENTIAL:'confidential'});
export const I=Object.freeze({LOW:'low',HIGH:'high'});
const own=(t,k)=>typeof k==='string'&&Object.hasOwn(t,k);
export function isLabel(x){return !!x&&typeof x==='object'&&own(CR,x.c)&&own(IR,x.i);}
export function label(c,i){if(!own(CR,c)||!own(IR,i))throw Error('BAD_LABEL');return Object.freeze({c,i});}
export const LABEL_DEFAULT=label('confidential','low');
export function parseLabel(x){return isLabel(x)?label(x.c,x.i):LABEL_DEFAULT;}
export function join(a,b){a=parseLabel(a);b=parseLabel(b);return label(CR[a.c]>=CR[b.c]?a.c:b.c, IR[a.i]<=IR[b.i]?a.i:b.i);}
export function joinAll(...ls){return ls.reduce((x,y)=>join(x,y));}
/** a may flow to b without declassification: a.c <= b.c and a.i >= b.i */
export function flowsTo(a,b){a=parseLabel(a);b=parseLabel(b);return CR[a.c]<=CR[b.c]&&IR[a.i]>=IR[b.i];}
export function cLeq(c,max){return CR[c]<=CR[max];}
export const eqLabel=(a,b)=>a.c===b.c&&a.i===b.i;
