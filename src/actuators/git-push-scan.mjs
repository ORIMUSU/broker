// What a git.push_commits push introduces, handed to actuate's DLP in pieces: commit messages, new paths, every new blob
// and the lines added to a changed text blob. Binary blobs are decoded as UTF-8 and read whole.
import {StringDecoder} from 'node:string_decoder';
import {SHA_RE,gitA,streamA} from './git-common.mjs';

/** the most bytes one push may hand to the scan. A bundle holds at most 4 MiB compressed; 256 MiB is 64 times that and
 *  bounds a decompression bomb. Below it the content is read in pieces. */
const SCAN_MAX=256*1024*1024;
const PIECE=1024*1024,OVERLAP=64*1024,LIST_MAX=15*1024*1024;

/** collects text and hands it over in overlapping pieces */
function pieces(kind,st){
  const dec=new StringDecoder('utf8');let buf='';
  const flush=(last)=>{if(!buf.length||st.stop)return;if(st.scan(kind,buf))st.stop=true;buf=last?'':buf.slice(-OVERLAP);};
  return {push(b){if(st.stop||!b.length)return;st.bytes+=b.length;if(st.bytes>SCAN_MAX){st.err='GIT_SCAN_TOO_LARGE';st.stop=true;return;}
      for(let i=0;i<b.length&&!st.stop;i+=PIECE){buf+=dec.write(b.subarray(i,i+PIECE));if(buf.length>=PIECE)flush(false);}},
    end(){buf+=dec.end();flush(true);}};
}
const fail=(r)=>r.timedOut?'GIT_TIMEOUT':'GIT_OBJECT_FAILED';

/** reads objects with cat-file --batch; each(id,type) returns {push,end} */
async function objects(dir,ids,lim,st,each){
  if(!ids.length)return null;
  const ms=lim();if(ms<=0)return 'GIT_TIMEOUT';
  let i=0,head=Buffer.alloc(0),left=-1,sink=null,bad=false;
  const r=await streamA(dir,['cat-file','--batch'],{input:ids.join('\n')+'\n',timeoutMs:ms,onData:(d)=>{
    let at=0;
    while(at<d.length){
      if(left<0){const nl=d.indexOf(10,at);if(nl<0){head=Buffer.concat([head,d.subarray(at)]);if(head.length>200){bad=true;return false;}return true;}
        const h=Buffer.concat([head,d.subarray(at,nl)]).toString('latin1');head=Buffer.alloc(0);at=nl+1;
        const [id,type,size]=h.split(' ');if(id!==ids[i]||!/^\d+$/.test(size??'')){bad=true;return false;}
        left=Number(size);sink=each(id,type);}
      const n=Math.min(left,d.length-at);if(n>0){sink.push(d.subarray(at,at+n));left-=n;at+=n;if(st.stop)return false;}
      if(left===0&&at<d.length){if(d[at]!==10){bad=true;return false;}at++;sink.end();left=-1;i++;if(st.stop)return false;}
    }
    return true;}});
  if(bad)return 'GIT_OBJECT_FAILED';
  if(st.stop)return st.err;
  if(!r.ok||i!==ids.length)return fail(r);
  return null;
}
const whole=(max,st)=>{const a=[];let n=0;return {push(b){n+=b.length;if(n>max){st.err='GIT_SCAN_TOO_LARGE';st.stop=true;return;}a.push(Buffer.from(b));},end(){},get buf(){return Buffer.concat(a);}};};

async function list(dir,args,lim,input){
  const ms=lim();if(ms<=0)return {err:'GIT_TIMEOUT'};
  const r=await gitA(dir,args,{timeoutMs:ms,...(input!==undefined?{input}:{})});
  if(!r.ok)return {err:fail(r)};
  if(r.raw.length>=LIST_MAX)return {err:'GIT_SCAN_TOO_LARGE'};
  return r;
}
/** the raw changes of each [commit,parent] pair of a merge */
async function changes(dir,pairs,lim){
  const out=[];
  for(const [c,p] of pairs){const r=await list(dir,['diff-tree','--stdin','-r','--raw','-z','--no-renames','--no-commit-id'],lim,c+' '+p+'\n');
    if(r.err)return r;const e=parseRaw(r.raw);if(!e)return {err:'GIT_OBJECT_FAILED'};out.push(e);}
  return out;
}
function parseRaw(raw){
  const a=raw.toString('utf8').split('\0');const out=[];
  for(let i=0;i<a.length;i++){if(!a[i])continue;
    const m=/^:(\d+) (\d+) ([0-9a-f]+) ([0-9a-f]+) ([ADMT])$/.exec(a[i]);if(!m||i+1>=a.length)return null;
    out.push({mode:m[2],old:m[3],now:m[4],st:m[5],path:a[++i]});}
  return out;
}
const zero=(s)=>/^0+$/.test(s);

/** reads the added lines of a patch stream for the blob pairs in want */
function patchReader(want,st,binary){
  let line=[],len=0,cur=null,inHunk=false,sink=null,long=false,head=null,seen=false;
  // a pair with neither a hunk nor a binary notice is read whole
  const close=()=>{if(cur&&!seen)binary.add(cur);if(sink){sink.end();sink=null;}cur=null;};
  const onLine=(b)=>{
    if(b[0]===100&&b.toString('latin1',0,11)==='diff --git '){close();inHunk=false;seen=false;return;}
    if(!inHunk){
      if(b[0]===105){const m=/^index ([0-9a-f]+)\.\.([0-9a-f]+)/.exec(b.toString('latin1'));if(m){const key=m[1]+'..'+m[2];if(want.has(key)){cur=key;want.delete(key);sink=pieces('files',st);}}}
      if(cur&&b[0]===66&&b.toString('latin1',0,13)==='Binary files '){binary.add(cur);seen=true;}
      if(b[0]===64&&b[1]===64){inHunk=true;seen=true;}return;}
    if(cur&&(b[0]===43||b[0]===45)&&b.includes(0))binary.add(cur);
    if(cur&&b[0]===43){sink.push(b.subarray(1));sink.push(NL);}
  };
  return {push(d){let at=0;while(at<d.length&&!st.stop){const nl=d.indexOf(10,at);
      if(nl<0){const rest=d.subarray(at);
        if(long){if(cur&&rest.includes(0))binary.add(cur);if(head===43&&cur)sink.push(rest);}
        else{line.push(Buffer.from(rest));len+=rest.length;
          if(len>PIECE){const b=Buffer.concat(line);line=[];len=0;long=true;head=inHunk?b[0]:0;
            if(inHunk&&cur){if(b.includes(0))binary.add(cur);if(head===43)sink.push(b.subarray(1));}else if(!inHunk)onLine(b);}}
        return;}
      const seg=d.subarray(at,nl);at=nl+1;
      if(long){if(cur&&seg.includes(0))binary.add(cur);if(head===43&&cur){sink.push(seg);sink.push(NL);}long=false;continue;}
      const b=line.length?Buffer.concat([...line,seg]):seg;line=[];len=0;onLine(b);}},
    end(){if(line.length)onLine(Buffer.concat(line));close();}};
}
const NL=Buffer.from('\n');

/** scan(kind,text) returns true to stop. Resolves to null or a refusal code. */
export async function scanPush(dir,from,to,lim,scan){
  const st={scan,stop:false,err:null,bytes:0};
  const rl=await list(dir,['rev-list','--parents',to,...(from?['^'+from]:[])],lim);if(rl.err)return rl.err;
  const commits=rl.out.split('\n').filter(Boolean).map((l)=>l.split(' '));
  if(!commits.every((c)=>c.every((x)=>SHA_RE.test(x))))return 'GIT_OBJECT_FAILED';
  if(!commits.length)return null;

  // commit messages; the author and committer lines name people on every commit, so only secrets are looked for there
  let e=await objects(dir,commits.map((c)=>c[0]),lim,st,()=>{const w=whole(LIST_MAX,st);return {push:w.push,end(){
    const t=w.buf.toString('utf8'),i=t.indexOf('\n\n'),h=(i<0?t:t.slice(0,i)).split('\n');
    const who=h.filter((l)=>/^(author|committer) /.test(l)).join('\n');
    const kept=h.filter((l)=>!/^(tree|parent|author|committer) /.test(l)).join('\n');
    const q=pieces('identity',st);q.push(Buffer.from(who));q.end();if(st.stop)return;
    const p=pieces('commits',st);p.push(Buffer.from(kept+'\n'+(i<0?'':t.slice(i+2))));p.end();}};});
  if(e||st.stop)return e;

  const plain=commits.filter((c)=>c.length<=2),merges=commits.filter((c)=>c.length>2);
  const all=[];
  for(let k=0;k<plain.length;k+=20){
    const input=plain.slice(k,k+20).map((c)=>c.join(' ')).join('\n')+'\n';
    const r=await list(dir,['diff-tree','--stdin','--root','-r','--raw','-z','--no-renames','--no-commit-id'],lim,input);if(r.err)return r.err;
    const x=parseRaw(r.raw);if(!x)return 'GIT_OBJECT_FAILED';for(const y of x)all.push(y);}
  const mergePairs=[];
  for(const c of merges){
    const per=await changes(dir,c.slice(1).map((p)=>[c[0],p]),lim);if(per.err)return per.err;
    const sets=per.map((x)=>new Map(x.map((y)=>[y.path,y])));
    // a merge introduces only what differs from every parent
    for(const y of per[0])if(sets.every((s)=>s.has(y.path)))all.push(y);
    mergePairs.push(c[0]+' '+c[1]);}

  const paths=new Set(),added=new Set(),changed=new Map();
  for(const y of all){
    if(y.st==='D')continue;
    if(y.st==='A')paths.add(y.path);
    if(y.mode==='160000'||zero(y.now)||y.old===y.now)continue;
    if(y.st==='M'&&!zero(y.old))changed.set(y.old+'..'+y.now,y.now);else added.add(y.now);}
  for(const [k,v] of changed)if(added.has(v))changed.delete(k);
  {const p=pieces('paths',st);for(const x of paths){p.push(Buffer.from(x+'\n'));if(st.stop)return st.err;}p.end();if(st.stop)return st.err;}

  const binary=new Set();
  if(changed.size){
    const want=new Set(changed.keys());
    const pairs=[...plain.filter((c)=>c.length===2).map((c)=>c.join(' ')),...mergePairs];
    const ms=lim();if(ms<=0)return 'GIT_TIMEOUT';
    const pr=patchReader(want,st,binary);
    const r=await streamA(dir,['diff-tree','--stdin','-r','-p','--full-index','--no-renames','--no-ext-diff','--no-textconv','--no-color','--unified=0','--no-commit-id','--diff-filter=M'],
      {input:pairs.join('\n')+'\n',timeoutMs:ms,onData:(d)=>{pr.push(d);return !st.stop;}});
    if(st.stop)return st.err;
    if(!r.ok)return fail(r);
    pr.end();if(st.stop)return st.err;
    if(want.size)return 'GIT_OBJECT_FAILED';
  }
  // a changed blob that git calls binary (a NUL byte near its start) or whose changed lines hold a NUL byte is read whole
  for(const k of binary)added.add(changed.get(k));
  return objects(dir,[...added],lim,st,()=>pieces('files',st));
}
