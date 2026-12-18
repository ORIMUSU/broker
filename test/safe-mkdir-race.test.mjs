// safeMkdirSync: a folder swapped for a symlink between the check and the mkdir must not redirect the creation.
// The race is simulated at fixed points through the injectable hook (no timing): the hook runs between the steps and swaps a folder of the
// checked path for a symlink to an "outside" folder (or to /proc/self). Every swap scenario is repeated N times inside its test.
// Everything lives under TMPDIR (= .tmp-run), the "outside" folders included; no network, no sudo.
import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,mkdirSync,rmSync,writeFileSync,readFileSync,readdirSync,renameSync,symlinkSync,existsSync,statSync,lstatSync,chmodSync} from 'node:fs';
import {join} from 'node:path';
import {spawnSync} from 'node:child_process';
import {safeMkdirSync,isValidName} from '../src/safe-mkdir.mjs';
import {ROOT} from './rig.mjs';
const N=30;
const tmpRoot=process.env.TMPDIR||join(ROOT,'.tmp-run');mkdirSync(tmpRoot,{recursive:true});
const base=mkdtempSync(join(tmpRoot,'mkr-'));chmodSync(base,0o700);
test.after(()=>{rmSync(base,{recursive:true,force:true});});
const me=process.getuid();
let n=0;
/** a fresh case: work/a (existing) and an empty outside folder; swap() makes work/a a symlink to outside (the real folder moves to a.orig) */
function mkcase(){const root=join(base,'c'+(n++));const work=join(root,'w'),outside=join(root,'outside');
  mkdirSync(join(work,'a'),{recursive:true});mkdirSync(outside);
  let done=false;const swap=(to=outside)=>{if(done)return;done=true;renameSync(join(work,'a'),join(work,'a.orig'));symlinkSync(to,join(work,'a'));};
  return {root,work,outside,target:join(work,'a','b','c'),swap,swapped:()=>done};}
const fails=(fn)=>{try{fn();}catch(e){return e;}return null;};
const tree=(d)=>{const out=[];const walk=(p)=>{for(const e of readdirSync(p,{withFileTypes:true})){const q=join(p,e.name);out.push(q);if(e.isDirectory()&&!e.isSymbolicLink())walk(q);}};walk(d);return out;};
const fdCount=()=>readdirSync('/proc/self/fd').length;

test('normal mkdir is unchanged: first created directory returned, nothing returned when all exist, modes, relative path, existing file, file in the way',()=>{
  const fd0=fdCount();
  for(let i=0;i<N;i++){const r=join(base,'norm'+i);
    assert.equal(safeMkdirSync(join(r,'x','y','z'),{mode:0o700}),r,'the first directory created');
    for(const d of [r,join(r,'x'),join(r,'x','y'),join(r,'x','y','z')])assert.equal(statSync(d).mode&0o777,0o700,d);
    assert.equal(safeMkdirSync(join(r,'x','y','z'),{mode:0o700}),undefined,'all existed');
    assert.equal(safeMkdirSync(join(r,'x','y','w'),{mode:0o700}),join(r,'x','y','w'));
    writeFileSync(join(r,'file'),'x');
    assert.equal(fails(()=>safeMkdirSync(join(r,'file'),{mode:0o700})).code,'EEXIST');
    assert.equal(fails(()=>safeMkdirSync(join(r,'file','sub'),{mode:0o700})).code,'ENOTDIR');
    assert.ok(fails(()=>safeMkdirSync(join(r,'file'),{mode:0o700})).path.endsWith('/file'),'the error names the path');}
  const code="import {safeMkdirSync} from '"+join(ROOT,'src','safe-mkdir.mjs')+"';console.log(safeMkdirSync('r1/r2'));";
  const rel=spawnSync(process.execPath,['--input-type=module','-e',code],{cwd:base,encoding:'utf8',timeout:20000,killSignal:'SIGKILL'});
  assert.equal(rel.status,0,rel.stderr);assert.equal(rel.stdout.trim(),join(base,'r1'));assert.ok(existsSync(join(base,'r1','r2')));
  assert.equal(fdCount(),fd0,'no descriptor is left open');
});

test('a path component is valid only when it is not empty, not . or .., and has no slash or NUL; every level is checked',()=>{
  for(const bad of ['','.','..','a/b','/','a\0b','\0',undefined,null,7])assert.equal(isValidName(bad),false,JSON.stringify(bad));
  for(const ok of ['a','a b','-x','.hidden','..x','x..','ü','a.b'])assert.equal(isValidName(ok),true,ok);
  const r=join(base,'names');assert.equal(safeMkdirSync(join(r,'-x'),{mode:0o700}),r);
  assert.equal(safeMkdirSync(join(r,'a b'),{mode:0o700}),join(r,'a b'));assert.equal(safeMkdirSync(join(r,'.hidden'),{mode:0o700}),join(r,'.hidden'));
  assert.equal(fails(()=>safeMkdirSync(join(base,'nul\0x'))).code,'PATH_BAD');
});

test('control: the same swap really redirects a plain recursive mkdir outside ('+N+' of '+N+'), so the tests below measure something',()=>{
  let outsideCreated=0;
  for(let i=0;i<N;i++){const c=mkcase();c.swap();mkdirSync(c.target,{recursive:true});if(existsSync(join(c.outside,'b','c')))outsideCreated++;}
  assert.equal(outsideCreated,N);
});

const OUTSIDE_CASES=[['before-open','a'],['before-mkdir','b'],['before-mkdir-final','b'],['after-mkdir','b'],['before-mkdir','c'],['after-mkdir','c'],['before-verify',undefined]];
test('swap of an existing folder for a link to an outside folder: it fails with PATH_CHANGED, 0 entries are created outside, nothing it made is left ('+N+' times at each of '+OUTSIDE_CASES.length+' moments)',()=>{
  const fd0=fdCount();let attempts=0,failedClosed=0,outsideEntries=0,leftInOrig=0;
  for(const [phase,name] of OUTSIDE_CASES)for(let i=0;i<N;i++){
    const c=mkcase();attempts++;
    const e=fails(()=>safeMkdirSync(c.target,{mode:0o700},{hook:(ev)=>{if(ev.phase===phase&&(name===undefined||ev.name===name))c.swap();}}));
    assert.ok(c.swapped(),phase+' '+name+': the swap ran');
    if(e&&e.code==='PATH_CHANGED'&&!e.leftover)failedClosed++;else assert.fail(phase+' '+name+': '+(e?e.code+' '+e.message:'it succeeded'));
    outsideEntries+=tree(c.outside).length;leftInOrig+=tree(join(c.work,'a.orig')).length;}
  assert.equal(failedClosed,attempts);assert.equal(outsideEntries,0,'entries created outside');assert.equal(leftInOrig,0,'what it made was removed');
  assert.equal(fdCount(),fd0,'no descriptor is left open');
  // and the run recovers: the same call on an unswapped case works
  const c=mkcase();assert.equal(safeMkdirSync(c.target,{mode:0o700}),join(c.work,'a','b'));
});

test('a link planted where a folder did not exist yet is refused, not followed: 0 entries outside ('+N+' times)',()=>{
  let outsideEntries=0;
  for(let i=0;i<N;i++){const c=mkcase();const e=fails(()=>safeMkdirSync(join(c.work,'q','r'),{mode:0o700},{hook:(ev)=>{if(ev.phase==='before-mkdir'&&ev.name==='q')symlinkSync(c.outside,join(c.work,'q'));}}));
    assert.ok(e&&(e.code==='PATH_CHANGED'||e.code==='EEXIST'),String(e&&e.code));outsideEntries+=tree(c.outside).length;}
  assert.equal(outsideEntries,0);
});

const childSrc=()=>["import {safeMkdirSync} from '"+join(ROOT,'src','safe-mkdir.mjs')+"';",
  "import {renameSync,symlinkSync} from 'node:fs';import {join} from 'node:path';",
  "const [work,target,phase,name]=process.argv.slice(2);let done=false;const t0=Date.now();",
  "try{safeMkdirSync(target,{mode:0o700},{hook:(e)=>{if(e.phase===phase&&e.name===name&&!done){done=true;renameSync(join(work,'a'),join(work,'a.orig'));symlinkSync('/proc/self',join(work,'a'));}}});",
  "  console.log(JSON.stringify({code:'OK',ms:Date.now()-t0}));}",
  "catch(e){console.log(JSON.stringify({code:e.code,ms:Date.now()-t0}));}"].join('\n');
test('swap of a folder for /proc/self: it fails with PATH_CHANGED within a fixed time ('+N+' runs at each of 3 moments, each in its own child process with a hard timeout)',()=>{
  const script=join(base,'child-proc.mjs');writeFileSync(script,childSrc());
  const pids=[];let failed=0,runs=0,slowest=0,hung=0;
  for(const [phase,name] of [['before-open','a'],['before-mkdir','b'],['after-mkdir','b']])for(let i=0;i<N;i++){
    const c=mkcase();runs++;
    const r=spawnSync(process.execPath,[script,c.work,c.target,phase,name],{encoding:'utf8',timeout:15000,killSignal:'SIGKILL',env:{PATH:process.env.PATH}});
    pids.push(r.pid);if(r.signal){hung++;continue;}
    assert.equal(r.status,0,r.stderr);const o=JSON.parse(r.stdout.trim());slowest=Math.max(slowest,o.ms);
    if(o.code==='PATH_CHANGED')failed++;else assert.fail(phase+': '+r.stdout);
    assert.deepEqual(tree(c.outside),[]);}
  assert.equal(hung,0,'children killed by the timeout');assert.equal(failed,runs);assert.ok(slowest<5000,'slowest run '+slowest+' ms');
  for(const p of pids)assert.throws(()=>process.kill(p,0),/ESRCH/,'child '+p+' (spawned and recorded by this test) is gone');
});

test('strict ancestor policy: a folder above the target that belongs to nobody trusted, or that group/others can write to, fails with PATH_UNTRUSTED and creates nothing ('+N+' times each)',()=>{
  const okStat=()=>({uid:me,mode:0o755});
  for(let i=0;i<N;i++){
    const c=mkcase();const tgt=join(c.work,'a','b','c');
    for(const [fake,re] of [[{uid:me+4242},/owned by uid/],[{mode:0o775},/writable by group or others/],[{mode:0o777},/writable by group or others/],[{uid:me+4242,mode:0o1777},/owned by uid/]]){
      const e=fails(()=>safeMkdirSync(tgt,{mode:0o700},{trustedUids:[me],stat:(p)=>p===join(c.work,'a')?fake:okStat()}));
      assert.ok(e&&e.code==='PATH_UNTRUSTED',JSON.stringify(fake));assert.match(e.message,re);assert.match(e.message,/nothing was created/);assert.ok(e.message.includes(join(c.work,'a')),'names the folder');
      assert.equal(existsSync(join(c.work,'a','b')),false,'nothing created');}
    // a sticky folder is fine only when a trusted (non-root) user owns it
    assert.equal(safeMkdirSync(tgt,{mode:0o700},{trustedUids:[me],stat:(p)=>p===join(c.work,'a')?{uid:me,mode:0o1777}:okStat()}),join(c.work,'a','b'));
    if(me!==0){const c2=mkcase();const e=fails(()=>safeMkdirSync(c2.target,{mode:0o700},{trustedUids:[me],stat:(p)=>p===join(c2.work,'a')?{uid:0,mode:0o1777}:okStat()}));assert.equal(e&&e.code,'PATH_UNTRUSTED');assert.equal(existsSync(join(c2.work,'a','b')),false);}
    // the real filesystem, no injection: a world-writable ancestor
    const c3=mkcase();chmodSync(join(c3.work,'a'),0o777);
    const e3=fails(()=>safeMkdirSync(c3.target,{mode:0o700},{trustedUids:[me]}));assert.equal(e3&&e3.code,'PATH_UNTRUSTED');assert.equal(existsSync(join(c3.work,'a','b')),false);
    chmodSync(join(c3.work,'a'),0o700);
    // trusted uids, sane modes: it works
    const c4=mkcase();chmodSync(join(c4.work,'a'),0o700);assert.equal(safeMkdirSync(c4.target,{mode:0o700},{trustedUids:[me],stat:(p)=>p.startsWith(c4.work)?{}:okStat()}),join(c4.work,'a','b'));}
});

test('guard init --profile strict into a folder others can write to: GUARD_DIR_UNTRUSTED, nothing created; the light profile is unaffected and its doctor warns about parent folders',()=>{
  const open=join(base,'open');mkdirSync(open,{mode:0o700});chmodSync(open,0o777);
  const g=(...a)=>spawnSync(process.execPath,[join(ROOT,'bin','guard.mjs'),...a],{encoding:'utf8',timeout:120000,killSignal:'SIGKILL',env:{...process.env,TMPDIR:base}});
  const s=g('init','--dir',join(open,'ws'),'--profile','strict','--broker-user','guardbroker');
  assert.equal(s.status,2,s.stdout+s.stderr);assert.match(s.stderr,/GUARD_DIR_UNTRUSTED/);assert.match(s.stderr,/nothing was created/);assert.equal(existsSync(join(open,'ws')),false);
  const l=g('init','--dir',join(open,'wl'));assert.equal(l.status,0,l.stderr);assert.ok(existsSync(join(open,'wl','guard.json')));
  const d=JSON.parse(g('doctor','--dir',join(open,'wl'),'--json').stdout);const row=d.checks.find((c)=>c.name==='parent folders');
  assert.ok(row&&row.st==='WARN'&&/ownership of the parent folders cannot be guaranteed/.test(row.msg),'the light doctor says so');
  chmodSync(open,0o700);
});

test('no /proc/self/fd (simulated): a swap is found after the fact, what was created is removed and the cleanup is written to the journal ('+N+' times each)',()=>{
  const journal=join(base,'cleanup.jsonl');const lines=()=>existsSync(journal)?readFileSync(journal,'utf8').trim().split('\n').filter(Boolean).map((l)=>JSON.parse(l)):[];
  const before=lines().length;
  // (1) the swap lands between the last check and the mkdir: the directories are made outside, found at the end, and removed again
  let seenOutside=0,outsideAfter=0,removedBoth=0;
  for(let i=0;i<N;i++){const c=mkcase();let seen=0;
    const e=fails(()=>safeMkdirSync(c.target,{mode:0o700},{noProc:true,journal,hook:(ev)=>{if(ev.phase==='before-mkdir-final'&&ev.name==='b')c.swap();if(ev.phase==='before-verify')seen=tree(c.outside).length;}}));
    assert.equal(e&&e.code,'PATH_CHANGED',String(e&&e.message));seenOutside+=seen>0?1:0;outsideAfter+=tree(c.outside).length;
    const rec=lines().at(-1);assert.equal(rec.event,'mkdir-cleanup');assert.equal(rec.via,'path');assert.equal(rec.code,'PATH_CHANGED');assert.equal(rec.target,c.target);
    if(rec.removed.length===2&&rec.leftover.length===0)removedBoth++;}
  assert.equal(outsideAfter,0,'nothing is left outside');assert.equal(removedBoth,N,'both created levels were removed and recorded');
  assert.equal(seenOutside,N,'honest limit: without /proc/self/fd the directories DID exist outside for a moment');
  // (2) the swap lands before the same-directory check: nothing is made outside
  let outside2=0;for(let i=0;i<N;i++){const c=mkcase();const e=fails(()=>safeMkdirSync(c.target,{mode:0o700},{noProc:true,journal,hook:(ev)=>{if(ev.phase==='before-mkdir'&&ev.name==='b')c.swap();}}));
    assert.equal(e&&e.code,'PATH_CHANGED');outside2+=tree(c.outside).length;}
  assert.equal(outside2,0);
  // (3) a swap after a level was made, with a look-alike already outside: what cannot be reached is reported as leftover, outside stays untouched
  let leftoverRecorded=0;
  for(let i=0;i<N;i++){const c=mkcase();mkdirSync(join(c.outside,'b'));
    const e=fails(()=>safeMkdirSync(c.target,{mode:0o700},{noProc:true,journal,hook:(ev)=>{if(ev.phase==='before-mkdir'&&ev.name==='c')c.swap();}}));
    assert.equal(e&&e.code,'PATH_CHANGED');assert.deepEqual(tree(c.outside),[join(c.outside,'b')],'the look-alike outside is untouched');
    const rec=lines().at(-1);if(rec.leftover.includes(join(c.work,'a','b')))leftoverRecorded++;}
  assert.equal(leftoverRecorded,N);
  // (4) a time-out after the first level: removed and recorded, with and without /proc/self/fd
  for(const noProc of [true,false])for(let i=0;i<N;i++){const c=mkcase();let clk=0;
    const e=fails(()=>safeMkdirSync(c.target,{mode:0o700},{noProc,journal,now:()=>clk,deadlineMs:1000,hook:(ev)=>{if(ev.phase==='after-mkdir'&&ev.name==='b')clk+=5000;}}));
    assert.equal(e&&e.code,'PATH_TIMEOUT');assert.equal(existsSync(join(c.work,'a','b')),false,'removed');
    const rec=lines().at(-1);assert.deepEqual(rec.removed,[join(c.work,'a','b')]);assert.equal(rec.via,noProc?'path':'fd');}
  assert.ok(lines().length>before);assert.equal(lstatSync(journal).mode&0o777,0o600);
  // the journal is never written through a symlink
  const target=join(base,'journal-target');writeFileSync(target,'');const lk=join(base,'journal-link');symlinkSync(target,lk);
  const c=mkcase();let clk=0;const e=fails(()=>safeMkdirSync(c.target,{mode:0o700},{journal:lk,now:()=>clk,deadlineMs:1000,hook:(ev)=>{if(ev.phase==='after-mkdir'&&ev.name==='b')clk+=5000;}}));
  assert.equal(e.code,'PATH_TIMEOUT');assert.ok(e.journalError,'a journal that is a symlink is refused');assert.equal(readFileSync(target,'utf8'),'');
  // normal creation still works without /proc/self/fd
  const c5=mkcase();assert.equal(safeMkdirSync(c5.target,{mode:0o700},{noProc:true}),join(c5.work,'a','b'));assert.ok(existsSync(c5.target));
});
