// The grant verifier's owner files: owner_signers and the revocation list are checked (no symlink, not group/other writable, file and
// directory) and read once at start; replacing them on disk afterwards changes nothing. Its scratch directory is never the system
// temporary directory. And the notification hook never receives URL userinfo. Real ssh-keygen; everything under TMPDIR (= .tmp-run).
import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync,chmodSync,readFileSync,writeFileSync,symlinkSync,renameSync,mkdirSync,readdirSync,existsSync,copyFileSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {spawnSync} from 'node:child_process';
import {createGrantVerifier,GRANT_NS} from '../src/grant.mjs';
import {createNotifyHook,notifyMeta,stripUserinfo} from '../src/notify-hook.mjs';
const base=mkdtempSync(join(process.env.TMPDIR||tmpdir(),'gpin-'));chmodSync(base,0o700);
test.after(()=>rmSync(base,{recursive:true,force:true}));
const PRIN='owner@guard.local';
const sleep=(ms)=>new Promise((r)=>setTimeout(r,ms));
function fx(){
  const d=mkdtempSync(join(base,'g-'));chmodSync(d,0o700);const keys=join(d,'keys');mkdirSync(keys,{mode:0o700});chmodSync(keys,0o700);
  const k=(n)=>{const f=join(keys,n);assert.equal(spawnSync('/usr/bin/ssh-keygen',['-q','-t','ed25519','-N','','-C','t','-f',f]).status,0);return f;};
  const pubOf=(f)=>readFileSync(f+'.pub','utf8').split(' ').slice(0,2).join(' ');
  const owner=k('owner'),revoked=k('revoked'),attacker=k('attacker');
  const line=(f)=>PRIN+' namespaces="'+GRANT_NS+'" '+pubOf(f)+'\n';
  const own=join(d,'owner');mkdirSync(own,{mode:0o700});chmodSync(own,0o700);
  const put=(n,t)=>{const f=join(own,n);writeFileSync(f,t,{mode:0o600});chmodSync(f,0o600);return f;};
  const signers=put('grant_signers',line(owner)+line(revoked));
  const krl=join(own,'krl');assert.equal(spawnSync('/usr/bin/ssh-keygen',['-q','-k','-f',krl,revoked+'.pub']).status,0);chmodSync(krl,0o600);
  const emptyKrl=join(keys,'empty.krl');assert.equal(spawnSync('/usr/bin/ssh-keygen',['-q','-k','-f',emptyKrl]).status,0);
  const sig=join(d,'sig');mkdirSync(sig,{mode:0o700});chmodSync(sig,0o700);
  const bytes=Buffer.from('IMMUNE-GUARD-GRANT-v1\n{"x":1}\n');
  const sign=(key)=>spawnSync('/usr/bin/ssh-keygen',['-Y','sign','-f',key,'-n',GRANT_NS,'-q'],{input:bytes}).stdout.toString();
  return {d,own,keys,signers,krl,emptyKrl,sig,bytes,sign,owner,revoked,attacker,line,put};
}
const code=(f)=>{try{f();return null;}catch(e){return e.code;}};

test('grant verifier refuses a symlinked or group/other-writable owner_signers or krl, and an unsafe directory holding them',()=>{
  const F=fx();const mk=(o={})=>()=>createGrantVerifier({ownerSigners:F.signers,krl:F.krl,principal:PRIN,sigDir:F.sig,...o});
  assert.equal(code(mk()),null,'the safe set starts');
  // symlinks
  const ls=join(F.own,'signers-link');symlinkSync(F.signers,ls);assert.equal(code(mk({ownerSigners:ls})),'GRANT_FILE_UNSAFE','symlinked owner_signers');
  const lk=join(F.own,'krl-link');symlinkSync(F.krl,lk);assert.equal(code(mk({krl:lk})),'GRANT_FILE_UNSAFE','symlinked krl');
  // group / other writable files
  for(const m of [0o620,0o602,0o666]){chmodSync(F.signers,m);assert.equal(code(mk()),'GRANT_FILE_UNSAFE','owner_signers '+m.toString(8));chmodSync(F.signers,0o600);
    chmodSync(F.krl,m);assert.equal(code(mk()),'GRANT_FILE_UNSAFE','krl '+m.toString(8));chmodSync(F.krl,0o600);}
  // group / other writable directory
  chmodSync(F.own,0o770);assert.equal(code(mk()),'GRANT_FILE_UNSAFE','owner directory 0770');chmodSync(F.own,0o777);assert.equal(code(mk()),'GRANT_FILE_UNSAFE','owner directory 0777');chmodSync(F.own,0o700);
  // a symlinked directory in the last component
  const ld=join(F.d,'own-link');symlinkSync(F.own,ld);assert.equal(code(mk({ownerSigners:join(ld,'grant_signers')})),'GRANT_FILE_UNSAFE','directory is a symlink');
  // a scratch directory that is unsafe
  const ws=join(F.d,'ws');mkdirSync(ws);chmodSync(ws,0o777);assert.equal(code(mk({sigDir:ws})),'GRANT_SIG_DIR_BAD');
  const sl=join(F.d,'sig-link');symlinkSync(F.sig,sl);assert.equal(code(mk({sigDir:sl})),'GRANT_SIG_DIR_BAD');
  assert.equal(code(mk()),null,'restored: starts again');
});

test('grant verifier refuses a malformed revocation list at start (GRANT_KRL_BAD); a binary KRL, a key list and an empty file are accepted',()=>{
  const F=fx();const k2=join(F.own,'krl2');const mk=()=>createGrantVerifier({ownerSigners:F.signers,krl:k2,principal:PRIN,sigDir:F.sig});
  for(const bad of ['not a revocation list\n',Buffer.from('SSHKRL\n\0'),Buffer.from([0,1,2,3]),'ssh-ed25519 AAAA bad base64 !!\n#c\nnope\n']){writeFileSync(k2,bad,{mode:0o600});assert.equal(code(mk),'GRANT_KRL_BAD',JSON.stringify(String(bad)));rmSync(k2);}
  copyFileSync(F.emptyKrl,k2);chmodSync(k2,0o600);assert.equal(typeof mk(),'function','binary KRL from ssh-keygen -k');rmSync(k2);
  writeFileSync(k2,'# none revoked yet\n',{mode:0o600});assert.equal(typeof mk(),'function','comment-only key list');rmSync(k2);
  writeFileSync(k2,'',{mode:0o600});assert.equal(typeof mk(),'function','empty file');rmSync(k2);
});

test('grant verifier pins owner_signers and krl at start: an attacker key swapped in on disk afterwards (rename or symlink) is still refused, and a revocation cannot be stripped',async()=>{
  const F=fx();const v=createGrantVerifier({ownerSigners:F.signers,krl:F.krl,principal:PRIN,sigDir:F.sig});
  assert.equal(await v(F.bytes,F.sign(F.owner)),true,'the owner key');
  assert.equal(await v(F.bytes,F.sign(F.revoked)),false,'a revoked key');
  assert.equal(await v(F.bytes,F.sign(F.attacker)),false,'an unknown key');
  // after start: owner_signers replaced by the attacker's key (atomic rename), then by a symlink to an attacker file
  const evil=join(F.own,'evil');writeFileSync(evil,F.line(F.attacker),{mode:0o600});renameSync(evil,F.signers);
  assert.equal(await v(F.bytes,F.sign(F.attacker)),false,'swapped file: the attacker key is still refused');
  assert.equal(await v(F.bytes,F.sign(F.owner)),true,'swapped file: the pinned owner key still verifies');
  const evil2=join(F.keys,'evil2');writeFileSync(evil2,F.line(F.attacker),{mode:0o600});rmSync(F.signers);symlinkSync(evil2,F.signers);
  assert.equal(await v(F.bytes,F.sign(F.attacker)),false,'symlink swap: the attacker key is still refused');
  // after start: the revocation list emptied on disk
  rmSync(F.krl);copyFileSync(F.emptyKrl,F.krl);
  assert.equal(await v(F.bytes,F.sign(F.revoked)),false,'the pinned revocation still holds');
  // a fresh verifier would read the new files: the attacker file through a symlink is refused at start
  assert.equal(code(()=>createGrantVerifier({ownerSigners:F.signers,krl:F.krl,principal:PRIN,sigDir:F.sig})),'GRANT_FILE_UNSAFE');
  // the scratch directory is left empty after every check
  assert.deepEqual(readdirSync(F.sig),[],'no scratch leftovers');
});

test('grant verifier scratch: sigDir, else a private TMPDIR only; never the system temporary directory',async()=>{
  const F=fx();const old=process.env.TMPDIR;
  try{
    delete process.env.TMPDIR;
    assert.equal(code(()=>createGrantVerifier({ownerSigners:F.signers,krl:F.krl,principal:PRIN})),'GRANT_SIG_DIR_REQUIRED','no sigDir and no TMPDIR: refused');
    const pub=join(F.d,'tmp-wide');mkdirSync(pub);chmodSync(pub,0o755);process.env.TMPDIR=pub;
    assert.equal(code(()=>createGrantVerifier({ownerSigners:F.signers,krl:F.krl,principal:PRIN})),'GRANT_SIG_DIR_REQUIRED','a TMPDIR others can read is not private');
    const priv=join(F.d,'tmp-priv');mkdirSync(priv);chmodSync(priv,0o700);process.env.TMPDIR=priv;
    const v=createGrantVerifier({ownerSigners:F.signers,krl:F.krl,principal:PRIN});
    assert.equal(await v(F.bytes,F.sign(F.owner)),true);assert.deepEqual(readdirSync(priv),[]);
    // the scratch directory turning unsafe later fails the check closed
    chmodSync(priv,0o777);assert.equal(await v(F.bytes,F.sign(F.owner)),false,'unsafe scratch at use time: refused');chmodSync(priv,0o700);
  }finally{if(old===undefined)delete process.env.TMPDIR;else process.env.TMPDIR=old;}
});

test('notification hook: URL userinfo is removed from the target before the hook sees it (unit and real hook process)',async()=>{
  const cases=[['https://u:ghp_secret123@github.com/org/repo','https://github.com/org/repo'],['http://token@host/x','http://host/x'],
    ['git-commits:https://x-access-token:ghp_secret123@github.com/o/r','git-commits:https://github.com/o/r'],['https://a:b@c@host/p?q=1','https://host/p'],
    ['https://u:ghp_secret123\n@github.com/o','https://github.com/o'],['https://u:ghp_secret123@github.com','https://github.com'],['slack:bots','slack:bots'],['https://host/a@b','https://host/a@b']];
  for(const [i,want] of cases){assert.equal(notifyMeta({event:'card',op:'git.push',target:i}).target,want,JSON.stringify(i));}
  assert.equal(stripUserinfo('x //a:b@c //d@e'),'x //c //e');
  // variants: upper-case scheme, percent-encoded slashes and @, backslashes, a web scheme with one slash or none, several @
  for(const [i,want] of [['HTTPS://U:ghp_secret123@host/p','HTTPS://host/p'],['https:%2F%2Fu:ghp_secret123@host/p','https://host/p'],['https:%2f%2fu:ghp_secret123%40host/p','https://host/p'],
      ['https:\\\\u:ghp_secret123@host/p','https://host/p'],['https:/u:ghp_secret123@host/p','https://host/p'],['HTTPS:u:ghp_secret123@host','HTTPS://host'],
      ['https://u%40x:ghp_secret123@host/p','https://host/p'],['https://a@b@c:ghp_secret123@host/p','https://host/p'],['git-commits:refs/heads/feature/x','git-commits:refs/heads/feature/x']]){
    const got=notifyMeta({event:'card',op:'git.push',target:i}).target;assert.equal(got,want,JSON.stringify(i));assert.ok(!got.includes('ghp_secret123'),JSON.stringify(i));}
  const d=mkdtempSync(join(base,'nh-'));chmodSync(d,0o700);const outF=join(d,'got.jsonl');const sh=join(d,'hook.sh');
  writeFileSync(sh,'#!/bin/sh\nexec /bin/cat >> '+outF+'\n',{mode:0o700});chmodSync(sh,0o700);
  const hook=createNotifyHook({command:sh,timeout_ms:2000});
  hook({event:'card',card_id:'a'.repeat(32),op:'git.push_commits',target:'https://u:ghp_secret123@github.com/org/repo',risk:'high'});
  const t=Date.now();while(!(existsSync(outF)&&readFileSync(outF,'utf8').includes('\n'))&&Date.now()-t<5000)await sleep(20);
  const got=readFileSync(outF,'utf8');const o=JSON.parse(got.trim());
  assert.equal(o.target,'https://github.com/org/repo');
  assert.ok(!got.includes('ghp_secret123')&&!got.includes('u:')&&!got.includes('@'),'no userinfo or token reaches the hook: '+got);
});
