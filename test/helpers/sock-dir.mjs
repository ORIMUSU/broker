// Test-only: a short private directory for Unix sockets. A socket path must fit sockaddr_un.sun_path (107 bytes plus the NUL on
// Linux), so a test that put its sockets under a long checkout path used to fail with "path too long". The sockets go to the first
// of these bases where a socket path still fits: GUARD_TEST_SOCK_DIR (set it to a short directory you own), <checkout>/.tmp-run,
// then $TMPDIR (or the system temporary directory). Each directory is made with mkdtemp, mode 0700, and removed when the test
// process exits. If no base is short enough, the test stops with one SOCKET_PATH_TOO_LONG line that says what to set.
import {mkdtempSync,mkdirSync,chmodSync,rmSync} from 'node:fs';
import {join,dirname,resolve,isAbsolute} from 'node:path';
import {tmpdir} from 'node:os';
import {fileURLToPath} from 'node:url';
const ROOT=resolve(dirname(fileURLToPath(import.meta.url)),'..','..');
export const SOCK_MAX=107;
const made=[];let hooked=false;
/** the candidate bases, in order */
export function sockBases(env=process.env){
  return [env.GUARD_TEST_SOCK_DIR,join(ROOT,'.tmp-run'),env.TMPDIR||tmpdir()].filter((b)=>typeof b==='string'&&b.length>0&&isAbsolute(b));
}
/** a fresh 0700 directory where "<dir>/<name of up to reserve bytes>" stays within SOCK_MAX */
export function sockDir(prefix='s-',reserve=24,env=process.env){
  const bases=sockBases(env);
  for(const b of bases){
    if(Buffer.byteLength(b)+1+Buffer.byteLength(prefix)+6+1+reserve>SOCK_MAX)continue;
    mkdirSync(b,{recursive:true});const d=mkdtempSync(join(b,prefix));chmodSync(d,0o700);made.push(d);
    if(!hooked){hooked=true;process.on('exit',()=>{for(const x of made)try{rmSync(x,{recursive:true,force:true});}catch{}});}
    return d;
  }
  throw Object.assign(new Error('SOCKET_PATH_TOO_LONG: no directory short enough for a test socket (tried: '+bases.join(', ')+'); set GUARD_TEST_SOCK_DIR to a short directory you own'),{code:'SOCKET_PATH_TOO_LONG'});
}
