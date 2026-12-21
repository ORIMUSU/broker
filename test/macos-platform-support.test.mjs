// Unit tests for macOS native light-profile support, Windows fail-closed (GUARD_UNSUPPORTED_OS),
// WSL2 DrvFs pitfall guard, GUARD_CC_FAILED diagnostics, strict-profile Linux-only gate,
// platform-aware socket limits, and C helper guards.
import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync,mkdtempSync,rmSync} from 'node:fs';
import {join,resolve,dirname} from 'node:path';
import {fileURLToPath} from 'node:url';
import {spawnSync} from 'node:child_process';
import {
  SOCKET_PATH_MAX_LINUX,
  SOCKET_PATH_MAX_DARWIN,
  socketPathMax,
  isSupportedPlatform,
  checkSupportedOs,
  checkProfilePlatform,
  isWsl2,
  checkWslDrvFs,
  checkPosixModeEnforced,
  helperSpec,
  formatCcFailure,
} from '../src/platform.mjs';

const ROOT=resolve(dirname(fileURLToPath(import.meta.url)),'..');

test('socketPathMax returns 103 on darwin (104B sun_path incl NUL) and 107 on linux',()=>{
  assert.equal(SOCKET_PATH_MAX_LINUX,107);
  assert.equal(SOCKET_PATH_MAX_DARWIN,103);
  assert.equal(socketPathMax('darwin'),103);
  assert.equal(socketPathMax('linux'),107);
});

test('checkSupportedOs fails closed with GUARD_UNSUPPORTED_OS on win32 (mentions WSL2, never install gcc/clang) and other OSes',()=>{
  assert.deepEqual(checkSupportedOs('linux'),{ok:true});
  assert.deepEqual(checkSupportedOs('darwin'),{ok:true});

  const win=checkSupportedOs('win32');
  assert.equal(win.ok,false);
  assert.equal(win.code,'GUARD_UNSUPPORTED_OS');
  assert.match(win.next,/WSL2/i);
  assert.match(win.next,/~\/guard-ws/);
  assert.match(win.next,/POSIX 0600/);
  assert.doesNotMatch(win.next,/install gcc or clang/i);

  const bsd=checkSupportedOs('freebsd');
  assert.equal(bsd.ok,false);
  assert.equal(bsd.code,'GUARD_UNSUPPORTED_OS');
  assert.match(bsd.next,/freebsd/);
  assert.match(bsd.next,/Linux/);
  assert.match(bsd.next,/macOS/);
});

test('checkProfilePlatform allows light on linux/darwin, rejects strict on darwin fail-closed, rejects win32',()=>{
  assert.equal(isSupportedPlatform('linux'),true);
  assert.equal(isSupportedPlatform('darwin'),true);
  assert.equal(isSupportedPlatform('win32'),false);

  assert.deepEqual(checkProfilePlatform('light','linux'),{ok:true});
  assert.deepEqual(checkProfilePlatform('strict','linux'),{ok:true});
  assert.deepEqual(checkProfilePlatform('light','darwin'),{ok:true});

  const macStrict=checkProfilePlatform('strict','darwin');
  assert.equal(macStrict.ok,false);
  assert.equal(macStrict.code,'GUARD_STRICT_LINUX_ONLY');
  assert.match(macStrict.next,/Linux/i);
  assert.match(macStrict.next,/--profile light/);

  const win=checkProfilePlatform('light','win32');
  assert.equal(win.ok,false);
  assert.equal(win.code,'GUARD_UNSUPPORTED_OS');
});

test('WSL2 DrvFs (/mnt/<drive>/...) and non-enforced POSIX mode detection fail closed with ~/guard-ws guidance',()=>{
  const wslProc='Linux version 5.15.153.1-microsoft-standard-WSL2 (root@runner) #1 SMP';
  const nativeProc='Linux version 6.12.10-amd64 (debian-kernel@lists.debian.org) #1 SMP';

  assert.equal(isWsl2(wslProc),true);
  assert.equal(isWsl2(nativeProc),false);

  const drv=checkWslDrvFs('/mnt/c/Users/dev/guard-ws',{platform:'linux',procVersion:wslProc});
  assert.equal(drv.ok,false);
  assert.equal(drv.code,'GUARD_WSL_DRVFS');
  assert.match(drv.next,/DrvFs/);
  assert.match(drv.next,/~\/guard-ws/);

  const drvUpper=checkWslDrvFs('/mnt/D/ws',{platform:'linux',procVersion:wslProc});
  assert.equal(drvUpper.ok,false);
  assert.equal(drvUpper.code,'GUARD_WSL_DRVFS');

  // WSL2 on Linux filesystem (~/guard-ws) is allowed
  assert.deepEqual(checkWslDrvFs('/home/dev/guard-ws',{platform:'linux',procVersion:wslProc}),{ok:true});
  // Native Linux (even /mnt/c if not WSL2) is unaffected
  assert.deepEqual(checkWslDrvFs('/mnt/c/data',{platform:'linux',procVersion:nativeProc}),{ok:true});

  // Post-chmod POSIX mode enforcement check
  assert.deepEqual(checkPosixModeEnforced('/home/dev/guard-ws',0o40700),{ok:true});
  assert.deepEqual(checkPosixModeEnforced('/home/dev/guard-ws/key',0o100600),{ok:true});
  const badMode=checkPosixModeEnforced('/mnt/c/ws',0o40777);
  assert.equal(badMode.ok,false);
  assert.equal(badMode.code,'GUARD_POSIX_MODE_NOT_ENFORCED');
  assert.match(badMode.next,/~\/guard-ws/);
});

test('helperSpec uses .dylib/-dynamiclib on darwin and .so/-shared on linux',()=>{
  const lin=helperSpec('/ws/bin','linux');
  assert.equal(lin.libPath,'/ws/bin/libset-nondumpable.so');
  assert.deepEqual(lin.libFlags,['-shared','-fPIC']);
  assert.equal(lin.pcPath,'/ws/bin/broker-peercred');
  assert.deepEqual(lin.pcFlags,['-O2']);
  assert.equal(lin.preloadEnvVar,'LD_PRELOAD');

  const mac=helperSpec('/ws/bin','darwin');
  assert.equal(mac.libPath,'/ws/bin/libset-nondumpable.dylib');
  assert.deepEqual(mac.libFlags,['-dynamiclib','-fPIC']);
  assert.equal(mac.pcPath,'/ws/bin/broker-peercred');
  assert.deepEqual(mac.pcFlags,['-O2']);
  assert.equal(mac.preloadEnvVar,'DYLD_INSERT_LIBRARIES');
});

test('formatCcFailure cleanly separates ENOENT from compile errors without misleading advice',()=>{
  const macEnoent=formatCcFailure({src:'set-nondumpable.c',args:['-dynamiclib','-fPIC'],outPath:'/ws/bin/libset-nondumpable.dylib',result:{error:{code:'ENOENT'}},platform:'darwin'});
  assert.match(macEnoent,/ENOENT/);
  assert.match(macEnoent,/xcode-select --install/);

  const linEnoent=formatCcFailure({src:'set-nondumpable.c',args:['-shared','-fPIC'],outPath:'/ws/bin/libset-nondumpable.so',result:{error:{code:'ENOENT'}},platform:'linux'});
  assert.match(linEnoent,/ENOENT/);
  assert.match(linEnoent,/gcc or clang/);

  const compileFail=formatCcFailure({
    src:'set-nondumpable.c',
    args:['-shared','-fPIC'],
    outPath:'/ws/bin/libset-nondumpable.so',
    result:{status:1,stderr:'src/set-nondumpable.c:4:10: fatal error: sys/prctl.h file not found\n1 error generated.\n'},
    platform:'darwin',
  });
  assert.match(compileFail,/exit 1/);
  assert.match(compileFail,/sys\/prctl\.h file not found/);
  assert.doesNotMatch(compileFail,/install gcc or clang/i);
});

test('C helpers contain proper #ifdef __APPLE__ branches and compile cleanly on Linux with -Wall -Wextra -Werror',()=>{
  const pcSrc=readFileSync(join(ROOT,'src','broker-peercred.c'),'utf8');
  const ndSrc=readFileSync(join(ROOT,'src','set-nondumpable.c'),'utf8');

  assert.match(pcSrc,/#ifdef __APPLE__/);
  assert.match(pcSrc,/getpeereid\s*\(\s*3/);
  assert.match(pcSrc,/LOCAL_PEERPID/);
  assert.match(pcSrc,/SO_PEERCRED/);

  assert.match(ndSrc,/#ifdef __APPLE__/);
  assert.match(ndSrc,/RLIMIT_CORE/);
  assert.match(ndSrc,/PR_SET_DUMPABLE/);

  if(process.platform==='linux'){
    const tmpBase=process.env.TMPDIR||join(ROOT,'.tmp-run');
    const dir=mkdtempSync(join(tmpBase,'mac-cc-'));
    try{
      const r1=spawnSync('cc',['-O2','-Wall','-Wextra','-Werror','-o',join(dir,'broker-peercred'),join(ROOT,'src','broker-peercred.c')],{encoding:'utf8'});
      assert.equal(r1.status,0,'broker-peercred.c compile failed: '+r1.stderr);
      const r2=spawnSync('cc',['-shared','-fPIC','-Wall','-Wextra','-Werror','-o',join(dir,'libset-nondumpable.so'),join(ROOT,'src','set-nondumpable.c')],{encoding:'utf8'});
      assert.equal(r2.status,0,'set-nondumpable.c compile failed: '+r2.stderr);
    }finally{
      rmSync(dir,{recursive:true,force:true});
    }
  }
});
