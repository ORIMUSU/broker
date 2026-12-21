// Platform helpers: Linux (light + strict), macOS/Darwin (light only), Windows via WSL2 (native win32 fail-closed).
// Zero external dependencies; Linux security posture is never weakened.
import {spawnSync} from 'node:child_process';
import {readFileSync} from 'node:fs';
import {basename,join} from 'node:path';

export const SOCKET_PATH_MAX_LINUX=107;
export const SOCKET_PATH_MAX_DARWIN=103;   // macOS sockaddr_un.sun_path is 104 bytes including NUL

/** Max usable Unix domain socket path length in UTF-8 bytes (excluding NUL). */
export function socketPathMax(platform=process.platform){
  return platform==='darwin'?SOCKET_PATH_MAX_DARWIN:SOCKET_PATH_MAX_LINUX;
}

export const SOCKET_PATH_MAX=socketPathMax();

export function isSupportedPlatform(platform=process.platform){
  return platform==='linux'||platform==='darwin';
}

/** Fail-closed OS entry gate: native win32 and other unsupported OSes stop immediately before cc/socket ops. */
export function checkSupportedOs(platform=process.platform){
  if(platform==='win32'){
    return {
      ok:false,
      code:'GUARD_UNSUPPORTED_OS',
      next:'native Windows (win32) is unsupported because ORIMUSU Broker requires POSIX 0600 permissions and Unix socket peer credentials. Run Guard inside WSL2 (Linux) on the Linux filesystem (for example ~/guard-ws, not /mnt/c/...).'
    };
  }
  if(!isSupportedPlatform(platform)){
    return {
      ok:false,
      code:'GUARD_UNSUPPORTED_OS',
      next:'ORIMUSU Broker supports Linux (light and strict) and macOS (light only); '+platform+' is not supported.'
    };
  }
  return {ok:true};
}

/** Fail-closed profile/platform gate: strict OS-user isolation is Linux-only. */
export function checkProfilePlatform(profile,platform=process.platform){
  const os=checkSupportedOs(platform);
  if(!os.ok)return os;
  if(profile==='strict'&&platform!=='linux'){
    return {
      ok:false,
      code:'GUARD_STRICT_LINUX_ONLY',
      next:'the strict profile requires Linux (OS-user isolation, prctl PR_SET_DUMPABLE, SO_PEERCRED). On '+platform+', use --profile light for local evaluation/development, or run --profile strict on Linux.'
    };
  }
  return {ok:true};
}

/** Detect WSL2 kernel from /proc/version text (injectable for unit tests). */
export function isWsl2(procVersion){
  let v=procVersion;
  if(v===undefined){
    try{v=readFileSync('/proc/version','utf8');}catch{v='';}
  }
  return typeof v==='string'&&/(microsoft|wsl)/i.test(v);
}

/** Fail-closed WSL2 DrvFs (/mnt/<drive>/...) detection: DrvFs does not reliably enforce POSIX 0600/0700. */
export function checkWslDrvFs(resolvedPath,{platform=process.platform,procVersion}={}){
  if(platform!=='linux')return {ok:true};
  if(typeof resolvedPath!=='string')return {ok:true};
  if(isWsl2(procVersion)&&/^\/mnt\/[a-zA-Z](?:\/|$)/.test(resolvedPath)){
    return {
      ok:false,
      code:'GUARD_WSL_DRVFS',
      next:'WSL2 Windows-mounted path ('+resolvedPath+') uses DrvFs and does not reliably enforce POSIX 0600/0700 permissions. Place the workspace on the WSL2 Linux filesystem instead (for example ~/guard-ws).'
    };
  }
  return {ok:true};
}

/** Verify that a created private directory/file actually enforces no group/other permission bits (catches non-POSIX mounts). */
export function checkPosixModeEnforced(targetPath,actualMode){
  if(typeof actualMode!=='number')return {ok:true};
  if((actualMode&0o077)!==0){
    return {
      ok:false,
      code:'GUARD_POSIX_MODE_NOT_ENFORCED',
      next:'filesystem at '+targetPath+' did not enforce POSIX 0700/0600 permissions (mode '+(actualMode&0o777).toString(8)+'). On WSL2, move the workspace off /mnt/<drive>/ onto the Linux filesystem (for example ~/guard-ws).'
    };
  }
  return {ok:true};
}

/** Native C helper build specification per platform. */
export function helperSpec(binDir,platform=process.platform){
  if(platform==='darwin'){
    return {
      libPath:join(binDir,'libset-nondumpable.dylib'),
      libFlags:['-dynamiclib','-fPIC'],
      pcPath:join(binDir,'broker-peercred'),
      pcFlags:['-O2'],
      preloadEnvVar:'DYLD_INSERT_LIBRARIES',
    };
  }
  return {
    libPath:join(binDir,'libset-nondumpable.so'),
    libFlags:['-shared','-fPIC'],
    pcPath:join(binDir,'broker-peercred'),
    pcFlags:['-O2'],
    preloadEnvVar:'LD_PRELOAD',
  };
}

/** Honest, actionable GUARD_CC_FAILED diagnostic: separates missing compiler (ENOENT) from compile failure. */
export function formatCcFailure({src,args=[],outPath='',result={},platform=process.platform}){
  const errCode=result&&result.error&&typeof result.error.code==='string'?result.error.code:null;
  if(errCode==='ENOENT'){
    if(platform==='darwin'){
      return 'C compiler (cc) not found (ENOENT). Install Xcode Command Line Tools (xcode-select --install), verify "cc --version", then run guard init again.';
    }
    return 'C compiler (cc) not found (ENOENT). Install gcc or clang (cc --version must work), then run guard init again.';
  }
  const why=result&&result.error
    ?(errCode||String(result.error.message||'spawn error'))
    :(result&&result.signal?'signal '+result.signal:'exit '+String(result?result.status:'?'));
  const rawErr=String((result&&result.stderr)||'').split(/\r?\n/).map((l)=>l.trim()).filter(Boolean).slice(0,3).join(' | ').slice(0,240);
  const cmd='cc '+[...args,'-o',outPath?basename(outPath):'out',src].join(' ');
  return 'failed to compile '+src+' with "'+cmd+'" ('+why+')'+(rawErr?': '+rawErr:'')+'. Check the compiler error above (missing system headers or unsupported OS/toolchain on '+platform+').';
}

/** macOS: check whether both soft and hard RLIMIT_CORE are 0 via POSIX /bin/sh ulimit. */
export function darwinCoreZero(){
  try{
    const r=spawnSync('/bin/sh',['-c','ulimit -Sc && ulimit -Hc'],{encoding:'utf8',env:{PATH:'/usr/bin:/bin',LC_ALL:'C'}});
    if(r.status!==0)return false;
    const parts=String(r.stdout||'').trim().split(/\r?\n/).map((s)=>s.trim());
    return parts.length>=2&&parts[0]==='0'&&parts[1]==='0';
  }catch{return false;}
}

/** macOS: process start time in epoch seconds (digits string) via /bin/ps, or null when dead/unreadable. */
export function darwinProcStart(pid){
  if(!Number.isInteger(pid)||pid<1)return null;
  try{
    const r=spawnSync('/bin/ps',['-p',String(pid),'-o','lstart='],{encoding:'utf8',env:{PATH:'/usr/bin:/bin',LC_ALL:'C'}});
    if(r.status!==0)return null;
    const txt=String(r.stdout||'').trim();
    if(!txt)return null;
    const ms=Date.parse(txt);
    if(!Number.isFinite(ms)||ms<=0)return null;
    return String(Math.floor(ms/1000));
  }catch{return null;}
}
