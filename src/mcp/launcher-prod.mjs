// IMMUNE Guard MCP shell: / launcher PRODUCTION entry: NO options (a second argument is ignored). Real uid, rootUid 0, real clock, real /proc,
// real file calls, the production config loader and guard_host_uids check. There is no in-process Guard factory (createGuard: null). The real Guard is
// reached ONLY through the config's guard_wiring: root-owned s4 checkout pinned by s4_src_sha256, root-owned host module,
// production Guard only (mode 'prod', ownership not mocked). A config without guard_wiring still refuses with HOST_WIRING_NOT_IMPLEMENTED (rc 2, stdout
// empty) BEFORE the lock or a store is touched; a bad wiring refuses with its WIRING_* code at the same point.
// Tests reach the core (launcher-core.mjs) with their own env.
import {runShellProcess} from './launcher-core.mjs';
import {loadConfigForStartup} from './config.mjs';
import {hostUidsStartup} from './host-uids.mjs';
import {loadGuardWiring} from './guard-wiring.mjs';
export function productionLauncherEnv(){
  return Object.freeze({loadConfig:loadConfigForStartup,hostUids:hostUidsStartup,ownerUid:process.getuid(),now:Date.now,rootUid:0,createGuard:null,
    // strict (the default): root-owned s4 checkout and host module, production Guard only. light (config profile "light", one OS user):
    // the checkout and host module may belong to this uid and the host may run its local-signer Guard; the host prints the boundary warning.
    wireGuard:(w,o)=>{const light=!!o&&o.profile==='light';return loadGuardWiring(w,{rootUid:light?process.getuid():0,requireProdGuard:!light});},
    warn:(line)=>process.stderr.write(line)});
}
/** after the code line of a refusal that means "no Broker to talk to", one more stderr line with the next step (the code line stays first) */
export const BROKER_HINT='GUARD_HINT: the Broker may not be running (its socket is missing or does not answer). Start it first with  guard up --dir <workspace>  (node bin/guard.mjs up --dir <workspace>), then start the MCP client again; guard doctor --dir <workspace> shows its state.\n';
const BROKER_CODES=new Set(['STARTUP_GUARD_FAILED\n','PROD_HOST_SOCKET_BAD\n']);
export function runShell(argv){
  return runShellProcess(argv,productionLauncherEnv(),{input:process.stdin,output:process.stdout,signals:process,
    stderr:(line)=>{const ok=process.stderr.write(line);if(BROKER_CODES.has(line))process.stderr.write(BROKER_HINT);return ok;},
    exit:(rc)=>{process.exitCode=rc;try{process.stdin.destroy();}catch{}}});
}
