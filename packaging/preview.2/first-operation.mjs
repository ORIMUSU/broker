// This example belongs to the separate Guard CLI package (@ground/immune-guard; see docs/LIMITATIONS.md). Copy it into a project where that
// package is installed. Run from this pack without it, it says so instead of failing with ERR_MODULE_NOT_FOUND.
let createDevelopment,fingerprint;
try{({createDevelopment}=await import('@ground/immune-guard/development'));({fingerprint}=await import('@ground/immune-guard'));}
catch(e){if(e&&e.code==='ERR_MODULE_NOT_FOUND'){process.stderr.write('first-operation: this example needs the Guard CLI package @ground/immune-guard, which this pack does not include.\nNext step: install that package in a fresh project and run the example there (QUICKSTART.md), or try this pack with  node examples/loopback-demo.mjs\n');process.exit(2);}throw e;}
const operation={id:'first',actor:'example-agent',action:'file.update',resource:'example:document',scope:'example-write',inputFingerprint:fingerprint('public example mutation')};
const app=createDevelopment({environment:'NON_PRODUCTION',scope:{action:operation.action,resource:operation.resource,scope:operation.scope},approvedOperations:[operation],mode:'LIMITED_BLOCKING',enableBlocking:true});
const allowed=await app.guard.protect(operation);
const denied=await app.guard.protect({...operation,id:'outside',scope:'other-scope'});
const unresolved=await app.guard.protect({...operation,id:'not-reviewed'});
if(allowed.decision!=='ADMITTED'||allowed.execution.outcome!=='SUCCEEDED'||denied.decision!=='DENIED'||unresolved.decision!=='UNRESOLVED'||app.metrics.executions!==1||app.guard.verify().count!==5)throw Error('EXAMPLE_FAILED');
console.log(JSON.stringify({operation:operation.id,actor:operation.actor,scope:operation.scope,decision:allowed.decision,reason:allowed.reason,execution:allowed.execution.outcome,denied:denied.decision,unresolved:unresolved.decision,simulatedExecutions:app.metrics.executions,credential:'NONE'}));
