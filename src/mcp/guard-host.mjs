// IMMUNE Guard MCP shell: M7 Guard host adapter.
// Routes through the EXISTING Guard interface only (src/guard.mjs createGuard(...) return value):
//   guard.call(sessionId, tool, args)  -> R(...)          the Guard runs actuate_prepare on its branded actuatorSink (Broker client)
//   guard.pendingList()                -> [{nonce,...}]   used only to answer "is this card still pending?"
//   guard.withdraw(nonce)              -> {...}           used only to withdraw a card the shell refuses (bad card / late answer)
// The shell never calls approve / reject / resolve, never names a session from the client (the session id comes from the trusted
// launcher; session.mjs: "Agents never name sessions"), and never talks to the Broker socket itself. Whether the Guard's
// actuatorSink is branded for the right Broker socket is the Guard's own check (ACTUATE_VIA_BROKER_ONLY) — not re-done here.
// Not done here (stub): building createGuard(...) (evidence broker, verifier, delegation, branded sink) and opening the
// session — that is the launcher's job.
const fail=(c)=>Object.assign(new Error(c),{code:c});
export function createGuardHost({guard,sessionId,isExternalSend}){
  if(!guard||typeof guard.call!=='function'||typeof guard.pendingList!=='function'||typeof guard.withdraw!=='function')throw fail('HOST_BAD');
  if(typeof sessionId!=='string'||sessionId.length<1||sessionId.length>512)throw fail('HOST_SESSION_BAD');
  if(typeof isExternalSend!=='function')throw fail('HOST_BAD');
  return Object.freeze({
    isExternalSend:(t)=>{try{return isExternalSend(t)===true;}catch{return false;}},
    /** @returns {Promise<object>} the Guard's R(...) result, untouched */
    request:async(tool,args,opts)=>opts===undefined?guard.call(sessionId,tool,args):guard.call(sessionId,tool,args,opts),
    /** @returns {true|false|null} null = the Guard's pending list could not be read (unknown; NOT "gone") */
    isPending:(nonce)=>{
      if(typeof nonce!=='string')return false;
      let l;try{l=guard.pendingList();}catch{return null;}
      if(!Array.isArray(l))return null;
      return l.some((p)=>p&&p.nonce===nonce);
    },
    /** @returns {boolean} true only when guard.withdraw did not throw AND the card is no longer in pendingList (confirmed). */
    withdraw:(nonce)=>{
      if(typeof nonce!=='string')return false;
      try{guard.withdraw(nonce);}catch{return false;}
      let l;try{l=guard.pendingList();}catch{return false;}   // cannot confirm -> not withdrawn (fail-closed)
      return Array.isArray(l)&&!l.some((p)=>p&&p.nonce===nonce);
    },
  });
}
