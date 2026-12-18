// Time limits shared by the Guard side (the actuate IPC call) and the Broker side (the engine's per-request budget), kept in one
// place so they cannot drift apart. The invariant, checked when this module loads (fail closed) and by the tests:
//   EXEC_TIMEOUT_MAX_MS + VERIFY_RESERVE_MS < REQUEST_BUDGET_MS < ACTUATE_CALL_TIMEOUT_MS
// The engine answers every actuate / actuate_prepare request within REQUEST_BUDGET_MS: resolving the target (twice for actuate) may use
// only what is left after reserving the actuator's whole execute window and the read-back, so execute always gets its full window or
// does not start (NOT_SENT REQUEST_BUDGET_EXCEEDED). The Guard waits ACTUATE_CALL_TIMEOUT_MS, so it always gets the Broker's answer
// instead of a dead channel while the Broker may still act.
/** how long the Guard waits for one actuate / actuate_prepare answer over the Broker socket */
export const ACTUATE_CALL_TIMEOUT_MS=300000;
/** how long the Broker's engine may take for one actuate / actuate_prepare request, all steps included */
export const REQUEST_BUDGET_MS=285000;
/** the largest execute window an actuator may declare (meta.exec_timeout_ms); a larger or invalid one gets the default */
export const EXEC_TIMEOUT_MAX_MS=240000;
/** the execute window of an actuator that declares none */
export const EXEC_TIMEOUT_DEFAULT_MS=25000;
/** kept free after execute for the counterparty read-back (the engine's verify timeout) and the journal lines */
export const VERIFY_RESERVE_MS=10000;
if(!(EXEC_TIMEOUT_MAX_MS+VERIFY_RESERVE_MS<REQUEST_BUDGET_MS&&REQUEST_BUDGET_MS<ACTUATE_CALL_TIMEOUT_MS&&EXEC_TIMEOUT_DEFAULT_MS<=EXEC_TIMEOUT_MAX_MS))
  throw Error('ACTUATE_LIMITS_INCONSISTENT');
/** the execute window of an actuator: meta.exec_timeout_ms when it is an integer in [1000, EXEC_TIMEOUT_MAX_MS], else the default */
export const execWindowOf=(meta)=>Number.isInteger(meta&&meta.exec_timeout_ms)&&meta.exec_timeout_ms>=1000&&meta.exec_timeout_ms<=EXEC_TIMEOUT_MAX_MS?meta.exec_timeout_ms:EXEC_TIMEOUT_DEFAULT_MS;
