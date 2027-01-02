// Results of the built-in actuators that are known to have sent nothing. Only these let actuate give charges back.
const results = new WeakSet();
const executes = new WeakMap();
/** marks a built-in actuator's result as returned before anything was sent */
export const unsent = (r) => { results.add(r); return r; };
/** records the execute function of a built-in actuator */
export const builtin = (op, fn) => { executes.set(fn, op); return fn; };
const published = new WeakMap();
/** records how to read what a built-in actuator's plan would publish when its arguments carry that content encoded */
export const publishes = (plan, read) => { published.set(plan, read); return plan; };
export const publishedBy = (plan) => published.get(plan) ?? null;
export const sentNothing = (op, act, r) => !!act && typeof act.execute === 'function' && executes.get(act.execute) === op && !!r && typeof r === 'object' && results.has(r);
