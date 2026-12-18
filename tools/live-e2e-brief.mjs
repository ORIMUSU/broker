// The short failure summary guard-live-e2e.mjs keeps for a gated step that did not deliver (no token, no card text, no raw answer).
// 0.3.0-rc7: it also carries http_status (the service's HTTP status, when the Broker got an answer) and resp (the Broker's secret-free
// summary of the answer, src/actuators/response-summary.mjs, re-checked here), so a refused pull request can be told apart afterwards.
import {cleanSummary} from '../src/actuators/response-summary.mjs';
export const brief=(g)=>g.ok?undefined:{step:g.step,why:g.why,verdict:g.r?.verdict,outcome:g.r?.outcome,reason:g.r?.reason??g.r?.error,code:g.r?.code,
  http_status:Number.isInteger(g.r?.http_status)?g.r.http_status:null,...(cleanSummary(g.r?.resp)?{resp:cleanSummary(g.r.resp)}:{})};
