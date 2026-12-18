// guard-metrics: an empty journal in a scanned directory is reported as "empty journal (0 rows)", not as "not Guard evidence";
// a missing file named on the command line is still an error (exit 2). Everything under TMPDIR (= .tmp-run).
import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,mkdirSync,rmSync,writeFileSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {main} from '../tools/guard-metrics.mjs';
const base=mkdtempSync(join(process.env.TMPDIR||tmpdir(),'me-'));
test.after(()=>{rmSync(base,{recursive:true,force:true});});
const run=(...a)=>{let out='',err='';const rc=main(a,{stdout:{write:(s)=>{out+=s;}},stderr:{write:(s)=>{err+=s;}}});return {rc,out,err};};
test('a workspace whose Broker journal is empty: rc 0, "empty journal", never "not Guard evidence"',()=>{
  const ws=join(base,'ws');mkdirSync(join(ws,'broker'),{recursive:true});writeFileSync(join(ws,'broker','actuator-journal.jsonl'),'');
  const r=run(ws);assert.equal(r.rc,0,r.err);assert.match(r.err,/1 empty journal\(s\) \(0 rows\): broker\/actuator-journal\.jsonl/);assert.doesNotMatch(r.err,/not Guard evidence/);
});
test('a non-evidence file is still named as skipped; a missing file named directly is exit 2',()=>{
  const d=join(base,'mixed');mkdirSync(d);writeFileSync(join(d,'notes.jsonl'),'{"hello":1}\n');writeFileSync(join(d,'empty.jsonl'),'\n');
  const r=run(d);assert.match(r.err,/skipped 1 file\(s\) that are not Guard evidence/);assert.match(r.err,/1 empty journal/);
  const m=run(join(base,'nope','approval-journal.jsonl'));assert.equal(m.rc,2);
});
