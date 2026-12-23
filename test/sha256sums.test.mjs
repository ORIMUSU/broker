// SHA256SUMS lists exactly the files of this tree, each with its current sha256. In a git checkout the files are the ones git
// tracks; in an extracted source archive (no .git) they are the files on disk. A stale SHA256SUMS fails here, before any release.
import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync,readdirSync,existsSync} from 'node:fs';
import {join,dirname} from 'node:path';
import {fileURLToPath} from 'node:url';
import {createHash} from 'node:crypto';
import {spawnSync} from 'node:child_process';
const ROOT=join(dirname(fileURLToPath(import.meta.url)),'..');
const SKIP=new Set(['.git','node_modules','.tmp-run','guard-local','shadow','blocking','guard-try','.build','__pycache__']);
function walk(d,rel=''){const out=[];for(const e of readdirSync(d,{withFileTypes:true})){const r=rel?rel+'/'+e.name:e.name;
  if(e.isDirectory()){if(SKIP.has(e.name)||e.name.startsWith('.guard-'))continue;out.push(...walk(join(d,e.name),r));}
  else if(!e.name.endsWith('.tgz')&&e.name!=='.DS_Store'&&e.name!=='package-lock.json')out.push(r);}return out;}
function files(){
  if(existsSync(join(ROOT,'.git'))){const g=spawnSync('git',['ls-files','-z'],{cwd:ROOT,encoding:'utf8'});if(g.status===0)return g.stdout.split('\0').filter(Boolean);}
  return walk(ROOT);}
test('SHA256SUMS lists exactly the files of this tree, sorted, each with its current sha256',()=>{
  const lines=readFileSync(join(ROOT,'SHA256SUMS'),'utf8').split('\n').filter(Boolean);
  const listed=lines.map((l)=>{const m=/^([0-9a-f]{64}) {2}(.+)$/.exec(l);assert.ok(m,'line format: '+l);return [m[2],m[1]];});
  const names=listed.map(([f])=>f);assert.deepEqual(names,[...names].sort((a,b)=>Buffer.compare(Buffer.from(a),Buffer.from(b))),'sorted (LC_ALL=C)');
  const want=files().filter((f)=>f!=='SHA256SUMS').sort((a,b)=>Buffer.compare(Buffer.from(a),Buffer.from(b)));
  assert.deepEqual(names,want,'listed files = files of the tree (run bash packaging/update-sums.sh)');
  const bad=listed.filter(([f,h])=>createHash('sha256').update(readFileSync(join(ROOT,f))).digest('hex')!==h).map(([f])=>f);
  assert.deepEqual(bad,[],'every listed sha256 matches (run bash packaging/update-sums.sh)');
});
