// Print SHA256SUMS.dist for the files given on stdin (one path per line): the files package.json "files" selects,
// without SHA256SUMS and SHA256SUMS.dist, sorted by byte order. Used by packaging/update-sums.sh.
import { readFileSync, realpathSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');

/** Whether package.json "files" selects a path. Only plain paths and their "!" exclusions are understood. */
export function selector(entries) {
  const rules = entries.map((e) => {
    const neg = e.startsWith('!');
    const p = (neg ? e.slice(1) : e).replace(/^\.\//, '').replace(/\/$/, '');
    if (!p || /[*?[\]{}!\\]/.test(p)) throw new Error('unsupported package.json files entry: ' + e);
    return { neg, p };
  });
  return (f) => {
    if (f === 'package.json') return true;
    let on = false;
    for (const { neg, p } of rules) if (f === p || f.startsWith(p + '/')) on = !neg;
    return on;
  };
}

export function distFiles(files, entries) {
  const sel = selector(entries);
  return files.filter((f) => f !== 'SHA256SUMS' && f !== 'SHA256SUMS.dist' && sel(f)).sort((a, b) => Buffer.compare(Buffer.from(a), Buffer.from(b)));
}

if (process.argv[1] && fileURLToPath(import.meta.url) === realpathSync(process.argv[1])) {
  const pkg = JSON.parse(readFileSync(join(ROOT, 'package.json'), 'utf8'));
  const files = readFileSync(0, 'utf8').split('\n').filter(Boolean);
  const out = distFiles(files, pkg.files).map((f) => createHash('sha256').update(readFileSync(join(ROOT, f))).digest('hex') + '  ' + f + '\n');
  process.stdout.write(out.join(''));
}
