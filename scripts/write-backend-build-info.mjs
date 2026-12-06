import fs from 'node:fs';
import { execFileSync } from 'node:child_process';
let revision = null;
let dirty = null;
try {
  revision = execFileSync('git', ['rev-parse', 'HEAD'], {
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'ignore'],
  }).trim();
  dirty = !!execFileSync(
    'git',
    ['status', '--porcelain', '--untracked-files=normal'],
    { encoding: 'utf8' },
  ).trim();
} catch {
  /* Source archives can have no Git metadata. */
}
const { version } = JSON.parse(
  fs.readFileSync(new URL('../package.json', import.meta.url), 'utf8'),
);
fs.mkdirSync(new URL('../dist/', import.meta.url), { recursive: true });
fs.writeFileSync(
  new URL('../dist/backend-build.json', import.meta.url),
  JSON.stringify({ version, revision, dirty, builtAt: Date.now() }) + '\n',
);
