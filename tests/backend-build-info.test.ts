import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { expect, test } from 'vitest';
import { readBackendBuildInfo } from '../src/backend-build-info.js';
test('backend revision comes from backend build metadata and has a safe missing state', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'backend-revision-'));
  const file = path.join(tmp, 'build.json');
  try {
    expect(readBackendBuildInfo(file).revision).toBeNull();
    const info = {
      version: '1.0.0',
      revision: 'a'.repeat(40),
      dirty: true,
      builtAt: 1234,
    };
    fs.writeFileSync(file, JSON.stringify(info));
    expect(readBackendBuildInfo(file)).toEqual(info);
    fs.writeFileSync(file, 'not json');
    expect(readBackendBuildInfo(file).revision).toBeNull();
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
