import fs from 'node:fs';
/** Captured at backend build time; never infer backend identity from frontend assets. */
export function readBackendBuildInfo(
  file: string | URL = new URL('../dist/backend-build.json', import.meta.url),
) {
  const absent = { version: null, revision: null, dirty: null, builtAt: null };
  try {
    const data = JSON.parse(fs.readFileSync(file, 'utf8'));
    if (
      typeof data.version !== 'string' ||
      !/^[0-9a-f]{40,64}$/.test(data.revision ?? '') ||
      typeof data.builtAt !== 'number' ||
      typeof data.dirty !== 'boolean'
    )
      return absent;
    return {
      version: data.version,
      revision: data.revision,
      dirty: data.dirty,
      builtAt: data.builtAt,
    };
  } catch {
    return absent;
  }
}
