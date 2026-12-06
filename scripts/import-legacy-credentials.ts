export * from '../src/scripts/import-legacy-credentials.js';
import { runImportCli } from '../src/scripts/import-legacy-credentials.js';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

if (
  process.argv[1] &&
  import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href
) {
  await runImportCli();
}
