/** Online-safe importer; never bootstraps the server. */
import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { parseArgs } from 'node:util';
import { DATA_DIR } from '../data-directory.js';
import { isCredentialEnvName } from '../credential-store.js';

export function flattenLegacyCredentials(
  input: unknown,
): Record<string, string> {
  if (Array.isArray(input)) return { cookie: JSON.stringify(input) };
  if (!input || typeof input !== 'object')
    throw new Error('Expected a JSON object or cookie array');
  const result: Record<string, string> = Object.create(null);
  for (const [key, value] of Object.entries(input)) {
    if (typeof value === 'string' || typeof value === 'number')
      result[key] = String(value);
    else if (value && typeof value === 'object')
      result[key === 'cookies' && Array.isArray(value) ? 'cookie' : key] =
        JSON.stringify(value);
  }
  return result;
}
/** Dotenv syntax: quoted multiline values, inline comments and double-quote escapes. */
export function parseDotenv(content: string): Record<string, string> {
  const result: Record<string, string> = Object.create(null);
  const line =
    /(?:^|^)\s*(?:export\s+)?([\w.-]+)(?:\s*=\s*?|:\s+?)(\s*'(?:\\'|[^'])*'|\s*"(?:\\"|[^"])*"|\s*`(?:\\`|[^`])*`|[^#\r\n]+)?\s*(?:#.*)?(?:$|$)/gm;
  for (const match of content.replace(/\r\n?/g, '\n').matchAll(line)) {
    let value = (match[2] ?? '').trim();
    const quote = value[0];
    value = value.replace(/^(['"`])([\s\S]*)\1$/gm, '$2');
    if (quote === '"')
      value = value.replace(/\\n/g, '\n').replace(/\\r/g, '\r');
    result[match[1]] = value;
  }
  return result;
}

export function parseLegacyCredentials(
  content: string,
  file: string,
): Record<string, string> {
  const trimmed = content.replace(/^\uFEFF/, '').trimStart();
  if (trimmed.startsWith('{') || trimmed.startsWith('['))
    return flattenLegacyCredentials(JSON.parse(trimmed));
  if (
    /\.env(?:\.[^/]*)?$/i.test(file) ||
    /^\s*(?:export\s+)?[\w.-]+\s*=/m.test(trimmed)
  )
    return parseDotenv(trimmed);
  throw new Error('Expected JSON or dotenv credentials');
}
export interface ImportOptions {
  user: string;
  dataDir: string;
  envNames?: boolean;
  expose?: boolean;
  dryRun: boolean;
  sources: Array<{ file: string; app: string; name?: string }>;
}
export function parseImportArgs(args: string[]): ImportOptions {
  const { values, tokens } = parseArgs({
    args,
    strict: true,
    tokens: true,
    options: {
      user: { type: 'string' },
      'data-dir': { type: 'string' },
      'dry-run': { type: 'boolean' },
      file: { type: 'string', multiple: true },
      app: { type: 'string', multiple: true },
      name: { type: 'string', multiple: true },
      'env-names': { type: 'boolean' },
      expose: { type: 'boolean' },
    },
  });
  if (!values.user || !/^[a-zA-Z0-9_]{3,32}$/.test(values.user))
    throw new Error('--user is required');
  const sources: ImportOptions['sources'] = [];
  for (const token of tokens) {
    if (token.kind !== 'option') continue;
    if (token.name === 'file') {
      if (sources.at(-1)?.app === '')
        throw new Error('Each --file requires --app');
      sources.push({ file: token.value!, app: '' });
    }
    if (token.name === 'name') {
      const source = sources.at(-1);
      if (
        !source ||
        source.name ||
        !token.value?.trim() ||
        token.value.length > 100
      )
        throw new Error('Use --name after --file');
      source.name = token.value.trim();
    }
    if (token.name === 'app') {
      const source = sources.at(-1);
      if (
        !source ||
        source.app ||
        !/^[a-z0-9][a-z0-9_-]{0,63}$/.test(token.value!)
      )
        throw new Error('Use --file <path> --app <slug> pairs');
      source.app = token.value!;
    }
  }
  if (!sources.length || sources.some((source) => !source.app))
    throw new Error('Use --file <path> --app <slug> pairs');
  return {
    user: values.user.toLowerCase(),
    dataDir: path.resolve(values['data-dir'] ?? DATA_DIR),
    dryRun: !!values['dry-run'],
    envNames: !!values['env-names'],
    expose: !!values.expose,
    sources,
  };
}
export async function importLegacyCredentials(
  options: ImportOptions,
  print: (line: string) => void = console.log,
): Promise<void> {
  const sources = options.sources.map((source) => {
    if (fs.statSync(source.file).size > 256 * 1024)
      throw new Error('Import file too large');
    const entries = parseLegacyCredentials(
      fs.readFileSync(source.file, 'utf8'),
      source.file,
    );
    const pairs = Object.entries(entries);
    if (
      pairs.length > 200 ||
      pairs.some(
        ([key, value]) =>
          !key.trim() ||
          key !== key.trim() ||
          key.length > 128 ||
          /[\x00-\x1f\x7f]/.test(key) ||
          value.length > 32768,
      )
    )
      throw new Error('Invalid credential keys or sizes');
    return { app: source.app, name: source.name, entries };
  });
  if (options.dryRun) {
    for (const source of sources)
      print(
        JSON.stringify({
          app: source.app,
          keys: Object.keys(source.entries),
          count: Object.keys(source.entries).length,
        }),
      );
    return;
  }
  const [{ default: Database }, store, { CURRENT_SCHEMA_VERSION }] =
    await Promise.all([
      import('better-sqlite3'),
      import('../credential-store.js'),
      import('../schema-version.js'),
    ]);
  const database = new Database(
    path.join(options.dataDir, 'db', 'messages.db'),
    { fileMustExist: true },
  );
  try {
    database.pragma('busy_timeout = 5000');
    database.pragma('journal_mode = WAL');
    const schema = database
      .prepare("SELECT value FROM router_state WHERE key='schema_version'")
      .get() as { value: string } | undefined;
    if (schema?.value !== String(CURRENT_SCHEMA_VERSION))
      throw new Error('Upgrade the server database before importing');
    const user = database
      .prepare(
        "SELECT id FROM users WHERE username=? AND status='active' AND role!='guest'",
      )
      .get(options.user) as { id: string } | undefined;
    if (!user) throw new Error('Active non-guest user required');
    database.pragma('foreign_keys = ON');
    store.initCredentialStore(database, options.dataDir);
    database
      .transaction(() => {
        for (const source of sources) {
          const existing = store
            .listCredentialApps(user.id)
            .find((app) => app.slug === source.app);
          const app =
            existing ??
            store.createCredentialApp(user.id, {
              name: source.name ?? source.app,
              slug: source.app,
            });
          if (existing && source.name && existing.name !== source.name)
            store.updateCredentialApp(user.id, existing.id, {
              name: source.name,
            });
          // Import is an upsert, so keys absent from a legacy file are retained.
          for (const [key, value] of Object.entries(source.entries))
            store.putCredentialEntry(user.id, app.id, key, {
              value,
              ...(options.expose ? { expose_to_agents: true } : {}),
              ...(options.envNames && isCredentialEnvName(key)
                ? { env_var_name: key }
                : {}),
            });
        }
      })
      .immediate();
    for (const source of sources)
      print(
        JSON.stringify({
          app: source.app,
          keys: Object.keys(source.entries),
          count: Object.keys(source.entries).length,
        }),
      );
  } finally {
    store.initCredentialStore(null);
    database.close();
  }
}
export async function runImportCli(): Promise<void> {
  try {
    await importLegacyCredentials(parseImportArgs(process.argv.slice(2)));
  } catch {
    console.error(
      'Credential import failed. Check arguments, JSON/dotenv format, user, and database schema. No values were printed.',
    );
    process.exitCode = 1;
  }
}

if (
  process.argv[1] &&
  import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href
) {
  await runImportCli();
}
