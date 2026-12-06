import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { EventEmitter } from 'node:events';
import Database from 'better-sqlite3';
import { Hono, type MiddlewareHandler } from 'hono';
import { afterEach, beforeEach, expect, test, vi } from 'vitest';
import type { Variables } from '../src/web-context.js';
import * as store from '../src/credential-store.js';
import {
  credentialFileHash,
  parseSourceFile,
  rewriteSourceFile,
  validateCredentialSourcePath,
} from '../src/credential-source-file.js';
import { redactCredentialSecrets } from '../src/credential-redaction.js';
import {
  importLegacyCredentials,
  parseImportArgs,
} from '../src/scripts/import-legacy-credentials.js';
import { CURRENT_SCHEMA_VERSION } from '../src/schema-version.js';

vi.mock('../src/middleware/auth.js', () => ({
  authMiddleware: (async (c, next) => {
    c.set('user', {
      id: c.req.header('x-owner') ?? 'owner',
      role: c.req.header('x-role') ?? 'admin',
    } as Variables['user']);
    await next();
  }) satisfies MiddlewareHandler<{ Variables: Variables }>,
}));
const routes = (await import('../src/routes/credentials.js')).default;
const api = new Hono().route('/api/credentials', routes);
let tmp: string,
  root: string,
  data: string,
  conn: Database.Database,
  appId: string;
beforeEach(() => {
  tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'credential-sources-'));
  root = path.join(tmp, 'sources');
  data = path.join(tmp, 'runtime');
  fs.mkdirSync(root);
  fs.mkdirSync(path.join(data, 'db'), { recursive: true });
  vi.stubEnv('HAPPYCLAW_CREDENTIAL_SYNC_ROOTS', root);
  conn = new Database(path.join(data, 'db', 'messages.db'));
  conn.pragma('foreign_keys=ON');
  conn.exec(`CREATE TABLE users(id TEXT PRIMARY KEY,username TEXT,role TEXT,status TEXT);
    INSERT INTO users VALUES('owner','owner','admin','active'),('other','other','member','active');
    CREATE TABLE router_state(key TEXT PRIMARY KEY,value TEXT);`);
  conn
    .prepare('INSERT INTO router_state VALUES(?,?)')
    .run('schema_version', String(CURRENT_SCHEMA_VERSION));
  store.initCredentialStore(conn, data);
  appId = store.createCredentialApp('owner', { name: 'Test', slug: 'test' }).id;
});
afterEach(() => {
  store.initCredentialStore(null);
  conn.close();
  vi.restoreAllMocks();
  vi.unstubAllEnvs();
  vi.useRealTimers();
  fs.rmSync(tmp, { recursive: true, force: true });
});
function file(
  content = 'TOKEN=initial-test-token\n',
  name = 'credentials.env',
) {
  const target = path.join(root, name);
  fs.writeFileSync(target, content, { mode: 0o600 });
  return target;
}
function link(target = file(), format: 'dotenv' | 'json' = 'dotenv') {
  return store.createCredentialSource('owner', appId, { path: target, format });
}
function entry(key = 'TOKEN') {
  return store
    .listCredentialApps('owner')
    .find((a) => a.id === appId)!
    .entries.find((e) => e.key === key)!;
}
function value(key = 'TOKEN') {
  return store.revealCredential('owner', appId, entry(key).id);
}
function syncs() {
  return (
    store.credentialAudit('owner', appId) as Array<{
      action: string;
      entry_key: string;
    }>
  ).filter((e) => e.action === 'source_sync');
}
function request(
  url: string,
  method: string,
  body?: unknown,
  headers: Record<string, string> = {},
) {
  return api.request(`/api/credentials/apps/${appId}${url}`, {
    method,
    headers: { 'content-type': 'application/json', ...headers },
    ...(body === undefined ? {} : { body: JSON.stringify(body) }),
  });
}

test('path boundary: disabled, relative, outside, symlink escape, config/install, permissions, ownership, size and special files', () => {
  const target = file();
  expect(validateCredentialSourcePath(target, root, data)).toBe(
    fs.realpathSync(target),
  );
  expect(() => validateCredentialSourcePath(target, '', data)).toThrow(
    'SOURCE_DISABLED',
  );
  expect(() =>
    validateCredentialSourcePath('relative.env', root, data),
  ).toThrow('SOURCE_PATH_ABSOLUTE');
  const outside = path.join(tmp, 'outside.env');
  fs.writeFileSync(outside, '', { mode: 0o600 });
  expect(() => validateCredentialSourcePath(outside, root, data)).toThrow(
    'SOURCE_OUTSIDE_ROOTS',
  );
  const symlink = path.join(root, 'escape.env');
  fs.symlinkSync(outside, symlink);
  expect(() => validateCredentialSourcePath(symlink, root, data)).toThrow(
    'SOURCE_OUTSIDE_ROOTS',
  );
  fs.mkdirSync(path.join(data, 'config'));
  const configFile = path.join(data, 'config', 'file');
  fs.writeFileSync(configFile, '', { mode: 0o600 });
  expect(() => validateCredentialSourcePath(configFile, tmp, data)).toThrow(
    'SOURCE_FORBIDDEN_PATH',
  );
  expect(() =>
    validateCredentialSourcePath(
      path.join(process.cwd(), 'package.json'),
      process.cwd(),
      data,
    ),
  ).toThrow('SOURCE_FORBIDDEN_PATH');
  expect(() => validateCredentialSourcePath(root, root, data)).toThrow(
    'SOURCE_NOT_FILE',
  );
  for (const mode of [0o620, 0o602]) {
    fs.chmodSync(target, mode);
    expect(() => validateCredentialSourcePath(target, root, data)).toThrow(
      'SOURCE_PERMISSIONS',
    );
  }
  fs.chmodSync(target, 0o600);
  const uid = vi
    .spyOn(process, 'getuid')
    .mockReturnValue((process.getuid?.() ?? 0) + 1);
  expect(() => validateCredentialSourcePath(target, root, data)).toThrow(
    'SOURCE_OWNER',
  );
  uid.mockRestore();
  fs.writeFileSync(target, 'x'.repeat(256 * 1024 + 1));
  expect(() => validateCredentialSourcePath(target, root, data)).toThrow(
    'SOURCE_TOO_LARGE',
  );
});

test('dotenv round trip keeps comments, ordering, blanks, export, quotes, multiline and CRLF', () => {
  const input =
    '# heading\r\nexport TOKEN = \'old\' # annotation\r\n\r\nUSER="hello\\nthere"\r\nPLAIN=old # plain comment\r\nMULTI="line one\nline two"\r\nUNCHANGED=`value`\r\n';
  expect(
    parseSourceFile(input, 'dotenv').find((e) => e.key === 'MULTI')?.value,
  ).toBe('line one\nline two');
  const output = rewriteSourceFile(input, 'dotenv', [
    { mapping: { key: 'TOKEN', type: 'string' }, value: 'updated' },
    { mapping: { key: 'USER', type: 'string' }, value: 'new\nline' },
    { mapping: { key: 'PLAIN', type: 'string' }, value: 'has # hash' },
  ]);
  expect(output).toBe(
    '# heading\r\nexport TOKEN = \'updated\' # annotation\r\n\r\nUSER="new\\nline"\r\nPLAIN="has # hash" # plain comment\r\nMULTI="line one\nline two"\r\nUNCHANGED=`value`\r\n',
  );
  expect(
    parseSourceFile(output, 'dotenv').find((e) => e.key === 'PLAIN')?.value,
  ).toBe('has # hash');
  expect(() => parseSourceFile('TOKEN="unterminated', 'dotenv')).toThrow(
    'SOURCE_PARSE_ERROR',
  );
});

test('JSON mapping reverses cookie alias, objects, numeric/boolean/null scalars and root cookie array', () => {
  const input =
    '{\n    "z": "old",\n    "cookies": [{"name":"sid","value":"test"}],\n    "nested": {"token":"test"},\n    "count": 2,\n    "enabled": true,\n    "empty": null\n}\n';
  const values = parseSourceFile(input, 'json');
  expect(values.map((e) => e.key)).toEqual([
    'z',
    'cookie',
    'nested',
    'count',
    'enabled',
    'empty',
  ]);
  const output = rewriteSourceFile(
    input,
    'json',
    values
      .filter((e) => ['z', 'cookie', 'count'].includes(e.key))
      .map((e) => ({
        mapping: e.mapping,
        value:
          e.key === 'z'
            ? 'new'
            : e.key === 'count'
              ? '3'
              : '[{"name":"sid","value":"refreshed"}]',
      })),
  );
  expect(Object.keys(JSON.parse(output))).toEqual([
    'z',
    'cookies',
    'nested',
    'count',
    'enabled',
    'empty',
  ]);
  expect(JSON.parse(output)).toMatchObject({
    z: 'new',
    count: 3,
    enabled: true,
    empty: null,
    nested: { token: 'test' },
    cookies: [{ value: 'refreshed' }],
  });
  expect(output).toContain('\n    "z":');
  expect(output.endsWith('\n')).toBe(true);
  const cookie = parseSourceFile('[{"value":"old"}]', 'json')[0];
  expect(
    JSON.parse(
      rewriteSourceFile('[{"value":"old"}]', 'json', [
        { mapping: cookie.mapping, value: '[{"value":"new"}]' },
      ]),
    ),
  ).toEqual([{ value: 'new' }]);
});

test('external changes encrypt new values, audit only changed keys, mark missing, retain old values on parse errors', () => {
  const target = file('TOKEN=initial-test-token\nOLD=old-test-token\n');
  const source = link(target);
  const tokenId = entry().id;
  store.updateCredentialEntry('owner', appId, tokenId, {
    expose_to_agents: true,
    env_var_name: 'SERVICE_TOKEN',
  });
  fs.writeFileSync(target, 'TOKEN=refreshed-test-token\nNEW=new-test-token\n');
  store.syncCredentialSource('owner', appId, source.id);
  // Refresh is already redacted before reveal, tool read or environment release.
  expect(redactCredentialSecrets('refreshed-test-token')).toBe('[REDACTED]');
  expect(redactCredentialSecrets('new-test-token')).toBe('new-test-token');
  expect(entry().id).toBe(tokenId);
  expect(value()).toBe('refreshed-test-token');
  expect(entry('OLD').source_missing).toBe(true);
  expect(entry('NEW').expose_to_agents).toBe(false);
  expect(store.getAgentCredential('owner', 'test', 'TOKEN', 'agent')).toBe(
    'refreshed-test-token',
  );
  expect(store.credentialEnvironment('owner', 'agent')).toEqual({
    SERVICE_TOKEN: 'refreshed-test-token',
  });
  expect(redactCredentialSecrets('refreshed-test-token')).toBe('[REDACTED]');
  expect(syncs()).toHaveLength(5);
  expect(JSON.stringify(store.credentialAudit('owner', appId))).not.toContain(
    'refreshed-test-token',
  );
  const raw = conn
    .prepare('SELECT encrypted_value FROM credential_entries WHERE id=?')
    .get(tokenId) as { encrypted_value: string };
  expect(raw.encrypted_value).not.toContain('refreshed-test-token');
  fs.writeFileSync(target, 'TOKEN="unterminated');
  expect(() => store.syncCredentialSource('owner', appId, source.id)).toThrow(
    'SOURCE_PARSE_ERROR',
  );
  expect(value()).toBe('refreshed-test-token');
  expect(store.listCredentialSources('owner', appId)[0].last_error).toBe(
    'SOURCE_PARSE_ERROR',
  );
});

test('own atomic writes keep mode, update hash, do not re-import; delete writes back and bulk preserves other file content', () => {
  const target = file(
    '# header\nexport TOKEN=\'initial-test-token\'\nOTHER="keep"\n',
  );
  const source = link(target);
  fs.chmodSync(target, 0o640);
  const audits = syncs().length;
  store.updateCredentialEntry('owner', appId, entry().id, {
    value: 'own-test-token',
  });
  expect(fs.readFileSync(target, 'utf8')).toBe(
    '# header\nexport TOKEN=\'own-test-token\'\nOTHER="keep"\n',
  );
  expect(fs.statSync(target).mode & 0o777).toBe(0o640);
  store.syncCredentialSource('owner', appId, source.id);
  expect(syncs()).toHaveLength(audits);
  expect(store.listCredentialSources('owner', appId)[0].last_file_hash).toBe(
    credentialFileHash(fs.readFileSync(target, 'utf8')),
  );
  store.bulkCredentialValues('owner', appId, { TOKEN: 'bulk-test-token' });
  expect(fs.readFileSync(target, 'utf8')).not.toContain('OTHER=');
  expect(value()).toBe('bulk-test-token');
  store.deleteCredentialEntry('owner', appId, entry().id);
  expect(fs.readFileSync(target, 'utf8')).toContain('# header');
  expect(parseSourceFile(fs.readFileSync(target, 'utf8'), 'dotenv')).toEqual(
    [],
  );
});

test('JSON linked write-back preserves unmapped structure and reversible types', () => {
  const target = file(
    '{\n  "token": "old",\n  "cookies": [{"name":"test"}],\n  "nested": {"a":1},\n  "count": 4\n}\n',
    'credentials.json',
  );
  link(target, 'json');
  store.updateCredentialEntry('owner', appId, entry('cookie').id, {
    value: '[{"name":"new"}]',
  });
  store.updateCredentialEntry('owner', appId, entry('count').id, {
    value: '5',
  });
  expect(JSON.parse(fs.readFileSync(target, 'utf8'))).toEqual({
    token: 'old',
    cookies: [{ name: 'new' }],
    nested: { a: 1 },
    count: 5,
  });
  expect(() =>
    store.updateCredentialEntry('owner', appId, entry('count').id, {
      value: 'bad',
    }),
  ).toThrow('SOURCE_INVALID_VALUE');
  expect(value('count')).toBe('5');
});

test('REST conflicts return 409, file wins and conflict audit survives rejected update/delete/bulk', async () => {
  const target = file();
  link(target);
  for (const operation of ['patch', 'delete', 'bulk']) {
    fs.writeFileSync(
      target,
      `TOKEN=file-${operation}-test\nNEW=new-${operation}-test\n`,
    );
    const response =
      operation === 'bulk'
        ? await request('', 'PUT', { entries: { TOKEN: 'client-test' } })
        : await request(
            `/entries/${entry().id}`,
            operation.toUpperCase(),
            operation === 'patch' ? { value: 'client-test' } : undefined,
          );
    expect(response.status).toBe(409);
    expect(await response.json()).toMatchObject({ code: 'SOURCE_CHANGED' });
    expect(value()).toBe(`file-${operation}-test`);
    expect(fs.readFileSync(target, 'utf8')).toContain(`file-${operation}-test`);
  }
  expect(
    (store.credentialAudit('owner', appId) as Array<{ action: string }>).filter(
      (e) => e.action === 'source_conflict',
    ),
  ).toHaveLength(4); // bulk touches TOKEN and NEW
});

test('REST link ACL, metadata, manual sync, collection DELETE and cross-owner isolation', async () => {
  const target = file();
  expect(
    (
      await request(
        '/sources',
        'POST',
        { path: target, format: 'dotenv' },
        { 'x-role': 'member' },
      )
    ).status,
  ).toBe(403);
  const created = await request('/sources', 'POST', {
    path: target,
    format: 'dotenv',
  });
  expect(created.status).toBe(201);
  const { source } = await created.json();
  expect(
    (await request('/sources', 'GET', undefined, { 'x-owner': 'other' }))
      .status,
  ).toBe(404);
  expect(
    (
      await request(`/sources/${source.id}`, 'DELETE', undefined, {
        'x-role': 'member',
      })
    ).status,
  ).toBe(403);
  expect(
    (
      await request(
        `/sources/${source.id}/sync`,
        'POST',
        {},
        { 'x-role': 'member' },
      )
    ).status,
  ).toBe(200);
  const detail = await (await request('', 'GET')).json();
  expect(detail.app.sources[0]).toMatchObject({
    path: fs.realpathSync(target),
    format: 'dotenv',
    last_error: null,
  });
  expect(detail.app.entries[0]).toMatchObject({
    source_key: 'TOKEN',
    source_missing: false,
  });
  expect(JSON.stringify(detail)).not.toContain('encrypted_value');
  expect(JSON.stringify(detail)).not.toContain('source_mapping');
  expect((await request('', 'DELETE')).status).toBe(409);
  expect((await request('/sources', 'DELETE', { id: source.id })).status).toBe(
    200,
  );
  expect(entry().source_id).toBeNull();
  expect(value()).toBe('initial-test-token');
});

test('fallback rescan updates files with no watch events using fake timers and reconnects watchers', () => {
  vi.useFakeTimers();
  const target = file();
  link(target);
  const watch = vi.spyOn(fs, 'watch').mockImplementation(
    () =>
      Object.assign(new EventEmitter(), {
        close: vi.fn(),
        unref: vi.fn(),
      }) as unknown as fs.FSWatcher,
  );
  store.startCredentialSourceWatchers();
  fs.writeFileSync(target, 'TOKEN=fallback-test-token\n');
  vi.advanceTimersByTime(59_999);
  expect(value()).toBe('initial-test-token');
  vi.advanceTimersByTime(1);
  expect(value()).toBe('fallback-test-token');
  expect(watch).toHaveBeenCalled();
  store.stopCredentialSourceWatchers();
});

test('parent directory events debounce atomic external renames and ignore own hash', () => {
  vi.useFakeTimers();
  const target = file();
  link(target);
  let changed: (event: string, filename: string) => void = () => {};
  vi.spyOn(fs, 'watch').mockImplementation(((
    _dir: unknown,
    listener: typeof changed,
  ) => {
    changed = listener;
    return Object.assign(new EventEmitter(), {
      close: vi.fn(),
      unref: vi.fn(),
    });
  }) as typeof fs.watch);
  store.startCredentialSourceWatchers();
  const replacement = file('TOKEN=renamed-test-token\n', 'replacement.env');
  fs.renameSync(replacement, target);
  changed('rename', path.basename(target));
  vi.advanceTimersByTime(600);
  changed('change', path.basename(target));
  vi.advanceTimersByTime(999);
  expect(value()).toBe('initial-test-token');
  vi.advanceTimersByTime(1);
  expect(value()).toBe('renamed-test-token');
  const count = syncs().length;
  store.updateCredentialEntry('owner', appId, entry().id, {
    value: 'self-test-token',
  });
  changed('rename', path.basename(target));
  vi.advanceTimersByTime(1000);
  expect(syncs()).toHaveLength(count);
});

test('importer --link attaches earlier imports by key, idempotently, using same validation and initial sync', async () => {
  const target = file();
  const options = {
    user: 'owner',
    dataDir: data,
    dryRun: false,
    sources: [{ file: target, app: 'test' }],
  };
  await importLegacyCredentials(options, () => {});
  store.initCredentialStore(conn, data);
  const id = entry().id;
  for (let i = 0; i < 2; i++) {
    await importLegacyCredentials(
      { ...options, link: true, syncRoots: root },
      () => {},
    );
    store.initCredentialStore(conn, data);
  }
  expect(entry()).toMatchObject({
    id,
    source_key: 'TOKEN',
    source_missing: false,
  });
  expect(store.listCredentialSources('owner', appId)).toHaveLength(1);
  expect(store.listCredentialApps('owner')[0].entries).toHaveLength(1);
  expect(syncs()).toHaveLength(1);
  expect(
    parseImportArgs([
      '--user',
      'owner',
      '--link',
      '--sync-roots',
      root,
      '--file',
      target,
      '--app',
      'test',
    ]),
  ).toMatchObject({ link: true, syncRoots: root });
  vi.stubEnv('HAPPYCLAW_CREDENTIAL_SYNC_ROOTS', '');
  await expect(
    importLegacyCredentials({ ...options, link: true }, () => {}),
  ).rejects.toThrow('SOURCE_DISABLED');
});

test('multiple sources and prefixes remain independent; collisions and invalid links roll back', () => {
  const first = file('TOKEN=first-test-token\n');
  const second = file('TOKEN=second-test-token\n', 'second.env');
  link(first);
  const source = store.createCredentialSource('owner', appId, {
    path: second,
    format: 'dotenv',
    key_prefix: 'second.',
  });
  expect(entry('second.TOKEN')).toMatchObject({
    source_id: source.id,
    source_key: 'TOKEN',
  });
  store.updateCredentialEntry('owner', appId, entry('second.TOKEN').id, {
    value: 'second-edit-test',
  });
  expect(fs.readFileSync(first, 'utf8')).toContain('first-test-token');
  expect(fs.readFileSync(second, 'utf8')).toContain('second-edit-test');
  expect(() =>
    store.createCredentialSource('owner', appId, {
      path: file('TOKEN=collision-test', 'third.env'),
      format: 'dotenv',
    }),
  ).toThrow('SOURCE_KEY_COLLISION');
  expect(store.listCredentialSources('owner', appId)).toHaveLength(2);
  const before = fs.readFileSync(second, 'utf8');
  fs.writeFileSync(first, 'TOKEN=external-first-test\n');
  expect(() =>
    store.bulkCredentialValues('owner', appId, {
      TOKEN: 'client-first-test',
      'second.TOKEN': 'client-second-test',
    }),
  ).toThrow('SOURCE_CHANGED');
  expect(fs.readFileSync(second, 'utf8')).toBe(before);
  expect(value()).toBe('external-first-test');
});

test('missing exposed keys stop agent reads/env injection, recover on reappearance, and sync errors clear', () => {
  const target = file();
  const source = link(target);
  store.updateCredentialEntry('owner', appId, entry().id, {
    expose_to_agents: true,
    env_var_name: 'SERVICE_TOKEN',
  });
  fs.writeFileSync(target, '# removed\n');
  store.syncCredentialSource('owner', appId, source.id);
  expect(() =>
    store.getAgentCredential('owner', 'test', 'TOKEN', 'agent'),
  ).toThrow('Credential not found');
  expect(store.credentialEnvironment('owner', 'agent')).toEqual({});
  expect(store.listAgentCredentials('owner')).toEqual([]);
  expect(value()).toBe('initial-test-token');
  fs.chmodSync(target, 0o666);
  expect(() => store.syncCredentialSource('owner', appId, source.id)).toThrow(
    'SOURCE_PERMISSIONS',
  );
  fs.chmodSync(target, 0o600);
  fs.writeFileSync(target, 'TOKEN=reappeared-test-token\n');
  store.syncCredentialSource('owner', appId, source.id);
  expect(entry()).toMatchObject({
    source_missing: false,
    expose_to_agents: true,
  });
  expect(store.listCredentialSources('owner', appId)[0].last_error).toBeNull();
  expect(store.getAgentCredential('owner', 'test', 'TOKEN', 'agent')).toBe(
    'reappeared-test-token',
  );
});

test('a failed later file replacement reconciles earlier successful replacements', () => {
  const first = file('TOKEN=old-first-test\n');
  link(first);
  const second = file('OTHER=old-second-test\n', 'second.env');
  const source = link(second);
  conn
    .prepare('UPDATE credential_sources SET created_at=? WHERE id=?')
    .run('9999-01-01', source.id);
  const canonicalSecond = fs.realpathSync(second);
  const rename = fs.renameSync;
  vi.spyOn(fs, 'renameSync').mockImplementation((from, to) => {
    if (to === canonicalSecond) throw new Error('test write failure');
    rename(from, to);
  });
  expect(() =>
    store.bulkCredentialValues('owner', appId, {
      TOKEN: 'written-first-test',
      OTHER: 'written-second-test',
    }),
  ).toThrow('SOURCE_UNREADABLE');
  expect(value()).toBe('written-first-test');
  expect(value('OTHER')).toBe('old-second-test');
  expect(fs.readdirSync(root).some((name) => name.endsWith('.tmp'))).toBe(
    false,
  );
});

test('dotenv deletion never turns quoted value fragments into comments; trailing slashes remain reversible', () => {
  const content = 'TOKEN="synthetic # value" # real comment\n';
  expect(
    rewriteSourceFile(content, 'dotenv', [
      { mapping: { key: 'TOKEN', type: 'string' } },
    ]),
  ).toBe('# real comment\n');
  const output = rewriteSourceFile("TOKEN='old'\n", 'dotenv', [
    { mapping: { key: 'TOKEN', type: 'string' }, value: 'trailing\\' },
  ]);
  expect(parseSourceFile(output, 'dotenv')[0].value).toBe('trailing\\');
});

test('JSON write-back keeps numeric key order and untouched formatting exactly', () => {
  const input =
    '{\n  "2": "second",\n  "1": "first",\n  "nested": { "2":2, "1":1 },\n  "token" : "old"\n}\n';
  const output = rewriteSourceFile(input, 'json', [
    { mapping: { key: 'token', type: 'string' }, value: 'new' },
  ]);
  expect(output).toBe(input.replace('"old"', '"new"'));
  expect(() =>
    rewriteSourceFile(input, 'json', [
      { mapping: { key: 'nested', type: 'object' }, value: '[]' },
    ]),
  ).toThrow('SOURCE_INVALID_VALUE');
  const array = parseSourceFile('{"cookies":[]}', 'json')[0];
  expect(() =>
    rewriteSourceFile('{"cookies":[]}', 'json', [
      { mapping: array.mapping, value: '{}' },
    ]),
  ).toThrow('SOURCE_INVALID_VALUE');
  expect(() => parseSourceFile('{"number":1e999}', 'json')).toThrow(
    'SOURCE_INVALID_ENTRIES',
  );
});

test('dotenv UTF-8 BOM survives value edits', () => {
  const input = '\uFEFFTOKEN="old"\r\n';
  expect(parseSourceFile(input, 'dotenv')[0].value).toBe('old');
  expect(
    rewriteSourceFile(input, 'dotenv', [
      { mapping: { key: 'TOKEN', type: 'string' }, value: 'new' },
    ]),
  ).toBe('\uFEFFTOKEN="new"\r\n');
});
