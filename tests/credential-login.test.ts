import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import Database from 'better-sqlite3';
import { Hono, type MiddlewareHandler } from 'hono';
import { afterEach, beforeEach, expect, test, vi } from 'vitest';
import type { Variables } from '../src/web-context.js';
import * as vault from '../src/credential-store.js';
import * as login from '../src/credential-login.js';
import {
  persistCredentialSyncRoots,
  resolveCredentialSyncRoots,
} from '../src/credential-sync-settings.js';
import { validateCredentialSyncRoots } from '../src/credential-source-file.js';
import { redactCredentialSecrets } from '../src/credential-redaction.js';
import { importLegacyCredentials } from '../src/scripts/import-legacy-credentials.js';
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
  tmp = fs.realpathSync(
    fs.mkdtempSync(path.join(os.tmpdir(), 'credential-login-')),
  );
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
  vault.initCredentialStore(conn, data);
  appId = vault.createCredentialApp('owner', { name: 'Test', slug: 'test' }).id;
});
afterEach(async () => {
  vault.setCredentialExpiryNotice(undefined);
  login.stopCredentialLogins();
  login.setCredentialLoginPush(() => {});
  await new Promise((r) => setTimeout(r, 20));
  vault.initCredentialStore(null);
  conn.close();
  vi.restoreAllMocks();
  vi.unstubAllEnvs();
  fs.rmSync(tmp, { recursive: true, force: true });
});
function helper(code: string, timeout_seconds = 10) {
  const command = path.join(root, 'helper.mjs');
  fs.writeFileSync(command, `#!${process.execPath}\n${code}`, { mode: 0o700 });
  const result = { command, args: [], timeout_seconds };
  vault.setCredentialLoginHelper(
    'owner',
    appId,
    login.validateLoginHelper(result),
  );
  return result;
}
const emit = (event: unknown) =>
  `console.log(${JSON.stringify(JSON.stringify(event))});`;
function request(
  suffix: string,
  method = 'POST',
  body: unknown = {},
  headers: Record<string, string> = {},
) {
  return api.request(`/api/credentials/apps/${appId}${suffix}`, {
    method,
    headers: { 'content-type': 'application/json', ...headers },
    ...(method === 'GET' ? {} : { body: JSON.stringify(body) }),
  });
}
async function terminal(id: string) {
  let after = 0;
  const events: login.SequencedLoginEvent[] = [];
  for (let i = 0; i < 20; i++) {
    const r = await login.pollCredentialLogin('owner', appId, id, after, 500);
    events.push(...r.events);
    after = r.seq;
    if (r.done) return events;
  }
  throw new Error('Login did not finish');
}
test('spawn security: roots, executable bit, ownership, permissions, symlink escape, args and timeout limits', () => {
  const h = helper('setInterval(()=>{},1000);');
  expect(login.validateLoginHelper(h)).toEqual(h);
  expect(() =>
    login.validateLoginHelper({ ...h, command: 'relative' }),
  ).toThrow('SOURCE_PATH_ABSOLUTE');
  fs.chmodSync(h.command, 0o600);
  expect(() => login.validateLoginHelper(h)).toThrow('SOURCE_UNREADABLE');
  fs.chmodSync(h.command, 0o722);
  expect(() => login.validateLoginHelper(h)).toThrow('SOURCE_PERMISSIONS');
  fs.chmodSync(h.command, 0o700);
  const uid = vi
    .spyOn(process, 'getuid')
    .mockReturnValue((process.getuid?.() ?? 0) + 1);
  expect(() => login.validateLoginHelper(h)).toThrow('SOURCE_OWNER');
  uid.mockRestore();
  const outside = path.join(tmp, 'outside.mjs');
  fs.writeFileSync(outside, '', { mode: 0o700 });
  fs.unlinkSync(h.command);
  fs.symlinkSync(outside, h.command);
  expect(() => login.validateLoginHelper(h)).toThrow('SOURCE_OUTSIDE_ROOTS');
  expect(
    login.loginHelperSchema.safeParse({ ...h, args: Array(17).fill('a') })
      .success,
  ).toBe(false);
  expect(
    login.loginHelperSchema.safeParse({ ...h, args: ['a'.repeat(257)] })
      .success,
  ).toBe(false);
  expect(
    login.loginHelperSchema.safeParse({ ...h, timeout_seconds: 901 }).success,
  ).toBe(false);
});
test('protocol ignores non-JSON; minimal env/cwd/start, answer relay, redaction, source writeback, expiry and per-key audit', async () => {
  const file = path.join(root, 'linked.env');
  fs.writeFileSync(file, 'TOKEN=old\nKEEP=unchanged\n', { mode: 0o600 });
  vault.createCredentialSource('owner', appId, {
    path: file,
    format: 'dotenv',
  });
  const expiry = new Date(Date.now() + 86400000).toISOString();
  vi.stubEnv('S4_FORBIDDEN_SECRET', 'must-not-reach-child');
  const spy = vi.spyOn(console, 'log');
  helper(`import {createInterface} from 'node:readline';
  const emit=(e)=>console.log(JSON.stringify(e));
  createInterface({input:process.stdin}).on('line',(line)=>{
    const e=JSON.parse(line);
    if(e.type==='start') {
      if(e.app!=='test'||e.method!=='sms'||process.env.S4_FORBIDDEN_SECRET||!process.env.HAPPYCLAW_LOGIN_SESSION_ID||process.cwd()!==${JSON.stringify(root)}) process.exit(2);
      console.log('ignored non JSON');emit({type:'prompt',id:'sms',label:'SMS',kind:'code'});
    } else {if(e.id!=='sms'||e.value!=='synthetic-sms-answer') process.exit(3);
      console.error('synthetic-sms-answer synthetic-result-secret');
      emit({type:'status',message:'answered synthetic-sms-answer'});
      emit({type:'result',values:{TOKEN:'synthetic-result-secret',NEW:'synthetic-new-value'},expires_at:${JSON.stringify(expiry)}});
    }
  });`);
  const pushes: unknown[] = [];
  login.setCredentialLoginPush((owner, app, id, event) =>
    pushes.push({ owner, app, id, event }),
  );
  const id = login.startCredentialLogin('owner', appId, 'sms');
  const first = await login.pollCredentialLogin('owner', appId, id, 0, 4000);
  expect(first.events).toContainEqual(
    expect.objectContaining({ type: 'prompt', id: 'sms', kind: 'code' }),
  );
  login.answerCredentialLogin(
    'owner',
    appId,
    id,
    'sms',
    'synthetic-sms-answer',
  );
  const events = await terminal(id);
  expect(events.at(-1)).toMatchObject({
    type: 'result',
    keys: ['TOKEN', 'NEW'],
  });
  expect(JSON.stringify(events)).not.toContain('synthetic-sms-answer');
  expect(JSON.stringify(pushes)).not.toContain('synthetic-result-secret');
  expect(pushes.every((p) => (p as { owner: string }).owner === 'owner')).toBe(
    true,
  );
  expect(fs.readFileSync(file, 'utf8')).toContain(
    'TOKEN=synthetic-result-secret',
  );
  const app = vault.listCredentialApps('owner')[0];
  expect(app.entries.find((e) => e.key === 'KEEP')).toBeDefined();
  expect(app.entries.find((e) => e.key === 'TOKEN')).toMatchObject({
    expires_at: expiry,
    expiring_soon: true,
    expired: false,
  });
  expect(
    (
      vault.credentialAudit('owner') as Array<{
        action: string;
        entry_key: string;
      }>
    )
      .filter((a) => a.action === 'login_refresh')
      .map((a) => a.entry_key)
      .sort(),
  ).toEqual(['NEW', 'TOKEN']);
  expect(
    redactCredentialSecrets('synthetic-result-secret synthetic-sms-answer'),
  ).toBe('[REDACTED] [REDACTED]');
  expect(JSON.stringify(spy.mock.calls)).not.toContain(
    'synthetic-result-secret',
  );
  expect(JSON.stringify(vault.credentialAudit('owner'))).not.toContain(
    'synthetic-result-secret',
  );
});
test('single-flight, cancel kills descendants and timeout becomes terminal error', async () => {
  const marker = path.join(root, 'child-pid');
  helper(
    `import {spawn} from 'node:child_process';import fs from 'node:fs';const child=spawn(process.execPath,['-e','setInterval(()=>{},1000)']);fs.writeFileSync(${JSON.stringify(marker)},String(child.pid));${emit({ type: 'status', message: 'ready' })}setInterval(()=>{},1000);`,
    4,
  );
  const id = login.startCredentialLogin('owner', appId);
  await login.pollCredentialLogin('owner', appId, id, 0, 4000);
  expect(() => login.startCredentialLogin('owner', appId)).toThrow(
    'LOGIN_ALREADY_RUNNING',
  );
  const pid = Number(fs.readFileSync(marker, 'utf8'));
  login.cancelCredentialLogin('owner', appId, id);
  expect((await terminal(id)).at(-1)).toMatchObject({
    type: 'error',
    message: 'LOGIN_CANCELLED',
  });
  await vi.waitFor(() => expect(() => process.kill(pid, 0)).toThrow(), {
    timeout: 2000,
  });
  await vi.waitFor(() => {
    const next = login.startCredentialLogin('owner', appId);
    expect(next).toBeTruthy();
    return next;
  });
  login.stopCredentialLogins();
  await new Promise((r) => setTimeout(r, 30));
  helper('setInterval(()=>{},1000);', 1);
  const timeout = login.startCredentialLogin('owner', appId);
  expect((await terminal(timeout)).at(-1)).toMatchObject({
    type: 'error',
    message: 'LOGIN_TIMEOUT',
  });
});
test('structured helper errors preserve code and hint through polling and push with secret redaction', async () => {
  // Register the value just as an exposed credential or submitted answer is registered.
  const { registerCredentialSecret } =
    await import('../src/credential-redaction.js');
  registerCredentialSecret('structured-secret');
  helper(
    emit({
      type: 'error',
      code: 'RISK_CONTROL',
      message: '需要验证 structured-secret',
      hint: '完成验证 structured-secret',
    }),
  );
  const pushes: unknown[] = [];
  login.setCredentialLoginPush((_owner, _app, _id, event) =>
    pushes.push(event),
  );
  const id = login.startCredentialLogin('owner', appId);
  const events = await terminal(id);
  expect(events.at(-1)).toMatchObject({
    type: 'error',
    code: 'RISK_CONTROL',
    message: '需要验证 [REDACTED]',
    hint: '完成验证 [REDACTED]',
  });
  expect(pushes.at(-1)).toEqual(events.at(-1));
  expect(JSON.stringify(pushes)).not.toContain('structured-secret');
  expect(
    login.helperEventSchema.safeParse({
      type: 'error',
      message: 'safe',
      detail: 'private',
    }).success,
  ).toBe(false);
});
test.each([
  ['oversized line', `console.log('x'.repeat(710001));`, 'LOGIN_LINE_LIMIT'],
  [
    'invalid event',
    emit({
      type: 'prompt',
      id: 'p',
      kind: 'code',
      label: 'x',
      value: 'must-not-echo',
    }),
    'LOGIN_INVALID_EVENT',
  ],
  [
    'oversized image',
    emit({ type: 'qr', image: 'data:image/png;base64,' + 'a'.repeat(699056) }),
    'LOGIN_INVALID_EVENT',
  ],
  ['exit without result', 'process.exit(0);', 'LOGIN_EXITED_WITHOUT_RESULT'],
])('%s', async (_name, code, message) => {
  helper(code);
  const id = login.startCredentialLogin('owner', appId);
  expect((await terminal(id)).at(-1)).toMatchObject({ type: 'error', message });
});
test('bounded event history, validated choices, no prompt value fields', async () => {
  expect(
    login.helperEventSchema.safeParse({
      type: 'prompt',
      id: 'choice',
      label: 'Choose',
      kind: 'choice',
    }).success,
  ).toBe(false);
  expect(
    login.helperEventSchema.safeParse({
      type: 'qr',
      data: 'payload',
      image: 'data:image/png;base64,YQ==',
    }).success,
  ).toBe(false);
  helper(
    `for(let i=0;i<300;i++) console.log(JSON.stringify({type:'status',message:String(i)}));${emit({ type: 'prompt', id: 'choice', label: 'Choose', kind: 'choice', options: ['yes', 'no'] })}setInterval(()=>{},1000);`,
  );
  const id = login.startCredentialLogin('owner', appId);
  await vi.waitFor(async () =>
    expect(
      (await login.pollCredentialLogin('owner', appId, id, 0, 0)).seq,
    ).toBe(301),
  );
  const events = (await login.pollCredentialLogin('owner', appId, id, 0, 0))
    .events;
  expect(events).toHaveLength(256);
  expect(() =>
    login.answerCredentialLogin('owner', appId, id, 'choice', 'invalid'),
  ).toThrow('LOGIN_INVALID_ANSWER');
  login.answerCredentialLogin('owner', appId, id, 'choice', 'yes');
  expect(() =>
    login.answerCredentialLogin('owner', appId, id, 'choice', 'yes'),
  ).toThrow('LOGIN_INVALID_ANSWER');
});
test('REST owner-only sessions, member can run, guests denied, admin-only configuration and QR encoding', async () => {
  const h = helper(
    `${emit({ type: 'qr', data: 'synthetic-qr-payload' })}setInterval(()=>{},1000);`,
  );
  expect(
    (
      await request(
        '/login-helper',
        'PUT',
        { login_helper: h },
        { 'x-role': 'member' },
      )
    ).status,
  ).toBe(403);
  expect(
    (await request('/login', 'POST', {}, { 'x-role': 'guest' })).status,
  ).toBe(403);
  expect(
    (await request('/login', 'POST', {}, { 'x-owner': 'other' })).status,
  ).toBe(404);
  const start = await request('/login', 'POST', {}, { 'x-role': 'member' });
  expect(start.status).toBe(201);
  const { sessionId } = (await start.json()) as { sessionId: string };
  await login.pollCredentialLogin('owner', appId, sessionId, 0, 1000);
  for (const [suffix, method, body] of [
    [`/login/${sessionId}`, 'GET', {}],
    [`/login/${sessionId}/answer`, 'POST', { id: 'p', value: 'secret' }],
    [`/login/${sessionId}/cancel`, 'POST', {}],
    [`/login/${sessionId}/qr/1`, 'GET', {}],
  ] as const) {
    expect(
      (await request(suffix, method, body, { 'x-owner': 'other' })).status,
    ).toBe(404);
    expect(
      (await request(suffix, method, body, { 'x-role': 'guest' })).status,
    ).toBe(403);
  }
  const qr = await request(`/login/${sessionId}/qr/1`, 'GET');
  expect(qr.status).toBe(200);
  expect(((await qr.json()) as { image: string }).image).toMatch(
    /^data:image\/png;base64,/,
  );
  expect((await request('/login')).status).toBe(409);
  expect((await request(`/login/${sessionId}/cancel`)).status).toBe(200);
});
test('Web root setting wins over env, disabling preserves links and stops sync, importer reads DB even in dry-run', async () => {
  const file = path.join(root, 'source.env');
  fs.writeFileSync(file, 'TOKEN=old\n', { mode: 0o600 });
  const source = vault.createCredentialSource('owner', appId, {
    path: file,
    format: 'dotenv',
  });
  const alternate = path.join(tmp, 'alternate');
  fs.mkdirSync(alternate);
  for (const roots of [
    ['relative'],
    ['/'],
    [process.cwd()],
    [path.join(data, 'config')],
  ])
    expect(() => validateCredentialSyncRoots(roots, data)).toThrow();
  persistCredentialSyncRoots([alternate]);
  vault.revalidateCredentialSources();
  expect(resolveCredentialSyncRoots()).toEqual([alternate]);
  expect(vault.listCredentialSources('owner', appId)[0]).toMatchObject({
    id: source.id,
    last_error: 'SOURCE_OUTSIDE_ROOTS',
  });
  fs.writeFileSync(file, 'TOKEN=should-not-import\n');
  expect(() => vault.syncCredentialSource('owner', appId, source.id)).toThrow(
    'SOURCE_OUTSIDE_ROOTS',
  );
  expect(
    vault.revealCredential(
      'owner',
      appId,
      vault.listCredentialApps('owner')[0].entries[0].id,
    ),
  ).toBe('old');
  await expect(
    importLegacyCredentials(
      {
        user: 'owner',
        dataDir: data,
        dryRun: true,
        link: true,
        syncRoots: root,
        sources: [{ file, app: 'test' }],
      },
      () => {},
    ),
  ).rejects.toThrow('SOURCE_OUTSIDE_ROOTS');
  persistCredentialSyncRoots([]);
  vault.revalidateCredentialSources();
  expect(resolveCredentialSyncRoots()).toEqual([]);
  expect(vault.listCredentialSources('owner', appId)[0].last_error).toBe(
    'SOURCE_OUTSIDE_ROOTS',
  );
});
test('expiry recomputes on edits, metadata preserves it, sync computes JWT exp; sorting prioritizes expiring apps', () => {
  const jwt = (exp: number) =>
    `e30.${Buffer.from(JSON.stringify({ exp, private_payload: 'never-persist' })).toString('base64url')}.signature`;
  expect(vault.jwtExpiry('not.jwt.payload')).toBe(null);
  expect(vault.jwtExpiry('e30.eyJleHAiOiJ3cm9uZyJ9.sig')).toBe(null);
  const expired = jwt(1);
  vault.putCredentialEntry('owner', appId, 'token', { value: expired });
  let entry = vault.listCredentialApps('owner')[0].entries[0];
  expect(entry).toMatchObject({
    expired: true,
    expiring_soon: true,
    expires_at: '1970-01-01T00:00:01.000Z',
  });
  expect(JSON.stringify(entry)).not.toContain('private_payload');
  vault.putCredentialEntry('owner', appId, 'token', { expose_to_agents: true });
  expect(vault.listCredentialApps('owner')[0].entries[0].expires_at).toBe(
    entry.expires_at,
  );
  vault.putCredentialEntry('owner', appId, 'token', { value: 'opaque' });
  expect(vault.listCredentialApps('owner')[0].entries[0].expires_at).toBe(null);
  const file = path.join(root, 'jwt.env');
  fs.writeFileSync(file, `JWT=${expired}\n`, { mode: 0o600 });
  vault.createCredentialSource('owner', appId, {
    path: file,
    format: 'dotenv',
  });
  vault.createCredentialApp('owner', { name: 'AAA', slug: 'aaa' });
  expect(vault.listCredentialApps('owner')[0].id).toBe(appId);
  fs.writeFileSync(file, 'JWT=opaque-again\n');
  vault.syncCredentialSource(
    'owner',
    appId,
    vault.listCredentialSources('owner', appId)[0].id,
  );
  entry = vault
    .listCredentialApps('owner')
    .find((a) => a.id === appId)!
    .entries.find((e) => e.key === 'JWT')!;
  expect(entry.expires_at).toBe(null);
});

test('arguments are passed literally without shell expansion; external source conflict rejects the login result', async () => {
  const marker = path.join(root, 'must-not-exist');
  const h = helper(
    `console.log(JSON.stringify({type:'status',message:process.argv[2]}));setInterval(()=>{},1000);`,
  );
  const arg = '$(touch ' + marker + ')';
  vault.setCredentialLoginHelper('owner', appId, { ...h, args: [arg] });
  const id = login.startCredentialLogin('owner', appId);
  let events = (await login.pollCredentialLogin('owner', appId, id, 0, 4000))
    .events;
  expect(events).toContainEqual(
    expect.objectContaining({
      type: 'status',
      message: redactCredentialSecrets(arg),
    }),
  );
  expect(fs.existsSync(marker)).toBe(false);
  login.cancelCredentialLogin('owner', appId, id);
  await new Promise((r) => setTimeout(r, 50));
  const file = path.join(root, 'conflict.env');
  fs.writeFileSync(file, 'TOKEN=old-value\n', { mode: 0o600 });
  vault.createCredentialSource('owner', appId, {
    path: file,
    format: 'dotenv',
  });
  fs.writeFileSync(file, 'TOKEN=external-wins\n');
  helper(
    `console.log(JSON.stringify({type:'result',values:{TOKEN:'helper-loses'}}));`,
  );
  const next = login.startCredentialLogin('owner', appId);
  events = await terminal(next);
  expect(events.at(-1)).toMatchObject({
    type: 'error',
    message: 'LOGIN_SAVE_FAILED',
  });
  expect(fs.readFileSync(file, 'utf8')).toBe('TOKEN=external-wins\n');
  const entry = vault.listCredentialApps('owner')[0].entries[0];
  expect(vault.revealCredential('owner', appId, entry.id)).toBe(
    'external-wins',
  );
  expect(
    (vault.credentialAudit('owner') as Array<{ action: string }>).some(
      (e) => e.action === 'source_conflict',
    ),
  ).toBe(true);
  expect(
    (vault.credentialAudit('owner') as Array<{ action: string }>).some(
      (e) => e.action === 'login_refresh',
    ),
  ).toBe(false);
});

test('expiry notices only for active non-guest owners and exposed/linked entries, once per expiry across store rebind', async () => {
  const notices = vi.fn(async () => {});
  vault.setCredentialExpiryNotice(notices);
  const exp = new Date(Date.now() + 86400000).toISOString();
  vault.refreshCredentialLogin(
    'owner',
    appId,
    { private: 'opaque', exposed: 'opaque-exposed' },
    exp,
  );
  vault.putCredentialEntry('owner', appId, 'exposed', {
    expose_to_agents: true,
  });
  const file = path.join(root, 'expiring.env');
  fs.writeFileSync(
    file,
    `LINKED=e30.${Buffer.from(JSON.stringify({ exp: Math.floor(Date.now() / 1000) + 100 })).toString('base64url')}.sig\n`,
    { mode: 0o600 },
  );
  vault.createCredentialSource('owner', appId, {
    path: file,
    format: 'dotenv',
  });
  vault.scanCredentialExpiryNotices();
  vault.scanCredentialExpiryNotices();
  expect(notices).toHaveBeenCalledTimes(2);
  expect(JSON.stringify(notices.mock.calls)).not.toContain('opaque');
  expect(JSON.stringify(vault.listCredentialApps('owner'))).not.toContain(
    'expiry_notice_for',
  );
  vault.initCredentialStore(conn, data);
  vault.scanCredentialExpiryNotices();
  expect(notices).toHaveBeenCalledTimes(2);
  vault.refreshCredentialLogin(
    'owner',
    appId,
    { exposed: 'refreshed' },
    new Date(Date.now() + 2 * 86400000).toISOString(),
  );
  vault.scanCredentialExpiryNotices();
  expect(notices).toHaveBeenCalledTimes(3);
  conn.prepare("UPDATE users SET role='guest' WHERE id='owner'").run();
  vault.refreshCredentialLogin(
    'owner',
    appId,
    { exposed: 'again' },
    new Date(Date.now() + 3 * 86400000).toISOString(),
  );
  vault.scanCredentialExpiryNotices();
  expect(notices).toHaveBeenCalledTimes(3);
});

test('Web roots retain directory names containing colons for sources and importer', async () => {
  const colon = path.join(tmp, 'root:with-colon');
  fs.mkdirSync(colon);
  const file = path.join(colon, 'credentials.env');
  fs.writeFileSync(file, 'COLON=synthetic-colon-value\n', { mode: 0o600 });
  persistCredentialSyncRoots([colon]);
  expect(
    vault.createCredentialSource('owner', appId, {
      path: file,
      format: 'dotenv',
    }).path,
  ).toBe(file);
  const print = vi.fn();
  await importLegacyCredentials(
    {
      user: 'owner',
      dataDir: data,
      dryRun: true,
      link: true,
      sources: [{ file, app: 'test' }],
    },
    print,
  );
  expect(print).toHaveBeenCalledWith(expect.stringContaining('COLON'));
});

test('configured methods validate before spawn and reach the start message; app reads hide admin configuration', async () => {
  const h = helper(`process.stdin.once('data', data => {
    const start = JSON.parse(data);
    console.log(JSON.stringify({type:'status',message:start.method}));
    console.log(JSON.stringify({type:'result',values:{TOKEN:'synthetic'}}));
  });`);
  const methods = [{ id: 'sms', label: '短信验证码' }];
  expect(
    (await request('/login-helper', 'PUT', { login_helper: { ...h, methods } }))
      .status,
  ).toBe(200);
  for (const method of [undefined, 'qrcode', 'SMS']) {
    expect((await request('/login', 'POST', { method })).status).toBe(400);
  }
  for (const suffix of ['', '/apps/' + appId]) {
    for (const role of ['member', 'admin']) {
      const res = await api.request('/api/credentials' + suffix, {
        headers: { 'x-role': role },
      });
      expect(res.status).toBe(200);
      const body = (await res.json()) as any;
      const config = (body.app ?? body.apps[0]).login_helper;
      expect(config.methods).toEqual(methods);
      if (role === 'admin') expect(config).toMatchObject(h);
      else {
        expect(config).not.toHaveProperty('command');
        expect(config).not.toHaveProperty('args');
      }
    }
  }
  const res = await request(
    '/login',
    'POST',
    { method: 'sms' },
    { 'x-role': 'member' },
  );
  expect(res.status).toBe(201);
  const { sessionId } = (await res.json()) as { sessionId: string };
  expect(await terminal(sessionId)).toContainEqual(
    expect.objectContaining({ type: 'status', message: 'sms' }),
  );
});

test.each([
  [{ id: 'UPPER', label: 'A' }],
  [{ id: '', label: 'A' }],
  [{ id: 'a'.repeat(33), label: 'A' }],
  [{ id: 'sms', label: '长'.repeat(33) }],
  [{ id: 'sms', label: '' }],
  [
    { id: 'sms', label: 'A' },
    { id: 'sms', label: 'B' },
  ],
  Array.from({ length: 9 }, (_, i) => ({ id: String(i), label: 'A' })),
])('rejects invalid methods %j', async (...methods) => {
  const h = helper('process.exit(0)');
  expect(
    (await request('/login-helper', 'PUT', { login_helper: { ...h, methods } }))
      .status,
  ).toBe(400);
});
