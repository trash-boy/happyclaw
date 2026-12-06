import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import Database from 'better-sqlite3';
import { Hono, type MiddlewareHandler } from 'hono';
import { afterEach, beforeEach, expect, test, vi } from 'vitest';
import type { Variables } from '../src/web-context.js';
import * as vault from '../src/credential-store.js';

vi.mock('../src/middleware/auth.js', () => ({
  authMiddleware: (async (c, next) => {
    c.set('user', {
      id: c.req.header('x-owner') ?? 'owner',
      role: 'member',
    } as Variables['user']);
    await next();
  }) satisfies MiddlewareHandler<{ Variables: Variables }>,
}));
const routes = (await import('../src/routes/credentials.js')).default;
const api = new Hono().route('/api/credentials', routes);
const now = Date.parse('2026-12-01T00:00:00Z');
const day = 86400000;
let tmp: string, conn: Database.Database, appId: string;
beforeEach(() => {
  vi.spyOn(Date, 'now').mockReturnValue(now);
  tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'credential-expiry-'));
  conn = new Database(':memory:');
  conn.pragma('foreign_keys=ON');
  conn.exec(`CREATE TABLE users(id TEXT PRIMARY KEY, role TEXT, status TEXT);
    INSERT INTO users VALUES('owner','member','active'),('other','member','active');`);
  vault.initCredentialStore(conn, tmp);
  appId = vault.createCredentialApp('owner', {
    name: 'Service',
    slug: 'service',
  }).id;
});
afterEach(() => {
  vault.setCredentialExpiryNotice(undefined);
  vault.initCredentialStore(null);
  conn.close();
  vi.restoreAllMocks();
  vi.unstubAllEnvs();
  fs.rmSync(tmp, { recursive: true, force: true });
});
function put(
  key: string,
  days: number | null,
  input: vault.EntryInput = {},
  app = appId,
) {
  vault.putCredentialEntry('owner', app, key, {
    value: 'synthetic-token',
    expires_at: days === null ? null : new Date(now + days * day).toISOString(),
    ...input,
  });
}
function app() {
  return vault.listCredentialApps('owner').find((app) => app.id === appId)!;
}
function entry(key: string) {
  return app().entries.find((entry) => entry.key === key)!;
}
function patch(key: string, body: unknown, owner = 'owner') {
  return api.request(
    `/api/credentials/apps/${appId}/entries/${entry(key).id}`,
    {
      method: 'PATCH',
      headers: { 'content-type': 'application/json', 'x-owner': owner },
      body: JSON.stringify(body),
    },
  );
}

test('unpaired auto preserves current expiry flags; off hides flags and keeps dates and secrets', async () => {
  put('TOKEN', -1, { expose_to_agents: true, env_var_name: 'SERVICE_TOKEN' });
  const before = entry('TOKEN');
  expect(before).toMatchObject({
    expiry_alert: 'auto',
    expiry_alert_effective: 'auto',
    expired: true,
    expiring_soon: true,
  });
  const sealed = conn
    .prepare('SELECT encrypted_value FROM credential_entries')
    .get();
  expect((await patch('TOKEN', { expiry_alert: 'off' })).status).toBe(200);
  expect(entry('TOKEN')).toMatchObject({
    expiry_alert: 'off',
    expiry_alert_effective: 'off',
    expired: false,
    expiring_soon: false,
    expires_at: before.expires_at,
    expose_to_agents: true,
    env_var_name: 'SERVICE_TOKEN',
  });
  expect(app()).toMatchObject({
    expired: false,
    expiring_soon: false,
    expires_at: before.expires_at,
  });
  expect(
    conn.prepare('SELECT encrypted_value FROM credential_entries').get(),
  ).toEqual(sealed);
  expect((await patch('TOKEN', { expiry_alert: 'auto' })).status).toBe(200);
  expect(entry('TOKEN')).toMatchObject({ expired: true, expiring_soon: true });
});

test.each([
  'FOO_ACCESS_TOKEN',
  'access_token',
  'Bar-access-token',
  'bazAccessToken',
])('pairs %s case-insensitively within the same prefix', (key) => {
  put(key, 7);
  put(key.replace(/access/i, 'rEfReSh'), 30);
  expect(entry(key)).toMatchObject({
    expiry_alert: 'auto',
    expiry_alert_effective: 'off',
    expiring_soon: false,
  });
  expect(app().expiring_soon).toBe(false);
});

test('pairing uses raw refresh expiry, including the seven-day boundary; missing dates qualify', () => {
  put('access_token', -1);
  for (const days of [30, null, 7 + 1 / day]) {
    put('refresh_token', days);
    expect(entry('access_token')).toMatchObject({
      expiry_alert_effective: 'off',
      expired: false,
    });
  }
  for (const days of [7, 1, -1]) {
    put('refresh_token', days, { expiry_alert: 'off' });
    expect(entry('access_token')).toMatchObject({
      expiry_alert_effective: 'auto',
      expired: true,
    });
    expect(app().expired).toBe(true);
  }
  put('refresh_token', 30);
  expect(entry('access_token').expiry_alert_effective).toBe('off');
  vault.deleteCredentialEntry('owner', appId, entry('refresh_token').id);
  expect(entry('access_token').expiry_alert_effective).toBe('auto');
});

test('other prefixes, separators, suffixes, apps and owners cannot suppress an alert', () => {
  put('FOO_ACCESS_TOKEN', 1);
  for (const key of [
    'BAR_REFRESH_TOKEN',
    'FOO_REFRESHTOKEN',
    'FOO_REFRESH-TOKEN',
    'FOO_REFRESH_TOKEN_EXTRA',
  ])
    put(key, 30);
  const otherApp = vault.createCredentialApp('owner', {
    name: 'Other',
    slug: 'other',
  });
  put('FOO_REFRESH_TOKEN', 30, {}, otherApp.id);
  const foreign = vault.createCredentialApp('other', {
    name: 'Foreign',
    slug: 'foreign',
  });
  vault.putCredentialEntry('other', foreign.id, 'FOO_REFRESH_TOKEN', {
    value: 'opaque',
  });
  expect(entry('FOO_ACCESS_TOKEN').expiry_alert_effective).toBe('auto');
});

test('explicit auto overrides pairing and both explicit choices survive edits, bulk and login refresh', async () => {
  put('access_token', 1);
  put('refresh_token', 30);
  expect((await patch('access_token', { expose_to_agents: true })).status).toBe(
    200,
  );
  expect(entry('access_token').expiry_alert_effective).toBe('off');
  expect((await patch('access_token', { expiry_alert: 'auto' })).status).toBe(
    200,
  );
  expect(entry('access_token')).toMatchObject({
    expiry_alert_effective: 'auto',
    expiring_soon: true,
  });
  for (const preference of ['off', 'auto'] as const) {
    await patch('access_token', { expiry_alert: preference });
    await patch('access_token', { expose_to_agents: true });
    put('access_token', 2);
    vault.bulkCredentialValues('owner', appId, {
      access_token: 'bulk-value',
      refresh_token: 'opaque-refresh',
    });
    vault.refreshCredentialLogin(
      'owner',
      appId,
      { access_token: 'login-value' },
      new Date(now + day).toISOString(),
    );
    expect(entry('access_token')).toMatchObject({
      expiry_alert: preference,
      expiry_alert_effective: preference,
      expiring_soon: preference === 'auto',
    });
  }
});

test('PATCH validates the enum and owner boundary; GET list and detail expose effective settings', async () => {
  put('access_token', 1);
  put('refresh_token', 30);
  for (const bad of [null, true, 'on', 'AUTO', ''])
    expect((await patch('access_token', { expiry_alert: bad })).status).toBe(
      400,
    );
  expect(
    (await patch('access_token', { expiry_alert: 'off' }, 'other')).status,
  ).toBe(404);
  for (const url of ['/api/credentials', `/api/credentials/apps/${appId}`]) {
    const response = await api.request(url);
    expect(response.status).toBe(200);
    const body = await response.json();
    const result = body.app ?? body.apps[0];
    expect(
      result.entries.find((e: { key: string }) => e.key === 'access_token'),
    ).toMatchObject({
      expiry_alert: 'auto',
      expiry_alert_effective: 'off',
      expiring_soon: false,
    });
    expect(JSON.stringify(body)).not.toContain('encrypted_value');
  }
});

test('suppressed entries do not push or consume dedupe; pairing ages out using scan time', async () => {
  put('access_token', 1, { expose_to_agents: true });
  put('refresh_token', 30);
  put('OFF', -1, { expose_to_agents: true, expiry_alert: 'off' });
  const notices = vi.fn(async () => {});
  vault.setCredentialExpiryNotice(notices);
  vault.scanCredentialExpiryNotices(now);
  expect(notices).not.toHaveBeenCalled();
  expect(
    conn
      .prepare('SELECT expiry_notice_for FROM credential_entries WHERE key=?')
      .get('access_token'),
  ).toEqual({ expiry_notice_for: null });
  // Exactly seven days before refresh expiry: access alerts become relevant again.
  vault.scanCredentialExpiryNotices(now + 23 * day);
  vault.scanCredentialExpiryNotices(now + 23 * day);
  expect(notices).toHaveBeenCalledTimes(1);
  expect(notices).toHaveBeenLastCalledWith(
    expect.objectContaining({ entry_id: entry('access_token').id }),
  );
  expect((await patch('OFF', { expiry_alert: 'auto' })).status).toBe(200);
  vault.scanCredentialExpiryNotices(now);
  expect(notices).toHaveBeenCalledTimes(2);
  vault.initCredentialStore(conn, tmp);
  vault.scanCredentialExpiryNotices(now + 23 * day);
  expect(notices).toHaveBeenCalledTimes(2);
});

test('effective off removes an app from expiry priority while another enabled entry still alerts', () => {
  put('access_token', -1);
  put('refresh_token', 30);
  const other = vault.createCredentialApp('owner', {
    name: 'Z urgent',
    slug: 'urgent',
  });
  put('TOKEN', 1, {}, other.id);
  expect(vault.listCredentialApps('owner')[0].id).toBe(other.id);
  put('MANUAL_TOKEN', -2);
  expect(app()).toMatchObject({ expired: true, expiring_soon: true });
});

test('file sync preserves implicit pairing and explicit preferences without writing settings into the file', () => {
  vi.stubEnv('HAPPYCLAW_CREDENTIAL_SYNC_ROOTS', tmp);
  const file = path.join(tmp, 'tokens.env');
  const jwt = (days: number) =>
    `e30.${Buffer.from(JSON.stringify({ exp: (now + days * day) / 1000 })).toString('base64url')}.sig`;
  fs.writeFileSync(file, `access_token=${jwt(1)}\nrefresh_token=${jwt(30)}\n`, {
    mode: 0o600,
  });
  const source = vault.createCredentialSource('owner', appId, {
    path: file,
    format: 'dotenv',
  });
  expect(entry('access_token').expiry_alert_effective).toBe('off');
  let days = 2;
  for (const preference of ['auto', 'off'] as const) {
    vault.updateCredentialEntry('owner', appId, entry('access_token').id, {
      expiry_alert: preference,
    });
    fs.writeFileSync(
      file,
      `access_token=${jwt(days++)}\nrefresh_token=${jwt(31)}\n`,
    );
    vault.syncCredentialSource('owner', appId, source.id);
    expect(entry('access_token').expiry_alert_effective).toBe(preference);
    expect(fs.readFileSync(file, 'utf8')).not.toContain('expiry_alert');
  }
});
