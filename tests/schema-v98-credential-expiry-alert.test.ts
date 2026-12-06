import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import Database from 'better-sqlite3';
import { afterAll, expect, test, vi } from 'vitest';

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'schema-v98-expiry-'));
vi.mock('../src/config.js', async (original) => ({
  ...(await original<typeof import('../src/config.js')>()),
  DATA_DIR: tmp,
  STORE_DIR: path.join(tmp, 'db'),
  GROUPS_DIR: path.join(tmp, 'groups'),
}));
const db = await import('../src/db.js');
const vault = await import('../src/credential-store.js');
afterAll(() => {
  db.closeDatabase();
  fs.rmSync(tmp, { recursive: true, force: true });
});

test('fresh schema defaults to implicit auto; v97 upgrade is additive, backed up and idempotent', () => {
  db.initDatabase();
  const now = new Date().toISOString();
  db.createUser({
    id: 'owner',
    username: 'owner',
    password_hash: 'test-only',
    display_name: 'Owner',
    role: 'admin',
    status: 'active',
    created_at: now,
    updated_at: now,
  });
  const app = vault.createCredentialApp('owner', {
    name: 'Service',
    slug: 'service',
  });
  vault.putCredentialEntry('owner', app.id, 'access_token', {
    value: 'test-access',
    expose_to_agents: true,
    env_var_name: 'SERVICE_ACCESS_TOKEN',
    expires_at: new Date(Date.now() + 86400000).toISOString(),
  });
  vault.putCredentialEntry('owner', app.id, 'refresh_token', {
    value: 'test-refresh',
    expires_at: new Date(Date.now() + 30 * 86400000).toISOString(),
  });
  const audit = vault.credentialAudit('owner');
  const publicEntries = vault.listCredentialApps('owner')[0].entries;
  db.closeDatabase();
  const dbPath = path.join(tmp, 'db', 'messages.db');
  const legacy = new Database(dbPath);
  const rows = () =>
    legacy
      .prepare('SELECT * FROM credential_entries ORDER BY key')
      .all() as Array<Record<string, unknown>>;
  expect(rows().every((row) => row.expiry_alert === null)).toBe(true);
  expect(() =>
    legacy.exec("UPDATE credential_entries SET expiry_alert='invalid'"),
  ).toThrow('CHECK');
  legacy.exec(`ALTER TABLE credential_entries DROP COLUMN expiry_alert;
    UPDATE router_state SET value='97' WHERE key='schema_version';`);
  const before = rows();
  legacy.close();
  for (let i = 0; i < 2; i++) {
    db.initDatabase();
    expect(db.getRouterState('schema_version')).toBe(
      String(db.CURRENT_SCHEMA_VERSION),
    );
    expect(vault.listCredentialApps('owner')[0].entries).toEqual(publicEntries);
    expect(vault.credentialAudit('owner')).toEqual(audit);
    const check = new Database(dbPath);
    const after = check
      .prepare('SELECT * FROM credential_entries ORDER BY key')
      .all() as Array<Record<string, unknown>>;
    expect(after).toEqual(
      before.map((row) => ({ ...row, expiry_alert: null })),
    );
    expect(check.pragma('foreign_key_check')).toEqual([]);
    expect(() =>
      check.exec("UPDATE credential_audit SET action='bad'"),
    ).toThrow('append-only');
    check.close();
    db.closeDatabase();
  }
  const backups = fs.readdirSync(path.join(tmp, 'db', 'migration-backups'));
  expect(backups).toHaveLength(1);
  const backup = new Database(
    path.join(tmp, 'db', 'migration-backups', backups[0]),
    { readonly: true },
  );
  expect(
    backup
      .prepare("SELECT value FROM router_state WHERE key='schema_version'")
      .get(),
  ).toEqual({ value: '97' });
  expect(
    backup.prepare('SELECT * FROM credential_entries ORDER BY key').all(),
  ).toEqual(before);
  backup.close();
});

test('explicit auto and off persist across restart; newer schemas are rejected before mutation', () => {
  db.initDatabase();
  const app = vault.listCredentialApps('owner')[0];
  for (const [key, expiry_alert] of [
    ['access_token', 'auto'],
    ['refresh_token', 'off'],
  ] as const)
    vault.updateCredentialEntry(
      'owner',
      app.id,
      app.entries.find((entry) => entry.key === key)!.id,
      { expiry_alert },
    );
  db.closeDatabase();
  db.initDatabase();
  expect(vault.listCredentialApps('owner')[0].entries).toEqual(
    expect.arrayContaining([
      expect.objectContaining({
        key: 'access_token',
        expiry_alert: 'auto',
        expiry_alert_effective: 'auto',
      }),
      expect.objectContaining({
        key: 'refresh_token',
        expiry_alert: 'off',
        expiry_alert_effective: 'off',
      }),
    ]),
  );
  db.closeDatabase();
  const newer = new Database(path.join(tmp, 'db', 'messages.db'));
  newer
    .prepare("UPDATE router_state SET value=? WHERE key='schema_version'")
    .run(String(db.CURRENT_SCHEMA_VERSION + 1));
  const before = newer
    .prepare('SELECT * FROM credential_entries ORDER BY key')
    .all();
  expect(() => db.initDatabase()).toThrow('refusing downgrade');
  expect(
    newer.prepare('SELECT * FROM credential_entries ORDER BY key').all(),
  ).toEqual(before);
  newer.close();
});
