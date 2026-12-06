import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import Database from 'better-sqlite3';
import { afterAll, expect, test, vi } from 'vitest';
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'schema-v97-login-'));
vi.mock('../src/config.js', async (original) => ({
  ...(await original<typeof import('../src/config.js')>()),
  DATA_DIR: tmp,
  STORE_DIR: path.join(tmp, 'db'),
  GROUPS_DIR: path.join(tmp, 'groups'),
}));
const db = await import('../src/db.js');
const vault = await import('../src/credential-store.js');
const settings = await import('../src/credential-sync-settings.js');
afterAll(() => {
  db.closeDatabase();
  fs.rmSync(tmp, { recursive: true, force: true });
});
test('v96 upgrades twice without changing encrypted entries, links, exposure or append-only audit', () => {
  db.initDatabase();
  const now = new Date().toISOString();
  db.createUser({
    id: 'preserved',
    username: 'preserved',
    password_hash: 'test-only',
    display_name: 'Preserved',
    role: 'admin',
    status: 'active',
    created_at: now,
    updated_at: now,
  });
  const app = vault.createCredentialApp('preserved', {
    name: 'Test',
    slug: 'test',
  });
  vault.putCredentialEntry('preserved', app.id, 'TOKEN', {
    value: `e30.${Buffer.from(JSON.stringify({ exp: 1600000000, private_payload: 'synthetic-only' })).toString('base64url')}.sig`,
    expose_to_agents: true,
    env_var_name: 'SERVICE_TOKEN',
  });
  const entries = vault.listCredentialApps('preserved')[0].entries;
  const audits = vault.credentialAudit('preserved');
  db.closeDatabase();
  const old = new Database(path.join(tmp, 'db', 'messages.db'));
  const sealed = old
    .prepare('SELECT encrypted_value FROM credential_entries')
    .get();
  old.exec(`ALTER TABLE credential_apps DROP COLUMN login_helper;
    ALTER TABLE credential_entries DROP COLUMN expires_at;
    ALTER TABLE credential_entries DROP COLUMN expiry_notice_for;
    DROP TABLE credential_settings;
    UPDATE router_state SET value='96' WHERE key='schema_version';`);
  old.close();
  for (let i = 0; i < 2; i++) {
    db.initDatabase();
    expect(db.getRouterState('schema_version')).toBe(
      String(db.CURRENT_SCHEMA_VERSION),
    );
    expect(vault.listCredentialApps('preserved')[0]).toMatchObject({
      login_helper: null,
      entries,
    });
    expect(settings.storedCredentialSyncRoots()).toBeUndefined();
    expect(vault.credentialAudit('preserved')).toEqual(audits);
    const check = new Database(path.join(tmp, 'db', 'messages.db'));
    expect(
      check.prepare('SELECT encrypted_value FROM credential_entries').get(),
    ).toEqual(sealed);
    expect(check.pragma('foreign_key_check')).toEqual([]);
    expect(() =>
      check.exec("UPDATE credential_audit SET action='bad'"),
    ).toThrow('append-only');
    check.close();
    db.closeDatabase();
  }
});
