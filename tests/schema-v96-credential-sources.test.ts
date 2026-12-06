import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import Database from 'better-sqlite3';
import { afterAll, expect, test, vi } from 'vitest';
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'schema-v96-sources-'));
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
test('v95 upgrades idempotently, preserving encrypted values, exposure and append-only audit', () => {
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
    value: 'migration-test-token',
    expose_to_agents: true,
    env_var_name: 'SERVICE_TOKEN',
  });
  const before = vault.listCredentialApps('preserved')[0].entries[0];
  const audits = vault.credentialAudit('preserved');
  db.closeDatabase();
  const legacy = new Database(path.join(tmp, 'db', 'messages.db'));
  const encrypted = legacy
    .prepare('SELECT encrypted_value FROM credential_entries')
    .get();
  legacy.exec(`DROP INDEX idx_credential_entries_source;
    ALTER TABLE credential_entries DROP COLUMN source_id;
    ALTER TABLE credential_entries DROP COLUMN source_key;
    ALTER TABLE credential_entries DROP COLUMN source_mapping;
    ALTER TABLE credential_entries DROP COLUMN source_missing;
    DROP TABLE credential_sources;
    UPDATE router_state SET value='95' WHERE key='schema_version';`);
  legacy.close();
  for (let i = 0; i < 2; i++) {
    db.initDatabase();
    expect(db.getRouterState('schema_version')).toBe(
      String(db.CURRENT_SCHEMA_VERSION),
    );
    expect(vault.listCredentialApps('preserved')[0].entries[0]).toMatchObject({
      ...before,
      source_id: null,
      source_key: null,
      source_missing: false,
    });
    expect(vault.credentialAudit('preserved')).toEqual(audits);
    expect(vault.listCredentialSources('preserved', app.id)).toEqual([]);
    const check = new Database(path.join(tmp, 'db', 'messages.db'));
    expect(
      check.prepare('SELECT encrypted_value FROM credential_entries').get(),
    ).toEqual(encrypted);
    expect(() =>
      check.exec("UPDATE credential_audit SET action='bad'"),
    ).toThrow('append-only');
    expect(check.pragma('foreign_key_check')).toEqual([]);
    check.close();
    db.closeDatabase();
  }
});
