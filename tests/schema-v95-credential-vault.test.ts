import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import Database from 'better-sqlite3';
import { afterAll, expect, test, vi } from 'vitest';
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'schema-v95-vault-'));
vi.mock('../src/config.js', async (original) => ({
  ...(await original<typeof import('../src/config.js')>()),
  DATA_DIR: tmp,
  STORE_DIR: path.join(tmp, 'db'),
  GROUPS_DIR: path.join(tmp, 'groups'),
}));
const db = await import('../src/db.js');
afterAll(() => {
  db.closeDatabase();
  fs.rmSync(tmp, { recursive: true, force: true });
});
test('v94 upgrades idempotently without losing existing users; audit is append-only', () => {
  db.initDatabase();
  const now = new Date().toISOString();
  db.createUser({
    id: 'preserved',
    username: 'preserved',
    password_hash: 'not-a-password',
    display_name: 'Preserved',
    role: 'member',
    status: 'active',
    created_at: now,
    updated_at: now,
  });
  db.closeDatabase();
  const legacy = new Database(path.join(tmp, 'db', 'messages.db'));
  legacy.exec(`DROP TABLE credential_entries; DROP TABLE credential_apps; DROP TABLE credential_audit; DROP TABLE native_pair_codes;
    UPDATE router_state SET value='94' WHERE key='schema_version';`);
  legacy.close();
  db.initDatabase();
  expect(db.getRouterState('schema_version')).toBe(
    String(db.CURRENT_SCHEMA_VERSION),
  );
  expect(db.getUserById('preserved')).toBeDefined();
  const store = new Database(path.join(tmp, 'db', 'messages.db'));
  store
    .prepare(
      'INSERT INTO credential_audit(user_id,actor,app_id,action,created_at) VALUES(?,?,?,?,?)',
    )
    .run('preserved', 'preserved', 'deleted-app', 'app_delete', now);
  expect(() =>
    store.exec("UPDATE credential_audit SET action='changed'"),
  ).toThrow('append-only');
  expect(() => store.exec('DELETE FROM credential_audit')).toThrow(
    'append-only',
  );
  store.close();
  db.closeDatabase();
  db.initDatabase();
  expect(db.getUserById('preserved')).toBeDefined();
});
