import path from 'node:path';
import crypto from 'node:crypto';
import type Database from 'better-sqlite3';
import {
  decryptCredential,
  encryptCredential,
  VAULT_KEY_ID,
} from './credential-crypto.js';
import { registerCredentialSecret } from './credential-redaction.js';

let vaultKeyFile: string | undefined;
let database: Database.Database | null = null;
function db(): Database.Database {
  if (!database) throw new Error('Credential store is not initialized');
  return database;
}

/** v95: owner-scoped vault, append-only audit, and hashed native pairing codes. */
export function initCredentialStore(
  connection: Database.Database | null,
  dataDir?: string,
): void {
  vaultKeyFile = dataDir
    ? path.join(dataDir, 'config', 'credential-vault.key')
    : undefined;
  database = connection;
  if (!connection) return;
  connection.exec(`
    CREATE TABLE IF NOT EXISTS credential_apps (
      id TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      name TEXT NOT NULL, slug TEXT NOT NULL, icon TEXT, url TEXT, notes TEXT NOT NULL DEFAULT '',
      created_at TEXT NOT NULL, updated_at TEXT NOT NULL, UNIQUE(user_id, slug)
    );
    CREATE TABLE IF NOT EXISTS credential_entries (
      id TEXT PRIMARY KEY, app_id TEXT NOT NULL REFERENCES credential_apps(id) ON DELETE CASCADE,
      key TEXT NOT NULL, encrypted_value TEXT NOT NULL, key_id TEXT NOT NULL,
      expose_to_agents INTEGER NOT NULL DEFAULT 0 CHECK(expose_to_agents IN (0,1)),
      env_var_name TEXT, updated_at TEXT NOT NULL, updated_by TEXT NOT NULL,
      UNIQUE(app_id, key)
    );
    CREATE TABLE IF NOT EXISTS credential_audit (
      id INTEGER PRIMARY KEY AUTOINCREMENT, user_id TEXT NOT NULL, actor TEXT NOT NULL,
      app_id TEXT NOT NULL, entry_key TEXT, action TEXT NOT NULL, created_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_credential_audit_owner ON credential_audit(user_id, id);
    CREATE TRIGGER IF NOT EXISTS credential_audit_no_update BEFORE UPDATE ON credential_audit
      BEGIN SELECT RAISE(ABORT, 'Credential audit is append-only'); END;
    CREATE TRIGGER IF NOT EXISTS credential_audit_no_delete BEFORE DELETE ON credential_audit
      BEGIN SELECT RAISE(ABORT, 'Credential audit is append-only'); END;
    CREATE TABLE IF NOT EXISTS native_pair_codes (
      code_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      expires_at INTEGER NOT NULL
    );
  `);
}
export interface CredentialApp {
  id: string;
  user_id: string;
  name: string;
  slug: string;
  icon: string | null;
  url: string | null;
  notes: string;
  created_at: string;
  updated_at: string;
}
interface Entry {
  id: string;
  app_id: string;
  key: string;
  encrypted_value: string;
  key_id: string;
  expose_to_agents: number;
  env_var_name: string | null;
  updated_at: string;
  updated_by: string;
}
export interface EntryInput {
  value?: string;
  expose_to_agents?: boolean;
  env_var_name?: string | null;
}
export type AppInput = Pick<CredentialApp, 'name' | 'slug'> &
  Partial<Pick<CredentialApp, 'icon' | 'url' | 'notes'>>;
export class CredentialNotFound extends Error {
  constructor() {
    super('Credential not found');
  }
}
function audit(
  user: string,
  actor: string,
  app: string,
  key: string | null,
  action: string,
): void {
  db()
    .prepare(
      'INSERT INTO credential_audit (user_id,actor,app_id,entry_key,action,created_at) VALUES (?,?,?,?,?,?)',
    )
    .run(user, actor, app, key, action, new Date().toISOString());
}
export function getCredentialApp(user: string, id: string): CredentialApp {
  const app = db()
    .prepare('SELECT * FROM credential_apps WHERE user_id=? AND id=?')
    .get(user, id) as CredentialApp | undefined;
  if (!app) throw new CredentialNotFound();
  return app;
}
function entries(appId: string): Entry[] {
  return db()
    .prepare('SELECT * FROM credential_entries WHERE app_id=? ORDER BY key')
    .all(appId) as Entry[];
}
export function listCredentialApps(user: string) {
  const apps = db()
    .prepare('SELECT * FROM credential_apps WHERE user_id=? ORDER BY name, id')
    .all(user) as CredentialApp[];
  return apps.map((app) => ({
    ...app,
    entries: entries(app.id).map(
      ({ encrypted_value: _value, key_id: _key, ...entry }) => ({
        ...entry,
        expose_to_agents: !!entry.expose_to_agents,
        masked_value: '••••••••',
      }),
    ),
  }));
}
export function createCredentialApp(
  user: string,
  input: AppInput,
): CredentialApp {
  return db().transaction(() => {
    const id = crypto.randomUUID(),
      now = new Date().toISOString();
    db()
      .prepare(
        'INSERT INTO credential_apps (id,user_id,name,slug,icon,url,notes,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?)',
      )
      .run(
        id,
        user,
        input.name,
        input.slug,
        input.icon ?? null,
        input.url ?? null,
        input.notes ?? '',
        now,
        now,
      );
    audit(user, user, id, null, 'app_create');
    return getCredentialApp(user, id);
  })();
}
export function updateCredentialApp(
  user: string,
  id: string,
  input: Partial<AppInput>,
): void {
  db().transaction(() => {
    const app = { ...getCredentialApp(user, id), ...input };
    db()
      .prepare(
        'UPDATE credential_apps SET name=?,slug=?,icon=?,url=?,notes=?,updated_at=? WHERE id=? AND user_id=?',
      )
      .run(
        app.name,
        app.slug,
        app.icon,
        app.url,
        app.notes,
        new Date().toISOString(),
        id,
        user,
      );
    audit(user, user, id, null, 'app_update');
  })();
}
export function deleteCredentialApp(user: string, id: string): void {
  db().transaction(() => {
    getCredentialApp(user, id);
    db().prepare('DELETE FROM credential_entries WHERE app_id=?').run(id);
    db()
      .prepare('DELETE FROM credential_apps WHERE id=? AND user_id=?')
      .run(id, user);
    audit(user, user, id, null, 'app_delete');
  })();
}
/** Upsert by key; metadata-only updates preserve the encrypted value. */
export function putCredentialEntry(
  user: string,
  appId: string,
  key: string,
  input: EntryInput,
): void {
  db().transaction(() => {
    getCredentialApp(user, appId);
    const previous = db()
      .prepare('SELECT * FROM credential_entries WHERE app_id=? AND key=?')
      .get(appId, key) as Entry | undefined;
    if (!previous && input.value === undefined)
      throw new Error('Value required');
    const id = previous?.id ?? crypto.randomUUID();
    const sealed =
      input.value === undefined
        ? previous!.encrypted_value
        : encryptCredential(
            input.value,
            `${user}:${appId}:${id}`,
            vaultKeyFile,
          );
    const now = new Date().toISOString();
    db()
      .prepare(
        `INSERT INTO credential_entries (id,app_id,key,encrypted_value,key_id,expose_to_agents,env_var_name,updated_at,updated_by)
      VALUES (?,?,?,?,?,?,?,?,?) ON CONFLICT(app_id,key) DO UPDATE SET encrypted_value=excluded.encrypted_value,
      key_id=excluded.key_id, expose_to_agents=excluded.expose_to_agents, env_var_name=excluded.env_var_name,
      updated_at=excluded.updated_at,updated_by=excluded.updated_by`,
      )
      .run(
        id,
        appId,
        key,
        sealed,
        VAULT_KEY_ID,
        input.expose_to_agents === undefined
          ? (previous?.expose_to_agents ?? 0)
          : Number(input.expose_to_agents),
        input.env_var_name === undefined
          ? (previous?.env_var_name ?? null)
          : input.env_var_name,
        now,
        user,
      );
    db()
      .prepare('UPDATE credential_apps SET updated_at=? WHERE id=?')
      .run(now, appId);
    audit(user, user, appId, key, previous ? 'entry_update' : 'entry_create');
  })();
}
function getEntry(user: string, appId: string, id: string): Entry {
  getCredentialApp(user, appId);
  const entry = db()
    .prepare('SELECT * FROM credential_entries WHERE app_id=? AND id=?')
    .get(appId, id) as Entry | undefined;
  if (!entry) throw new CredentialNotFound();
  return entry;
}
export function updateCredentialEntry(
  user: string,
  appId: string,
  id: string,
  input: EntryInput,
): void {
  putCredentialEntry(user, appId, getEntry(user, appId, id).key, input);
}
export function deleteCredentialEntry(
  user: string,
  appId: string,
  id: string,
): void {
  db().transaction(() => {
    const entry = getEntry(user, appId, id);
    db()
      .prepare('DELETE FROM credential_entries WHERE app_id=? AND id=?')
      .run(appId, id);
    db()
      .prepare('UPDATE credential_apps SET updated_at=? WHERE id=?')
      .run(new Date().toISOString(), appId);
    audit(user, user, appId, entry.key, 'entry_delete');
  })();
}
function readValue(
  user: string,
  entry: Entry,
  actor: string,
  action: string,
): string {
  const value = decryptCredential(
    entry.encrypted_value,
    `${user}:${entry.app_id}:${entry.id}`,
    entry.key_id,
    vaultKeyFile,
  );
  audit(user, actor, entry.app_id, entry.key, action);
  registerCredentialSecret(value);
  return value;
}
export function revealCredential(
  user: string,
  appId: string,
  id: string,
): string {
  return readValue(user, getEntry(user, appId, id), user, 'reveal');
}
/** Replace the app's complete set atomically; an empty map clears it. */
export function bulkCredentialValues(
  user: string,
  appId: string,
  values: Record<string, string>,
): void {
  db().transaction(() => {
    getCredentialApp(user, appId);
    for (const entry of entries(appId))
      if (!Object.hasOwn(values, entry.key))
        deleteCredentialEntry(user, appId, entry.id);
    for (const [key, value] of Object.entries(values))
      putCredentialEntry(user, appId, key, { value });
    audit(user, user, appId, null, 'bulk_update');
  })();
}
export function credentialAudit(
  user: string,
  appId?: string,
  before = Number.MAX_SAFE_INTEGER,
) {
  if (appId) getCredentialApp(user, appId);
  return db()
    .prepare(
      'SELECT * FROM credential_audit WHERE user_id=? AND (? IS NULL OR app_id=?) AND id<? ORDER BY id DESC LIMIT 100',
    )
    .all(user, appId ?? null, appId ?? null, before);
}
export function listAgentCredentials(user: string) {
  return listCredentialApps(user)
    .map((app) => ({
      app: app.slug,
      name: app.name,
      keys: app.entries.filter((e) => e.expose_to_agents).map((e) => e.key),
    }))
    .filter((app) => app.keys.length);
}
export function getAgentCredential(
  user: string,
  app: string,
  key: string,
  actor: string,
): string {
  const row = db()
    .prepare(
      `SELECT e.* FROM credential_entries e JOIN credential_apps a ON a.id=e.app_id
    WHERE a.user_id=? AND a.slug=? AND e.key=? AND e.expose_to_agents=1`,
    )
    .get(user, app, key) as Entry | undefined;
  if (!row) throw new CredentialNotFound();
  return readValue(user, row, actor, 'agent_read');
}
export function credentialEnvironment(
  user: string,
  actor: string,
): Record<string, string> {
  if (!database) return {}; // No bound vault: optional injection releases nothing.
  const result: Record<string, string> = Object.create(null);
  const rows = db()
    .prepare(
      `SELECT e.* FROM credential_entries e JOIN credential_apps a ON a.id=e.app_id JOIN users u ON u.id=a.user_id
    WHERE a.user_id=? AND u.status='active' AND u.role!='guest' AND e.expose_to_agents=1 AND e.env_var_name IS NOT NULL ORDER BY a.slug,e.key`,
    )
    .all(user) as Entry[];
  for (const row of rows) {
    if (!isCredentialEnvName(row.env_var_name!))
      throw new Error('Invalid credential environment name');
    if (Object.hasOwn(result, row.env_var_name!))
      throw new Error('Duplicate credential environment name');
    const value = readValue(user, row, actor, 'env_inject');
    if (value.includes('\0'))
      throw new Error('Credential environment value contains NUL');
    result[row.env_var_name!] = value;
  }
  return result;
}
/** Credentials must never override runner, loader, provider, or IPC security settings. */
export function isCredentialEnvName(name: string): boolean {
  const normalized = name.toUpperCase();
  return (
    /^[A-Za-z_][A-Za-z0-9_]{0,127}$/.test(name) &&
    !/^(?:HAPPYCLAW|CLAUDE|ANTHROPIC|CODEX|OPENAI|NODE|NPM|LD|DYLD|BASH|ZSH|ENV|AUTO_COMPACT|MCP|SDK|GIT|PYTHON|RUBY|PERL|XDG|WEB|DOCKER|CONTAINER)(?:_|$)/.test(
      normalized,
    ) &&
    ![
      'PATH',
      'HOME',
      'SHELL',
      'USER',
      'LOGNAME',
      'TMPDIR',
      'TMP',
      'TEMP',
      'IFS',
      'CDPATH',
      'BASH_ENV',
      'NODE_OPTIONS',
      'NODE_PATH',
      'SSL_CERT_FILE',
      'SSL_CERT_DIR',
      'HTTP_PROXY',
      'HTTPS_PROXY',
      'ALL_PROXY',
      'NO_PROXY',
      'HISTFILE',
    ].includes(normalized)
  );
}
export function createNativePairCode(user: string, now = Date.now()) {
  const code = crypto.randomBytes(16).toString('hex'),
    expires_at = now + 5 * 60_000;
  db().transaction(() => {
    db()
      .prepare('DELETE FROM native_pair_codes WHERE expires_at<=? OR user_id=?')
      .run(now, user);
    db()
      .prepare('INSERT INTO native_pair_codes VALUES (?,?,?)')
      .run(hashPairCode(code), user, expires_at);
  })();
  return { code, expires_at: new Date(expires_at).toISOString() };
}
function hashPairCode(code: string): string {
  return crypto.createHash('sha256').update(code).digest('hex');
}
/** DELETE RETURNING makes redemption single-use even with concurrent processes. */
export function redeemNativePairCode(
  code: string,
  now = Date.now(),
): string | null {
  const row = db()
    .prepare(
      'DELETE FROM native_pair_codes WHERE code_hash=? RETURNING user_id,expires_at',
    )
    .get(hashPairCode(code)) as
    | { user_id: string; expires_at: number }
    | undefined;
  return row && row.expires_at > now ? row.user_id : null;
}
