import { bindCredentialSettings } from './credential-sync-settings.js';
import path from 'node:path';
import fs from 'node:fs';
import { DATA_DIR } from './data-directory.js';
import {
  CredentialSourceError,
  credentialFileHash,
  parseSourceFile,
  readCredentialSource,
  rewriteSourceFile,
  validateCredentialSourcePath,
  writeCredentialSource,
  type SourceFormat,
  type SourceEdit,
} from './credential-source-file.js';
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
let sourceDataDir = DATA_DIR;
let syncingSource = false;
let batchingEntries = false;
function db(): Database.Database {
  if (!database) throw new Error('Credential store is not initialized');
  return database;
}

/** v95: owner-scoped vault, append-only audit, and hashed native pairing codes. */
export function initCredentialStore(
  connection: Database.Database | null,
  dataDir?: string,
): void {
  stopCredentialSourceWatchers();
  sourceDataDir = dataDir ?? DATA_DIR;
  vaultKeyFile = dataDir
    ? path.join(dataDir, 'config', 'credential-vault.key')
    : undefined;
  database = connection;
  bindCredentialSettings(connection);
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
  connection.exec(
    `CREATE TABLE IF NOT EXISTS credential_settings(key TEXT PRIMARY KEY,value TEXT NOT NULL);`,
  );
  const appColumns = connection
    .prepare('PRAGMA table_info(credential_apps)')
    .all() as Array<{ name: string }>;
  if (!appColumns.some((c) => c.name === 'login_helper'))
    connection.exec('ALTER TABLE credential_apps ADD COLUMN login_helper TEXT');
  // v96: additive and idempotent for both fresh databases and v95 upgrades.
  connection.exec(`CREATE TABLE IF NOT EXISTS credential_sources (
    id TEXT PRIMARY KEY, app_id TEXT NOT NULL REFERENCES credential_apps(id) ON DELETE CASCADE,
    path TEXT NOT NULL UNIQUE, format TEXT NOT NULL CHECK(format IN ('dotenv','json')),
    key_prefix TEXT, created_at TEXT NOT NULL, last_synced_at TEXT, last_error TEXT, last_file_hash TEXT
  );`);
  const columns = connection
    .prepare('PRAGMA table_info(credential_entries)')
    .all() as Array<{ name: string }>;
  for (const [name, type] of [
    ['source_id', 'TEXT REFERENCES credential_sources(id) ON DELETE SET NULL'],
    ['source_key', 'TEXT'],
    ['expires_at', 'TEXT'],
    ['expiry_notice_for', 'TEXT'],
    // NULL means no explicit preference; auto/off both override pairing.
    ['expiry_alert', "TEXT CHECK(expiry_alert IN ('auto','off'))"],
    ['source_mapping', 'TEXT'],
    [
      'source_missing',
      'INTEGER NOT NULL DEFAULT 0 CHECK(source_missing IN (0,1))',
    ],
  ])
    if (!columns.some((column) => column.name === name))
      connection.exec(
        `ALTER TABLE credential_entries ADD COLUMN ${name} ${type}`,
      );
  connection.exec(
    'CREATE INDEX IF NOT EXISTS idx_credential_entries_source ON credential_entries(source_id)',
  );
  // Backfill only when adding the expiry column; ciphertext and audit remain untouched.
  // An unavailable key must not create a new key or prevent the schema upgrade.
  if (
    !columns.some((column) => column.name === 'expires_at') &&
    fs.existsSync(
      vaultKeyFile ?? path.join(DATA_DIR, 'config', 'credential-vault.key'),
    )
  ) {
    const previous = connection
      .prepare(
        'SELECT e.*,a.user_id FROM credential_entries e JOIN credential_apps a ON a.id=e.app_id',
      )
      .all() as Array<Entry & { user_id: string }>;
    connection.transaction(() => {
      for (const entry of previous) {
        try {
          connection
            .prepare('UPDATE credential_entries SET expires_at=? WHERE id=?')
            .run(jwtExpiry(decryptEntry(entry.user_id, entry)), entry.id);
        } catch {
          /* inaccessible legacy entry; recompute on its next value replacement */
        }
      }
    })();
  }
}
export interface CredentialApp {
  id: string;
  user_id: string;
  name: string;
  slug: string;
  icon: string | null;
  url: string | null;
  notes: string;
  login_helper: string | null;
  created_at: string;
  updated_at: string;
}
interface Entry {
  expiry_alert: 'auto' | 'off' | null;
  expiry_notice_for: string | null;
  expires_at: string | null;
  source_id: string | null;
  source_key: string | null;
  source_mapping: string | null;
  source_missing: number;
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
  expiry_alert?: 'auto' | 'off';
  expires_at?: string | null;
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
export function listCredentialApps(user: string, isAdmin = false) {
  const now = Date.now();
  const apps = db()
    .prepare('SELECT * FROM credential_apps WHERE user_id=? ORDER BY name, id')
    .all(user) as CredentialApp[];
  return apps
    .map((app) => {
      const appEntries = entries(app.id);
      const visibleEntries = appEntries.map(
        ({
          encrypted_value: _value,
          key_id: _key,
          source_mapping: _mapping,
          expiry_notice_for: _notice,
          ...entry
        }) => {
          const effective = effectiveExpiryAlert(entry, appEntries, now);
          return {
            ...entry,
            expiry_alert: entry.expiry_alert ?? 'auto',
            expiry_alert_effective: effective,
            ...expiryState(entry.expires_at, effective, now),
            expose_to_agents: !!entry.expose_to_agents,
            source_missing: !!entry.source_missing,
            masked_value: '••••••••',
          };
        },
      );
      return {
        ...app,
        login_helper: app.login_helper
          ? (() => {
              const helper = JSON.parse(app.login_helper) as LoginHelper;
              return isAdmin
                ? helper
                : {
                    timeout_seconds: helper.timeout_seconds,
                    ...(helper.methods ? { methods: helper.methods } : {}),
                  };
            })()
          : null,
        expires_at:
          appEntries
            .map((e) => e.expires_at)
            .filter((d): d is string => !!d)
            .sort()[0] ?? null,
        expired: visibleEntries.some((entry) => entry.expired),
        expiring_soon: visibleEntries.some((entry) => entry.expiring_soon),
        sources: listCredentialSources(user, app.id),
        entries: visibleEntries,
      };
    })
    .sort(
      (a, b) =>
        Number(b.expired || b.expiring_soon) -
        Number(a.expired || a.expiring_soon),
    );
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
  getCredentialApp(user, id);
  if (listCredentialSources(user, id).length)
    throw new CredentialSourceError('SOURCE_UNLINK_REQUIRED');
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
  const finishWrites =
    !syncingSource && !batchingEntries && input.value !== undefined
      ? writeLinkedEntries(user, appId, new Map([[key, input.value]]))
      : () => {};
  db().transaction(() => {
    finishWrites();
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
    if (input.expiry_alert !== undefined)
      db()
        .prepare('UPDATE credential_entries SET expiry_alert=? WHERE id=?')
        .run(input.expiry_alert, id);
    if (!syncingSource)
      audit(user, user, appId, key, previous ? 'entry_update' : 'entry_create');
    if (input.value !== undefined)
      db()
        .prepare('UPDATE credential_entries SET expires_at=? WHERE id=?')
        .run(
          input.expires_at
            ? new Date(input.expires_at).toISOString()
            : jwtExpiry(input.value),
          id,
        );
    const current = db()
      .prepare('SELECT * FROM credential_entries WHERE id=?')
      .get(id) as Entry;
    if (current.expose_to_agents)
      registerCredentialSecret(decryptEntry(user, current));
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
  const target = getEntry(user, appId, id);
  const finishWrites = !batchingEntries
    ? writeLinkedEntries(user, appId, new Map([[target.key, undefined]]))
    : () => {};
  db().transaction(() => {
    finishWrites();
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
  const value = decryptEntry(user, entry);
  audit(user, actor, entry.app_id, entry.key, action);
  registerCredentialSecret(value);
  return value;
}
function decryptEntry(user: string, entry: Entry): string {
  return decryptCredential(
    entry.encrypted_value,
    `${user}:${entry.app_id}:${entry.id}`,
    entry.key_id,
    vaultKeyFile,
  );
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
  getCredentialApp(user, appId);
  const edits = new Map<string, string | undefined>(Object.entries(values));
  for (const entry of entries(appId))
    if (!Object.hasOwn(values, entry.key)) edits.set(entry.key, undefined);
  const finishWrites = writeLinkedEntries(user, appId, edits);
  batchingEntries = true;
  try {
    db().transaction(() => {
      finishWrites();
      getCredentialApp(user, appId);
      for (const entry of entries(appId))
        if (!Object.hasOwn(values, entry.key))
          deleteCredentialEntry(user, appId, entry.id);
      for (const [key, value] of Object.entries(values))
        putCredentialEntry(user, appId, key, { value });
      audit(user, user, appId, null, 'bulk_update');
    })();
  } finally {
    batchingEntries = false;
  }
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
      keys: app.entries
        .filter((e) => e.expose_to_agents && !e.source_missing)
        .map((e) => e.key),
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
    WHERE a.user_id=? AND a.slug=? AND e.key=? AND e.expose_to_agents=1 AND e.source_missing=0`,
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
    WHERE a.user_id=? AND u.status='active' AND u.role!='guest' AND e.expose_to_agents=1 AND e.source_missing=0 AND e.env_var_name IS NOT NULL ORDER BY a.slug,e.key`,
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

export interface CredentialSource {
  id: string;
  app_id: string;
  path: string;
  format: SourceFormat;
  key_prefix: string | null;
  created_at: string;
  last_synced_at: string | null;
  last_error: string | null;
  last_file_hash: string | null;
}
export function listCredentialSources(
  user: string,
  appId: string,
): CredentialSource[] {
  getCredentialApp(user, appId);
  return db()
    .prepare(
      'SELECT * FROM credential_sources WHERE app_id=? ORDER BY created_at,id',
    )
    .all(appId) as CredentialSource[];
}
function getSource(user: string, appId: string, id: string): CredentialSource {
  const source = listCredentialSources(user, appId).find(
    (item) => item.id === id,
  );
  if (!source) throw new CredentialNotFound();
  return source;
}
function sourceFailure(error: unknown): string {
  return error instanceof CredentialSourceError
    ? error.code
    : 'SOURCE_UNREADABLE';
}
export function syncCredentialSource(
  user: string,
  appId: string,
  id: string,
  roots?: string | string[],
): CredentialSource {
  const source = getSource(user, appId, id);
  try {
    const { content } = readCredentialSource(source.path, roots, sourceDataDir);
    const hash = credentialFileHash(content);
    const now = new Date().toISOString();
    if (hash === source.last_file_hash) {
      for (const entry of entries(appId))
        if (
          entry.source_id === id &&
          entry.expose_to_agents &&
          !entry.source_missing
        )
          registerCredentialSecret(decryptEntry(user, entry));
      db()
        .prepare(
          'UPDATE credential_sources SET last_synced_at=?,last_error=NULL WHERE id=?',
        )
        .run(now, id);
      return getSource(user, appId, id);
    }
    const parsed = parseSourceFile(content, source.format);
    const incoming = parsed.map((item) => ({
      ...item,
      vaultKey: (source.key_prefix ?? '') + item.key,
    }));
    if (incoming.some((item) => item.vaultKey.length > 128))
      throw new CredentialSourceError('SOURCE_INVALID_ENTRIES');
    const previous = entries(appId);
    if (
      incoming.some((item) =>
        previous.some(
          (entry) =>
            entry.key === item.vaultKey &&
            entry.source_id &&
            entry.source_id !== id,
        ),
      )
    )
      throw new CredentialSourceError('SOURCE_KEY_COLLISION');
    db().transaction(() => {
      syncingSource = true;
      try {
        for (const item of incoming) {
          const old = previous.find((entry) => entry.key === item.vaultKey);
          const changed =
            !old ||
            decryptEntry(user, old) !== item.value ||
            !!old.source_missing ||
            old.source_id !== id ||
            old.source_mapping !== JSON.stringify(item.mapping);
          if (changed) {
            putCredentialEntry(user, appId, item.vaultKey, {
              value: item.value,
            });
            db()
              .prepare(
                'UPDATE credential_entries SET source_id=?,source_key=?,source_mapping=?,source_missing=0 WHERE app_id=? AND key=?',
              )
              .run(
                id,
                item.mapping.key,
                JSON.stringify(item.mapping),
                appId,
                item.vaultKey,
              );
            audit(user, 'source', appId, item.vaultKey, 'source_sync');
          }
          // Register exposed refreshes even before the next release to an agent.
          if (old?.expose_to_agents) registerCredentialSecret(item.value);
        }
        for (const old of previous)
          if (
            old.source_id === id &&
            !old.source_missing &&
            !incoming.some((item) => item.vaultKey === old.key)
          ) {
            db()
              .prepare(
                'UPDATE credential_entries SET source_missing=1,updated_at=?,updated_by=? WHERE id=?',
              )
              .run(now, 'source', old.id);
            audit(user, 'source', appId, old.key, 'source_sync');
          }
        db()
          .prepare(
            'UPDATE credential_sources SET last_file_hash=?,last_synced_at=?,last_error=NULL WHERE id=?',
          )
          .run(hash, now, id);
      } finally {
        syncingSource = false;
      }
    })();
    return getSource(user, appId, id);
  } catch (error) {
    db()
      .prepare('UPDATE credential_sources SET last_error=? WHERE id=?')
      .run(
        sourceFailure(error) === 'SOURCE_DISABLED'
          ? 'SOURCE_OUTSIDE_ROOTS'
          : sourceFailure(error),
        id,
      );
    throw error instanceof CredentialSourceError
      ? error
      : new CredentialSourceError('SOURCE_UNREADABLE');
  }
}
/** Caller enforces admin. Canonical paths are globally unique to avoid competing writers. */
export function createCredentialSource(
  user: string,
  appId: string,
  input: { path: string; format: SourceFormat; key_prefix?: string },
  roots?: string | string[],
): CredentialSource {
  getCredentialApp(user, appId);
  const file = validateCredentialSourcePath(input.path, roots, sourceDataDir);
  const existing = db()
    .prepare('SELECT * FROM credential_sources WHERE path=?')
    .get(file) as CredentialSource | undefined;
  if (existing) {
    if (
      existing.app_id !== appId ||
      existing.format !== input.format ||
      (existing.key_prefix ?? '') !== (input.key_prefix ?? '')
    )
      throw new CredentialSourceError('SOURCE_ALREADY_LINKED');
    return syncCredentialSource(user, appId, existing.id, roots);
  }
  const id = crypto.randomUUID();
  db().transaction(() => {
    db()
      .prepare(
        'INSERT INTO credential_sources(id,app_id,path,format,key_prefix,created_at) VALUES(?,?,?,?,?,?)',
      )
      .run(
        id,
        appId,
        file,
        input.format,
        input.key_prefix ?? null,
        new Date().toISOString(),
      );
    syncCredentialSource(user, appId, id, roots);
    audit(user, user, appId, null, 'source_create');
  })();
  reconcileSourceWatchers();
  return getSource(user, appId, id);
}
export function deleteCredentialSource(
  user: string,
  appId: string,
  id: string,
): void {
  getSource(user, appId, id);
  db().transaction(() => {
    // Unlink keeps the latest encrypted values and their exposure settings.
    db()
      .prepare(
        'UPDATE credential_entries SET source_id=NULL,source_key=NULL,source_mapping=NULL,source_missing=0 WHERE source_id=?',
      )
      .run(id);
    db().prepare('DELETE FROM credential_sources WHERE id=?').run(id);
    audit(user, user, appId, null, 'source_delete');
  })();
  reconcileSourceWatchers();
}
/** Check every source before any bulk write; conflict import must survive the rejected edit. */
function writeLinkedEntries(
  user: string,
  appId: string,
  values: Map<string, string | undefined>,
): () => void {
  getCredentialApp(user, appId);
  const linked = entries(appId).filter(
    (entry) => entry.source_id && values.has(entry.key),
  );
  const plans: Array<{
    source: CredentialSource;
    content: string;
    edits: SourceEdit[];
  }> = [];
  let conflict = false;
  for (const source of listCredentialSources(user, appId)) {
    const affected = linked.filter((entry) => entry.source_id === source.id);
    if (!affected.length) continue;
    let content: string;
    try {
      content = readCredentialSource(
        source.path,
        undefined,
        sourceDataDir,
      ).content;
    } catch (error) {
      const code = sourceFailure(error);
      db()
        .prepare('UPDATE credential_sources SET last_error=? WHERE id=?')
        .run(code, source.id);
      throw new CredentialSourceError(code);
    }
    if (credentialFileHash(content) !== source.last_file_hash) {
      try {
        syncCredentialSource(user, appId, source.id);
      } catch {
        /* last_error preserves safe error code; old values stay intact */
      }
      for (const entry of affected)
        audit(user, user, appId, entry.key, 'source_conflict');
      conflict = true;
    } else
      plans.push({
        source,
        content,
        edits: affected.map((entry) => ({
          mapping: JSON.parse(entry.source_mapping!),
          value: values.get(entry.key),
        })),
      });
  }
  if (conflict) throw new CredentialSourceError('SOURCE_CHANGED');
  const outputs = plans.map((plan) => ({
    ...plan,
    output: rewriteSourceFile(plan.content, plan.source.format, plan.edits),
  }));
  // Validate generated output before touching files (including JSON type reversibility).
  for (const plan of outputs) parseSourceFile(plan.output, plan.source.format);
  for (const plan of outputs) {
    try {
      writeCredentialSource(
        plan.source.path,
        plan.output,
        plan.source.last_file_hash!,
        undefined,
        sourceDataDir,
      );
    } catch (error) {
      if (
        error instanceof CredentialSourceError &&
        error.code === 'SOURCE_CHANGED'
      ) {
        try {
          syncCredentialSource(user, appId, plan.source.id);
        } catch {
          /* safe error persisted */
        }
        for (const entry of linked.filter(
          (entry) => entry.source_id === plan.source.id,
        ))
          audit(user, user, appId, entry.key, 'source_conflict');
      }
      // Earlier files may already have been replaced. Reconcile them before rejecting
      // so a partial multi-file write cannot leave the vault stale behind a new hash.
      for (const output of outputs) {
        try {
          syncCredentialSource(user, appId, output.source.id);
        } catch {
          /* safe status persisted */
        }
      }
      throw error instanceof CredentialSourceError
        ? error
        : new CredentialSourceError('SOURCE_UNREADABLE');
    }
  }
  // Commit hashes in the SAME SQLite transaction as the user's entry mutations.
  return () => {
    for (const plan of outputs) {
      db()
        .prepare(
          'UPDATE credential_sources SET last_file_hash=?,last_synced_at=?,last_error=NULL WHERE id=?',
        )
        .run(
          credentialFileHash(plan.output),
          new Date().toISOString(),
          plan.source.id,
        );
      for (const entry of linked.filter(
        (entry) =>
          entry.source_id === plan.source.id &&
          values.get(entry.key) !== undefined,
      ))
        db()
          .prepare('UPDATE credential_entries SET source_missing=0 WHERE id=?')
          .run(entry.id);
    }
  };
}

let sourceRescan: ReturnType<typeof setInterval> | undefined;
const sourceWatchers = new Map<string, fs.FSWatcher>();
const sourceDebounces = new Map<string, ReturnType<typeof setTimeout>>();
function allSources(): Array<CredentialSource & { user_id: string }> {
  return db()
    .prepare(
      'SELECT s.*,a.user_id FROM credential_sources s JOIN credential_apps a ON a.id=s.app_id',
    )
    .all() as Array<CredentialSource & { user_id: string }>;
}
function safeSync(source: CredentialSource & { user_id: string }): void {
  try {
    syncCredentialSource(source.user_id, source.app_id, source.id);
  } catch {
    /* status stored; never log file contents or parser errors */
  }
}
function reconcileSourceWatchers(): void {
  if (!sourceRescan) return;
  const sources = allSources();
  for (const [id, watcher] of sourceWatchers)
    if (!sources.some((source) => source.id === id)) {
      watcher.close();
      sourceWatchers.delete(id);
      clearTimeout(sourceDebounces.get(id));
      sourceDebounces.delete(id);
    }
  for (const source of sources)
    if (!sourceWatchers.has(source.id)) {
      try {
        validateCredentialSourcePath(source.path, undefined, sourceDataDir);
        const watcher = fs.watch(
          path.dirname(source.path),
          (_event, filename) => {
            if (filename && filename.toString() !== path.basename(source.path))
              return;
            clearTimeout(sourceDebounces.get(source.id));
            const timer = setTimeout(() => {
              sourceDebounces.delete(source.id);
              if (allSources().some((item) => item.id === source.id))
                safeSync(source);
            }, 1000);
            timer.unref?.();
            sourceDebounces.set(source.id, timer);
          },
        );
        watcher.unref();
        watcher.on('error', () => {
          watcher.close();
          sourceWatchers.delete(source.id);
        });
        sourceWatchers.set(source.id, watcher);
      } catch {
        /* fallback rescan retries validation and watcher registration */
      }
    }
}
export function startCredentialSourceWatchers(): void {
  stopCredentialSourceWatchers();
  if (!database) return;
  for (const source of allSources()) safeSync(source);
  scanCredentialExpiryNotices();
  sourceRescan = setInterval(() => {
    for (const source of allSources()) safeSync(source);
    reconcileSourceWatchers();
    scanCredentialExpiryNotices();
  }, 60_000);
  sourceRescan.unref?.();
  reconcileSourceWatchers();
}
export function stopCredentialSourceWatchers(): void {
  clearInterval(sourceRescan);
  sourceRescan = undefined;
  for (const watcher of sourceWatchers.values()) watcher.close();
  sourceWatchers.clear();
  for (const timer of sourceDebounces.values()) clearTimeout(timer);
  sourceDebounces.clear();
}

export interface LoginHelper {
  methods?: { id: string; label: string }[];
  command: string;
  args: string[];
  timeout_seconds: number;
}
export function setCredentialLoginHelper(
  user: string,
  appId: string,
  helper: LoginHelper | null,
): void {
  getCredentialApp(user, appId);
  db()
    .prepare('UPDATE credential_apps SET login_helper=? WHERE id=?')
    .run(helper ? JSON.stringify(helper) : null, appId);
  audit(user, user, appId, null, 'login_helper_update');
}
export function refreshCredentialLogin(
  user: string,
  appId: string,
  values: Record<string, string>,
  expires_at?: string,
): string[] {
  getCredentialApp(user, appId);
  const finish = writeLinkedEntries(
    user,
    appId,
    new Map(Object.entries(values)),
  );
  batchingEntries = true;
  try {
    db().transaction(() => {
      finish();
      for (const [key, value] of Object.entries(values)) {
        registerCredentialSecret(value);
        putCredentialEntry(user, appId, key, { value, expires_at });
        audit(user, user, appId, key, 'login_refresh');
      }
    })();
  } finally {
    batchingEntries = false;
  }
  return Object.keys(values);
}
export function revalidateCredentialSources(): void {
  if (!database) return;
  for (const source of allSources()) {
    try {
      validateCredentialSourcePath(source.path, undefined, sourceDataDir);
    } catch {
      db()
        .prepare('UPDATE credential_sources SET last_error=? WHERE id=?')
        .run('SOURCE_OUTSIDE_ROOTS', source.id);
    }
  }
  startCredentialSourceWatchers();
}
export function jwtExpiry(value: string): string | null {
  if (!/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(value))
    return null;
  try {
    const { exp } = JSON.parse(
      Buffer.from(value.split('.')[1], 'base64url').toString('utf8'),
    );
    return typeof exp === 'number' &&
      Number.isFinite(exp) &&
      Number.isFinite(new Date(exp * 1000).getTime())
      ? new Date(exp * 1000).toISOString()
      : null;
  } catch {
    return null;
  }
}
function expiryState(
  expires_at: string | null,
  alert: 'auto' | 'off' = 'auto',
  now = Date.now(),
) {
  const remaining = expires_at ? Date.parse(expires_at) - now : Infinity;
  return {
    expires_at,
    expired: alert !== 'off' && remaining <= 0,
    expiring_soon: alert !== 'off' && remaining <= 7 * 86400000,
  };
}

/** Pair only within this app, preserving the rest of the key and its separator. */
function effectiveExpiryAlert(
  entry: Pick<Entry, 'key' | 'expiry_alert'>,
  appEntries: Entry[],
  now = Date.now(),
): 'auto' | 'off' {
  if (entry.expiry_alert !== null) return entry.expiry_alert;
  if (!/access[_-]?token/i.test(entry.key)) return 'auto';
  const refreshKey = entry.key
    .replace(/access([_-]?)token/i, 'refresh$1token')
    .toLowerCase();
  return appEntries.some(
    (refresh) =>
      refresh.key.toLowerCase() === refreshKey &&
      !expiryState(refresh.expires_at, 'auto', now).expiring_soon,
  )
    ? 'off'
    : 'auto';
}

export interface CredentialExpiryNotice {
  user_id: string;
  app_id: string;
  entry_id: string;
  expires_at: string;
}
let expiryNotice:
  | ((notice: CredentialExpiryNotice) => Promise<void>)
  | undefined;
export function setCredentialExpiryNotice(callback: typeof expiryNotice): void {
  expiryNotice = callback;
}
/** Once per entry/expiry, including restarts. Reuses the source watcher's minute scan. */
export function scanCredentialExpiryNotices(now = Date.now()): void {
  if (!database || !expiryNotice) return;
  const notices = db()
    .prepare(
      `SELECT a.user_id, e.app_id, e.id AS entry_id, e.expires_at
    FROM credential_entries e JOIN credential_apps a ON a.id=e.app_id JOIN users u ON u.id=a.user_id
    WHERE u.status='active' AND u.role!='guest' AND (e.expose_to_agents=1 OR e.source_id IS NOT NULL)
    AND e.expires_at IS NOT NULL AND e.expires_at<=? AND (e.expiry_notice_for IS NULL OR e.expiry_notice_for!=e.expires_at)`,
    )
    .all(
      new Date(now + 7 * 86400000).toISOString(),
    ) as CredentialExpiryNotice[];
  const appEntries = new Map<string, Entry[]>();
  for (const notice of notices) {
    let siblings = appEntries.get(notice.app_id);
    if (!siblings) {
      siblings = entries(notice.app_id);
      appEntries.set(notice.app_id, siblings);
    }
    const entry = siblings.find((entry) => entry.id === notice.entry_id);
    if (!entry || effectiveExpiryAlert(entry, siblings, now) === 'off')
      continue;
    const marked = db()
      .prepare(
        'UPDATE credential_entries SET expiry_notice_for=? WHERE id=? AND (expiry_notice_for IS NULL OR expiry_notice_for!=?)',
      )
      .run(notice.expires_at, notice.entry_id, notice.expires_at);
    if (marked.changes)
      void expiryNotice(notice).catch(() => {
        /* never log owner metadata or disrupt sync */
      });
  }
}
