/** DB-backed Web setting; maintenance importers bind the same connection. */
import type Database from 'better-sqlite3';
let connection: Database.Database | null = null;
export function bindCredentialSettings(db: Database.Database | null): void {
  connection = db;
}
export function storedCredentialSyncRoots(): string[] | undefined {
  const row = connection
    ?.prepare("SELECT value FROM credential_settings WHERE key='sync_roots'")
    .get() as { value: string } | undefined;
  return row ? (JSON.parse(row.value) as string[]) : undefined;
}
export function resolveCredentialSyncRoots(): string[] {
  return (
    storedCredentialSyncRoots() ??
    (process.env.HAPPYCLAW_CREDENTIAL_SYNC_ROOTS ?? '')
      .split(':')
      .filter(Boolean)
  );
}
export function persistCredentialSyncRoots(roots: string[]): void {
  if (!connection) throw new Error('Credential settings unavailable');
  connection
    .prepare(
      "INSERT INTO credential_settings(key,value) VALUES('sync_roots',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
    )
    .run(JSON.stringify(roots));
}
