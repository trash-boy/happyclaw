/** Only plaintext actually released by the vault is registered. Never serialize this set. */
const releasedSecrets = new Set<string>();
let secretPattern: RegExp | undefined;
export function registerCredentialSecret(value: string): void {
  if (!value) return;
  releasedSecrets.add(value);
  releasedSecrets.add(JSON.stringify(value).slice(1, -1));
  secretPattern = undefined;
}
export function redactCredentialSecrets(value: string): string {
  if (releasedSecrets.size === 0) return value;
  secretPattern ??= new RegExp(
    [...releasedSecrets]
      .sort((a, b) => b.length - a.length)
      .map((secret) => secret.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'))
      .join('|'),
    'gu',
  );
  // One pass: a short credential must never match a replacement inserted for another.
  return value.replace(secretPattern, '[REDACTED]');
}
export function redactCredentialObject<T>(value: T): T {
  if (typeof value === 'string') return redactCredentialSecrets(value) as T;
  if (Array.isArray(value)) return value.map(redactCredentialObject) as T;
  if (value && typeof value === 'object') {
    return Object.fromEntries(
      Object.entries(value).map(([key, child]) => [
        key,
        [
          'eventType',
          'type',
          'status',
          'toolName',
          'toolUseId',
          'parentToolUseId',
          'chatJid',
          'agentId',
          'runId',
          'turnId',
          'model',
          'id',
        ].includes(key)
          ? child
          : redactCredentialObject(child),
      ]),
    ) as T;
  }
  return value;
}
