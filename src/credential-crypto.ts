import crypto from 'node:crypto';
import path from 'node:path';
import { DATA_DIR } from './data-directory.js';
import { getOrCreateSecretKey } from './secret-key-file.js';

export const VAULT_KEY_ID = 'vault-v1';
const keyFile = () => path.join(DATA_DIR, 'config', 'credential-vault.key');

/** Bind ciphertext to its owner and entry; moving a DB cell cannot change its scope. */
export function encryptCredential(
  value: string,
  scope: string,
  file = keyFile(),
): string {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv(
    'aes-256-gcm',
    getOrCreateSecretKey(file),
    iv,
  );
  cipher.setAAD(Buffer.from(`${VAULT_KEY_ID}:${scope}`));
  const data = Buffer.concat([cipher.update(value, 'utf8'), cipher.final()]);
  return [iv, cipher.getAuthTag(), data]
    .map((part) => part.toString('base64'))
    .join(':');
}

export function decryptCredential(
  value: string,
  scope: string,
  keyId: string,
  file = keyFile(),
): string {
  if (keyId !== VAULT_KEY_ID) throw new Error('Unsupported vault key');
  const parts = value.split(':');
  if (parts.length !== 3) throw new Error('Invalid credential ciphertext');
  const [iv, tag, data] = parts.map((part) => Buffer.from(part, 'base64'));
  if (iv.length !== 12 || tag.length !== 16)
    throw new Error('Invalid credential ciphertext');
  const cipher = crypto.createDecipheriv(
    'aes-256-gcm',
    getOrCreateSecretKey(file),
    iv,
  );
  cipher.setAAD(Buffer.from(`${keyId}:${scope}`));
  cipher.setAuthTag(tag);
  return Buffer.concat([cipher.update(data), cipher.final()]).toString('utf8');
}
