import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

export function getOrCreateSecretKey(keyFile: string): Buffer {
  const configDir = path.dirname(keyFile);
  const created = fs.mkdirSync(configDir, { recursive: true, mode: 0o700 });
  if (created !== undefined) fs.chmodSync(configDir, 0o700);
  const readExistingKey = (): Buffer => {
    fs.chmodSync(keyFile, 0o600);
    const key = Buffer.from(fs.readFileSync(keyFile, 'utf8').trim(), 'hex');
    if (key.length !== 32) throw new Error('Invalid encryption key file');
    return key;
  };
  if (fs.existsSync(keyFile)) return readExistingKey();

  const key = crypto.randomBytes(32);
  const temporaryKeyFile = `${keyFile}.${process.pid}.${crypto.randomUUID()}.tmp`;
  try {
    fs.writeFileSync(temporaryKeyFile, `${key.toString('hex')}\n`, {
      mode: 0o600,
      flag: 'wx',
    });
    // link(2) is an atomic no-replace publish. Unlike rename, it cannot
    // overwrite a key another HappyClaw process won the race to create.
    try {
      fs.linkSync(temporaryKeyFile, keyFile);
      fs.chmodSync(keyFile, 0o600);
      return key;
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== 'EEXIST') throw error;
      return readExistingKey();
    }
  } finally {
    fs.rmSync(temporaryKeyFile, { force: true });
  }
}
