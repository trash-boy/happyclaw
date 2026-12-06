#!/usr/bin/env node
/** Protocol adapter for the public catbus-cli 0.3.0. See docs/LOGIN-HELPERS.md. */
import { spawn } from 'node:child_process';
import { readFile, stat, mkdtemp, rm, realpath } from 'node:fs/promises';
import { createInterface } from 'node:readline';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { parseArgs } from 'node:util';
import { fileURLToPath } from 'node:url';

// catbus-cli 0.3.0 defaults to JSON; --format is not a supported option.
// Export the actual spawn argument builder for the opt-in real-CLI contract test.
export function buildCatbusArgs(platform, commandArgs) {
  return [platform, ...commandArgs];
}

if (
  process.argv[1] &&
  (await realpath(process.argv[1])) ===
    (await realpath(fileURLToPath(import.meta.url)))
)
  await main();

async function main() {
  const send = (event) => process.stdout.write(JSON.stringify(event) + '\n');
  const { values: args } = parseArgs({
    options: {
      platform: { type: 'string' },
      catbus: { type: 'string' },
      'catbus-home': { type: 'string' },
      account: { type: 'string' },
      'no-install': { type: 'boolean', default: false },
    },
  });
  if (
    !/^[a-z][a-z0-9_-]{0,31}$/.test(args.platform ?? '') ||
    !path.isAbsolute(args.catbus ?? '') ||
    (args.account !== undefined &&
      (!/^[a-z0-9][a-z0-9_-]{0,31}$/.test(args.account) ||
        args.account === 'guest')) ||
    args['catbus-home'] === ''
  ) {
    send({
      type: 'error',
      message:
        'Use --platform <platform> --catbus <absolute executable> [--catbus-home <dir>] [--account <name>] [--no-install]',
    });
    process.exit(1);
  }
  const input = createInterface({ input: process.stdin, crlfDelay: Infinity });
  const lines = input[Symbol.asyncIterator]();
  async function next() {
    const line = await lines.next();
    if (line.done || line.value.length > 65536) throw new Error('Input closed');
    return JSON.parse(line.value);
  }
  async function ask(id, label, kind) {
    send({ type: 'prompt', id, label, kind });
    const event = await next();
    if (
      event.type !== 'answer' ||
      event.id !== id ||
      typeof event.value !== 'string' ||
      event.value.length > 32768
    )
      throw new Error('Invalid answer');
    return event.value;
  }
  let child;
  let privateDir;
  let resultEvent;
  // The server's helper environment allows HOME but strips CATBUS_HOME. An admin can
  // configure --catbus-home in helper args; direct invocations can also inherit it.
  const realHome = args['catbus-home'] ?? process.env.CATBUS_HOME;
  for (const signal of ['SIGTERM', 'SIGINT'])
    process.on(signal, async () => {
      child?.kill('SIGKILL');
      if (privateDir) await rm(privateDir, { recursive: true, force: true });
      process.exit(1);
    });
  // SIGKILL of the HappyClaw process group also kills catbus (no detached child).
  async function run(commandArgs, stdin, qrFile, home = privateDir) {
    return await new Promise((resolve, reject) => {
      child = spawn(args.catbus, buildCatbusArgs(args.platform, commandArgs), {
        shell: false,
        env: {
          ...process.env,
          ...(home ? { CATBUS_HOME: home } : {}),
        },
        stdio: ['pipe', 'pipe', 'pipe'],
      });
      let stdout = '',
        bytes = 0,
        lastQr = '';
      const qr = async () => {
        if (!qrFile) return;
        try {
          if ((await stat(qrFile)).size > 512 * 1024) return;
          const data = await readFile(qrFile),
            encoded = data.toString('base64');
          if (encoded !== lastQr) {
            lastQr = encoded;
            send({ type: 'qr', image: 'data:image/png;base64,' + encoded });
          }
        } catch {
          /* not emitted yet */
        }
      };
      const timer = setInterval(() => void qr(), 200);
      child.stdout.on('data', (data) => {
        bytes += data.length;
        if (bytes > 1024 * 1024) {
          child.kill('SIGKILL');
          reject(new Error('Output limit'));
        } else stdout += data;
      });
      // Terminal art/logs contain account details; never forward them. PNG is read separately.
      child.stderr.on('data', () => {
        void qr();
      });
      child.on('error', () => {
        clearInterval(timer);
        reject(new Error('Could not start catbus'));
      });
      child.on('close', async (code) => {
        clearInterval(timer);
        await qr();
        try {
          const result = JSON.parse(stdout);
          if (code !== 0 || !result.ok) throw new Error('Catbus login failed');
          resolve(result);
        } catch {
          reject(
            new Error(
              'Catbus command failed; check platform and supported method',
            ),
          );
        }
      });
      child.stdin.on('error', () => {});
      child.stdin.end(stdin ?? '');
    });
  }
  function verifyStatus(status) {
    if (
      status.data?.authenticated === false ||
      status.data?.logged_in === false ||
      !(status.data?.authenticated === true || status.data?.logged_in === true)
    )
      throw new Error('Account is not authenticated');
  }
  function expiry(value) {
    if (typeof value !== 'string' || !Number.isFinite(Date.parse(value)))
      return undefined;
    return new Date(value).toISOString();
  }
  // Match catbus 0.3.0 platforms/{xhs,xianyu}/web/commands.js authStatus.
  // Xianyu uses the first available expiry in this order, not the earliest cookie.
  const sessionCookies = new Map([
    ['xhs', ['web_session']],
    ['xianyu', ['cookie2', 'sgcookie', 'unb']],
  ]);
  function cookieExpiry(cookies) {
    for (const name of sessionCookies.get(args.platform) ?? []) {
      const seconds = cookies.find((c) => c.name === name)?.expires;
      if (
        typeof seconds !== 'number' ||
        !Number.isFinite(seconds) ||
        seconds <= 0
      )
        continue;
      const date = new Date(seconds * 1000);
      if (Number.isFinite(date.getTime())) return date.toISOString();
    }
  }
  try {
    const start = await next();
    if (start.type !== 'start') throw new Error('Expected start');
    const method = start.method ?? 'qrcode';
    if (!['qrcode', 'sms', 'cookie'].includes(method))
      throw new Error('Supported methods: qrcode, sms, cookie');
    // Isolate caches/accounts between simultaneous platform sessions and avoid stale QR/store reads.
    privateDir = await mkdtemp(path.join(tmpdir(), 'happyclaw-catbus-'));
    const account = 'happyclaw';
    const base = ['auth', 'login', '--method', method, '-a', account];
    send({ type: 'status', message: '正在登录 / Signing in' });
    if (method === 'sms') {
      const phone = await ask('phone', '手机号 / Phone', 'text');
      await run([...base, '--phone', phone]);
      const code = await ask('sms_code', '短信验证码 / SMS code', 'code');
      await run([...base, '--code', code]);
    } else if (method === 'cookie') {
      const cookie = await ask('cookie', 'Cookie', 'password');
      await run([...base, '--cookie', '-'], cookie);
    } else
      await run(
        base,
        undefined,
        path.join(privateDir, 'cache', args.platform, 'qrcode.png'),
      );
    const status = await run(['auth', 'status', '-a', account]);
    verifyStatus(status);
    const file = path.join(
      privateDir,
      'auth',
      args.platform,
      'web',
      account + '.json',
    );
    if ((await stat(file)).size > 256 * 1024)
      throw new Error('Credential store too large');
    const credential = JSON.parse(await readFile(file, 'utf8'));
    if (
      credential.platform !== args.platform ||
      credential.endpoint !== 'web' ||
      credential.account !== account
    )
      throw new Error('Unexpected credential identity');
    const cookies = credential.scopes?.main?.cookies;
    if (!Array.isArray(cookies) || !cookies.length)
      throw new Error('No cookies stored for this platform');
    const values = {
      cookie: cookies.map((c) => `${c.name}=${c.value}`).join('; '),
    };
    if (credential.user?.id) values.user_id = String(credential.user.id);
    if (credential.user?.name) values.nickname = String(credential.user.name);
    let installedStatus;
    if (!args['no-install']) {
      // null explicitly selects the inherited/default store instead of privateDir.
      const home = realHome || null;
      const installed = await run(
        [
          'auth',
          'login',
          '--method',
          'cookie',
          '--cookie',
          '-',
          ...(args.account ? ['-a', args.account] : []),
        ],
        values.cookie,
        undefined,
        home,
      );
      const target = installed.data?.account;
      if (
        typeof target !== 'string' ||
        !/^[a-z0-9][a-z0-9_-]{0,31}$/.test(target) ||
        target === 'guest' ||
        (args.account && target !== args.account)
      )
        throw new Error('Unexpected installed account');
      // finishLogin only selects the account when no current account exists.
      await run(['auth', 'use', target], undefined, undefined, home);
      installedStatus = await run(
        ['auth', 'status'],
        undefined,
        undefined,
        home,
      );
      verifyStatus(installedStatus);
    }
    const expires_at =
      expiry(installedStatus?.data?.expires_at) ??
      expiry(status.data?.expires_at) ??
      cookieExpiry(cookies);
    resultEvent = {
      type: 'result',
      values,
      ...(expires_at ? { expires_at } : {}),
    };
  } catch (error) {
    send({
      type: 'error',
      message: error instanceof Error ? error.message : 'Login failed',
    });
    process.exitCode = 1;
  } finally {
    child?.kill('SIGKILL');
    input.close();
    if (privateDir) await rm(privateDir, { recursive: true, force: true });
    if (resultEvent) send(resultEvent);
  }
}
