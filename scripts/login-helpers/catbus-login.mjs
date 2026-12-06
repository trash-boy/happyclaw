#!/usr/bin/env node
/** Protocol adapter for the public catbus-cli 0.3.0. See docs/LOGIN-HELPERS.md. */
import { spawn } from 'node:child_process';
import { readFile, stat, mkdtemp, rm, realpath } from 'node:fs/promises';
import { createInterface } from 'node:readline';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { parseArgs, stripVTControlCharacters } from 'node:util';
import { fileURLToPath } from 'node:url';

// catbus-cli 0.3.0 defaults to JSON; --format is not a supported option.
// Export the actual spawn argument builder for the opt-in real-CLI contract test.
export function buildCatbusArgs(platform, commandArgs) {
  return [platform, ...commandArgs];
}

// Only stdout's structured diagnostic fields may cross the protocol boundary.
export function sanitizeDiagnostic(value) {
  return value
    .replace(
      /\b[\w.-]+\s*=\s*(?:"[^"\r\n]*"|'[^'\r\n]*'|[^\s;,]+)\s*;?/g,
      '[REDACTED]',
    )
    .replace(
      /\b(?:[\w-]*(?:token|cookie|secret|password|authorization|ticket)[\w-]*)["']?\s*:\s*(?:"[^"\r\n]*"|'[^'\r\n]*'|[^\s;,]+)/gi,
      '[REDACTED]',
    )
    .replace(/\b(?:Bearer|Basic)\s+[^\s;,]+/gi, '[REDACTED]')
    .replace(/[a-f\d]{24,}|[A-Za-z\d+/_-]{32,}={0,2}/gi, '[REDACTED]')
    .replace(/\+?\d[\d ()-]{5,}\d/g, (phone) =>
      phone.replace(/\D/g, '').length >= 7 ? '[REDACTED]' : phone,
    )
    .replace(/[\x00-\x1f\x7f]/g, ' ')
    .slice(0, 4096);
}

class CatbusFailure extends Error {
  constructor(envelope) {
    const error = envelope?.error;
    super(
      typeof error?.message === 'string'
        ? sanitizeDiagnostic(error.message)
        : 'Catbus command failed without a valid JSON error envelope',
    );
    this.code =
      typeof error?.code === 'string' &&
      /^[A-Z][A-Z0-9_]{0,63}$/.test(error.code)
        ? sanitizeDiagnostic(error.code)
        : 'CATBUS_FAILED';
    this.hint =
      typeof error?.hint === 'string'
        ? sanitizeDiagnostic(error.hint)
        : undefined;
    this.qrExpired =
      /^(?:QR|QRCODE)_EXPIRED$/.test(this.code) ||
      /二维码[^。\n]*(?:过期|失效)|\bqr(?:[ _-]?code)?[ _-]*(?:has[ _-]*)?expired\b/i.test(
        this.message,
      );
  }
}

// Match whole, known logger lines and emit constants, never fragments of stderr.
export function catbusProgress(line, platform) {
  if (line === '[catbus] 已扫码，请在手机上确认') return '已扫码，等待确认';
  if (platform === 'xhs') {
    if (line === '[catbus] 正在初始化小红书游客设备（首次需要几秒）')
      return '正在初始化小红书游客设备（首次需要几秒）';
    if (
      /^\[catbus\] 请用小红书 App 扫码并确认。二维码图片：[^\r\n]+$/.test(line)
    )
      return '请用小红书 App 扫码并确认';
    if (line === '[catbus] 小红书要求短信验证（verifyType 120），正在准备验证…')
      return '小红书要求短信验证';
    if (line === '[catbus] 短信验证通过，继续登录')
      return '短信验证通过，继续登录';
    if (
      /^\[catbus\] 验证码已发送到 .+。收到后执行：catbus xhs auth login --method sms(?: -a [a-z0-9_-]+)? --code <验证码>$/.test(
        line,
      )
    )
      return '短信验证码已发送';
  }
  if (
    platform === 'xianyu' &&
    /^\[catbus\] 请用闲鱼 App 扫码（左上角 → 扫一扫）并确认。二维码图片：[^\r\n]+$/.test(
      line,
    )
  )
    return '请用闲鱼 App 扫码并确认';
}

if (
  process.argv[1] &&
  (await realpath(process.argv[1])) ===
    (await realpath(fileURLToPath(import.meta.url)))
)
  await main();

async function main() {
  const send = (event) => process.stdout.write(JSON.stringify(event) + '\n');
  let args;
  const mappings = new Map();
  try {
    ({ values: args } = parseArgs({
      options: {
        platform: { type: 'string' },
        catbus: { type: 'string' },
        'catbus-home': { type: 'string' },
        account: { type: 'string' },
        'no-install': { type: 'boolean', default: false },
        map: { type: 'string', multiple: true, default: [] },
        'only-mapped': { type: 'boolean', default: false },
      },
    }));
    const targets = new Set();
    const key = /^[A-Za-z_][A-Za-z0-9_.-]{0,127}$/;
    const reserved = new Set(['__proto__', 'prototype', 'constructor']);
    for (const entry of args.map) {
      const parts = entry.split('=');
      if (
        parts.length !== 2 ||
        !['cookie', 'user_id', 'nickname'].includes(parts[0]) ||
        parts.some((part) => !key.test(part) || reserved.has(part)) ||
        mappings.has(parts[0]) ||
        targets.has(parts[1])
      )
        throw new Error('Invalid mapping');
      mappings.set(parts[0], parts[1]);
      targets.add(parts[1]);
    }
    // Prevent a mapped key from overwriting an unmapped default key.
    const keys = ['cookie', 'user_id', 'nickname'].filter(
      (key) => !args['only-mapped'] || mappings.has(key),
    );
    if (
      new Set(keys.map((key) => mappings.get(key) ?? key)).size !==
        keys.length ||
      (args['only-mapped'] && !mappings.size)
    )
      throw new Error('Invalid mapping');
  } catch {
    send({
      type: 'error',
      code: 'USAGE',
      message:
        'Invalid arguments or key mapping; use --map <resultKey>=<vaultKey> [--only-mapped]',
    });
    process.exitCode = 1;
    return;
  }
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
      code: 'USAGE',
      message:
        'Use --platform <platform> --catbus <absolute executable> [--catbus-home <dir>] [--account <name>] [--no-install]',
    });
    process.exit(1);
  }
  const input = createInterface({ input: process.stdin, crlfDelay: Infinity });
  const lines = [];
  let waiting,
    inputClosed = false;
  input.on('line', (line) => {
    if (line.length > 65536 || lines.length >= 16) {
      input.close();
      return;
    }
    if (waiting) waiting.resolve(line);
    else lines.push(line);
  });
  input.on('close', () => {
    inputClosed = true;
    waiting?.reject(new Error('Input closed'));
  });
  function parseInput(line) {
    try {
      return JSON.parse(line);
    } catch {
      throw new Error('Invalid input');
    }
  }
  async function next(signal) {
    if (signal?.aborted) throw new Error('Catbus input closed');
    if (lines.length) return parseInput(lines.shift());
    if (inputClosed) throw new Error('Input closed');
    const line = await new Promise((resolve, reject) => {
      const cleanup = () => {
        waiting = undefined;
        signal?.removeEventListener('abort', abort);
      };
      const abort = () => {
        cleanup();
        reject(new Error('Catbus input closed'));
      };
      waiting = {
        resolve: (line) => {
          cleanup();
          resolve(line);
        },
        reject: (error) => {
          cleanup();
          reject(error);
        },
      };
      signal?.addEventListener('abort', abort, { once: true });
    });
    return parseInput(line);
  }
  async function ask(id, label, kind, signal) {
    send({ type: 'prompt', id, label, kind });
    const event = await next(signal);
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
      const proc = (child = spawn(
        args.catbus,
        buildCatbusArgs(args.platform, commandArgs),
        {
          shell: false,
          env: {
            ...process.env,
            ...(home ? { CATBUS_HOME: home } : {}),
          },
          stdio: ['pipe', 'pipe', 'pipe'],
        },
      ));
      let stdout = '',
        bytes = 0,
        lastQr = '';
      let stderr = '';
      const keepInput =
        commandArgs[1] === 'login' &&
        ['qrcode', 'sms'].includes(
          commandArgs[commandArgs.indexOf('--method') + 1],
        );
      const controller = new AbortController();
      let closed = false,
        verifying = false,
        interactionError;
      let prompts = Promise.resolve();
      const stderrLine = (raw, allowPrompt = true) => {
        const line = stripVTControlCharacters(raw).replace(/\r$/, '');
        const message = catbusProgress(line, args.platform);
        if (message) send({ type: 'status', message });
        if (!keepInput || args.platform !== 'xhs' || !allowPrompt) return;
        const first =
          /^\[catbus\] 验证码已发送到 (.+)，请输入 6 位短信验证码（空行放弃）：$/.exec(
            line,
          );
        const boundPhone =
          line ===
          '[catbus] 验证码已发送到账号绑定的手机，请输入 6 位短信验证码（空行放弃）：';
        const retry =
          verifying &&
          /^\[catbus\] .+，请重新输入（还剩 ([12]) 次）：$/.exec(line);
        let label;
        if (first || boundPhone) {
          verifying = true;
          // Preserve only an already masked phone. Never copy arbitrary stderr text.
          const phone = first?.[1];
          const masked =
            phone &&
            /^(?:\+\d{1,3}[ -]?)?\d{0,3}[*•xX]{3,12}\d{0,4}$/.test(phone)
              ? phone
              : '账号绑定的手机';
          label = `短信验证码（已发送到 ${masked}）`;
        } else if (retry) label = `短信验证码（还剩 ${retry[1]} 次）`;
        if (!label) return;
        prompts = prompts
          .then(async () => {
            if (closed) return;
            const answer = await ask(
              'verify_code',
              label,
              'code',
              controller.signal,
            );
            if (/[\r\n]/.test(answer))
              throw new Error('Verification code must be a single line');
            if (!closed) proc.stdin.write(answer + '\n');
          })
          .catch((error) => {
            if (closed) return;
            interactionError = error;
            proc.kill('SIGKILL');
          });
      };
      let readingQr;
      const qr = async () => {
        if (!qrFile) return;
        if (readingQr) return readingQr;
        readingQr = (async () => {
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
        })();
        try {
          await readingQr;
        } finally {
          readingQr = undefined;
        }
      };
      const timer = setInterval(() => void qr(), 200);
      proc.stdout.setEncoding('utf8');
      proc.stdout.on('data', (data) => {
        bytes += Buffer.byteLength(data);
        if (bytes > 1024 * 1024) {
          proc.kill('SIGKILL');
        } else stdout += data;
      });
      // Bound line buffering even for QR art/logs with no newline. PNG is read separately.
      proc.stderr.setEncoding('utf8');
      proc.stderr.on('data', (data) => {
        for (const part of data.split('\n').entries()) {
          const [index, text] = part;
          if (index > 0) {
            stderrLine(stderr);
            stderr = '';
          }
          stderr += text;
          if (stderr.length > 8192) stderr = '\0';
        }
        void qr();
      });
      proc.on('error', () => {
        closed = true;
        controller.abort();
        clearInterval(timer);
        reject(new Error('Could not start catbus'));
      });
      proc.on('close', async (code) => {
        closed = true;
        controller.abort();
        if (stderr) stderrLine(stderr, false);
        clearInterval(timer);
        await qr();
        if (interactionError) return reject(interactionError);
        if (bytes > 1024 * 1024) return reject(new Error('Output limit'));
        let result;
        try {
          result = JSON.parse(stdout);
        } catch {
          /* handled below */
        }
        if (code !== 0 || result?.ok !== true)
          reject(new CatbusFailure(result));
        else resolve(result);
      });
      proc.stdin.on('error', () => {});
      // Cookie '-' consumes all stdin and needs EOF. QR risk verification reads
      // individual lines, potentially minutes later, so its pipe must stay open.
      if (!keepInput) proc.stdin.end(stdin ?? '');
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
      const phone = await ask('phone', '手机号', 'text');
      // catbus-cli 0.3.0 core/login.js smsLogin saves sms-web-happyclaw.json
      // under CATBUS_HOME; both invocations must keep this same privateDir.
      await run([...base, '--phone', phone]);
      const code = await ask('sms_code', '短信验证码', 'code');
      await run([...base, '--code', code]);
    } else if (method === 'cookie') {
      const cookie = await ask('cookie', '粘贴浏览器里的 Cookie', 'password');
      await run([...base, '--cookie', '-'], cookie);
    } else {
      const qrFile = path.join(
        privateDir,
        'cache',
        args.platform,
        'qrcode.png',
      );
      // The server's single overall session timer is never reset by these retries.
      for (let retries = 0; ; retries++) {
        await rm(qrFile, { force: true });
        try {
          await run(base, undefined, qrFile);
          break;
        } catch (error) {
          if (!(error instanceof CatbusFailure) || !error.qrExpired)
            throw error;
          send({ type: 'status', message: '二维码已过期' });
          if (retries >= 3) {
            error.message = '二维码已过期，已重新获取 3 次，请重新开始登录';
            throw error;
          }
          send({
            type: 'status',
            message: `正在重新获取二维码（${retries + 1}/3）`,
          });
        }
      }
    }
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
      values: Object.fromEntries(
        Object.entries(values)
          .filter(([key]) => !args['only-mapped'] || mappings.has(key))
          .map(([key, value]) => [mappings.get(key) ?? key, value]),
      ),
      ...(expires_at ? { expires_at } : {}),
    };
  } catch (error) {
    send({
      type: 'error',
      ...(error instanceof CatbusFailure
        ? { code: error.code, ...(error.hint ? { hint: error.hint } : {}) }
        : {}),
      message:
        error instanceof Error
          ? sanitizeDiagnostic(error.message)
          : 'Login failed',
    });
    process.exitCode = 1;
  } finally {
    child?.kill('SIGKILL');
    input.close();
    if (privateDir) await rm(privateDir, { recursive: true, force: true });
    if (resultEvent) send(resultEvent);
  }
}
