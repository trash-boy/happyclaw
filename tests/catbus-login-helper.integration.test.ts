import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn, spawnSync } from 'node:child_process';
import { afterEach, beforeEach, expect, test } from 'vitest';
import { buildCatbusArgs } from '../scripts/login-helpers/catbus-login.mjs';
import {
  catbusHelp,
  commandOptions,
  helpOptions,
} from './helpers/catbus-cli-contract.js';

// Opt in with an absolute path to a real catbus executable. All commands use a
// disposable store, synthetic data and no platform network login.
const catbus = process.env.CATBUS_BIN;
const realTest = test.skipIf(!catbus);
let home: string;
beforeEach(() => {
  home = fs.mkdtempSync(path.join(os.tmpdir(), 'real-catbus-contract-'));
});
afterEach(() => fs.rmSync(home, { recursive: true, force: true }));

function invoke(args: string[]) {
  const result = spawnSync(catbus!, args, {
    env: { ...process.env, HOME: home, CATBUS_HOME: home },
    input: '',
    encoding: 'utf8',
    timeout: 15000,
  });
  expect(result.error, args.join(' ')).toBeUndefined();
  return result;
}
function success(args: string[]) {
  const result = invoke(args);
  expect(result.status, result.stdout + result.stderr).toBe(0);
  return result.stdout;
}

realTest(
  'real CLI global options match the help used by the strict fake',
  () => {
    expect(helpOptions(success(['--help']))).toEqual(
      helpOptions(catbusHelp['--help']),
    );
  },
);

realTest.each(['xhs', 'xianyu'])(
  '%s: every helper invocation passes the real argument parser with --help',
  (platform) => {
    const commands = [
      ['auth', 'login', '--method', 'qrcode', '-a', 'happyclaw'],
      ...(platform === 'xhs'
        ? [
            [
              'auth',
              'login',
              '--method',
              'sms',
              '-a',
              'happyclaw',
              '--phone',
              'synthetic-phone',
            ],
            [
              'auth',
              'login',
              '--method',
              'sms',
              '-a',
              'happyclaw',
              '--code',
              'synthetic-code',
            ],
          ]
        : []),
      [
        'auth',
        'login',
        '--method',
        'cookie',
        '-a',
        'happyclaw',
        '--cookie',
        '-',
      ],
      ['auth', 'login', '--method', 'cookie', '--cookie', '-'],
      ['auth', 'login', '--method', 'cookie', '--cookie', '-', '-a', 'chosen'],
      ['auth', 'status', '-a', 'happyclaw'],
      ['auth', 'status'],
      ['auth', 'use', 'chosen'],
    ];
    for (const command of commands) {
      // Appending --help still runs catbus's strict argument parser, so an
      // unsupported global flag added by the actual helper builder fails here.
      const help = success([...buildCatbusArgs(platform, command), '--help']);
      expect(help).toContain(`用法: catbus ${platform} auth ${command[1]}`);
      expect({
        ...helpOptions(success(['--help'])),
        ...helpOptions(help),
      }).toEqual(commandOptions(platform, command[1]));
    }
    for (const action of ['login', 'status', 'use']) {
      const result = invoke([
        ...buildCatbusArgs(platform, ['auth', action]),
        '--format',
        'json',
      ]);
      expect(result.status).toBe(2);
      expect(JSON.parse(result.stdout)).toMatchObject({
        ok: false,
        error: { code: 'USAGE', message: '未知选项 --format' },
      });
    }
  },
  30000,
);

realTest.each(['xhs', 'xianyu'])(
  '%s: real status JSON, credential schema and auth use in a temporary CATBUS_HOME',
  (platform) => {
    const status = (account?: string) =>
      JSON.parse(
        success(
          buildCatbusArgs(platform, [
            'auth',
            'status',
            ...(account ? ['-a', account] : []),
          ]),
        ),
      );
    const off = {
      logged_in: false,
      user: null,
      method: null,
      expires_at: null,
    };
    expect(status('happyclaw')).toMatchObject({
      ok: true,
      account: 'happyclaw',
      data: off,
    });
    expect(status()).toMatchObject({ ok: true, account: null, data: off });

    // This full schema is validated by the real CLI when auth use/status read
    // auth/<platform>/web/<account>.json. No login cookie means no network call.
    const dir = path.join(home, 'auth', platform, 'web');
    fs.mkdirSync(dir, { recursive: true });
    const cookie = {
      name: 'synthetic-tracking',
      value: 'synthetic-value',
      domain: platform === 'xhs' ? '.xiaohongshu.com' : '.goofish.com',
      path: '/',
      expires: 2000000000,
    };
    fs.writeFileSync(
      path.join(dir, 'chosen.json'),
      JSON.stringify({
        schema: 1,
        platform,
        endpoint: 'web',
        account: 'chosen',
        user: null,
        method: 'cookie',
        created_at: '2030-01-01T00:00:00Z',
        updated_at: '2030-01-01T00:00:00Z',
        scopes: { main: { cookies: [cookie], tokens: {} } },
        device: {},
        extra: {},
      }),
    );
    expect(
      JSON.parse(success(buildCatbusArgs(platform, ['auth', 'use', 'chosen']))),
    ).toMatchObject({
      ok: true,
      data: { account: 'chosen', current: true },
    });
    expect(fs.readFileSync(path.join(dir, '_current'), 'utf8')).toBe(
      'chosen\n',
    );
    expect(status()).toMatchObject({ ok: true, account: 'chosen', data: off });
    expect(
      JSON.parse(fs.readFileSync(path.join(dir, 'chosen.json'), 'utf8')).scopes
        .main.cookies,
    ).toEqual([cookie]);
  },
  30000,
);

// Inspect the installed package, rather than assuming newer catbus releases retain
// 0.3.0's logger strings or distinguish QR expiry from other AUTH_REQUIRED errors.
function packageRoot() {
  const root = path.resolve(path.dirname(fs.realpathSync(catbus!)), '../..');
  expect(
    JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8')),
  ).toMatchObject({ name: 'catbus-cli', version: '0.3.0' });
  return root;
}
realTest(
  'published qrcode progress and failure contracts match both platforms',
  () => {
    const root = packageRoot();
    const source = (name: string) =>
      fs.readFileSync(path.join(root, 'dist', name), 'utf8');
    for (const platform of ['xhs', 'xianyu']) {
      const commands = source(`platforms/${platform}/web/commands.js`);
      expect(commands).toContain("ctx.log.info('已扫码，请在手机上确认')");
      expect(commands).toContain(
        `new CatbusError('AUTH_REQUIRED', '二维码已过期', { hint: '重新执行 catbus ${platform} auth login' })`,
      );
    }
    const xhs = source('platforms/xhs/web/commands.js');
    expect(xhs).toContain("'请用小红书 App 扫码并确认'");
    expect(xhs).toContain(
      "ctx.log.info('小红书要求短信验证（verifyType 120），正在准备验证…')",
    );
    expect(xhs).toContain("ctx.log.info('短信验证通过，继续登录')");
    expect(xhs).toContain(
      "new CatbusError('RISK_CONTROL', '没有输入短信验证码，已放弃验证'",
    );
    expect(xhs).toContain('请输入 6 位短信验证码（空行放弃）：');
    expect(xhs).toContain('请重新输入（还剩 ${VERIFY_CODE_TRIES - i} 次）：');
    expect(xhs).toContain("process.stdin.on('data', onData)");
    expect(xhs).toContain('const VERIFY_CODE_TIMEOUT = 5 * 60_000');
    expect(xhs).toContain('const VERIFY_CODE_TRIES = 3');
    expect(xhs).toContain('return smsLogin(ctx, {');
    expect(xhs).toContain(
      'await login.smsLoginCode(again, String(state.phone), code)',
    );
    expect(source('platforms/xhs/web/client.js')).toContain(
      '小红书要求人机验证（HTTP ${res.status}）',
    );
    const xianyu = source('platforms/xianyu/web/commands.js');
    expect(xianyu).toContain("'请用闲鱼 App 扫码（左上角 → 扫一扫）并确认'");
    expect(xianyu).toContain(
      "new CatbusError('AUTH_REQUIRED', '扫码超时，未完成登录'",
    );
    expect(xianyu).not.toMatch(/CANCELLED|已取消/);
    expect(xianyu).not.toMatch(/process.stdin|\bprompt\(|\bsmsLogin\(/);
    const coreLogin = source('core/login.js');
    expect(coreLogin).toContain('process.stdin.isTTY && process.stderr.isTTY');
    expect(coreLogin).toContain('const state = await smsState.load(ctx)');
    expect(coreLogin).toContain('await smsState.save(ctx, state)');
    expect(source('platforms/xianyu/web/client.js')).toContain(
      '闲鱼风控拦截，需要滑块验证：${message}',
    );
    expect(source('core/log.js')).toContain('write(`[catbus] ${message}`)');
    expect(source('cli/confirm.js')).toContain(
      "new CatbusError('CONFIRM_REQUIRED', '已取消')",
    );
    expect(source('core/errors.js')).toMatch(/AUTH_REQUIRED: 3/);
    expect(source('core/errors.js')).toMatch(/RISK_CONTROL: 5/);
  },
);

realTest.each([
  {
    answers: ['111111', '654321'],
    message: 'synthetic verification completed',
    prompts: 2,
  },
  { answers: [''], message: '没有输入短信验证码，已放弃验证', prompts: 1 },
  {
    answers: ['111111', '222222', '333333'],
    message: '小红书短信验证失败：验证码错误',
    prompts: 3,
  },
])(
  'published passSmsVerify reads helper stdin lines and retries: $message',
  async ({ answers, message, prompts }) => {
    const root = packageRoot();
    const moduleUrl = (name: string) =>
      new URL(`file://${path.join(root, 'dist', name)}`).href;
    const wrapper = path.join(home, 'real-verification-catbus.mjs');
    const codesFile = path.join(home, 'received-codes.jsonl');
    // Use the published verification handler, default readVerifyCode, redcaptcha
    // functions, logger and error type. Only security bootstrap/HTTP are stubbed.
    fs.writeFileSync(
      wrapper,
      `#!${process.execPath}
import fs from 'node:fs';
import {passSmsVerify} from ${JSON.stringify(moduleUrl('platforms/xhs/web/commands.js'))};
import {fakeResponse} from ${JSON.stringify(moduleUrl('core/http.js'))};
import {createLogger} from ${JSON.stringify(moduleUrl('core/log.js'))};
import {CatbusError,toCatbusError} from ${JSON.stringify(moduleUrl('core/errors.js'))};
import {PC_ORDER} from ${JSON.stringify(moduleUrl('platforms/xhs/web/profile.js'))};
const session = {
  wire: () => ({synthetic:'session'}),
  loginSigned: async (api, payload) => ({headers:Object.fromEntries(PC_ORDER.signedPost.map((key)=>[key,'synthetic'])), body:JSON.stringify(payload)}),
  send: async (request) => {
    if(request.url.endsWith('/vc/init')) return fakeResponse({code:0,data:{phone:'138****8000'}});
    if(request.url.endsWith('/vc/send')) return fakeResponse({code:0,data:{rid:'synthetic'}});
    if(request.url.endsWith('/vc/check')) {
      const {code} = JSON.parse(request.body);
      fs.appendFileSync(${JSON.stringify(codesFile)}, JSON.stringify(code)+'\\n');
      return fakeResponse(code==='654321'?{code:0}:{code:1,msg:'验证码错误'});
    }
    throw new Error('Unexpected request');
  }
};
try {
  await passSmsVerify({log:createLogger(),signal:new AbortController().signal}, {}, {uuid:'synthetic',type:'120',biz:'471'}, {session:async()=>session});
  throw new CatbusError('AUTH_REQUIRED','synthetic verification completed');
} catch(error) {
  error=toCatbusError(error);
  console.log(JSON.stringify({ok:false,error:error.toJSON()}));
  // Match cli/main.js: native module handles can survive a completed command.
  await new Promise((resolve)=>process.stdout.write('',resolve));
  await new Promise((resolve)=>process.stderr.write('',resolve));
  process.exit(error.exitCode);
}
`,
      { mode: 0o700 },
    );
    const child = spawn(
      process.execPath,
      [
        'scripts/login-helpers/catbus-login.mjs',
        '--platform',
        'xhs',
        '--catbus',
        wrapper,
        '--no-install',
      ],
      {
        env: { ...process.env, HOME: home, CATBUS_HOME: home },
        stdio: ['pipe', 'pipe', 'pipe'],
      },
    );
    const events: Array<Record<string, unknown>> = [];
    const remaining = [...answers];
    let pending = '',
      stderr = '';
    child.stderr.on('data', (chunk) => {
      stderr += chunk;
    });
    child.stdout.on('data', (chunk) => {
      pending += chunk;
      let newline;
      while ((newline = pending.indexOf('\n')) >= 0) {
        const event = JSON.parse(pending.slice(0, newline));
        pending = pending.slice(newline + 1);
        events.push(event);
        if (event.type === 'prompt')
          child.stdin.write(
            JSON.stringify({
              type: 'answer',
              id: event.id,
              value: remaining.shift() ?? '',
            }) + '\n',
          );
      }
    });
    child.stdin.write(
      JSON.stringify({ type: 'start', method: 'qrcode' }) + '\n',
    );
    let timedOut = false;
    const timer = setTimeout(() => {
      timedOut = true;
      child.kill('SIGTERM');
    }, 10000);
    const exit = await new Promise((resolve, reject) => {
      child.on('error', reject);
      child.on('close', resolve);
    });
    clearTimeout(timer);
    expect(timedOut, JSON.stringify(events)).toBe(false);
    expect(exit, JSON.stringify(events)).toBe(1);
    expect(stderr).toBe('');
    expect(
      events.filter((e) => e.type === 'prompt'),
      JSON.stringify(events),
    ).toHaveLength(prompts);
    expect(events).toContainEqual({
      type: 'prompt',
      id: 'verify_code',
      kind: 'code',
      label: '短信验证码（已发送到 138****8000）',
    });
    if (prompts > 1)
      expect(events).toContainEqual({
        type: 'prompt',
        id: 'verify_code',
        kind: 'code',
        label: '短信验证码（还剩 2 次）',
      });
    expect(events.at(-1)).toMatchObject({
      type: 'error',
      code: message.startsWith('synthetic') ? 'AUTH_REQUIRED' : 'RISK_CONTROL',
      message,
    });
    for (const answer of answers.filter(Boolean))
      expect(JSON.stringify(events)).not.toContain(answer);
    const codes = fs.existsSync(codesFile)
      ? fs
          .readFileSync(codesFile, 'utf8')
          .trim()
          .split('\n')
          .map((line) => JSON.parse(line))
      : [];
    expect(codes).toEqual(answers.filter(Boolean));
  },
  15000,
);

realTest(
  'published non-TTY smsLogin persists state between --phone and --code invocations',
  () => {
    const root = packageRoot();
    const wrapper = path.join(home, 'real-sms.mjs');
    const loginUrl = new URL(`file://${path.join(root, 'dist/core/login.js')}`)
      .href;
    fs.writeFileSync(
      wrapper,
      `
import {smsLogin} from ${JSON.stringify(loginUrl)};
const [stage,value] = process.argv.slice(2);
const ctx = {platform:{id:'xhs'},endpoint:'web',account:'happyclaw',options:{[stage]:value},log:{info:()=>{}}};
console.log(JSON.stringify(await smsLogin(ctx, {
  send:async(phone)=>({phone,session:'synthetic-state'}),
  verify:async(state,code)=>({state,code})
})));
`,
    );
    const invokeStage = (stage: string, value: string) =>
      spawnSync(process.execPath, [wrapper, stage, value], {
        env: { ...process.env, HOME: home, CATBUS_HOME: home },
        input: '',
        encoding: 'utf8',
        timeout: 5000,
      });
    const sent = invokeStage('phone', 'synthetic-phone');
    expect(sent.error).toBeUndefined();
    expect(sent.status, sent.stderr).toBe(0);
    expect(JSON.parse(sent.stdout)).toEqual({
      sent: true,
      phone: 'synthetic-phone',
    });
    const stateFile = path.join(home, 'cache/xhs/sms-web-happyclaw.json');
    expect(fs.existsSync(stateFile)).toBe(true);
    const verified = invokeStage('code', 'synthetic-code');
    expect(verified.error).toBeUndefined();
    expect(verified.status, verified.stderr).toBe(0);
    expect(JSON.parse(verified.stdout)).toEqual({
      state: { phone: 'synthetic-phone', session: 'synthetic-state' },
      code: 'synthetic-code',
    });
    expect(fs.existsSync(stateFile)).toBe(false);
  },
);

realTest(
  'real xianyu QR polling, PNGs, logger and error envelope drive all helper retries with synthetic transport',
  () => {
    const root = packageRoot();
    const moduleUrl = (name: string) =>
      new URL(`file://${path.join(root, 'dist', name)}`).href;
    const wrapper = path.join(home, 'synthetic-transport-catbus.mjs');
    // Only network/bootstrap and the polling clock are replaced. The published CLI
    // parser, qrcode handler, QR renderer, logger and error serializer run unchanged.
    fs.writeFileSync(
      wrapper,
      `#!${process.execPath}
import fs from 'node:fs';
import {mockSender, fakeResponse} from ${JSON.stringify(moduleUrl('core/http.js'))};
import {deterministic} from ${JSON.stringify(moduleUrl('core/rand.js'))};
import {Xianyu} from ${JSON.stringify(moduleUrl('platforms/xianyu/web/client.js'))};
deterministic();
Xianyu.prototype.buildInitialCookies = async function() {};
const counter = ${JSON.stringify(path.join(home, 'attempt'))};
const attempt = (fs.existsSync(counter) ? Number(fs.readFileSync(counter, 'utf8')) : 0) + 1;
fs.writeFileSync(counter, String(attempt));
let polls = 0;
mockSender(async (request) => {
  if(request.url.includes('mini_login.htm')) return fakeResponse('synthetic mini login');
  if(request.url.includes('qrcode/generate.do')) return fakeResponse({content:{data:{codeContent:'synthetic-qr-'+attempt,t:1,ck:'synthetic'}}});
  if(request.url.includes('qrcode/query.do')) return fakeResponse({content:{data:{qrCodeStatus:++polls === 1 ? 'SCANNED' : 'EXPIRED'}}});
  throw new Error('Unexpected network request');
});
await import(${JSON.stringify(moduleUrl('cli/main.js'))});
`,
      { mode: 0o700 },
    );
    const result = spawnSync(
      process.execPath,
      [
        'scripts/login-helpers/catbus-login.mjs',
        '--platform',
        'xianyu',
        '--catbus',
        wrapper,
        '--no-install',
      ],
      {
        env: { ...process.env, HOME: home, CATBUS_HOME: home },
        input: JSON.stringify({ type: 'start', method: 'qrcode' }) + '\n',
        encoding: 'utf8',
        timeout: 20000,
      },
    );
    expect(result.error).toBeUndefined();
    expect(result.status, result.stderr).toBe(1);
    expect(result.stderr).toBe('');
    const events = result.stdout
      .trim()
      .split('\n')
      .map((line) => JSON.parse(line));
    const images = events.filter((e) => e.type === 'qr').map((e) => e.image);
    expect(new Set(images).size).toBe(4);
    expect(events.filter((e) => e.message === '已扫码，等待确认')).toHaveLength(
      4,
    );
    expect(events.at(-1)).toEqual({
      type: 'error',
      code: 'AUTH_REQUIRED',
      message: '二维码已过期，已重新获取 3 次，请重新开始登录',
      hint: '重新执行 catbus xianyu auth login',
    });
    expect(fs.readFileSync(path.join(home, 'attempt'), 'utf8')).toBe('4');
    expect(fs.existsSync(path.join(home, 'auth'))).toBe(false);
  },
  30000,
);

realTest.each(['xhs', 'xianyu'])(
  '%s real CLI cookie usage failures reach the helper as structured diagnostics',
  (platform) => {
    const result = spawnSync(
      process.execPath,
      [
        'scripts/login-helpers/catbus-login.mjs',
        '--platform',
        platform,
        '--catbus',
        catbus!,
        '--no-install',
      ],
      {
        env: { ...process.env, HOME: home, CATBUS_HOME: home },
        input:
          JSON.stringify({ type: 'start', method: 'cookie' }) +
          '\n' +
          JSON.stringify({ type: 'answer', id: 'cookie', value: '' }) +
          '\n',
        encoding: 'utf8',
        timeout: 15000,
      },
    );
    expect(result.error).toBeUndefined();
    expect(result.status).toBe(1);
    const event = JSON.parse(result.stdout.trim().split('\n').at(-1)!);
    expect(event).toMatchObject({
      type: 'error',
      code: 'USAGE',
      message: 'cookie 登录需要 --cookie',
    });
    expect(event.hint).toContain(
      `catbus ${platform} auth login --method cookie`,
    );
    expect(result.stderr).toBe('');
  },
);
