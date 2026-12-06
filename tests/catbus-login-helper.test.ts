import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn, spawnSync } from 'node:child_process';
import { commandOptions } from './helpers/catbus-cli-contract.js';
import { afterEach, beforeEach, expect, test } from 'vitest';

type Cookie = { name: string; value: string; expires?: number };
type Call = { args: string[]; home: string; stdin: string };
let tmp: string, fake: string;
const defaultCookies = [
  { name: 'web_session', value: 'synthetic-session', expires: 2000000000 },
  { name: 'tracking', value: 'synthetic-tracking', expires: 1700000000 },
];
beforeEach(() => {
  tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'fake-catbus-'));
  fake = path.join(tmp, 'catbus.mjs');
  fs.writeFileSync(
    fake,
    String.raw`#!${process.execPath}
import fs from 'node:fs';import os from 'node:os';import path from 'node:path';import {parseArgs} from 'node:util';import {createInterface} from 'node:readline';
const a=process.argv.slice(2),platform=a[0],home=process.env.CATBUS_HOME||path.join(os.homedir(),'.catbus');
// The synthetic 'other' platform is used only by expiry tests; use xhs's contract.
const schemas=${JSON.stringify(Object.fromEntries(['xhs', 'xianyu'].map((platform) => [platform, Object.fromEntries(['login', 'status', 'use'].map((action) => [action, commandOptions(platform, action)]))])))};
try {
  parseArgs({args:a,options:(schemas[platform]||schemas.xhs)[a[2]],strict:true,allowPositionals:true});
} catch(error) {
  const quoted=/'([^']+)'/.exec(error.message)?.[1]||'';
  const flag=/--[\w-]+/.exec(quoted)?.[0]||/-\w/.exec(quoted)?.[0]||quoted;
  const unknown=error.code==='ERR_PARSE_ARGS_UNKNOWN_OPTION';
  const noValue=/does not take an argument/.test(error.message);
  console.log(JSON.stringify({ok:false,platform:null,endpoint:null,resource:null,action:null,account:null,data:null,page:null,error:{code:'USAGE',message:unknown?'未知选项 '+flag:noValue?'选项 '+flag+' 不接受值':'选项 '+flag+' 缺少值',hint:unknown?'以 - 开头的参数请放在 -- 之后，例如：-- "'+flag+'"':noValue?null:'值以 - 开头时写成 '+flag+'=<值>',detail:null}}));
  process.exit(2);
}
const config=JSON.parse(fs.readFileSync(path.join(os.homedir(),'fixture.json'),'utf8'));
const isolated=path.basename(home).startsWith('happyclaw-catbus-');
const opt=(k)=>a.includes(k)?a[a.indexOf(k)+1]:undefined;
const dir=path.join(home,'auth',platform,'web'),currentFile=path.join(dir,'_current');
let current=fs.existsSync(currentFile)?fs.readFileSync(currentFile,'utf8').trim():undefined;
if(current&&!fs.existsSync(path.join(dir,current+'.json')))current=undefined;
// Cookie '-' reads to EOF; qrcode/sms may read individual verification lines later.
let input='';if(opt('--cookie')==='-')for await(const c of process.stdin)input+=c;
fs.appendFileSync(path.join(os.homedir(),'calls.jsonl'),JSON.stringify({args:a,home,stdin:input})+'\n');
const send=(data)=>console.log(JSON.stringify({ok:true,data}));
async function verify(){
  if(!config.verify)return;
  const rl=createInterface({input:process.stdin,crlfDelay:Infinity}),lines=rl[Symbol.asyncIterator]();
  console.error('[catbus] 小红书要求短信验证（verifyType 120），正在准备验证…');
  // Deliberately split the ANSI and UTF-8 prompt across writes.
  process.stderr.write('\u001b[3');
  process.stderr.write('2m[catbus] 验证码已发送'+(config.verify.phone===null?'到账号绑定的手机':'到 '+(config.verify.phone||'138****8000'))+'，请输入 6 位短信验证码（空行放弃）：\u001b[0m\n');
  if(config.verify.exitWhileWaiting){console.log(JSON.stringify({ok:false,error:{code:'RISK_CONTROL',message:'验证会话已结束'}}));process.exit(5);}
  for(let i=1;;i++){
    const line=await lines.next(),code=line.done?'':line.value.trim();
    fs.appendFileSync(path.join(os.homedir(),'verify-input.jsonl'),JSON.stringify(code)+'\n');
    if(!code){console.log(JSON.stringify({ok:false,error:{code:'RISK_CONTROL',message:'没有输入短信验证码，已放弃验证'}}));process.exit(5);}
    if(code==='654321')break;
    if(i===3){console.log(JSON.stringify({ok:false,error:{code:'RISK_CONTROL',message:'小红书短信验证失败：验证码错误'}}));process.exit(5);}
    console.error('[catbus] 小红书短信验证失败：验证码错误 token=retry-private;，请重新输入（还剩 '+(3-i)+' 次）：');
  }
  rl.close();process.stdin.pause();console.error('[catbus] 短信验证通过，继续登录');
}
if(!isolated&&config.fail===a[2])process.exit(5);
if(a[2]==='status'){
  const account=opt('-a')||current;
  const logged_in=!!account&&fs.existsSync(path.join(dir,account+'.json'));
  const status=isolated?config.status:config.installedStatus;
  send({...{logged_in,expires_at:'2031-01-01T00:00:00Z'},...status});
}else if(a[2]==='use'){
  if(!fs.existsSync(path.join(dir,a[3]+'.json')))process.exit(6);
  fs.writeFileSync(currentFile,a[3]+'\n');send({account:a[3],current:true});
}else if(a.includes('--phone')){
  if(opt('--phone')!=='synthetic-phone')process.exit(2);
  console.error('[catbus] 验证码已发送到 '+opt('--phone')+'。收到后执行：catbus xhs auth login --method sms -a happyclaw --code <验证码>');
  fs.writeFileSync(path.join(home,'sms-state'),'sent');send({sent:true});
}else{
  if(a.includes('--code') && (!fs.existsSync(path.join(home,'sms-state'))||opt('--code')!=='synthetic-code'))process.exit(3);
  if(opt('--method')==='sms')await verify();
  if(opt('--method')==='qrcode'){
    const cache=path.join(home,'cache',platform);fs.mkdirSync(cache,{recursive:true});
    if(fs.existsSync(path.join(cache,'qrcode.png')))process.exit(9);
    fs.writeFileSync(path.join(cache,'qrcode.png'),Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAusB9Wl2w1sAAAAASUVORK5CYII=','base64'));
    const attemptFile=path.join(home,'qr-attempt');
    const attempt=(fs.existsSync(attemptFile)?Number(fs.readFileSync(attemptFile,'utf8')):0)+1;
    fs.writeFileSync(attemptFile,String(attempt));
    console.error('QR terminal art (private details must not be forwarded)');
    for(const chunk of config.progress||[])process.stderr.write(chunk);
    await new Promise(r=>setTimeout(r,config.qrDelay??300));
    const error=config.qrErrors?.[attempt-1];
    if(error){console.log(JSON.stringify({ok:false,error}));process.exit(3);}
    await verify();
  }
  if(config.loginError){console.log(JSON.stringify({ok:false,error:config.loginError}));process.exit(5);}
  if(config.invalidOutput){console.log(config.invalidOutput);process.exit(7);}
  if(a.includes('--cookie') && isolated && input!=='synthetic-cookie-answer')process.exit(4);
  const account=opt('-a')||current||'default';
  const cookies=isolated?config.cookies:input.split('; ').map(c=>{const i=c.indexOf('=');return {name:c.slice(0,i),value:c.slice(i+1)};});
  fs.mkdirSync(dir,{recursive:true});fs.writeFileSync(path.join(dir,account+'.json'),JSON.stringify({schema:1,platform,endpoint:'web',account,user:{id:'synthetic-user',name:'Synthetic'},scopes:{main:{cookies}}}));
  if(!current)fs.writeFileSync(currentFile,account+'\n');
  send({account});
}
`,
    { mode: 0o700 },
  );
});
afterEach(() => fs.rmSync(tmp, { recursive: true, force: true }));
async function run(
  method: string,
  options: {
    args?: string[];
    helperScript?: string;
    platform?: string;
    catbusHome?: string;
    cookies?: Cookie[];
    status?: Record<string, unknown>;
    installedStatus?: Record<string, unknown>;
    fail?: string;
    qrErrors?: Array<Record<string, unknown>>;
    loginError?: Record<string, unknown>;
    invalidOutput?: string;
    progress?: string[];
    qrDelay?: number;
    stopAfterMs?: number;
    verify?: { phone?: string | null; exitWhileWaiting?: boolean };
    verifyAnswers?: string[];
    closeOnVerify?: boolean;
    skipVerifyAnswer?: boolean;
  } = {},
) {
  fs.writeFileSync(
    path.join(tmp, 'fixture.json'),
    JSON.stringify({ cookies: defaultCookies, ...options }),
  );
  const child = spawn(
    process.execPath,
    [
      options.helperScript ?? 'scripts/login-helpers/catbus-login.mjs',
      '--platform',
      options.platform ?? 'xhs',
      '--catbus',
      fake,
      ...(options.args ?? []),
    ],
    {
      cwd: process.cwd(),
      env: {
        PATH: process.env.PATH,
        HOME: tmp,
        ...(options.catbusHome ? { CATBUS_HOME: options.catbusHome } : {}),
      },
      stdio: ['pipe', 'pipe', 'pipe'],
    },
  );
  const events: Array<Record<string, unknown>> = [];
  const verifyAnswers = [...(options.verifyAnswers ?? ['654321'])];
  let stderr = '',
    pending = '';
  child.stderr.on('data', (chunk) => (stderr += chunk));
  child.stdout.on('data', (chunk) => {
    pending += chunk.toString();
    let newline: number;
    while ((newline = pending.indexOf('\n')) >= 0) {
      const event = JSON.parse(pending.slice(0, newline));
      pending = pending.slice(newline + 1);
      events.push(event);
      if (event.type === 'prompt') {
        if (event.id === 'verify_code' && options.closeOnVerify) {
          child.stdin.end();
          continue;
        }
        if (event.id === 'verify_code' && options.skipVerifyAnswer) continue;
        child.stdin.write(
          JSON.stringify({
            type: 'answer',
            id: event.id,
            value:
              event.id === 'verify_code'
                ? (verifyAnswers.shift() ?? '')
                : event.id === 'phone'
                  ? 'synthetic-phone'
                  : event.id === 'sms_code'
                    ? 'synthetic-code'
                    : 'synthetic-cookie-answer',
          }) + '\n',
        );
      }
    }
  });
  child.stdin.write(
    JSON.stringify({ type: 'start', app: 'test', method }) + '\n',
  );
  const deadline = options.stopAfterMs
    ? setTimeout(() => child.kill('SIGTERM'), options.stopAfterMs)
    : undefined;
  const exit = await new Promise((resolve, reject) => {
    child.on('error', reject);
    child.on('close', resolve);
  });
  clearTimeout(deadline);
  const log = path.join(tmp, 'calls.jsonl');
  const calls: Call[] = fs.existsSync(log)
    ? fs
        .readFileSync(log, 'utf8')
        .trim()
        .split('\n')
        .map((line) => JSON.parse(line))
    : [];
  for (const home of new Set(calls.map((c) => c.home))) {
    if (path.basename(home).startsWith('happyclaw-catbus-'))
      expect(fs.existsSync(home)).toBe(false);
  }
  const verificationLog = path.join(tmp, 'verify-input.jsonl');
  const verificationInputs = fs.existsSync(verificationLog)
    ? fs
        .readFileSync(verificationLog, 'utf8')
        .trim()
        .split('\n')
        .map((line) => JSON.parse(line))
    : [];
  return { events, stderr, exit, calls, verificationInputs };
}
const cookieHeader = defaultCookies
  .map((c) => `${c.name}=${c.value}`)
  .join('; ');

test.each(['qrcode', 'sms'])(
  '%s keeps stdin open for xhs verification, retries and returns credentials through the protocol',
  async (method) => {
    const r = await run(method, {
      verify: {},
      verifyAnswers: ['111111', '654321'],
      args: ['--map', 'cookie=cookies_str', '--only-mapped', '--no-install'],
    });
    expect(r.exit).toBe(0);
    expect(r.verificationInputs).toEqual(['111111', '654321']);
    expect(r.events.filter((e) => e.id === 'verify_code')).toEqual([
      {
        type: 'prompt',
        id: 'verify_code',
        kind: 'code',
        label: '短信验证码（已发送到 138****8000）',
      },
      {
        type: 'prompt',
        id: 'verify_code',
        kind: 'code',
        label: '短信验证码（还剩 2 次）',
      },
    ]);
    expect(r.events.at(-1)).toMatchObject({
      type: 'result',
      values: { cookies_str: cookieHeader },
    });
    for (const secret of ['111111', '654321', 'retry-private', '\u001b'])
      expect(JSON.stringify(r.events)).not.toContain(secret);
    expect(r.stderr).toBe('');
  },
);
test.each([
  null,
  '13800138000',
  'token=private;',
  '1234567890123456789012345678901234*',
])('verification phone %j uses a safe generic label', async (phone) => {
  const r = await run('qrcode', { verify: { phone }, args: ['--no-install'] });
  expect(r.exit).toBe(0);
  expect(r.events).toContainEqual({
    type: 'prompt',
    id: 'verify_code',
    kind: 'code',
    label: '短信验证码（已发送到 账号绑定的手机）',
  });
  expect(JSON.stringify(r.events)).not.toContain('13800138000');
  expect(JSON.stringify(r.events)).not.toContain('private');
});
test.each([{ verifyAnswers: [] }, { verifyAnswers: ['111111', '222222'] }])(
  'empty verification answer abandons login, including after retry: %j',
  async ({ verifyAnswers }) => {
    const r = await run('qrcode', { verify: {}, verifyAnswers });
    expect(r.exit).toBe(1);
    expect(r.verificationInputs).toEqual([...verifyAnswers, '']);
    expect(r.events.at(-1)).toEqual({
      type: 'error',
      code: 'RISK_CONTROL',
      message: '没有输入短信验证码，已放弃验证',
    });
    expect(r.calls).toHaveLength(1);
  },
);
test('three wrong verification codes produce a sanitized terminal error', async () => {
  const r = await run('qrcode', {
    verify: {},
    verifyAnswers: ['111111', '222222', '333333'],
  });
  expect(r.exit).toBe(1);
  expect(
    r.events.filter((e) => e.id === 'verify_code').map((e) => e.label),
  ).toEqual([
    '短信验证码（已发送到 138****8000）',
    '短信验证码（还剩 2 次）',
    '短信验证码（还剩 1 次）',
  ]);
  expect(r.events.at(-1)).toMatchObject({
    type: 'error',
    code: 'RISK_CONTROL',
    message: '小红书短信验证失败：验证码错误',
  });
  expect(r.calls).toHaveLength(1);
});
test('rejects multiline verification input instead of injecting extra answers', async () => {
  const r = await run('qrcode', {
    verify: {},
    verifyAnswers: ['111111\n654321'],
  });
  expect(r.exit).toBe(1);
  expect(r.events.at(-1)).toEqual({
    type: 'error',
    message: 'Verification code must be a single line',
  });
  expect(r.verificationInputs).toEqual([]);
});
test('helper input EOF while awaiting verification terminates and cleans up', async () => {
  const r = await run('qrcode', { verify: {}, closeOnVerify: true });
  expect(r.exit).toBe(1);
  expect(r.events.at(-1)).toEqual({ type: 'error', message: 'Input closed' });
});
test('catbus exiting during a pending verification prompt does not hang', async () => {
  const r = await run('qrcode', {
    verify: { exitWhileWaiting: true },
    skipVerifyAnswer: true,
  });
  expect(r.exit).toBe(1);
  expect(r.events.at(-1)).toEqual({
    type: 'error',
    code: 'RISK_CONTROL',
    message: '验证会话已结束',
  });
});
test('overall cancellation during verification kills catbus and removes private credentials', async () => {
  const r = await run('qrcode', {
    verify: {},
    skipVerifyAnswer: true,
    stopAfterMs: 800,
  });
  expect(r.exit).not.toBe(0);
  expect(r.events.some((e) => e.id === 'verify_code')).toBe(true);
  expect(r.events.some((e) => e.type === 'result')).toBe(false);
});
function store(home = path.join(tmp, '.catbus'), platform = 'xhs') {
  return path.join(home, 'auth', platform, 'web');
}
function seedCurrent(account: string, home?: string) {
  const dir = store(home);
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, '_current'), account + '\n');
  fs.writeFileSync(path.join(dir, account + '.json'), '{}');
}

test.each(['qrcode', 'sms', 'cookie'])(
  'fake catbus translates %s login, installs and verifies the HOME default store',
  async (method) => {
    const { events, stderr, exit, calls } = await run(method);
    expect(exit).toBe(0);
    expect(stderr).toBe('');
    expect(events.at(-1)).toEqual({
      type: 'result',
      values: {
        cookie: cookieHeader,
        user_id: 'synthetic-user',
        nickname: 'Synthetic',
      },
      expires_at: '2031-01-01T00:00:00.000Z',
    });
    const installed = calls.filter((c) => c.home === path.join(tmp, '.catbus'));
    expect(installed.map((c) => c.args)).toEqual([
      ['xhs', 'auth', 'login', '--method', 'cookie', '--cookie', '-'],
      ['xhs', 'auth', 'use', 'default'],
      ['xhs', 'auth', 'status'],
    ]);
    expect(installed[0].stdin).toBe(cookieHeader);
    expect(JSON.stringify(calls.map((c) => c.args))).not.toContain(
      'synthetic-session',
    );
    expect(
      JSON.parse(fs.readFileSync(path.join(store(), 'default.json'), 'utf8'))
        .scopes.main.cookies,
    ).toEqual(defaultCookies.map(({ name, value }) => ({ name, value })));
    expect(fs.readFileSync(path.join(store(), '_current'), 'utf8').trim()).toBe(
      'default',
    );
    if (method === 'qrcode')
      expect(events).toContainEqual(
        expect.objectContaining({
          type: 'qr',
          image: expect.stringMatching(/^data:image\/png;base64,/),
        }),
      );
    if (method === 'sms') {
      expect(
        events.filter((e) => e.type === 'prompt').map((e) => e.id),
      ).toEqual(['phone', 'sms_code']);
      expect(events).toContainEqual({
        type: 'status',
        message: '短信验证码已发送',
      });
    }
    if (method === 'cookie')
      expect(events).toContainEqual(
        expect.objectContaining({
          type: 'prompt',
          id: 'cookie',
          kind: 'password',
        }),
      );
    expect(JSON.stringify(events)).not.toContain('private details');
    expect(JSON.stringify(events)).not.toContain('synthetic-code');
  },
);

test('relogin defaults to the current account', async () => {
  seedCurrent('existing');
  const r = await run('cookie');
  expect(r.exit).toBe(0);
  expect(r.calls.at(-2)?.args).toContain('existing');
  expect(fs.existsSync(path.join(store(), 'default.json'))).toBe(false);
  expect(
    fs.readFileSync(path.join(store(), 'existing.json'), 'utf8'),
  ).toContain('synthetic-session');
});

test('explicit account is installed and activated over an existing current account', async () => {
  seedCurrent('existing');
  const r = await run('cookie', { args: ['--account', 'chosen'] });
  expect(r.exit).toBe(0);
  expect(r.calls.at(-3)?.args).toEqual(
    expect.arrayContaining(['-a', 'chosen']),
  );
  expect(fs.readFileSync(path.join(store(), '_current'), 'utf8').trim()).toBe(
    'chosen',
  );
  expect(fs.readFileSync(path.join(store(), 'existing.json'), 'utf8')).toBe(
    '{}',
  );
});

test.each(['inherited', 'argument', 'argument-overrides-env'])(
  '%s CATBUS_HOME selects the real store while initial login stays isolated',
  async (mode) => {
    const home = path.join(tmp, 'custom store');
    const r = await run('cookie', {
      args: mode === 'inherited' ? [] : ['--catbus-home', home],
      catbusHome:
        mode === 'argument'
          ? undefined
          : mode === 'inherited'
            ? home
            : path.join(tmp, 'ignored'),
    });
    expect(r.exit).toBe(0);
    expect(r.calls.slice(-3).every((c) => c.home === home)).toBe(true);
    expect(r.calls[0].home).not.toBe(home);
    expect(fs.existsSync(path.join(store(home), 'default.json'))).toBe(true);
    expect(fs.existsSync(path.join(tmp, '.catbus'))).toBe(false);
    expect(fs.existsSync(path.join(tmp, 'ignored'))).toBe(false);
  },
);

test('--no-install only uses and removes the isolated store', async () => {
  seedCurrent('existing');
  const r = await run('cookie', {
    args: [
      '--no-install',
      '--account',
      'chosen',
      '--catbus-home',
      path.join(tmp, 'unused'),
    ],
  });
  expect(r.exit).toBe(0);
  expect(r.calls).toHaveLength(2);
  expect(r.calls.every((c) => c.home === r.calls[0].home)).toBe(true);
  expect(fs.readFileSync(path.join(store(), 'existing.json'), 'utf8')).toBe(
    '{}',
  );
  expect(fs.existsSync(path.join(tmp, 'unused'))).toBe(false);
});

test.each(['login', 'use', 'status'])(
  'installation %s failure never emits success',
  async (fail) => {
    const r = await run('cookie', { fail });
    expect(r.exit).toBe(1);
    expect(r.events.at(-1)).toMatchObject({ type: 'error' });
    expect(r.events.some((e) => e.type === 'result')).toBe(false);
  },
);

test.each([
  { logged_in: false },
  { logged_in: null },
  { logged_in: true, authenticated: false },
])(
  'unauthenticated installed status %j never emits success',
  async (installedStatus) => {
    const r = await run('cookie', { installedStatus });
    expect(r.exit).toBe(1);
    expect(r.events.at(-1)).toMatchObject({ type: 'error' });
  },
);

test('unauthenticated isolated status never installs', async () => {
  const r = await run('cookie', { status: { logged_in: false } });
  expect(r.exit).toBe(1);
  expect(r.calls).toHaveLength(2);
});

test('prefers installed status expiry over isolated status and cookies', async () => {
  const r = await run('cookie', {
    installedStatus: { expires_at: '2032-01-01T00:00:00Z' },
  });
  expect(r.exit).toBe(0);
  expect(r.events.at(-1)?.expires_at).toBe('2032-01-01T00:00:00.000Z');
});

test('uses isolated status expiry when installed status has no expiry', async () => {
  const r = await run('cookie', { installedStatus: { expires_at: null } });
  expect(r.exit).toBe(0);
  expect(r.events.at(-1)?.expires_at).toBe('2031-01-01T00:00:00.000Z');
});

test.each([
  { platform: 'xhs', cookies: defaultCookies, expected: 2000000000 },
  {
    platform: 'xianyu',
    cookies: [
      { name: '_m_h5_tk', value: 'token', expires: 1700000000 },
      { name: 'unb', value: 'user', expires: 1800000000 },
      { name: 'sgcookie', value: 'sg', expires: 1900000000 },
      { name: 'cookie2', value: 'session', expires: 2000000000 },
    ],
    expected: 2000000000,
  },
  {
    platform: 'xianyu',
    cookies: [
      { name: 'cookie2', value: 'session' },
      { name: '_m_h5_tk', value: 'token', expires: 1700000000 },
      { name: 'sgcookie', value: 'sg', expires: 1900000000 },
      { name: 'unb', value: 'user', expires: 1800000000 },
    ],
    expected: 1900000000,
  },
  {
    platform: 'xianyu',
    cookies: [{ name: 'unb', value: 'user', expires: 1800000000 }],
    expected: 1800000000,
  },
  {
    platform: 'xhs',
    cookies: [{ name: 'web_session', value: 'session' }, defaultCookies[1]],
    expected: undefined,
  },
  {
    platform: 'xhs',
    cookies: [
      { name: 'web_session', value: 'session', expires: 1e100 },
      defaultCookies[1],
    ],
    expected: undefined,
  },
  {
    platform: 'xianyu',
    cookies: [{ name: '_m_h5_tk', value: 'token', expires: 1700000000 }],
    expected: undefined,
  },
  { platform: 'other', cookies: defaultCookies, expected: undefined },
])(
  'session expiry fallback: $platform $expected',
  async ({ platform, cookies, expected }) => {
    const r = await run('cookie', {
      platform,
      cookies,
      status: { expires_at: null },
      installedStatus: { expires_at: 'invalid' },
    });
    expect(r.exit).toBe(0);
    if (expected === undefined)
      expect(r.events.at(-1)).not.toHaveProperty('expires_at');
    else
      expect(r.events.at(-1)?.expires_at).toBe(
        new Date(expected * 1000).toISOString(),
      );
  },
);

test('isolated-only mode also ignores tracking cookie expiry', async () => {
  const r = await run('cookie', {
    args: ['--no-install'],
    status: { expires_at: null },
  });
  expect(r.exit).toBe(0);
  expect(r.events.at(-1)?.expires_at).toBe(
    new Date(2000000000 * 1000).toISOString(),
  );
});

test.each(['guest', '../escape', 'Uppercase', ''])(
  'rejects invalid account %j before launching catbus',
  async (account) => {
    const r = await run('cookie', { args: ['--account', account] });
    expect(r.exit).toBe(1);
    expect(r.calls).toHaveLength(0);
  },
);

test('unsupported method yields protocol error without launching catbus', async () => {
  const r = await run('password');
  expect(r.exit).toBe(1);
  expect(r.calls).toHaveLength(0);
  expect(r.events.at(-1)).toMatchObject({ type: 'error' });
});

// Guard the guard: the old helper's flag must fail before any fake login/store
// work, for every subcommand, with catbus 0.3.0's USAGE envelope and exit code.
test.each(['login', 'status', 'use'])(
  'strict fake rejects unknown options for auth %s',
  (action) => {
    for (const flag of ['--format', '--not-a-catbus-option', '-Z']) {
      const result = spawnSync(fake, ['xhs', 'auth', action, flag, 'json'], {
        env: {
          ...process.env,
          HOME: tmp,
          CATBUS_HOME: path.join(tmp, 'store'),
        },
        encoding: 'utf8',
        timeout: 5000,
      });
      expect(result.error).toBeUndefined();
      expect(result.status).toBe(2);
      expect(result.stderr).toBe('');
      expect(JSON.parse(result.stdout)).toEqual({
        ok: false,
        platform: null,
        endpoint: null,
        resource: null,
        action: null,
        account: null,
        data: null,
        page: null,
        error: {
          code: 'USAGE',
          message: `未知选项 ${flag}`,
          hint: `以 - 开头的参数请放在 -- 之后，例如：-- "${flag}"`,
          detail: null,
        },
      });
      expect(fs.existsSync(path.join(tmp, 'calls.jsonl'))).toBe(false);
    }
  },
);

test('the standalone helper also runs when invoked through a symlink', async () => {
  const helperScript = path.join(tmp, 'login.mjs');
  fs.symlinkSync(
    path.resolve('scripts/login-helpers/catbus-login.mjs'),
    helperScript,
  );
  const result = await run('cookie', { helperScript, args: ['--no-install'] });
  expect(result.exit).toBe(0);
  expect(result.events.at(-1)).toMatchObject({ type: 'result' });
});

const expired = {
  code: 'AUTH_REQUIRED',
  message: '二维码已过期',
  hint: '重新执行 catbus xianyu auth login',
};
test.each(['xhs', 'xianyu'])(
  '%s refreshes expired QR codes up to three times and emits each QR',
  async (platform) => {
    const r = await run('qrcode', {
      platform,
      qrErrors: [expired, expired, expired],
      args: ['--no-install'],
    });
    expect(r.exit).toBe(0);
    expect(r.calls.filter((c) => c.args.includes('qrcode'))).toHaveLength(4);
    expect(r.events.filter((e) => e.type === 'qr')).toHaveLength(4);
    expect(r.events.filter((e) => e.message === '二维码已过期')).toHaveLength(
      3,
    );
    expect(r.events.at(-1)?.type).toBe('result');
  },
);
test('four expired attempts fail clearly without installing or retrying again', async () => {
  const r = await run('qrcode', { qrErrors: Array(5).fill(expired) });
  expect(r.exit).toBe(1);
  expect(r.calls).toHaveLength(4);
  expect(r.events.filter((e) => e.type === 'qr')).toHaveLength(4);
  expect(r.events.at(-1)).toEqual({
    type: 'error',
    code: 'AUTH_REQUIRED',
    message: '二维码已过期，已重新获取 3 次，请重新开始登录',
    hint: expired.hint,
  });
  expect(fs.existsSync(store())).toBe(false);
});
test('recognizes an explicit QR_EXPIRED code without an expiry message', async () => {
  const r = await run('qrcode', {
    qrErrors: [{ code: 'QR_EXPIRED', message: 'Please retry' }],
    args: ['--no-install'],
  });
  expect(r.exit).toBe(0);
  expect(r.events.filter((e) => e.type === 'qr')).toHaveLength(2);
});
test.each([
  {
    code: 'RISK_CONTROL',
    message: '小红书要求人机验证（HTTP 471）',
    hint: '在浏览器里完成验证',
  },
  { code: 'RISK_CONTROL', message: '没有输入短信验证码，已放弃验证' },
  { code: 'CONFIRM_REQUIRED', message: '已取消' },
  { code: 'AUTH_REQUIRED', message: '扫码超时' },
  { code: 'AUTH_EXPIRED', message: 'cookie 已过期' },
])(
  'does not retry unrelated QR login failure $code: $message',
  async (error) => {
    const r = await run('qrcode', { qrErrors: [error] });
    expect(r.exit).toBe(1);
    expect(r.calls).toHaveLength(1);
    expect(r.events.at(-1)).toEqual({ type: 'error', ...error });
  },
);
test('cookie failures are never retried even if the message mentions QR expiry', async () => {
  const r = await run('cookie', { loginError: expired });
  expect(r.calls).toHaveLength(1);
  expect(r.events.at(-1)).toEqual({ type: 'error', ...expired });
});
test('the original overall deadline can terminate a retry and cleans the private store', async () => {
  const r = await run('qrcode', {
    qrErrors: Array(4).fill(expired),
    qrDelay: 400,
    stopAfterMs: 900,
  });
  expect(r.exit).not.toBe(0);
  expect(r.calls.length).toBeGreaterThanOrEqual(2);
  expect(r.calls.length).toBeLessThan(4);
  expect(r.events.some((e) => e.type === 'result')).toBe(false);
});
test.each(['xhs', 'xianyu'])(
  '%s only maps complete known stderr lines to constant statuses (including split UTF-8)',
  async (platform) => {
    const instruction =
      platform === 'xhs'
        ? '请用小红书 App 扫码并确认'
        : '请用闲鱼 App 扫码（左上角 → 扫一扫）并确认';
    const r = await run('qrcode', {
      platform,
      args: ['--no-install'],
      progress: [
        `[catbus] ${instruction}。二维码图片：/private/secret-path\n`,
        '[catbus] 已扫',
        '码，请在手机上确认\n',
        '[catbus] 已扫码，请在手机上确认 cookie=private;\n',
        '[catbus:debug] 扫码状态：SCANNED {"token":"private"}\n',
        '[catbus] 小红书要求短信验证（verifyType 120），正在准备验证…\n',
        '[catbus] 验证码已发送到 13800138000，请输入 6 位短信验证码（空行放弃）：\n',
        '[catbus] 短信验证通过，继续登录\n',
        'x'.repeat(20000),
        '\nunknown log token=private;\n',
      ],
    });
    expect(r.exit).toBe(0);
    expect(r.events).toContainEqual({
      type: 'status',
      message: '已扫码，等待确认',
    });
    expect(r.events.some((e) => e.message === '小红书要求短信验证')).toBe(
      platform === 'xhs',
    );
    const text = JSON.stringify(r.events);
    for (const secret of [
      'private',
      'secret-path',
      '13800138000',
      'unknown log',
      'QR terminal art',
      'catbus:debug',
    ])
      expect(text).not.toContain(secret);
    expect(r.stderr).toBe('');
  },
);
test('sanitizes structured error code, message and hint; drops detail and all stderr', async () => {
  const hex = 'abcdef0123456789abcdef0123456789';
  const base64 = 'AbCdEfGhIjKlMnOpQrStUvWxYz0123456789+/==';
  const message = `需要验证 session=short-private; token: "short-token" ${hex} ${base64} 13800138000 +1 (415) 555-1234`;
  const r = await run('qrcode', {
    qrErrors: [
      {
        code: 'RISK_CONTROL',
        message,
        hint: message,
        detail: { cookie: 'detail-private' },
      },
    ],
    progress: ['stderr-private\n'],
  });
  expect(r.exit).toBe(1);
  const error = r.events.at(-1)!;
  expect(error.code).toBe('RISK_CONTROL');
  expect(error.message).toContain('需要验证');
  expect(error.message).toContain('[REDACTED]');
  expect(error.hint).toBe(error.message);
  expect(error).not.toHaveProperty('detail');
  const text = JSON.stringify(r.events);
  for (const secret of [
    'short-private',
    'short-token',
    hex,
    base64,
    '13800138000',
    '415',
    'detail-private',
    'stderr-private',
  ])
    expect(text).not.toContain(secret);
  expect(r.stderr).toBe('');
});
test.each([
  'not JSON: token=private;',
  'null',
  '{}',
  '{"ok":false,"error":{"detail":"private"}}',
])(
  'invalid stdout error envelope %s has safe fallback diagnostics',
  async (invalidOutput) => {
    const r = await run('cookie', { invalidOutput });
    expect(r.exit).toBe(1);
    expect(r.events.at(-1)).toEqual({
      type: 'error',
      code: 'CATBUS_FAILED',
      message: 'Catbus command failed without a valid JSON error envelope',
    });
    expect(JSON.stringify(r.events)).not.toContain('private');
  },
);
test.each([false, true])(
  'repeatable mappings rename results with only-mapped=%s',
  async (only) => {
    const r = await run('cookie', {
      args: [
        '--map',
        'cookie=cookies_str',
        '--map',
        'user_id=ACCOUNT_ID',
        ...(only ? ['--only-mapped'] : []),
      ],
    });
    expect(r.exit).toBe(0);
    expect(r.events.at(-1)?.values).toEqual({
      cookies_str: cookieHeader,
      ACCOUNT_ID: 'synthetic-user',
      ...(only ? {} : { nickname: 'Synthetic' }),
    });
    expect(r.calls.at(-3)?.stdin).toBe(cookieHeader);
  },
);
test('--only-mapped emits only the explicitly selected existing vault key', async () => {
  const r = await run('cookie', {
    args: ['--map', 'cookie=cookies_str', '--only-mapped', '--no-install'],
  });
  expect(r.exit).toBe(0);
  expect(r.events.at(-1)?.values).toEqual({ cookies_str: cookieHeader });
});
test.each([
  ['--only-mapped'],
  ['--map', 'cookie'],
  ['--map', 'cookie='],
  ['--map', '=cookies'],
  ['--map', 'cookie=bad key'],
  ['--map', 'cookie=bad\nkey'],
  ['--map', 'cookie=bad=key'],
  ['--map', 'cookie=1bad'],
  ['--map', 'cookie=__proto__'],
  ['--map', 'cookie=constructor'],
  ['--map', '__proto__=cookies'],
  ['--map', 'unknown=cookies'],
  ['--map', `cookie=${'a'.repeat(129)}`],
  ['--map', 'cookie=A', '--map', 'cookie=B'],
  ['--map', 'cookie=A', '--map', 'user_id=A'],
  ['--map', 'cookie=nickname'],
  ['--unknown-option'],
])(
  'rejects invalid or colliding mappings before spawning: %j',
  async (...args) => {
    const r = await run('cookie', { args });
    expect(r.exit).toBe(1);
    expect(r.calls).toHaveLength(0);
    expect(r.events.at(-1)).toMatchObject({ type: 'error', code: 'USAGE' });
    expect(r.stderr).toBe('');
  },
);

test('SMS prompts and both stages retain one isolated CATBUS_HOME and hide phone status', async () => {
  const r = await run('sms', { args: ['--no-install'] });
  expect(r.exit).toBe(0);
  expect(r.events.filter((e) => e.type === 'prompt')).toEqual([
    { type: 'prompt', id: 'phone', kind: 'text', label: '手机号' },
    { type: 'prompt', id: 'sms_code', kind: 'code', label: '短信验证码' },
  ]);
  expect(r.calls[0].args).toContain('--phone');
  expect(r.calls[1].args).toContain('--code');
  expect(r.calls[1].args).not.toContain('--phone');
  expect(new Set(r.calls.map((c) => c.home)).size).toBe(1);
  expect(r.events).toContainEqual({
    type: 'status',
    message: '短信验证码已发送',
  });
  expect(JSON.stringify(r.events)).not.toContain('synthetic-phone');
});

test('cookie uses the requested password prompt and stdin', async () => {
  const r = await run('cookie', { args: ['--no-install'] });
  expect(r.exit).toBe(0);
  expect(r.events).toContainEqual({
    type: 'prompt',
    id: 'cookie',
    kind: 'password',
    label: '粘贴浏览器里的 Cookie',
  });
  expect(r.calls[0].stdin).toBe('synthetic-cookie-answer');
  expect(r.calls[0].args).not.toContain('synthetic-cookie-answer');
});
