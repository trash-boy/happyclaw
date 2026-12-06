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
import fs from 'node:fs';import os from 'node:os';import path from 'node:path';import {parseArgs} from 'node:util';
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
let input='';for await(const c of process.stdin)input+=c;
fs.appendFileSync(path.join(os.homedir(),'calls.jsonl'),JSON.stringify({args:a,home,stdin:input})+'\n');
const send=(data)=>console.log(JSON.stringify({ok:true,data}));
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
  fs.writeFileSync(path.join(home,'sms-state'),'sent');send({sent:true});
}else{
  if(a.includes('--code') && (!fs.existsSync(path.join(home,'sms-state'))||opt('--code')!=='synthetic-code'))process.exit(3);
  if(opt('--method')==='qrcode'){
    const cache=path.join(home,'cache',platform);fs.mkdirSync(cache,{recursive:true});fs.writeFileSync(path.join(cache,'qrcode.png'),Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAusB9Wl2w1sAAAAASUVORK5CYII=','base64'));
    console.error('QR terminal art (private details must not be forwarded)');
    await new Promise(r=>setTimeout(r,300));
  }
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
      if (event.type === 'prompt')
        child.stdin.write(
          JSON.stringify({
            type: 'answer',
            id: event.id,
            value:
              event.id === 'phone'
                ? 'synthetic-phone'
                : event.id === 'sms_code'
                  ? 'synthetic-code'
                  : 'synthetic-cookie-answer',
          }) + '\n',
        );
    }
  });
  child.stdin.write(
    JSON.stringify({ type: 'start', app: 'test', method }) + '\n',
  );
  const exit = await new Promise((resolve, reject) => {
    child.on('error', reject);
    child.on('close', resolve);
  });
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
  return { events, stderr, exit, calls };
}
const cookieHeader = defaultCookies
  .map((c) => `${c.name}=${c.value}`)
  .join('; ');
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
    if (method === 'sms')
      expect(
        events.filter((e) => e.type === 'prompt').map((e) => e.id),
      ).toEqual(['phone', 'sms_code']);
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
