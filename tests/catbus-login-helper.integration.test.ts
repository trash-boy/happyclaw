import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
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
