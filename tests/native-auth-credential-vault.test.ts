import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import http from 'node:http';
import bcrypt from 'bcryptjs';
import Database from 'better-sqlite3';
import { Hono } from 'hono';
import WebSocket from 'ws';
import {
  afterAll,
  beforeAll,
  beforeEach,
  describe,
  expect,
  test,
  vi,
} from 'vitest';

vi.hoisted(() => {
  process.env.WEB_SESSION_SECRET = 'native-vault-test-only';
});
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'native-vault-'));
vi.mock('../src/config.js', async (original) => ({
  ...(await original<typeof import('../src/config.js')>()),
  DATA_DIR: tmp,
  STORE_DIR: path.join(tmp, 'db'),
  GROUPS_DIR: path.join(tmp, 'groups'),
}));
vi.mock('../src/data-directory.js', () => ({ DATA_DIR: tmp }));
const db = await import('../src/db.js');
const store = await import('../src/credential-store.js');
const auth = await import('../src/auth.js');
const { resolveRequestSessionToken } =
  await import('../src/middleware/auth.js');
const { issueWorkspaceMemoryWriteCapability, verifyWorkspaceMemoryCapability } =
  await import('../src/workspace-memory-capability.js');
const { signWorkspaceMemoryMutation } =
  await import('../container/agent-runner/src/workspace-memory-auth.js');
const { handleCredentialIpc } = await import('../src/credential-ipc.js');
const { encryptCredential, decryptCredential, VAULT_KEY_ID } =
  await import('../src/credential-crypto.js');
const { redactLogMessage } = await import('../src/logger.js');
const { TurnTraceAccumulator } = await import('../src/turn-trace.js');
const importer = await import('../scripts/import-legacy-credentials.js');
const { invalidateUserSessions } = await import('../src/web-context.js');
const authRoutes = (await import('../src/routes/auth.js')).default;
const credentialRoutes = (await import('../src/routes/credentials.js')).default;
const groupRoutes = (await import('../src/routes/groups.js')).default;
const app = new Hono()
  .route('/api/auth', authRoutes)
  .route('/api/credentials', credentialRoutes)
  .route('/api/groups', groupRoutes);
const password = 'test-password-only';
const tokens: Record<string, string> = {};
const now = new Date().toISOString();
function request(
  url: string,
  method = 'GET',
  body?: unknown,
  token = tokens.owner,
  headers: Record<string, string> = {},
) {
  return app.request(url, {
    method,
    headers: {
      'content-type': 'application/json',
      ...(token ? { authorization: `Bearer ${token}` } : {}),
      ...headers,
    },
    ...(body === undefined ? {} : { body: JSON.stringify(body) }),
  });
}
function entryOf(user: string, id: string, key: string) {
  return store
    .listCredentialApps(user)
    .find((a) => a.id === id)!
    .entries.find((e) => e.key === key)!;
}
beforeAll(() => {
  fs.mkdirSync(path.join(tmp, 'db'), { recursive: true });
  db.initDatabase();
  for (const [id, role] of [
    ['owner', 'member'],
    ['other', 'admin'],
    ['guest', 'guest'],
    ['mfa', 'member'],
  ] as const) {
    db.createUser({
      id,
      username: id,
      password_hash: bcrypt.hashSync(password, 4),
      display_name: id,
      role,
      status: 'active',
      created_at: now,
      updated_at: now,
      must_change_password: false,
      ...(role === 'guest' ? { guest_owner_id: 'other' } : {}),
    });
    const raw = auth.generateSessionToken();
    tokens[id] = auth.signSessionToken(raw);
    db.createUserSession({
      id: raw,
      user_id: id,
      created_at: now,
      last_active_at: now,
      expires_at: auth.sessionExpiresAt(),
      ip_address: null,
      user_agent: null,
    });
  }
});
beforeEach(() => {
  auth.resetLoginAttemptsForTest();
});
afterAll(() => {
  db.closeDatabase();
  fs.rmSync(tmp, { recursive: true, force: true });
});

describe('native authentication', () => {
  test('login issues a token only to native clients; HTTP and logout use the same session', async () => {
    const browser = await request(
      '/api/auth/login',
      'POST',
      { username: 'owner', password },
      '',
      {},
    );
    expect(browser.status).toBe(200);
    expect(await browser.json()).not.toHaveProperty('session_token');
    expect(browser.headers.get('set-cookie')).toContain('SameSite=Strict');
    for (const client of ['ios', 'android']) {
      const login = await request(
        '/api/auth/login',
        'POST',
        { username: 'owner', password },
        '',
        { 'X-HappyClaw-Client': client },
      );
      const body = await login.json();
      expect(body.session_token).toMatch(/^[0-9a-f]{64}\.[0-9a-f]{64}$/);
      expect(
        (await request('/api/auth/me', 'GET', undefined, body.session_token))
          .status,
      ).toBe(200);
      expect(
        (await request('/api/auth/logout', 'POST', {}, body.session_token))
          .status,
      ).toBe(200);
      expect(
        (await request('/api/auth/me', 'GET', undefined, body.session_token))
          .status,
      ).toBe(401);
    }
  });
  test('native login shares the browser login rate limits', async () => {
    let response: Response | undefined;
    for (let i = 0; i < 50; i++) {
      response = await request(
        '/api/auth/login',
        'POST',
        { username: 'owner', password: 'incorrect' },
        '',
        i % 2 ? { 'X-HappyClaw-Client': 'ios' } : {},
      );
      if (response.status === 429) break;
    }
    expect(response!.status).toBe(429);
    expect(
      (
        await request(
          '/api/auth/login',
          'POST',
          { username: 'owner', password },
          '',
          { 'X-HappyClaw-Client': 'android' },
        )
      ).status,
    ).toBe(429);
  });
  test('2FA completion returns the native token, with no token at the password step', async () => {
    const { startTotpEnrolment, confirmTotpEnrolment } =
      await import('../src/auth-mfa.js');
    const { totpCode, totpStep } = await import('../src/totp.js');
    const setup = await startTotpEnrolment('mfa', 'mfa');
    const recovery = confirmTotpEnrolment(
      'mfa',
      totpCode(setup!.secret, totpStep()),
    )!;
    const first = await request(
      '/api/auth/login',
      'POST',
      { username: 'mfa', password },
      '',
      { 'X-HappyClaw-Client': 'ios' },
    );
    const challenge = await first.json();
    expect(challenge).not.toHaveProperty('session_token');
    const second = await request(
      '/api/auth/login/2fa',
      'POST',
      { challenge: challenge.challenge, code: recovery[0] },
      '',
      { 'X-HappyClaw-Client': 'ios' },
    );
    expect(second.status).toBe(200);
    expect((await second.json()).session_token).toBeTruthy();
  });
  test('native header cannot replace authentication; malformed bearer never falls back to cookie', async () => {
    const cookie = `happyclaw_session=${tokens.owner}`;
    expect(
      (await request('/api/auth/me', 'GET', undefined, '', { cookie: cookie }))
        .status,
    ).toBe(200);
    expect(
      (
        await request('/api/auth/me', 'GET', undefined, '', {
          'X-HappyClaw-Client': 'ios',
        })
      ).status,
    ).toBe(401);
    expect(
      (
        await request('/api/auth/me', 'GET', undefined, 'invalid', {
          cookie: cookie,
        })
      ).status,
    ).toBe(401);
    expect(
      resolveRequestSessionToken(
        'Bearer ' + auth.generateSessionToken(),
        cookie,
      ),
    ).toBeNull();
    expect(resolveRequestSessionToken('Basic nonsense', cookie)).toBeNull();
  });
  test('pair codes are hashed, single-use, expire, and redemption is rate limited', async () => {
    const creation = await request('/api/auth/pair-codes', 'POST', {
      server_url: 'https://example.invalid',
    });
    expect(creation.status).toBe(200);
    const pair = await creation.json();
    // Both native HCPairingLink parsers accept >=16 chars and these exact URL fields.
    expect(pair.code).toMatch(/^[0-9a-f]{32}$/);
    const link = new URL(pair.pairing_url);
    expect(link.protocol).toBe('happyclaw:');
    expect(link.hostname).toBe('pair');
    expect(link.searchParams.get('server')).toBe('https://example.invalid');
    expect(link.searchParams.get('code')).toBe(pair.code);
    expect(pair.qr_code).toMatch(/^data:image\/png/);
    const conn = new Database(path.join(tmp, 'db', 'messages.db'), {
      readonly: true,
    });
    expect(
      JSON.stringify(conn.prepare('SELECT * FROM native_pair_codes').all()),
    ).not.toContain(pair.code);
    conn.close();
    const redeem = () =>
      request(
        '/api/auth/pair-codes/redeem',
        'POST',
        { code: pair.code, device_name: 'Test native' },
        '',
      );
    const results = await Promise.all([redeem(), redeem()]);
    expect(results.map((r) => r.status).sort()).toEqual([200, 400]);
    const body = await results.find((r) => r.status === 200)!.json();
    expect(body.user.id).toBe('owner');
    expect(
      (await request('/api/auth/me', 'GET', undefined, body.session_token))
        .status,
    ).toBe(200);
    const sessions = await (await request('/api/auth/sessions')).json();
    expect(
      sessions.sessions.some(
        (s: any) => s.user_agent === 'HappyClaw Native: Test native',
      ),
    ).toBe(true);
    const expired = store.createNativePairCode('owner', Date.now() - 300_001);
    expect(store.redeemNativePairCode(expired.code)).toBeNull();
    const pending = store.createNativePairCode('owner');
    store.createNativePairCode('owner');
    expect(store.redeemNativePairCode(pending.code)).toBeNull();
    let status = 0;
    for (let i = 0; i < 50 && status !== 429; i++)
      status = (
        await request(
          '/api/auth/pair-codes/redeem',
          'POST',
          { code: 'f'.repeat(32) },
          '',
        )
      ).status;
    expect(status).toBe(429);
  });
  test('pair code creation is limited and guest access is denied', async () => {
    expect(
      (await request('/api/auth/pair-codes', 'POST', {}, tokens.guest)).status,
    ).toBe(403);
    let response: Response | undefined;
    for (let i = 0; i < 50; i++) {
      response = await request('/api/auth/pair-codes', 'POST', {});
      if (response.status === 429) break;
    }
    expect(response!.status).toBe(429);
    expect(response!.headers.get('retry-after')).toBeTruthy();
  });
  test('HTTP and real WebSocket upgrades reject revoked tokens; browser WS origin checks remain', async () => {
    const { setupWebSocket } = await import('../src/web.js');
    const server = http.createServer();
    const wss = setupWebSocket(server);
    await new Promise<void>((resolve) =>
      server.listen(0, '127.0.0.1', resolve),
    );
    const address = server.address() as { port: number };
    const login = await (
      await request(
        '/api/auth/login',
        'POST',
        { username: 'owner', password },
        '',
        { 'X-HappyClaw-Client': 'ios' },
      )
    ).json();
    const connect = (token: string, origin?: string) =>
      new Promise<number>((resolve, reject) => {
        const ws = new WebSocket(`ws://127.0.0.1:${address.port}/ws`, {
          headers: {
            Authorization: `Bearer ${token}`,
            ...(origin ? { Origin: origin } : {}),
          },
        });
        ws.on('open', () => {
          ws.close();
          resolve(101);
        });
        ws.on('unexpected-response', (_req, res) => {
          res.resume();
          ws.terminate();
          resolve(res.statusCode!);
        });
        ws.on('error', (error) => {
          if (!String(error).includes('closed before')) reject(error);
        });
      });
    try {
      expect(await connect(login.session_token)).toBe(101);
      expect(
        await connect(login.session_token, 'https://untrusted.invalid'),
      ).toBe(403);
      await request('/api/auth/logout', 'POST', {}, login.session_token);
      expect(await connect(login.session_token)).toBe(401);
    } finally {
      for (const client of wss.clients) client.terminate();
      await new Promise<void>((resolve) => wss.close(() => resolve()));
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });
});

test('native hydration matches standalone shapes and rejects foreign sessions/owners', async () => {
  const jid = 'web:hydrate-test',
    sid = 'hydrate-session';
  db.setRegisteredGroup(jid, {
    name: 'Hydration',
    folder: 'hydrate-test',
    added_at: now,
    created_by: 'owner',
    executionMode: 'container',
  });
  db.createAgent({
    id: sid,
    group_folder: 'hydrate-test',
    chat_jid: jid,
    name: 'Hydration',
    prompt: '',
    status: 'completed',
    kind: 'conversation',
    created_by: 'owner',
    created_at: now,
  } as any);
  const base = `/api/groups/${encodeURIComponent(jid)}`;
  const response = await request(`${base}/sessions/${sid}/hydrate?limit=1`);
  expect(response.status).toBe(200);
  const body = await response.json();
  expect(body.messages).toEqual([]);
  expect(body.hasMore).toBe(false);
  expect(body.followUps).toEqual([]);
  expect(body.modelSelection).toEqual(
    await (await request(`${base}/model-selection?agentId=${sid}`)).json(),
  );
  expect(body.contextUsage).toEqual(
    await (await request(`${base}/context-usage?agentId=${sid}`)).json(),
  );
  expect((await request(`${base}/sessions/missing/hydrate`)).status).toBe(404);
  expect(
    (
      await request(
        `${base}/sessions/${sid}/hydrate`,
        'GET',
        undefined,
        tokens.other,
      )
    ).status,
  ).toBe(404);
  expect(
    (
      await request(
        `${base}/sessions/${sid}/hydrate`,
        'GET',
        undefined,
        tokens.guest,
      )
    ).status,
  ).toBe(403);
});

describe('credential vault', () => {
  test('AES-GCM round trip, randomness, tamper/scope detection, and private key permissions', () => {
    const scope = 'owner:app:entry',
      value = 'vault-test-secret';
    const encrypted = encryptCredential(value, scope);
    expect(decryptCredential(encrypted, scope, VAULT_KEY_ID)).toBe(value);
    expect(encryptCredential(value, scope)).not.toBe(encrypted);
    const parts = encrypted.split(':');
    const bytes = Buffer.from(parts[2], 'base64');
    bytes[0] ^= 1;
    parts[2] = bytes.toString('base64');
    expect(() =>
      decryptCredential(parts.join(':'), scope, VAULT_KEY_ID),
    ).toThrow();
    expect(() =>
      decryptCredential(encrypted, 'other:app:entry', VAULT_KEY_ID),
    ).toThrow();
    expect(
      fs.statSync(path.join(tmp, 'config', 'credential-vault.key')).mode &
        0o777,
    ).toBe(0o600);
  });
  test('REST owner scoping, masked list, audited reveal, validation, and atomic bulk replacement', async () => {
    const created = await request('/api/credentials/apps', 'POST', {
      name: 'Test Service',
      slug: 'test-service',
    });
    expect(created.status).toBe(201);
    const { app: record } = await created.json();
    const url = `/api/credentials/apps/${record.id}`;
    expect(
      (
        await request(url + '/entries', 'POST', {
          key: 'password',
          value: 'secret-only-for-owner',
          expose_to_agents: false,
        })
      ).status,
    ).toBe(201);
    const entry = entryOf('owner', record.id, 'password');
    expect(JSON.stringify(store.listCredentialApps('owner'))).not.toContain(
      'secret-only-for-owner',
    );
    expect((await request(url, 'GET', undefined, tokens.other)).status).toBe(
      404,
    );
    expect(
      (
        await request(
          url + '/entries/' + entry.id + '/reveal',
          'POST',
          {},
          tokens.other,
        )
      ).status,
    ).toBe(404);
    const revealed = await request(
      url + '/entries/' + entry.id + '/reveal',
      'POST',
      {},
    );
    expect(revealed.headers.get('cache-control')).toContain('no-store');
    expect(await revealed.json()).toEqual({ value: 'secret-only-for-owner' });
    expect(
      store
        .credentialAudit('owner')
        .some((event: any) => event.action === 'reveal'),
    ).toBe(true);
    expect(JSON.stringify(store.credentialAudit('owner'))).not.toContain(
      'secret-only-for-owner',
    );
    for (const name of [
      'NODE_OPTIONS',
      'PATH',
      'HAPPYCLAW_IPC_PATH',
      'ANTHROPIC_API_KEY',
    ])
      expect(
        (
          await request(url + '/entries/' + entry.id, 'PATCH', {
            env_var_name: name,
          })
        ).status,
      ).toBe(400);
    expect(
      (
        await request(url, 'PUT', {
          entries: { username: 'alice', token: 'replacement-only' },
        })
      ).status,
    ).toBe(200);
    expect(
      store
        .listCredentialApps('owner')
        .find((a) => a.id === record.id)!
        .entries.map((e) => e.key),
    ).toEqual(['token', 'username']);
    expect(
      (await request(url, 'PUT', { entries: { token: 'x'.repeat(32769) } }))
        .status,
    ).toBe(400);
    expect(entryOf('owner', record.id, 'token')).toBeDefined();
    expect(
      (await request('/api/credentials', 'GET', undefined, tokens.guest))
        .status,
    ).toBe(403);
    expect(
      (
        await request(
          '/api/credentials/apps',
          'POST',
          { name: 'bad', slug: 'bad' },
          tokens.guest,
        )
      ).status,
    ).toBe(403);
  });
  test('agent reads require a live signed capability and explicit exposure; env is opt-in and reads are audited', () => {
    const app = store.createCredentialApp('owner', {
      name: 'Agent Test',
      slug: 'agent-test',
    });
    store.putCredentialEntry('owner', app.id, 'private', {
      value: 'not-exposed',
      env_var_name: 'SERVICE_PRIVATE',
    });
    store.putCredentialEntry('owner', app.id, 'token', {
      value: 'exposed-secret-value',
      expose_to_agents: true,
      env_var_name: 'SERVICE_TOKEN',
    });
    const scope = { groupFolder: 'test-workspace', agentId: 'test-agent' };
    const capability = issueWorkspaceMemoryWriteCapability(scope, 'turn');
    const call = (app: string, key: string, valid = true) => {
      const request: Record<string, unknown> = {
        type: 'credentials_get',
        requestId: crypto.randomUUID(),
        inputTurnId: 'turn',
        runnerInstanceId: capability.runnerInstanceId,
        app,
        key,
      };
      request.mutationSignature = signWorkspaceMemoryMutation(
        capability.signingSecret,
        scope,
        request,
      );
      return handleCredentialIpc(
        { id: 'owner', role: 'member', status: 'active' },
        request,
        () =>
          valid &&
          verifyWorkspaceMemoryCapability(
            scope,
            request,
            request.mutationSignature,
            true,
          ),
        {
          sessionAllowed: true,
          ownerTurn: () => true,
          ownerAutomationTurn: () => false,
        },
      );
    };
    expect(call('agent-test', 'private').success).toBe(false);
    expect(call('agent-test', 'token', false).success).toBe(false);
    expect(call('agent-test', 'token')).toEqual({
      success: true,
      value: 'exposed-secret-value',
    });
    expect(() =>
      store.getAgentCredential('other', 'agent-test', 'token', 'agent'),
    ).toThrow();
    expect(store.credentialEnvironment('owner', 'runner')).toEqual({
      SERVICE_TOKEN: 'exposed-secret-value',
    });
    expect(
      store.listAgentCredentials('owner').find((a) => a.app === 'agent-test')!
        .keys,
    ).toEqual(['token']);
    expect(
      store
        .credentialAudit('owner')
        .some((event: any) => event.action === 'agent_read'),
    ).toBe(true);
    expect(redactLogMessage('result exposed-secret-value')).not.toContain(
      'exposed-secret-value',
    );
    const trace = new TurnTraceAccumulator();
    trace.observe({
      eventType: 'thinking_delta',
      text: 'exposed-secret-value',
    } as any);
    expect(
      JSON.stringify(trace.toContent({ includeThinking: true })),
    ).not.toContain('exposed-secret-value');
    store.updateCredentialEntry(
      'owner',
      app.id,
      entryOf('owner', app.id, 'token').id,
      { expose_to_agents: false },
    );
    expect(call('agent-test', 'token').success).toBe(false);
    expect(store.credentialEnvironment('owner', 'runner')).toEqual({});
  });
  test('import flattening, dry-run without database writes, and idempotent upserts', async () => {
    const file = path.join(tmp, 'legacy.json');
    fs.writeFileSync(
      file,
      JSON.stringify({
        username: 'import-user-value',
        count: 12,
        nested: { token: 'nested-secret' },
        cookies: [{ name: 'sid', value: 'cookie-secret' }],
      }),
    );
    const flattened = importer.flattenLegacyCredentials(
      JSON.parse(fs.readFileSync(file, 'utf8')),
    );
    expect(Object.keys(flattened)).toEqual([
      'username',
      'count',
      'nested',
      'cookie',
    ]);
    expect(flattened.count).toBe('12');
    const lines: string[] = [];
    const options = {
      user: 'owner',
      dataDir: tmp,
      dryRun: true,
      sources: [{ file, app: 'imported' }],
    };
    await importer.importLegacyCredentials(options, (line) => lines.push(line));
    expect(lines.join('')).not.toContain('import-user-value');
    expect(lines.join('')).not.toContain('nested-secret');
    expect(
      store.listCredentialApps('owner').some((app) => app.slug === 'imported'),
    ).toBe(false);
    // Importer uses an independent offline connection; rebind the running test after it closes.
    for (let i = 0; i < 2; i++) {
      await importer.importLegacyCredentials(
        { ...options, dryRun: false },
        () => {},
      );
      db.closeDatabase();
      db.initDatabase();
    }
    const apps = store
      .listCredentialApps('owner')
      .filter((app) => app.slug === 'imported');
    expect(apps).toHaveLength(1);
    expect(apps[0].entries).toHaveLength(4);
    invalidateUserSessions('owner');
  });
  test('env names accept POSIX identifiers while reserving runtime settings in any case', () => {
    for (const name of ['SERVICE_TOKEN', 'service_user', '_PRIVATE_TOKEN'])
      expect(store.isCredentialEnvName(name)).toBe(true);
    for (const name of [
      '1TOKEN',
      'bad-key',
      'NODE_OPTIONS',
      'node_options',
      'http_proxy',
      'path',
      'HOME',
      'happyclaw_ipc_path',
    ])
      expect(store.isCredentialEnvName(name)).toBe(false);
  });
  test('dotenv parsing, argument defaults and detection never expand shell expressions', () => {
    const content = [
      '# comment',
      '',
      'export SERVICE_TOKEN=plain-value # inline',
      "SINGLE='literal # hash'",
      'DOUBLE="line\\nnext\\rend"',
      'EMPTY=',
      'SPACES =  value  ',
      'EXPAND=${SERVICE_TOKEN}',
      'MULTI="first',
      'second"',
    ].join('\n');
    expect(importer.parseLegacyCredentials(content, 'credentials')).toEqual({
      SERVICE_TOKEN: 'plain-value',
      SINGLE: 'literal # hash',
      DOUBLE: 'line\nnext\rend',
      EMPTY: '',
      SPACES: 'value',
      EXPAND: '${SERVICE_TOKEN}',
      MULTI: 'first\nsecond',
    });
    expect(
      importer.parseLegacyCredentials('# only comments\n', 'file.env'),
    ).toEqual({});
    expect(
      importer.parseLegacyCredentials('{"key":"value"}', 'file.env'),
    ).toEqual({ key: 'value' });
    const options = importer.parseImportArgs([
      '--user',
      'Owner',
      '--file',
      'x.env',
      '--app',
      'service',
      '--name',
      'Display Name',
    ]);
    expect(options).toMatchObject({
      user: 'owner',
      dryRun: false,
      expose: false,
      envNames: false,
      sources: [{ file: 'x.env', app: 'service', name: 'Display Name' }],
    });
    expect(
      importer.parseImportArgs([
        '--user',
        'owner',
        '--file',
        'x.env',
        '--app',
        'service',
        '--env-names',
        '--expose',
      ]),
    ).toMatchObject({ expose: true, envNames: true });
  });
  test('dotenv online import updates values in place, preserves flags and uses the shared vault key', async () => {
    const file = path.join(tmp, 'service.env');
    fs.writeFileSync(
      file,
      'SERVICE_TOKEN=initial-import-value\nNODE_OPTIONS=ignored-env-name\nservice_user=lowercase-value\n_PRIVATE_TOKEN=underscore-value\n',
    );
    const options = {
      user: 'owner',
      dataDir: tmp,
      dryRun: true,
      sources: [{ file, app: 'dotenv-service', name: 'Dotenv Display' }],
    };
    const lines: string[] = [];
    await importer.importLegacyCredentials(options, (line) => lines.push(line));
    expect(lines.map((line) => JSON.parse(line))).toEqual([
      {
        app: 'dotenv-service',
        keys: [
          'SERVICE_TOKEN',
          'NODE_OPTIONS',
          'service_user',
          '_PRIVATE_TOKEN',
        ],
        count: 4,
      },
    ]);
    expect(lines.join('')).not.toContain('initial-import-value');
    // Keep a separate connection open, as the server would; the importer uses WAL.
    const server = new Database(path.join(tmp, 'db', 'messages.db'));
    server.pragma('journal_mode = WAL');
    const rebind = () => {
      db.closeDatabase();
      db.initDatabase();
    };
    try {
      await importer.importLegacyCredentials(
        { ...options, dryRun: false },
        () => {},
      );
      rebind();
      let app = store
        .listCredentialApps('owner')
        .find((a) => a.slug === 'dotenv-service')!;
      expect(app.name).toBe('Dotenv Display');
      expect(
        app.entries.every(
          (e) => !e.expose_to_agents && e.env_var_name === null,
        ),
      ).toBe(true);
      const id = entryOf('owner', app.id, 'SERVICE_TOKEN').id;
      await importer.importLegacyCredentials(
        { ...options, dryRun: false, expose: true, envNames: true },
        () => {},
      );
      rebind();
      expect(entryOf('owner', app.id, 'SERVICE_TOKEN')).toMatchObject({
        id,
        expose_to_agents: true,
        env_var_name: 'SERVICE_TOKEN',
      });
      expect(entryOf('owner', app.id, 'NODE_OPTIONS').env_var_name).toBeNull();
      expect(entryOf('owner', app.id, 'service_user').env_var_name).toBe(
        'service_user',
      );
      expect(entryOf('owner', app.id, '_PRIVATE_TOKEN').env_var_name).toBe(
        '_PRIVATE_TOKEN',
      );
      const keyFile = path.join(tmp, 'config', 'credential-vault.key');
      const key = fs.readFileSync(keyFile, 'utf8');
      fs.writeFileSync(file, 'SERVICE_TOKEN=updated-import-value\n');
      await importer.importLegacyCredentials(
        { ...options, dryRun: false },
        () => {},
      );
      rebind();
      app = store
        .listCredentialApps('owner')
        .find((a) => a.slug === 'dotenv-service')!;
      expect(app.entries).toHaveLength(4);
      expect(entryOf('owner', app.id, 'SERVICE_TOKEN')).toMatchObject({
        id,
        expose_to_agents: true,
        env_var_name: 'SERVICE_TOKEN',
      });
      expect(store.revealCredential('owner', app.id, id)).toBe(
        'updated-import-value',
      );
      expect(fs.readFileSync(keyFile, 'utf8')).toBe(key);
      expect(
        server
          .prepare(
            'SELECT COUNT(*) AS n FROM credential_entries WHERE app_id=?',
          )
          .get(app.id),
      ).toEqual({ n: 4 });
      expect(server.pragma('journal_mode', { simple: true })).toBe('wal');
    } finally {
      server.close();
    }
  });
});
