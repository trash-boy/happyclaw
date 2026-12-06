import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import type { AddressInfo } from 'node:net';
import { WebSocket } from 'ws';
import { afterAll, beforeAll, expect, test, vi } from 'vitest';
vi.hoisted(() => {
  process.env.WEB_SESSION_SECRET = 'synthetic-login-ws-test-secret';
});
const tmp = fs.realpathSync(
  fs.mkdtempSync(path.join(os.tmpdir(), 'credential-login-ws-')),
);
vi.mock('../src/config.js', async (original) => ({
  ...(await original<typeof import('../src/config.js')>()),
  DATA_DIR: tmp,
  STORE_DIR: path.join(tmp, 'db'),
  GROUPS_DIR: path.join(tmp, 'groups'),
}));
vi.mock('../src/logger.js', () => ({
  logger: { debug: vi.fn(), info: vi.fn(), warn: vi.fn(), error: vi.fn() },
}));
const web = await import('../src/web.js');
const db = await import('../src/db.js');
const auth = await import('../src/auth.js');
const vault = await import('../src/credential-store.js');
const login = await import('../src/credential-login.js');
const { SESSION_COOKIE_NAME_PLAIN } = await import('../src/config.js');
const server = http.createServer();
let wss: ReturnType<typeof web.attachWebSocketForTest>, port: number;
const cookies = new Map<string, string>(),
  sockets: WebSocket[] = [];
web.createAppForTest({
  queue: {
    stopGroup: async () => {},
    getStatus: () => ({ groups: [] }),
    getActiveQueryId: () => null,
  },
  getRegisteredGroups: () => ({}),
  getLastAgentTimestamp: () => ({}),
  sessions: {},
} as unknown as Parameters<typeof web.createAppForTest>[0]);
beforeAll(async () => {
  db.initDatabase();
  const now = new Date().toISOString();
  for (const [id, role] of [
    ['owner', 'member'],
    ['other', 'admin'],
    ['guest', 'guest'],
  ] as const) {
    db.createUser({
      id,
      username: id,
      password_hash: 'synthetic',
      display_name: id,
      role,
      ...(role === 'guest' ? { guest_owner_id: 'other' } : {}),
      status: 'active',
      created_at: now,
      updated_at: now,
    });
    const token = auth.generateSessionToken();
    db.createUserSession({
      id: token,
      user_id: id,
      ip_address: null,
      user_agent: null,
      created_at: now,
      expires_at: auth.sessionExpiresAt(),
      last_active_at: now,
    });
    cookies.set(
      id,
      `${SESSION_COOKIE_NAME_PLAIN}=${auth.signSessionToken(token)}`,
    );
  }
  wss = web.attachWebSocketForTest(server);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  port = (server.address() as AddressInfo).port;
});
afterAll(async () => {
  login.stopCredentialLogins();
  for (const socket of sockets) socket.terminate();
  wss?.close();
  await new Promise<void>((resolve) => server.close(() => resolve()));
  db.closeDatabase();
  fs.rmSync(tmp, { recursive: true, force: true });
});
async function connect(user: string) {
  const ws = new WebSocket(`ws://127.0.0.1:${port}/ws`, {
    headers: { cookie: cookies.get(user)! },
  });
  sockets.push(ws);
  const messages: Array<Record<string, unknown>> = [];
  ws.on('message', (data) => messages.push(JSON.parse(data.toString())));
  await new Promise<void>((resolve, reject) => {
    ws.once('open', resolve);
    ws.once('error', reject);
  });
  return messages;
}
test('real WebSocket broadcasts login events only to owner, excluding other admins and guests; values never broadcast', async () => {
  const owner = await connect('owner'),
    other = await connect('other'),
    guest = await connect('guest');
  const root = path.join(tmp, 'helpers');
  fs.mkdirSync(root);
  vi.stubEnv('HAPPYCLAW_CREDENTIAL_SYNC_ROOTS', root);
  const command = path.join(root, 'helper.mjs');
  fs.writeFileSync(
    command,
    `#!${process.execPath}\nconsole.log(JSON.stringify({type:'status',message:'ready'}));console.log(JSON.stringify({type:'result',values:{cookie:'synthetic-ws-secret'}}));`,
    { mode: 0o700 },
  );
  const app = vault.createCredentialApp('owner', {
    name: 'Test',
    slug: 'test',
  });
  vault.setCredentialLoginHelper('owner', app.id, {
    command,
    args: [],
    timeout_seconds: 5,
  });
  const sessionId = login.startCredentialLogin('owner', app.id);
  await vi.waitFor(() =>
    expect(owner.filter((m) => m.type === 'credential_login')).toHaveLength(2),
  );
  expect(
    owner.filter((m) => m.type === 'credential_login').at(-1),
  ).toMatchObject({ sessionId, event: { type: 'result', keys: ['cookie'] } });
  expect(other.filter((m) => m.type === 'credential_login')).toEqual([]);
  expect(guest.filter((m) => m.type === 'credential_login')).toEqual([]);
  expect(JSON.stringify([...owner, ...other, ...guest])).not.toContain(
    'synthetic-ws-secret',
  );
  vi.unstubAllEnvs();
});
