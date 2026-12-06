import { beforeEach, expect, test, vi } from 'vitest';
import { credentialEnvironmentForSession } from '../src/credential-session-environment.js';
import { getOrCreateSecretKey } from '../src/secret-key-file.js';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const state = vi.hoisted(() => ({
  kind: null as string | null,
  initialized: true,
  mounts: [] as Array<Record<string, unknown>>,
  registration: {} as Record<string, unknown>,
  read: vi.fn(() => ({ SERVICE_TOKEN: 'test-only' })),
}));
vi.mock('../src/credential-store.js', () => ({
  credentialEnvironment: state.read,
}));
vi.mock('../src/db.js', () => ({
  getAgent: () => ({ source_kind: state.kind }),
  isDatabaseInitialized: () => state.initialized,
  getJidsByFolder: () => ['web:vault-test'],
  getRegisteredGroup: () => state.registration,
  listChannelMountsByWorkspace: () => state.mounts,
}));
const group = {
  folder: 'vault-test',
  name: 'Vault',
  added_at: '2026-01-01',
  created_by: 'owner',
};
beforeEach(() => {
  state.kind = null;
  state.initialized = true;
  state.mounts = [];
  state.registration = {};
  state.read.mockClear();
});
test.each(['team_router', 'work_item'])(
  'no environment reads for %s (including delegated workers)',
  (kind) => {
    state.kind = kind;
    expect(credentialEnvironmentForSession(group, 'session')).toEqual({});
    expect(state.read).not.toHaveBeenCalled();
  },
);
test.each([
  'telegram:-100',
  'discord:group',
  'feishu:opaque',
  'telegram:-100#thread:1',
])(
  'everyone group mount blocks injection workspace-wide: %s',
  (channel_jid) => {
    state.mounts = [{ channel_jid, audience_mode: 'everyone' }];
    state.registration = { feishu_chat_mode: 'group' };
    expect(credentialEnvironmentForSession(group, 'another-session')).toEqual(
      {},
    );
    expect(state.read).not.toHaveBeenCalled();
  },
);
test('owner_only groups, private mounts and ordinary owner automations retain per-entry opt-in', () => {
  for (const mounts of [
    [],
    [{ channel_jid: 'telegram:-100', audience_mode: 'owner_only' }],
    [{ channel_jid: 'telegram:111', audience_mode: 'everyone' }],
  ]) {
    state.mounts = mounts;
    expect(credentialEnvironmentForSession(group, 'session')).toEqual({
      SERVICE_TOKEN: 'test-only',
    });
  }
  state.kind = 'automation';
  expect(credentialEnvironmentForSession(group, 'session')).toEqual({
    SERVICE_TOKEN: 'test-only',
  });
  expect(state.read).toHaveBeenCalledWith('owner', 'runner:session');
});
test('missing owner or uninitialized database releases nothing', () => {
  expect(
    credentialEnvironmentForSession(
      { ...group, created_by: undefined },
      'session',
    ),
  ).toEqual({});
  state.initialized = false;
  expect(credentialEnvironmentForSession(group, 'session')).toEqual({});
  expect(state.read).not.toHaveBeenCalled();
});
test('key helper preserves existing config permissions and protects only a new directory', () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'vault-key-mode-'));
  try {
    const existing = path.join(root, 'existing');
    fs.mkdirSync(existing, { mode: 0o755 });
    fs.chmodSync(existing, 0o755);
    const key = getOrCreateSecretKey(path.join(existing, 'vault.key'));
    expect(getOrCreateSecretKey(path.join(existing, 'vault.key'))).toEqual(key);
    expect(fs.statSync(existing).mode & 0o777).toBe(0o755);
    expect(fs.statSync(path.join(existing, 'vault.key')).mode & 0o777).toBe(
      0o600,
    );
    const created = path.join(root, 'created');
    getOrCreateSecretKey(path.join(created, 'vault.key'));
    expect(fs.statSync(created).mode & 0o777).toBe(0o700);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});
