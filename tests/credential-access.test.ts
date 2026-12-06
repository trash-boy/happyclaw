import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, test, vi } from 'vitest';
import {
  AgentBuilderTurnRegistry,
  agentBuilderTurnScope,
  type AgentBuilderPersistedInput,
} from '../src/agent-builder-turn-auth.js';
import {
  credentialSessionAllowed,
  ownerCredentialAutomationTurn,
} from '../src/credential-access.js';
import { handleCredentialIpc } from '../src/credential-ipc.js';
import { skillMutationTurnRejection } from '../src/skill-ipc-authorization.js';
import {
  createMcpTools,
  type McpContext,
} from '../container/agent-runner/src/mcp-tools.js';
import { createRuntimeSourceHarness } from './helpers/runtime-source.js';

vi.mock('../src/credential-store.js', () => ({
  getAgentCredential: vi.fn(() => 'released-test-value'),
  listAgentCredentials: vi.fn(() => []),
}));
const { getAgentCredential, listAgentCredentials } =
  await import('../src/credential-store.js');
const registry = new AgentBuilderTurnRegistry();
const folder = 'vault-workspace',
  session = 'session',
  jid = `web:${folder}`;
const scope = agentBuilderTurnScope(folder, session);
let message: AgentBuilderPersistedInput | null;
let sourceKind: string | null = null;
let automationOwner = 'owner';
let runStatus = 'running';
const group = {
  name: 'Vault',
  folder,
  created_by: 'owner',
  added_at: '2026-01-01',
};
const results: Record<string, unknown>[] = [];
const globals = {
  activeAgentBuilderTurns: registry,
  agentBuilderTurnScope,
  skillMutationTurnRejection,
  registeredGroups: {
    [jid]: group,
    'telegram:-100': {
      ...group,
      audience_mode: 'everyone',
      owner_im_id: '111',
      owner_claim_source: 'configured',
    },
  },
  getRegisteredGroup: () => undefined,
  getGroupsByOwner: () => [
    {
      jid: 'telegram:-100',
      ...group,
      owner_im_id: '111',
      owner_claim_source: 'configured',
    },
  ],
  getUserHomeGroup: () => ({ folder }),
  getAgentBuilderInputMessage: () => message,
  getUserById: () => ({ id: 'owner', role: 'member', status: 'active' }),
  getAgent: () => ({ source_kind: sourceKind }),
  resolveTeamRole: () => null, // Durable kind must deny even if the team record is absent.
  teamIpcRefusal: () => null,
  isWorkIpcType: () => false,
  isSessionInspectIpcType: () => false,
  isLegacyTaskIpcType: () => false,
  credentialSessionAllowed,
  ownerCredentialAutomationTurn,
  handleCredentialIpc,
  verifyWorkspaceMemoryCapability: () => true,
  getAutomationRun: () => ({
    automationId: 'auto',
    sessionJid: jid,
    inputMessageId: 'turn',
    status: runStatus,
  }),
  getAutomation: () => ({ createdBy: automationOwner }),
  writeTaskResult: (
    _dir: unknown,
    _type: unknown,
    _id: unknown,
    result: Record<string, unknown>,
  ) => results.push(result),
};
const harness = createRuntimeSourceHarness(globals);
harness.install('ownerTurnRejection');
harness.install('ownerTurnOf');
harness.install('processTaskIpc');
async function call(type = 'credentials_get', inputTurnId: unknown = 'turn') {
  results.length = 0;
  await (
    harness.globals.processTaskIpc as (...args: unknown[]) => Promise<void>
  )(
    {
      type,
      requestId: crypto.randomUUID(),
      app: 'service',
      key: 'token',
      inputTurnId,
    },
    folder,
    false,
    false,
    group,
    'unused',
    session,
  );
  return results[0];
}
function start(extra: Partial<AgentBuilderPersistedInput> = {}) {
  sourceKind = null;
  automationOwner = 'owner';
  runStatus = 'running';
  message = {
    content: 'use service',
    sender: 'owner',
    source_jid: jid,
    is_from_me: 0,
    source_kind: null,
    automation_run_id: null,
    ...extra,
  };
  registry.startBatch(scope, [
    {
      chatJid: jid,
      messageId: 'turn',
      runtimeTurnId: 'turn',
      automationRunId: message.automation_run_id,
    },
  ]);
  vi.mocked(getAgentCredential).mockClear();
  vi.mocked(listAgentCredentials).mockClear();
}

describe('host credential IPC authorization', () => {
  test('owner Web and verified owner IM turns can read', async () => {
    start();
    expect(await call()).toMatchObject({
      success: true,
      value: 'released-test-value',
    });
    start({ source_jid: 'telegram:-100', sender: 'tg:111' });
    expect(await call()).toMatchObject({ success: true });
  });
  test.each([
    ['IM group member', { source_jid: 'telegram:-100', sender: 'tg:222' }],
    ['guest-visible input', { sender: 'guest' }],
    ['work item input', { source_kind: 'work_item_input' }],
    ['host generated input', { is_from_me: 1 }],
  ] as const)('denies %s without releasing a value', async (_name, extra) => {
    start(extra);
    expect(await call()).toMatchObject({ success: false });
    expect(getAgentCredential).not.toHaveBeenCalled();
  });
  test.each([null, '', 'stale'])(
    'denies missing or unadmitted inputTurnId %s',
    async (id) => {
      start();
      expect(await call('credentials_get', id)).toMatchObject({
        success: false,
      });
      expect(getAgentCredential).not.toHaveBeenCalled();
    },
  );
  test.each(['team_router', 'work_item'])(
    'denies lists and reads for %s, including delegated workers',
    async (kind) => {
      start();
      sourceKind = kind;
      for (const type of ['credentials_list', 'credentials_get'])
        expect(await call(type)).toMatchObject({ success: false });
      expect(getAgentCredential).not.toHaveBeenCalled();
      expect(listAgentCredentials).not.toHaveBeenCalled();
    },
  );
  test('owner automation is allowed; foreign, ended, missing and forged automation inputs are denied', async () => {
    start({
      source_kind: 'automation_prompt',
      automation_run_id: 'run',
      sender: 'automation',
    });
    expect(await call()).toMatchObject({ success: true });
    automationOwner = 'other';
    expect(await call()).toMatchObject({ success: false });
    automationOwner = 'owner';
    runStatus = 'completed';
    expect(await call()).toMatchObject({ success: false });
    runStatus = 'running';
    message!.automation_run_id = 'forged';
    expect(await call()).toMatchObject({ success: false });
    message = null;
    expect(await call()).toMatchObject({ success: false });
  });
  test('a batched member input never borrows an owner authorization', async () => {
    start({ sender: 'member' });
    registry.enqueueBatch(scope, [
      {
        chatJid: jid,
        messageId: 'owner-turn',
        runtimeTurnId: 'owner-turn',
        automationRunId: null,
      },
    ]);
    expect(await call()).toMatchObject({ success: false });
  });
});

const roots: string[] = [];
afterEach(() => {
  for (const root of roots.splice(0))
    fs.rmSync(root, { recursive: true, force: true });
});
function context(patch: Partial<McpContext> = {}): McpContext {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'vault-mcp-'));
  roots.push(root);
  return {
    chatJid: jid,
    groupFolder: folder,
    isHome: false,
    isAdminHome: false,
    agentBuilderEnabled: false,
    ownerProfileEnabled: false,
    currentInputTurnId: 'turn',
    workspaceIpc: root,
    workspaceGroup: root,
    ...patch,
  };
}
test('runner registers vault tools only for ordinary single/multi sessions', () => {
  for (const patch of [{}, { workMode: 'multi' as const }]) {
    expect(createMcpTools(context(patch)).map((t) => t.name)).toEqual(
      expect.arrayContaining(['credentials_list', 'credentials_get']),
    );
  }
  for (const teamRole of [
    { role: 'router' as const },
    { role: 'worker' as const, workItemId: 'item', writable: true },
    {
      role: 'worker' as const,
      workItemId: 'item',
      writable: true,
      origin: 'delegated' as const,
    },
  ]) {
    expect(
      createMcpTools(context({ teamRole })).map((t) => t.name),
    ).not.toEqual(expect.arrayContaining(['credentials_list']));
    expect(
      createMcpTools(context({ teamRole })).map((t) => t.name),
    ).not.toEqual(expect.arrayContaining(['credentials_get']));
  }
});
test('runner signs and sends the current inputTurnId for credential reads', async () => {
  const ctx = context({
    workspaceMemoryMutationAuth: {
      agentId: session,
      runnerInstanceId: 'runner',
      secret: 'test-signing-material',
    },
  });
  const tool = createMcpTools(ctx).find((t) => t.name === 'credentials_get')!;
  const pending = tool.handler({ app: 'service', key: 'token' }, {} as never);
  const dir = path.join(ctx.workspaceIpc, 'tasks');
  let request: Record<string, unknown> = {};
  await vi.waitFor(() => {
    const files = fs
      .readdirSync(dir)
      .filter((f) => !f.includes('_result_') && f.endsWith('.json'));
    expect(files).toHaveLength(1);
    request = JSON.parse(fs.readFileSync(path.join(dir, files[0]), 'utf8'));
  });
  expect(request.inputTurnId).toBe('turn');
  expect(request.mutationSignature).toBeTypeOf('string');
  fs.writeFileSync(
    path.join(dir, `credentials_get_result_${request.requestId}.json`),
    JSON.stringify({ success: true }),
  );
  await expect(pending).resolves.toMatchObject({ isError: false });
});
