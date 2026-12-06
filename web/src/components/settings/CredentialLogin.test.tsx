// @vitest-environment happy-dom
import { act } from 'react';
import { createRoot, type Root } from 'react-dom/client';
import { afterEach, beforeEach, expect, test, vi } from 'vitest';
const mocks = vi.hoisted(() => ({
  get: vi.fn(),
  put: vi.fn(),
  post: vi.fn(),
  apiFetch: vi.fn(),
}));
vi.mock('../../api/client', () => ({ api: mocks, apiFetch: mocks.apiFetch }));
const { CredentialLogin, CredentialSyncRoots } =
  await import('./CredentialLogin');
(globalThis as any).IS_REACT_ACT_ENVIRONMENT = true;
let root: Root, container: HTMLDivElement;
beforeEach(() => {
  vi.resetAllMocks();
  container = document.body.appendChild(document.createElement('div'));
  root = createRoot(container);
  mocks.get.mockResolvedValue({ credentialSyncRoots: [] });
  mocks.put.mockResolvedValue({});
  mocks.post.mockResolvedValue({ sessionId: 'session' });
});
afterEach(async () => {
  await act(async () => root.unmount());
  container.remove();
  document.body.innerHTML = '';
});
async function click(pattern: RegExp) {
  const button = [...document.querySelectorAll('button')].find((b) =>
    pattern.test(b.textContent ?? ''),
  );
  expect(button).toBeDefined();
  await act(async () => button!.click());
}
async function input(
  element: HTMLInputElement | HTMLTextAreaElement,
  value: string,
) {
  await act(async () => {
    const proto =
      element instanceof HTMLTextAreaElement
        ? HTMLTextAreaElement.prototype
        : HTMLInputElement.prototype;
    Object.getOwnPropertyDescriptor(proto, 'value')!.set!.call(element, value);
    element.dispatchEvent(new Event('input', { bubbles: true }));
  });
}
async function submit() {
  await act(async () => {
    document
      .querySelector('form')!
      .dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
  });
}
test('dialog displays status, QR and code prompts, relays answers without echo and shows only updated keys', async () => {
  let complete: (result: unknown) => void = () => {};
  mocks.apiFetch
    .mockResolvedValueOnce({
      events: [
        { seq: 1, type: 'status', message: 'Waiting' },
        { seq: 2, type: 'qr', image: 'data:image/png;base64,YQ==' },
        {
          seq: 3,
          type: 'prompt',
          id: 'sms',
          label: 'Synthetic code prompt',
          kind: 'code',
          image: 'data:image/png;base64,YQ==',
        },
      ],
      seq: 3,
      done: false,
    })
    .mockImplementation(
      () =>
        new Promise((resolve) => {
          complete = resolve;
        }),
    );
  const changed = vi.fn(async () => {});
  await act(async () =>
    root.render(
      <CredentialLogin
        appId="app"
        helper={{ command: '/example/helper', args: [], timeout_seconds: 300 }}
        isAdmin={false}
        onChanged={changed}
      />,
    ),
  );
  expect(document.body.textContent).not.toMatch(/Login helper|登录助手/);
  await click(/Sign in again|重新登录/);
  await submit();
  expect(mocks.apiFetch).toHaveBeenCalledWith(
    expect.stringContaining('/login/session?after=0'),
    expect.objectContaining({ timeoutMs: 25000 }),
  );
  expect(document.body.textContent).toContain('Waiting');
  expect(document.querySelectorAll('img')).toHaveLength(2);
  const answer = document.querySelector<HTMLInputElement>('#login-answer')!;
  expect(answer.type).toBe('password');
  await input(answer, 'synthetic-sensitive-answer');
  await submit();
  expect(mocks.post).toHaveBeenCalledWith(
    '/api/credentials/apps/app/login/session/answer',
    { id: 'sms', value: 'synthetic-sensitive-answer' },
  );
  expect(document.body.textContent).not.toContain('synthetic-sensitive-answer');
  expect(document.querySelector('#login-answer')).toBeNull();
  await act(async () =>
    complete({
      events: [{ seq: 4, type: 'result', keys: ['cookie', 'user_id'] }],
      seq: 4,
      done: true,
    }),
  );
  expect(document.body.textContent).toContain('cookie, user_id');
  expect(changed).toHaveBeenCalled();
});
test('cancel closes an active session and aborts long polling', async () => {
  mocks.apiFetch.mockImplementation(() => new Promise(() => {}));
  await act(async () =>
    root.render(
      <CredentialLogin
        appId="app"
        helper={{ command: '/example/helper', args: [], timeout_seconds: 300 }}
        isAdmin={false}
        onChanged={async () => {}}
      />,
    ),
  );
  await click(/Sign in again|重新登录/);
  await submit();
  const signal = mocks.apiFetch.mock.calls[0][1].signal as AbortSignal;
  await click(/Cancel login|取消登录/);
  expect(mocks.post).toHaveBeenCalledWith(
    '/api/credentials/apps/app/login/session/cancel',
    {},
  );
  expect(signal.aborted).toBe(true);
});
test('verification retries reuse the prompt id, accept a blank answer and display structured diagnostics', async () => {
  let poll: (result: unknown) => void = () => {};
  mocks.apiFetch
    .mockResolvedValueOnce({
      events: [
        {
          seq: 1,
          type: 'prompt',
          id: 'verify_code',
          kind: 'code',
          label: '短信验证码（已发送到 138****8000）',
        },
      ],
      seq: 1,
      done: false,
    })
    .mockImplementation(
      () =>
        new Promise((resolve) => {
          poll = resolve;
        }),
    );
  await act(async () =>
    root.render(
      <CredentialLogin
        appId="app"
        helper={{ command: '/example/helper', args: [], timeout_seconds: 300 }}
        isAdmin={false}
        onChanged={async () => {}}
      />,
    ),
  );
  await click(/Sign in again|重新登录/);
  await submit();
  await input(
    document.querySelector<HTMLInputElement>('#login-answer')!,
    '111111',
  );
  await submit();
  expect(document.querySelector('#login-answer')).toBeNull();
  await act(async () =>
    poll({
      events: [
        {
          seq: 2,
          type: 'prompt',
          id: 'verify_code',
          kind: 'code',
          label: '短信验证码（还剩 2 次）',
        },
      ],
      seq: 2,
      done: false,
    }),
  );
  const retry = document.querySelector<HTMLInputElement>('#login-answer')!;
  expect(retry).not.toBeNull();
  expect(retry.value).toBe('');
  expect(document.body.textContent).toContain('还剩 2 次');
  await submit();
  expect(mocks.post).toHaveBeenLastCalledWith(
    '/api/credentials/apps/app/login/session/answer',
    { id: 'verify_code', value: '' },
  );
  await act(async () =>
    poll({
      events: [
        {
          seq: 3,
          type: 'error',
          code: 'RISK_CONTROL',
          message: '没有输入短信验证码，已放弃验证',
          hint: '重新开始登录',
        },
      ],
      seq: 3,
      done: true,
    }),
  );
  for (const text of [
    'RISK_CONTROL',
    '没有输入短信验证码，已放弃验证',
    '重新开始登录',
  ])
    expect(document.body.textContent).toContain(text);
  expect(document.body.textContent).not.toContain('111111');
  expect(document.querySelector('#login-answer')).toBeNull();
});
test('admin roots editor reads settings and persists a list, including explicit disable', async () => {
  await act(async () => root.render(<CredentialSyncRoots />));
  await input(
    document.querySelector('textarea')!,
    '/example/one\n/example/two',
  );
  await click(/^Save$|^保存$/);
  expect(mocks.put).toHaveBeenCalledWith('/api/config/system', {
    credentialSyncRoots: ['/example/one', '/example/two'],
  });
  await input(document.querySelector('textarea')!, '');
  await click(/^Save$|^保存$/);
  expect(mocks.put).toHaveBeenLastCalledWith('/api/config/system', {
    credentialSyncRoots: [],
  });
});

test('method picker starts only on submit, remembers per app and falls back after removal', async () => {
  localStorage.clear();
  const methods = [
    { id: 'qrcode', label: '扫码' },
    { id: 'sms', label: '短信验证码' },
    { id: 'cookie', label: '粘贴 Cookie' },
  ];
  const changed = vi.fn(async () => {});
  mocks.apiFetch.mockImplementation(() => new Promise(() => {}));
  const render = async (appId: string, choices = methods) =>
    act(async () =>
      root.render(
        <CredentialLogin
          appId={appId}
          helper={{ timeout_seconds: 300, methods: choices }}
          isAdmin={false}
          onChanged={changed}
        />,
      ),
    );
  await render('app');
  await click(/Sign in again|重新登录/);
  expect(mocks.post).not.toHaveBeenCalled();
  await click(/^短信验证码$/);
  expect(mocks.post).not.toHaveBeenCalled();
  await submit();
  expect(mocks.post).toHaveBeenCalledWith('/api/credentials/apps/app/login', {
    method: 'sms',
  });
  await click(/Cancel login|取消登录/);
  await click(/Sign in again|重新登录/);
  expect(document.querySelector('[aria-pressed="true"]')?.textContent).toBe(
    '短信验证码',
  );
  await click(/^Close$|^关闭$/);
  await render('other');
  await click(/Sign in again|重新登录/);
  expect(document.querySelector('[aria-pressed="true"]')?.textContent).toBe(
    '扫码',
  );
  await click(/^Close$|^关闭$/);
  await render('app', [methods[2]]);
  await click(/Sign in again|重新登录/);
  expect(document.querySelector('[aria-pressed="true"]')?.textContent).toBe(
    '粘贴 Cookie',
  );
  localStorage.clear();
});

test('admin editor applies and saves the catbus methods preset', async () => {
  await act(async () =>
    root.render(
      <CredentialLogin
        appId="app"
        helper={{ command: '/helper', args: [], timeout_seconds: 300 }}
        isAdmin
        onChanged={async () => {}}
      />,
    ),
  );
  await click(/^Login helper$|^登录助手$/);
  await click(/catbus/);
  await submit();
  expect(mocks.put).toHaveBeenCalledWith(
    '/api/credentials/apps/app/login-helper',
    {
      login_helper: {
        command: '/helper',
        args: [],
        timeout_seconds: 300,
        methods: [
          { id: 'qrcode', label: '扫码' },
          { id: 'sms', label: '短信验证码' },
          { id: 'cookie', label: '粘贴 Cookie' },
        ],
      },
    },
  );
});
