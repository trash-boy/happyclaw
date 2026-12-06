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
