// @vitest-environment happy-dom
import { act } from 'react';
import { createRoot, type Root } from 'react-dom/client';
import { afterEach, beforeEach, expect, test, vi } from 'vitest';
const mocks = vi.hoisted(() => ({
  get: vi.fn(),
  post: vi.fn(),
  patch: vi.fn(),
  delete: vi.fn(),
  copy: vi.fn(),
}));
vi.mock('../../api/client', () => ({ api: mocks }));
vi.mock('../../utils/clipboard', () => ({ copyToClipboard: mocks.copy }));
vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn() } }));
const { CredentialsSection } = await import('./CredentialsSection');
(globalThis as any).IS_REACT_ACT_ENVIRONMENT = true;
let root: Root;
let container: HTMLDivElement;
beforeEach(() => {
  vi.clearAllMocks();
  mocks.get.mockResolvedValue({
    apps: [
      {
        id: 'app',
        name: 'Service',
        slug: 'service',
        notes: '',
        entries: [
          {
            id: 'entry',
            key: 'token',
            masked_value: '••••••••',
            expose_to_agents: false,
            env_var_name: null,
            updated_at: '2026-01-01T00:00:00Z',
            expiry_alert: 'auto',
            expiry_alert_effective: 'auto',
          },
        ],
      },
    ],
  });
  mocks.post.mockResolvedValue({ value: 'revealed-only-on-demand' });
  container = document.body.appendChild(document.createElement('div'));
  root = createRoot(container);
});
afterEach(async () => {
  await act(async () => root.unmount());
  container.remove();
  document.body.innerHTML = '';
});
async function click(text: string) {
  const button = [...container.querySelectorAll('button')].find(
    (button) =>
      button.textContent?.trim() === text ||
      button.getAttribute('aria-label') === text,
  );
  expect(button).toBeDefined();
  await act(async () => button!.click());
}
test('values remain masked until audited reveal, hide works, and copy obtains a fresh reveal', async () => {
  await act(async () => root.render(<CredentialsSection />));
  await click('查看');
  expect(container.textContent).toContain('••••••••');
  expect(mocks.post).not.toHaveBeenCalled();
  await click('显示');
  expect(mocks.post).toHaveBeenCalledWith(
    '/api/credentials/apps/app/entries/entry/reveal',
    {},
  );
  expect(container.textContent).toContain('revealed-only-on-demand');
  await click('隐藏');
  expect(container.textContent).not.toContain('revealed-only-on-demand');
  await click('复制凭据');
  expect(mocks.copy).toHaveBeenCalledWith('revealed-only-on-demand');
  expect(mocks.post).toHaveBeenCalledTimes(2);
});
test('metadata-only edits do not read or overwrite a saved secret', async () => {
  await act(async () => root.render(<CredentialsSection />));
  await click('查看');
  await click('编辑凭据');
  const form = document.querySelector('form')!;
  await act(async () =>
    form.dispatchEvent(
      new Event('submit', { bubbles: true, cancelable: true }),
    ),
  );
  expect(mocks.patch).toHaveBeenCalledWith(
    '/api/credentials/apps/app/entries/entry',
    { expose_to_agents: false, env_var_name: null },
  );
  expect(mocks.post).not.toHaveBeenCalled();
});

test('linked file status and manual sync are visible; add/remove are admin-only', async () => {
  const { useAuthStore } = await import('../../stores/auth');
  const apps = (await mocks.get()).apps;
  apps[0].sources = [
    {
      id: 'source',
      path: '/example/credentials/service.env',
      format: 'dotenv',
      last_synced_at: '2026-01-01T00:00:00Z',
      last_error: 'SOURCE_PARSE_ERROR',
    },
  ];
  apps[0].entries[0].source_id = 'source';
  apps[0].entries[0].source_missing = true;
  mocks.get.mockResolvedValue({ apps });
  useAuthStore.setState({ user: { role: 'member' } as any });
  await act(async () => root.render(<CredentialsSection />));
  await click('查看');
  expect(container.textContent).toContain('来自文件');
  expect(container.textContent).toContain('文件中已不存在');
  expect(container.textContent).toContain('SOURCE_PARSE_ERROR');
  expect(container.querySelector('button[aria-label="解除关联"]')).toBeNull();
  expect(
    [...container.querySelectorAll('button')].some(
      (button) => button.textContent === '关联文件',
    ),
  ).toBe(false);
  await click('立即同步');
  expect(mocks.post).toHaveBeenCalledWith(
    '/api/credentials/apps/app/sources/source/sync',
    {},
  );
  await act(async () =>
    useAuthStore.setState({ user: { role: 'admin' } as any }),
  );
  expect(
    container.querySelector('button[aria-label="解除关联"]'),
  ).not.toBeNull();
  await click('关联文件');
  expect(document.body.textContent).toContain('绝对路径');
  useAuthStore.setState({ user: null });
});

test('expiry toggle saves off then auto without revealing or replacing the secret', async () => {
  await act(async () => root.render(<CredentialsSection />));
  await click('查看');
  await click('编辑凭据');
  let toggle = document.querySelector<HTMLButtonElement>(
    '#credential-expiry-alert',
  )!;
  expect(toggle.getAttribute('aria-checked')).toBe('true');
  expect(document.body.textContent).toContain('过期提醒');
  await act(async () => toggle.click());
  async function save() {
    await act(async () =>
      document
        .querySelector('form')!
        .dispatchEvent(
          new Event('submit', { bubbles: true, cancelable: true }),
        ),
    );
  }
  await save();
  expect(mocks.patch).toHaveBeenLastCalledWith(
    '/api/credentials/apps/app/entries/entry',
    { expose_to_agents: false, env_var_name: null, expiry_alert: 'off' },
  );
  const apps = (await mocks.get()).apps;
  apps[0].entries[0].expiry_alert = 'off';
  apps[0].entries[0].expiry_alert_effective = 'off';
  await click('编辑凭据');
  toggle = document.querySelector<HTMLButtonElement>(
    '#credential-expiry-alert',
  )!;
  expect(toggle.getAttribute('aria-checked')).toBe('false');
  await act(async () => toggle.click());
  await save();
  expect(mocks.patch).toHaveBeenLastCalledWith(
    '/api/credentials/apps/app/entries/entry',
    { expose_to_agents: false, env_var_name: null, expiry_alert: 'auto' },
  );
  expect(mocks.post).not.toHaveBeenCalled();
});

test('paired effective off shows muted auto renewal and date; unrelated edits preserve implicit preference', async () => {
  const apps = (await mocks.get()).apps;
  apps[0].entries[0].expiry_alert_effective = 'off';
  apps[0].entries[0].expires_at = '2026-12-07T00:00:00Z';
  await act(async () => root.render(<CredentialsSection />));
  await click('查看');
  const hint = [...container.querySelectorAll('span')].find(
    (span) => span.textContent === '自动续期',
  )!;
  expect(hint.className).toContain('text-muted-foreground');
  expect(container.textContent).toContain(
    new Date('2026-12-07T00:00:00Z').toLocaleString(),
  );
  await click('编辑凭据');
  expect(
    document
      .querySelector('#credential-expiry-alert')
      ?.getAttribute('aria-checked'),
  ).toBe('false');
  expect(document.body.textContent).toContain('配对 refresh token');
  await act(async () =>
    document
      .querySelector('form')!
      .dispatchEvent(new Event('submit', { bubbles: true, cancelable: true })),
  );
  expect(mocks.patch).toHaveBeenLastCalledWith(
    '/api/credentials/apps/app/entries/entry',
    { expose_to_agents: false, env_var_name: null },
  );
});
