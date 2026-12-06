import { useEffect, useState } from 'react';
import { api, apiFetch } from '../../api/client';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Textarea } from '@/components/ui/textarea';
import { SegmentedControl } from '@/components/common/SegmentedControl';
import { Badge } from '@/components/ui/badge';
import {
  Dialog,
  DialogContent,
  DialogHeader,
  DialogTitle,
  DialogDescription,
} from '@/components/ui/dialog';
import { SettingsField, SettingsSection } from './SettingsLayout';
import { getErrorMessage } from './types';

const copy = {
  zh: {
    login: '重新登录',
    helper: '登录助手',
    command: '可执行文件绝对路径',
    args: '参数（JSON 字符串数组）',
    timeout: '超时（秒）',
    save: '保存',
    remove: '移除助手',
    cancel: '取消登录',
    start: '开始',
    method: '登录方式',
    methods: '登录方式（JSON 数组）',
    preset: 'catbus 预设',
    send: '提交',
    running: '登录进行中…',
    success: '已更新凭据',
    error: '登录失败',
    roots: '凭据同步根目录',
    rootsHint: '每行一个绝对目录。留空并保存会禁用文件同步和登录助手。',
    expired: '已过期',
    soon: '即将过期',
    close: '关闭',
    qr: '登录二维码',
  },
  en: {
    login: 'Sign in again',
    helper: 'Login helper',
    command: 'Absolute executable path',
    args: 'Arguments (JSON string array)',
    timeout: 'Timeout (seconds)',
    save: 'Save',
    remove: 'Remove helper',
    cancel: 'Cancel login',
    start: 'Start',
    method: 'Login method',
    methods: 'Methods (JSON array)',
    preset: 'catbus preset',
    send: 'Submit',
    running: 'Signing in…',
    success: 'Credentials updated',
    error: 'Login failed',
    roots: 'Credential sync roots',
    rootsHint:
      'One absolute directory per line. Save an empty list to disable file sync and login helpers.',
    expired: 'Expired',
    soon: 'Expiring soon',
    close: 'Close',
    qr: 'Login QR code',
  },
};
const t = () =>
  copy[
    typeof navigator !== 'undefined' && navigator.language.startsWith('en')
      ? 'en'
      : 'zh'
  ];
export interface LoginHelper {
  command?: string;
  args?: string[];
  methods?: { id: string; label: string }[];
  timeout_seconds: number;
}
interface Event {
  seq: number;
  type: 'status' | 'qr' | 'prompt' | 'result' | 'error';
  message?: string;
  code?: string;
  hint?: string;
  image?: string;
  data?: string;
  id?: string;
  label?: string;
  kind?: 'text' | 'password' | 'code' | 'choice';
  options?: string[];
  keys?: string[];
}
export function ExpiryBadge({
  expired,
  expiring_soon,
}: {
  expired?: boolean;
  expiring_soon?: boolean;
}) {
  return expired || expiring_soon ? (
    <Badge variant={expired ? 'error' : 'warning'}>
      {expired ? t().expired : t().soon}
    </Badge>
  ) : null;
}
export function CredentialSyncRoots() {
  const [roots, setRoots] = useState(''),
    [error, setError] = useState(''),
    [busy, setBusy] = useState(false),
    [ready, setReady] = useState(false);
  useEffect(() => {
    let active = true;
    void api
      .get<{ credentialSyncRoots: string[] }>('/api/config/system')
      .then((r) => {
        if (active) {
          setRoots((r.credentialSyncRoots ?? []).join('\n'));
          setReady(true);
        }
      })
      .catch((e) => {
        if (active) setError(getErrorMessage(e, t().error));
      });
    return () => {
      active = false;
    };
  }, []);
  return (
    <SettingsSection title={t().roots} description={t().rootsHint}>
      <Textarea
        aria-label={t().roots}
        value={roots}
        onChange={(e) => setRoots(e.target.value)}
        disabled={!ready || busy}
      />
      {error && (
        <p role="alert" className="text-error text-body">
          {error}
        </p>
      )}
      <Button
        disabled={!ready || busy}
        onClick={async () => {
          setBusy(true);
          try {
            await api.put('/api/config/system', {
              credentialSyncRoots: roots
                .split('\n')
                .map((r) => r.trim())
                .filter(Boolean),
            });
            setError('');
          } catch (e) {
            setError(getErrorMessage(e, t().error));
          } finally {
            setBusy(false);
          }
        }}
      >
        {t().save}
      </Button>
    </SettingsSection>
  );
}
function QR({ event, url }: { event: Event; url: string }) {
  const [image, setImage] = useState(event.image),
    [error, setError] = useState('');
  useEffect(() => {
    let active = true;
    if (event.data)
      void api
        .get<{ image: string }>(`${url}/qr/${event.seq}`)
        .then((r) => {
          if (active) setImage(r.image);
        })
        .catch(() => {
          if (active) setError(t().error);
        });
    return () => {
      active = false;
    };
  }, [event, url]);
  return image ? (
    <img className="mx-auto max-h-72 max-w-full" src={image} alt={t().qr} />
  ) : (
    <p role="status">{error || t().running}</p>
  );
}
export function CredentialLogin({
  appId,
  helper,
  isAdmin,
  onChanged,
}: {
  appId: string;
  helper: LoginHelper | null;
  isAdmin: boolean;
  onChanged: () => Promise<void>;
}) {
  const base = `/api/credentials/apps/${appId}`;
  const [editor, setEditor] = useState(false),
    [command, setCommand] = useState(helper?.command ?? ''),
    [methods, setMethods] = useState(JSON.stringify(helper?.methods ?? [])),
    [args, setArgs] = useState(JSON.stringify(helper?.args ?? [])),
    [timeout, setTimeoutSeconds] = useState(helper?.timeout_seconds ?? 300);
  const [open, setOpen] = useState(false),
    [session, setSession] = useState(''),
    [method, setMethod] = useState(''),
    [events, setEvents] = useState<Event[]>([]),
    [done, setDone] = useState(false),
    [answer, setAnswer] = useState(''),
    [answered, setAnswered] = useState<number[]>([]),
    [error, setError] = useState(''),
    [busy, setBusy] = useState(false);
  const availableMethods = helper?.methods ?? [];
  const selectedMethod = availableMethods.some((m) => m.id === method)
    ? method
    : (availableMethods[0]?.id ?? '');
  const storageKey = `credential-login-method:${appId}`;
  const url = `${base}/login/${session}`;
  useEffect(() => {
    if (!session || !open) return;
    const controller = new AbortController();
    let after = 0;
    void (async () => {
      try {
        while (!controller.signal.aborted) {
          const result = await apiFetch<{
            events: Event[];
            seq: number;
            done: boolean;
          }>(`${url}?after=${after}`, {
            signal: controller.signal,
            timeoutMs: 25000,
          });
          if (controller.signal.aborted) return;
          after = result.seq;
          setEvents((old) => [...old, ...result.events].slice(-256));
          if (result.done) {
            setDone(true);
            await onChanged();
            return;
          }
        }
      } catch (e) {
        if (!controller.signal.aborted) setError(getErrorMessage(e, t().error));
      }
    })();
    return () => {
      controller.abort();
    };
  }, [session, open, url, onChanged]);
  useEffect(
    () => () => {
      if (session && !done)
        void api.post(`${base}/login/${session}/cancel`, {}).catch(() => {});
    },
    [session, done, base],
  );
  const prompt = [...events]
    .reverse()
    .find((e) => e.type === 'prompt' && !answered.includes(e.seq));
  useEffect(() => {
    setAnswer('');
  }, [prompt?.seq]);
  const terminal = events.find(
    (e) => e.type === 'result' || e.type === 'error',
  );
  async function close() {
    if (session && !done) {
      try {
        await api.post(`${url}/cancel`, {});
      } catch (e) {
        setError(getErrorMessage(e, t().error));
        return;
      }
    }
    setOpen(false);
    setSession('');
    setAnswer('');
  }
  return (
    <>
      <div className="flex flex-wrap gap-2">
        {helper && (
          <Button
            variant="outline"
            onClick={() => {
              try {
                setMethod(localStorage.getItem(storageKey) ?? '');
              } catch {
                setMethod('');
              }
              setError('');
              setEvents([]);
              setAnswered([]);
              setDone(false);
              setOpen(true);
            }}
          >
            {t().login}
          </Button>
        )}
        {isAdmin && (
          <Button
            variant="ghost"
            onClick={() => {
              setCommand(helper?.command ?? '');
              setArgs(JSON.stringify(helper?.args ?? []));
              setMethods(JSON.stringify(helper?.methods ?? []));
              setTimeoutSeconds(helper?.timeout_seconds ?? 300);
              setError('');
              setEditor(true);
            }}
          >
            {t().helper}
          </Button>
        )}
      </div>
      <Dialog open={editor} onOpenChange={setEditor}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{t().helper}</DialogTitle>
            <DialogDescription>{t().command}</DialogDescription>
          </DialogHeader>
          <form
            className="space-y-4"
            onSubmit={async (e) => {
              e.preventDefault();
              setBusy(true);
              try {
                await api.put(`${base}/login-helper`, {
                  login_helper: {
                    command,
                    args: JSON.parse(args),
                    methods: JSON.parse(methods),
                    timeout_seconds: timeout,
                  },
                });
                await onChanged();
                setEditor(false);
                setError('');
              } catch (err) {
                setError(getErrorMessage(err, t().error));
              } finally {
                setBusy(false);
              }
            }}
          >
            <SettingsField label={t().command} htmlFor="login-command">
              <Input
                variant="code"
                id="login-command"
                value={command}
                required
                onChange={(e) => setCommand(e.target.value)}
              />
            </SettingsField>
            <SettingsField label={t().args} htmlFor="login-args">
              <Textarea
                id="login-args"
                value={args}
                onChange={(e) => setArgs(e.target.value)}
              />
            </SettingsField>
            <SettingsField label={t().methods} htmlFor="login-methods">
              <Textarea
                id="login-methods"
                value={methods}
                onChange={(e) => setMethods(e.target.value)}
              />
              <Button
                type="button"
                variant="outline"
                onClick={() =>
                  setMethods(
                    JSON.stringify([
                      { id: 'qrcode', label: '扫码' },
                      { id: 'sms', label: '短信验证码' },
                      { id: 'cookie', label: '粘贴 Cookie' },
                    ]),
                  )
                }
              >
                {t().preset}
              </Button>
            </SettingsField>
            <SettingsField label={t().timeout} htmlFor="login-timeout">
              <Input
                id="login-timeout"
                type="number"
                min={1}
                max={900}
                value={timeout}
                onChange={(e) => setTimeoutSeconds(Number(e.target.value))}
              />
            </SettingsField>
            {error && (
              <p role="alert" className="text-error text-body">
                {error}
              </p>
            )}
            <Button type="submit" disabled={busy}>
              {t().save}
            </Button>
            {helper && (
              <Button
                type="button"
                variant="ghost"
                disabled={busy}
                onClick={async () => {
                  setBusy(true);
                  try {
                    await api.put(`${base}/login-helper`, {
                      login_helper: null,
                    });
                    await onChanged();
                    setEditor(false);
                  } catch (e) {
                    setError(getErrorMessage(e, t().error));
                  } finally {
                    setBusy(false);
                  }
                }}
              >
                {t().remove}
              </Button>
            )}
          </form>
        </DialogContent>
      </Dialog>
      <Dialog
        open={open}
        onOpenChange={(v) => {
          if (!v) void close();
        }}
      >
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{t().login}</DialogTitle>
            <DialogDescription>
              {session && !done ? t().running : t().method}
            </DialogDescription>
          </DialogHeader>
          {!session && (
            <form
              className="space-y-4"
              onSubmit={async (e) => {
                e.preventDefault();
                setBusy(true);
                try {
                  const r = await api.post<{ sessionId: string }>(
                    `${base}/login`,
                    selectedMethod ? { method: selectedMethod } : {},
                  );
                  try {
                    if (selectedMethod)
                      localStorage.setItem(storageKey, selectedMethod);
                  } catch {
                    /* Storage may be disabled. Login still works. */
                  }
                  setSession(r.sessionId);
                  setError('');
                } catch (err) {
                  setError(getErrorMessage(err, t().error));
                } finally {
                  setBusy(false);
                }
              }}
            >
              {availableMethods.length > 0 && (
                <SegmentedControl
                  label={t().method}
                  value={selectedMethod}
                  options={availableMethods.map((m) => ({
                    value: m.id,
                    label: m.label,
                  }))}
                  onChange={setMethod}
                  disabled={busy}
                />
              )}
              <Button disabled={busy}>{t().start}</Button>
            </form>
          )}
          <div role="log" className="max-h-48 overflow-y-auto text-body">
            {events
              .filter((e) => e.type === 'status')
              .map((e) => (
                <p key={e.seq}>{e.message}</p>
              ))}
          </div>
          {!done &&
            events
              .filter((e) => e.type === 'qr')
              .slice(-1)
              .map((e) => <QR key={e.seq} event={e} url={url} />)}
          {prompt && !done && (
            <form
              className="space-y-4"
              onSubmit={async (e) => {
                e.preventDefault();
                setBusy(true);
                try {
                  await api.post(`${url}/answer`, {
                    id: prompt.id,
                    value: answer,
                  });
                  setAnswer('');
                  setAnswered((old) => [...old, prompt.seq]);
                  setError('');
                } catch (err) {
                  setError(getErrorMessage(err, t().error));
                } finally {
                  setBusy(false);
                }
              }}
            >
              {prompt.image && (
                <img
                  className="max-h-48 max-w-full"
                  src={prompt.image}
                  alt={prompt.label}
                />
              )}
              <SettingsField label={prompt.label} htmlFor="login-answer">
                {prompt.kind === 'choice' ? (
                  <select
                    id="login-answer"
                    className="w-full rounded-md border border-input bg-background p-2 text-body"
                    value={answer}
                    onChange={(e) => setAnswer(e.target.value)}
                    required
                  >
                    <option value="" />
                    {prompt.options?.map((o) => (
                      <option key={o} value={o}>
                        {o}
                      </option>
                    ))}
                  </select>
                ) : (
                  <Input
                    key={prompt.id}
                    id="login-answer"
                    type={
                      prompt.kind === 'password' || prompt.kind === 'code'
                        ? 'password'
                        : 'text'
                    }
                    inputMode={prompt.kind === 'code' ? 'numeric' : 'text'}
                    autoComplete="off"
                    value={answer}
                    onChange={(e) => setAnswer(e.target.value)}
                    maxLength={32768}
                  />
                )}
              </SettingsField>
              <Button disabled={busy}>{t().send}</Button>
            </form>
          )}
          {terminal && (
            <p
              role="status"
              className={
                terminal.type === 'error'
                  ? 'text-error text-body'
                  : 'text-success text-body'
              }
            >
              {terminal.type === 'result'
                ? `${t().success}: ${terminal.keys?.join(', ')}`
                : [terminal.code, terminal.message, terminal.hint]
                    .filter(Boolean)
                    .join(' · ')}
            </p>
          )}
          {error && (
            <p role="alert" className="text-error text-body">
              {error}
            </p>
          )}
          <Button variant="outline" onClick={() => void close()}>
            {session && !done ? t().cancel : t().close}
          </Button>
        </DialogContent>
      </Dialog>
    </>
  );
}
