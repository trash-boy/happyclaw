import { useCallback, useEffect, useState, type FormEvent } from 'react';
import { Copy, Eye, EyeOff, Pencil, Plus, Trash2 } from 'lucide-react';
import { toast } from 'sonner';
import { api } from '../../api/client';
import { copyToClipboard } from '../../utils/clipboard';
import { confirmDialog } from '@/stores/confirm';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Textarea } from '@/components/ui/textarea';
import { Switch } from '@/components/ui/switch';
import { IconButton } from '@/components/common/IconButton';
import { SearchInput } from '@/components/common/SearchInput';
import { PasswordInput } from '@/components/common/PasswordInput';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog';
import {
  SettingsField,
  SettingsGroup,
  SettingsRow,
  SettingsSection,
} from './SettingsLayout';
import { getErrorMessage } from './types';

interface Entry {
  id: string;
  key: string;
  masked_value: string;
  expose_to_agents: boolean;
  env_var_name: string | null;
  updated_at: string;
}
interface App {
  id: string;
  name: string;
  slug: string;
  icon: string | null;
  url: string | null;
  notes: string;
  entries: Entry[];
  updated_at: string;
}
interface Audit {
  id: number;
  actor: string;
  app_id: string;
  entry_key: string | null;
  action: string;
  created_at: string;
}
const root = '/api/credentials';

export function CredentialsSection() {
  const [apps, setApps] = useState<App[]>([]);
  const [selected, setSelected] = useState<string | null>(null);
  const [search, setSearch] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const [appEditor, setAppEditor] = useState<Partial<App> | null>(null);
  const [entryEditor, setEntryEditor] = useState<Partial<Entry> | null>(null);
  const [value, setValue] = useState('');
  const [replaceValue, setReplaceValue] = useState(false);
  const [revealed, setRevealed] = useState<Record<string, string>>({});
  const [audit, setAudit] = useState<Audit[] | null>(null);
  const [auditCursor, setAuditCursor] = useState<number | null>(null);
  const app = apps.find((item) => item.id === selected);
  const load = useCallback(async () => {
    try {
      setApps((await api.get<{ apps: App[] }>(root)).apps);
      setError('');
    } catch (err) {
      setError(getErrorMessage(err, '加载密码管理失败'));
    }
  }, []);
  useEffect(() => {
    void load();
  }, [load]);
  // Revealed values disappear on navigation, after a minute, and when the tab is hidden.
  useEffect(() => {
    setRevealed({});
  }, [selected]);
  useEffect(() => {
    const hide = () => {
      if (document.hidden) setRevealed({});
    };
    const timer = window.setTimeout(() => setRevealed({}), 60_000);
    document.addEventListener('visibilitychange', hide);
    return () => {
      window.clearTimeout(timer);
      document.removeEventListener('visibilitychange', hide);
    };
  }, [revealed]);
  async function mutate(work: () => Promise<unknown>) {
    setBusy(true);
    try {
      await work();
      setRevealed({});
      await load();
      return true;
    } catch (err) {
      toast.error(getErrorMessage(err, '保存失败'));
      return false;
    } finally {
      setBusy(false);
    }
  }
  async function saveApp(event: FormEvent) {
    event.preventDefault();
    if (!appEditor) return;
    const input = {
      name: appEditor.name,
      slug: appEditor.slug,
      url: appEditor.url || null,
      icon: appEditor.icon || null,
      notes: appEditor.notes ?? '',
    };
    const ok = await mutate(async () => {
      if (appEditor.id) await api.patch(`${root}/apps/${appEditor.id}`, input);
      else {
        const result = await api.post<{ app: App }>(`${root}/apps`, input);
        setSelected(result.app.id);
      }
    });
    if (ok) setAppEditor(null);
  }
  async function saveEntry(event: FormEvent) {
    event.preventDefault();
    if (!app || !entryEditor) return;
    const input = {
      expose_to_agents: !!entryEditor.expose_to_agents,
      env_var_name: entryEditor.env_var_name || null,
      ...(!entryEditor.id || replaceValue ? { value } : {}),
    };
    const ok = await mutate(() =>
      entryEditor.id
        ? api.patch(`${root}/apps/${app.id}/entries/${entryEditor.id}`, input)
        : api.post(`${root}/apps/${app.id}/entries`, {
            ...input,
            key: entryEditor.key,
          }),
    );
    if (ok) {
      setEntryEditor(null);
      setValue('');
    }
  }
  async function reveal(entry: Entry, copy = false) {
    if (!app) return;
    try {
      const result = await api.post<{ value: string }>(
        `${root}/apps/${app.id}/entries/${entry.id}/reveal`,
        {},
      );
      if (copy) {
        await copyToClipboard(result.value);
        toast.success('已复制凭据');
      } else
        setRevealed((previous) => ({ ...previous, [entry.id]: result.value }));
    } catch (err) {
      toast.error(getErrorMessage(err, '读取失败'));
    }
  }
  async function loadAudit(before?: number) {
    try {
      const result = await api.get<{
        items: Audit[];
        nextCursor: number | null;
      }>(`${root}/audit${before ? `?before=${before}` : ''}`);
      setAudit((previous) =>
        before ? [...(previous ?? []), ...result.items] : result.items,
      );
      setAuditCursor(result.nextCursor);
    } catch (err) {
      toast.error(getErrorMessage(err, '加载审计失败'));
    }
  }
  return (
    <div className="space-y-6">
      {error && (
        <p role="alert" className="text-body text-error">
          {error}
        </p>
      )}
      <SettingsSection
        title="应用与服务"
        description="凭据仅属于你的账号。明确授权后，Agent 才能读取或使用环境变量。"
        actions={
          <Button
            onClick={() => setAppEditor({ name: '', slug: '', notes: '' })}
          >
            <Plus className="size-4" />
            添加应用
          </Button>
        }
      >
        <SearchInput
          value={search}
          onChange={setSearch}
          placeholder="搜索应用 / Search"
          aria-label="搜索应用"
        />
        <SettingsGroup>
          {apps
            .filter((item) =>
              `${item.name} ${item.slug}`
                .toLowerCase()
                .includes(search.toLowerCase()),
            )
            .map((item) => (
              <SettingsRow
                key={item.id}
                label={item.name}
                description={`${item.slug} · ${item.entries.length} 项`}
                control={
                  <Button
                    variant={selected === item.id ? 'secondary' : 'ghost'}
                    onClick={() => setSelected(item.id)}
                  >
                    查看
                  </Button>
                }
              />
            ))}
          {!apps.length && (
            <p className="p-4 text-body text-muted-foreground">
              还没有保存凭据。
            </p>
          )}
        </SettingsGroup>
      </SettingsSection>
      {app && (
        <SettingsSection
          title={app.name}
          description={app.notes || app.url || app.slug}
          actions={
            <>
              <IconButton
                label="编辑应用"
                icon={<Pencil className="size-4" />}
                onClick={() => setAppEditor(app)}
              />
              <IconButton
                label="删除应用"
                icon={<Trash2 className="size-4" />}
                disabled={busy}
                onClick={async () => {
                  if (
                    await confirmDialog({
                      title: '删除应用？',
                      message: '此应用的全部凭据将被删除。',
                      confirmText: '删除',
                      variant: 'danger',
                    })
                  )
                    await mutate(async () => {
                      await api.delete(`${root}/apps/${app.id}`);
                      setSelected(null);
                    });
                }}
              />
              <Button
                onClick={() => {
                  setValue('');
                  setReplaceValue(true);
                  setEntryEditor({
                    key: '',
                    expose_to_agents: false,
                    env_var_name: '',
                  });
                }}
              >
                添加凭据
              </Button>
            </>
          }
        >
          <SettingsGroup>
            {app.entries.map((entry) => (
              <SettingsRow
                key={entry.id}
                label={entry.key}
                description={
                  <>
                    <span>
                      {entry.expose_to_agents ? 'Agent 可用' : '仅本人'}
                      {entry.env_var_name ? ` · ${entry.env_var_name}` : ''}
                    </span>
                    <br />
                    {new Date(entry.updated_at).toLocaleString()}
                  </>
                }
                control={
                  <>
                    <IconButton
                      label={
                        Object.hasOwn(revealed, entry.id) ? '隐藏' : '显示'
                      }
                      icon={
                        Object.hasOwn(revealed, entry.id) ? (
                          <EyeOff className="size-4" />
                        ) : (
                          <Eye className="size-4" />
                        )
                      }
                      onClick={() =>
                        Object.hasOwn(revealed, entry.id)
                          ? setRevealed((previous) => {
                              const next = { ...previous };
                              delete next[entry.id];
                              return next;
                            })
                          : void reveal(entry)
                      }
                    />
                    <IconButton
                      label="复制凭据"
                      icon={<Copy className="size-4" />}
                      onClick={() => void reveal(entry, true)}
                    />
                    <IconButton
                      label="编辑凭据"
                      icon={<Pencil className="size-4" />}
                      onClick={() => {
                        setValue('');
                        setReplaceValue(false);
                        setEntryEditor(entry);
                      }}
                    />
                    <IconButton
                      label="删除凭据"
                      icon={<Trash2 className="size-4" />}
                      disabled={busy}
                      onClick={async () => {
                        if (
                          await confirmDialog({
                            title: '删除凭据？',
                            message: `将删除 ${entry.key}。`,
                            confirmText: '删除',
                            variant: 'danger',
                          })
                        )
                          await mutate(() =>
                            api.delete(
                              `${root}/apps/${app.id}/entries/${entry.id}`,
                            ),
                          );
                      }}
                    />
                  </>
                }
              >
                <code className="block whitespace-pre-wrap break-all text-body">
                  {revealed[entry.id] ?? entry.masked_value}
                </code>
              </SettingsRow>
            ))}
            {!app.entries.length && (
              <p className="p-4 text-body text-muted-foreground">
                此应用还没有凭据。
              </p>
            )}
          </SettingsGroup>
        </SettingsSection>
      )}
      <Button
        variant="outline"
        onClick={() => (audit ? setAudit(null) : void loadAudit())}
      >
        {audit ? '关闭审计记录' : '查看审计记录'}
      </Button>
      {audit && (
        <SettingsSection
          title="审计记录"
          description="记录操作人、时间与动作，不记录凭据值。"
        >
          <SettingsGroup>
            {audit.map((item) => (
              <SettingsRow
                key={item.id}
                label={`${item.action} · ${item.entry_key ?? item.app_id}`}
                description={`${item.actor} · ${new Date(item.created_at).toLocaleString()}`}
              />
            ))}
            {!audit.length && <p className="p-4 text-body">暂无记录</p>}
          </SettingsGroup>
          {auditCursor && (
            <Button variant="ghost" onClick={() => void loadAudit(auditCursor)}>
              加载更早记录
            </Button>
          )}
        </SettingsSection>
      )}
      <Dialog
        open={!!appEditor}
        onOpenChange={(open) => {
          if (!open) setAppEditor(null);
        }}
      >
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{appEditor?.id ? '编辑应用' : '添加应用'}</DialogTitle>
            <DialogDescription>
              为一个应用或服务集中管理认证信息。
            </DialogDescription>
          </DialogHeader>
          {appEditor && (
            <form onSubmit={saveApp} className="space-y-4">
              <SettingsField label="应用名称" htmlFor="credential-app-name">
                <Input
                  id="credential-app-name"
                  value={appEditor.name ?? ''}
                  maxLength={128}
                  required
                  onChange={(e) =>
                    setAppEditor({ ...appEditor, name: e.target.value })
                  }
                />
              </SettingsField>
              <SettingsField
                label="标识 / Slug"
                htmlFor="credential-app-slug"
                description="小写字母、数字、下划线或短横线；Agent 通过此标识查找。"
              >
                <Input
                  id="credential-app-slug"
                  value={appEditor.slug ?? ''}
                  pattern="[a-z0-9][a-z0-9_-]{0,63}"
                  required
                  onChange={(e) =>
                    setAppEditor({ ...appEditor, slug: e.target.value })
                  }
                />
              </SettingsField>
              <SettingsField label="网址（可选）" htmlFor="credential-app-url">
                <Input
                  id="credential-app-url"
                  type="url"
                  value={appEditor.url ?? ''}
                  onChange={(e) =>
                    setAppEditor({ ...appEditor, url: e.target.value })
                  }
                />
              </SettingsField>
              <SettingsField label="图标（可选）" htmlFor="credential-app-icon">
                <Input
                  id="credential-app-icon"
                  value={appEditor.icon ?? ''}
                  maxLength={256}
                  onChange={(e) =>
                    setAppEditor({ ...appEditor, icon: e.target.value })
                  }
                />
              </SettingsField>
              <SettingsField label="备注" htmlFor="credential-app-notes">
                <Textarea
                  id="credential-app-notes"
                  value={appEditor.notes ?? ''}
                  maxLength={4096}
                  onChange={(e) =>
                    setAppEditor({ ...appEditor, notes: e.target.value })
                  }
                />
              </SettingsField>
              <DialogFooter>
                <Button type="submit" disabled={busy}>
                  保存
                </Button>
              </DialogFooter>
            </form>
          )}
        </DialogContent>
      </Dialog>
      <Dialog
        open={!!entryEditor}
        onOpenChange={(open) => {
          if (!open) {
            setEntryEditor(null);
            setValue('');
          }
        }}
      >
        <DialogContent>
          <DialogHeader>
            <DialogTitle>
              {entryEditor?.id ? '编辑凭据' : '添加凭据'}
            </DialogTitle>
            <DialogDescription>
              授权给 Agent 的值会进入模型上下文或运行环境。
            </DialogDescription>
          </DialogHeader>
          {entryEditor && (
            <form onSubmit={saveEntry} className="space-y-4">
              <SettingsField label="键 / Key" htmlFor="credential-key">
                <Input
                  id="credential-key"
                  required
                  maxLength={128}
                  disabled={!!entryEditor.id}
                  value={entryEditor.key ?? ''}
                  onChange={(e) =>
                    setEntryEditor({ ...entryEditor, key: e.target.value })
                  }
                />
              </SettingsField>
              <SettingsField
                label={entryEditor.id ? '新值（开启替换后保存）' : '值'}
                htmlFor="credential-value"
              >
                <PasswordInput
                  id="credential-value"
                  value={value}
                  maxLength={32768}
                  onChange={(e) => {
                    setValue(e.target.value);
                    setReplaceValue(true);
                  }}
                  autoComplete="new-password"
                />
              </SettingsField>
              {entryEditor.id && (
                <SettingsRow
                  label="替换值"
                  description="关闭时保留原值；开启后可保存空值。"
                  inline
                  control={
                    <Switch
                      checked={replaceValue}
                      onCheckedChange={setReplaceValue}
                    />
                  }
                />
              )}
              <SettingsRow
                label="允许 Agent 使用"
                inline
                control={
                  <Switch
                    checked={!!entryEditor.expose_to_agents}
                    onCheckedChange={(checked) =>
                      setEntryEditor({
                        ...entryEditor,
                        expose_to_agents: checked,
                      })
                    }
                  />
                }
              />
              <SettingsField
                label="环境变量名（可选）"
                htmlFor="credential-env"
                description="仅在允许 Agent 使用时，向新启动的运行环境注入。请使用服务专属变量名。"
              >
                <Input
                  id="credential-env"
                  value={entryEditor.env_var_name ?? ''}
                  onChange={(e) =>
                    setEntryEditor({
                      ...entryEditor,
                      env_var_name: e.target.value,
                    })
                  }
                />
              </SettingsField>
              <DialogFooter>
                <Button type="submit" disabled={busy}>
                  保存
                </Button>
              </DialogFooter>
            </form>
          )}
        </DialogContent>
      </Dialog>
    </div>
  );
}
