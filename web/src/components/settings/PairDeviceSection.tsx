import { useState } from 'react';
import { toast } from 'sonner';
import { api } from '../../api/client';
import { copyToClipboard } from '../../utils/clipboard';
import { useAuthStore } from '../../stores/auth';
import { Button } from '@/components/ui/button';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog';
import { SettingsGroup, SettingsRow } from './SettingsLayout';
import { getErrorMessage } from './types';
interface PairCode {
  code: string;
  expires_at: string;
  qr_code: string;
  pairing_url: string;
}
export function PairDeviceSection() {
  const user = useAuthStore((state) => state.user);
  const [pair, setPair] = useState<PairCode | null>(null);
  const [busy, setBusy] = useState(false);
  if (user?.role === 'guest' || user?.must_change_password) return null;
  async function create() {
    setBusy(true);
    try {
      setPair(
        await api.post<PairCode>('/api/auth/pair-codes', {
          server_url: window.location.origin,
        }),
      );
    } catch (error) {
      toast.error(getErrorMessage(error, '创建设备配对码失败'));
    } finally {
      setBusy(false);
    }
  }
  return (
    <>
      <SettingsGroup>
        <SettingsRow
          label="配对原生客户端"
          description="配对后可在下方登录设备列表中撤销。配对码只能使用一次，5 分钟后失效。"
          control={
            <Button
              variant="outline"
              disabled={busy}
              onClick={() => void create()}
            >
              配对设备
            </Button>
          }
        />
      </SettingsGroup>
      <Dialog
        open={!!pair}
        onOpenChange={(open) => {
          if (!open) setPair(null);
        }}
      >
        <DialogContent>
          <DialogHeader>
            <DialogTitle>配对设备</DialogTitle>
            <DialogDescription>
              仅在你自己的 HappyClaw 客户端中扫描。持有码的人可登录你的账号。
            </DialogDescription>
          </DialogHeader>
          {pair && (
            <div className="space-y-4">
              <p className="break-all text-body">{window.location.origin}</p>
              <img
                src={pair.qr_code}
                alt="设备配对二维码"
                className="mx-auto size-64"
              />
              <code className="block break-all text-center text-body">
                {pair.code}
              </code>
              <p className="text-caption text-muted-foreground">
                失效时间：{new Date(pair.expires_at).toLocaleString()}
              </p>
              <Button
                variant="outline"
                onClick={async () => {
                  try {
                    await copyToClipboard(pair.pairing_url);
                    toast.success('已复制配对链接');
                  } catch {
                    toast.error('复制失败');
                  }
                }}
              >
                复制配对链接
              </Button>
            </div>
          )}
        </DialogContent>
      </Dialog>
    </>
  );
}
