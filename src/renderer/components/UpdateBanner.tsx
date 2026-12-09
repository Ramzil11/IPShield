import { useState } from 'react';
import { AlertCircle, ArrowDownToLine, ArrowUpRight, Check, RefreshCw, X } from 'lucide-react';
import { toast } from 'sonner';
import type { UpdateStatusInfo } from '@shared/types';
import { Button } from '@/components/ui/button';
import { cn } from '@/lib/utils';

interface UpdateBannerProps {
  update?: UpdateStatusInfo;
  onOpenRelease: () => void;
  onStartUpdate: () => void;
  onApplyUpdate: () => Promise<void>;
  onDismiss: () => void;
}

export function UpdateBanner({
  update,
  onOpenRelease,
  onStartUpdate,
  onApplyUpdate,
  onDismiss
}: UpdateBannerProps) {
  const [applying, setApplying] = useState(false);

  if (
    !update ||
    update.dismissed ||
    !update.latestVersion ||
    update.phase === 'idle' ||
    update.phase === 'checking'
  ) {
    return null;
  }

  const verTag = update.latestVersion.startsWith('v')
    ? update.latestVersion
    : `v${update.latestVersion}`;
  const pct = Math.max(0, Math.min(100, Math.round(update.downloadProgress || 0)));

  const toneClass =
    update.phase === 'downloading'
      ? 'border-sky-400/35 bg-gradient-to-br from-sky-400/15 to-emerald-400/5'
      : update.phase === 'ready'
        ? 'border-emerald-400/45 bg-gradient-to-br from-emerald-400/18 to-emerald-400/5'
        : update.phase === 'error'
          ? 'border-rose-400/40 bg-gradient-to-br from-rose-500/16 to-rose-500/4'
          : 'border-sky-400/35 bg-gradient-to-br from-sky-400/15 to-sky-400/4';

  const label =
    update.phase === 'downloading'
      ? 'Скачивание'
      : update.phase === 'ready'
        ? 'Готово к установке'
        : update.phase === 'error'
          ? 'Ошибка обновления'
          : 'Доступно обновление';

  const handleAction = async () => {
    if (update.phase === 'ready') {
      setApplying(true);
      try {
        await onApplyUpdate();
      } catch {
        toast.error('Не удалось установить обновление');
      } finally {
        setApplying(false);
      }
      return;
    }
    onStartUpdate();
  };

  return (
    <div
      className={cn(
        'shrink-0 rounded-[14px] border px-3 py-2.5 transition-colors duration-200',
        toneClass
      )}
    >
      <div className="flex items-center justify-between gap-2">
        <div className="flex min-w-0 flex-wrap items-center gap-1.5">
          {/* Stable element per phase: <RefreshCw /> stays mounted across all downloadProgress ticks so CSS spin never resets */}
          {update.phase === 'downloading' && (
            <RefreshCw
              key="update-spin-icon"
              className="size-3.5 shrink-0 animate-spin text-sky-400"
            />
          )}
          {update.phase === 'available' && (
            <ArrowDownToLine className="size-3.5 shrink-0 text-sky-400" />
          )}
          {update.phase === 'ready' && (
            <Check className="size-3.5 shrink-0 text-emerald-400" />
          )}
          {update.phase === 'error' && (
            <AlertCircle className="size-3.5 shrink-0 text-rose-400" />
          )}

          <span className="text-[12px] font-semibold text-white">{label}</span>

          <Button
            variant="tagSky"
            size="tag"
            onClick={onOpenRelease}
            title={`Открыть релиз ${verTag} на GitHub`}
          >
            <span>{verTag}</span>
            <ArrowUpRight className="size-3" />
          </Button>
        </div>

        <div className="flex shrink-0 items-center gap-1.5">
          {update.phase === 'downloading' ? (
            <span className="font-mono text-[11.5px] font-semibold text-sky-300">
              {pct}%
            </span>
          ) : (
            <>
              <Button
                variant={
                  update.phase === 'ready'
                    ? 'solidEmerald'
                    : update.phase === 'error'
                      ? 'solidRose'
                      : 'solidSky'
                }
                size="xs"
                disabled={applying}
                onClick={() => void handleAction()}
                className="h-auto py-1 text-[11.5px] disabled:opacity-60"
              >
                {update.phase === 'ready'
                  ? applying
                    ? 'Перезапуск...'
                    : 'Перезапустить'
                  : update.phase === 'error'
                    ? 'Повторить'
                    : 'Обновить'}
              </Button>

              <Button
                variant="ghost"
                size="none"
                onClick={onDismiss}
                title="Скрыть на 24 часа"
                aria-label="Скрыть уведомление об обновлении"
                className="rounded p-1 text-white/40 hover:bg-transparent hover:text-white"
              >
                <X className="size-3.5" />
              </Button>
            </>
          )}
        </div>
      </div>

      {update.phase === 'downloading' && (
        <div className="mt-2 h-1.5 w-full overflow-hidden rounded-full bg-white/10">
          <div
            className="h-full rounded-full bg-gradient-to-r from-sky-400 to-emerald-400 transition-[width] duration-150 ease-out"
            style={{ width: `${pct}%` }}
          />
        </div>
      )}

      {update.phase === 'error' && update.error && (
        <p className="mt-1.5 truncate text-[11px] text-rose-200/80" title={update.error}>
          {update.error}
        </p>
      )}
    </div>
  );
}
