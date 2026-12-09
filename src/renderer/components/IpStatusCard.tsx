import { RefreshCw } from 'lucide-react';
import type { AllowedIpEntry, RuntimeSnapshot } from '@shared/types';
import { computeShieldSummary } from '@shared/status';
import { isValidIpAddress } from '@shared/validation';
import { Button } from '@/components/ui/button';
import { cn } from '@/lib/utils';

interface IpStatusCardProps {
  snapshot: RuntimeSnapshot;
  onRefreshIp: () => void;
  onOpenQuickAllow: () => void;
  onOpenIpDetail: (ip: string) => void;
}

export function IpStatusCard({
  snapshot,
  onRefreshIp,
  onOpenQuickAllow,
  onOpenIpDetail
}: IpStatusCardProps) {
  const matchedIp: AllowedIpEntry | undefined = snapshot.ips.find(
    entry => entry.ip === snapshot.currentIp
  );
  const summary = computeShieldSummary(snapshot.rules, snapshot.ruleStatuses);
  const currentIpValid = isValidIpAddress(snapshot.currentIp);

  const stateKey = summary.state;
  const statusText = summary.statusText;
  let btnText = matchedIp ? 'Разрешён' : '＋ Разрешить IP';
  let btnVariant: 'subtle' | 'allowed' | 'partial' = matchedIp ? 'allowed' : 'subtle';

  if (stateKey === 'open') {
    btnText = 'Разрешён';
    btnVariant = 'allowed';
  } else if (stateKey === 'partial') {
    btnText = 'Разрешить IP';
    btnVariant = 'partial';
  } else if (stateKey === 'blocked') {
    btnText = matchedIp ? 'Разрешить IP' : '＋ Разрешить IP';
    btnVariant = 'subtle';
  }

  const cardTone = {
    idle: 'border-white/12 bg-white/[0.05]',
    open: 'border-emerald-400/38 bg-gradient-to-br from-emerald-500/16 to-emerald-500/[0.04]',
    partial: 'border-amber-400/40 bg-gradient-to-br from-amber-500/16 to-amber-500/[0.04]',
    blocked: 'border-rose-400/38 bg-gradient-to-br from-rose-500/16 to-rose-500/[0.04]'
  }[stateKey];

  const dotTone = {
    idle: 'bg-sky-400',
    open: 'bg-emerald-400 shadow-[0_0_8px_rgba(48,209,88,0.65)]',
    partial: 'bg-amber-400 shadow-[0_0_8px_rgba(255,159,10,0.65)]',
    blocked: 'bg-rose-400 shadow-[0_0_8px_rgba(255,69,58,0.6)]'
  }[stateKey];

  const textTone = {
    idle: 'text-sky-300',
    open: 'text-emerald-300',
    partial: 'text-amber-300',
    blocked: 'text-rose-300'
  }[stateKey];

  const handleActionClick = () => {
    if (matchedIp) {
      onOpenIpDetail(matchedIp.ip);
      return;
    }
    onOpenQuickAllow();
  };

  return (
    <section
      className={cn(
        'flex shrink-0 items-center justify-between gap-2.5 rounded-[16px] border px-3.5 py-3.5 transition-colors duration-200',
        cardTone
      )}
    >
      <div className="min-w-0 flex-1">
        <div className={cn('mb-0.5 flex items-center gap-1.5 text-[12px] font-semibold', textTone)}>
          <span className={cn('size-[7.5px] shrink-0 rounded-full', dotTone)} />
          <span className="truncate">{statusText}</span>
        </div>

        <button
          type="button"
          onClick={onRefreshIp}
          title="Нажмите, чтобы проверить IP"
          className="group flex max-w-full min-w-0 cursor-pointer items-center gap-2 text-left"
        >
          <span className="truncate font-mono text-[22px] leading-tight font-bold tracking-[-0.03em] text-white">
            {snapshot.currentIp}
          </span>
          <RefreshCw
            className={cn(
              'size-3.5 shrink-0 text-white/35 transition-opacity',
              snapshot.ipChecking
                ? 'animate-spin text-sky-400 opacity-100'
                : 'opacity-0 group-hover:opacity-80'
            )}
          />
        </button>

        <div className="mt-0.5 truncate text-[12px] font-medium text-white/60">
          Мой IP · {matchedIp ? matchedIp.label : 'Незнакомый IP'}
        </div>
      </div>

      <Button
        variant={btnVariant}
        disabled={!matchedIp && !currentIpValid}
        onClick={handleActionClick}
        className="h-[34px] shrink-0 rounded-[11px] px-3"
      >
        {btnText}
      </Button>
    </section>
  );
}
