import { AlertTriangle, ChevronRight, Plus } from 'lucide-react';
import type { AllowedIpEntry, RuleRuntimeStatus, ShieldRule } from '@shared/types';
import { Button } from '@/components/ui/button';
import { RuleStatusBadge } from '@/components/RuleStatusBadge';
import { getRuleCategoryLabel, getRuleIconUrl, getRuleIpCountLabel } from '@/lib/utils';

interface RulesListProps {
  rules: ShieldRule[];
  ips: AllowedIpEntry[];
  ruleStatuses: Record<string, RuleRuntimeStatus>;
  onOpenAdd: () => void;
  onSelectRule: (ruleId: string) => void;
}

export function RulesList({
  rules,
  ips,
  ruleStatuses,
  onOpenAdd,
  onSelectRule
}: RulesListProps) {
  return (
    <section className="flex flex-col gap-2">
      <div className="flex items-center justify-between px-0.5">
        <span className="text-[11.5px] font-bold tracking-[0.05em] text-white/40 uppercase">
          Правила ({rules.length})
        </span>
        <Button size="sm" onClick={onOpenAdd} className="gap-1">
          <Plus className="size-3.5" />
          <span>Добавить</span>
        </Button>
      </div>

      {rules.length === 0 ? (
        <div className="flex flex-col gap-2.5 rounded-[13px] border border-white/10 bg-white/[0.055] p-4">
          <div className="text-[13.5px] font-semibold text-white">
            Список правил пуст
          </div>
          <p className="text-[12px] leading-relaxed text-white/60">
            Нажмите «＋ Добавить», чтобы выбрать приложение для защиты.
          </p>
          <Button size="lg" onClick={onOpenAdd} className="mt-0.5 w-full">
            <Plus className="size-4" />
            <span>Добавить приложение</span>
          </Button>
        </div>
      ) : (
        <div className="overflow-hidden rounded-[13px] border border-white/10 bg-white/[0.055] divide-y divide-white/[0.08]">
          {rules.map(rule => {
            const status = ruleStatuses[rule.id];
            const allowed = Boolean(status?.allowed);
            const hasSystemAutoLaunch = Boolean(status?.systemAutoLaunch);
            const categoryLabel = getRuleCategoryLabel(rule);
            const ipCountLabel = getRuleIpCountLabel(ips, rule.id);

            return (
              <button
                key={rule.id}
                type="button"
                onClick={() => onSelectRule(rule.id)}
                className="group flex w-full cursor-pointer items-center justify-between gap-2.5 px-3 py-2.5 text-left transition-colors hover:bg-white/[0.055]"
              >
                <div className="flex min-w-0 flex-1 items-center gap-2.5">
                  <img
                    src={getRuleIconUrl(rule)}
                    alt={rule.name}
                    className="size-7 shrink-0 rounded-[7px] object-cover"
                  />
                  <div className="min-w-0 flex-1">
                    <div className="truncate text-[13px] font-semibold text-white">
                      {rule.name}
                    </div>
                    <div className="truncate text-[11px] text-white/60">
                      {categoryLabel} · {ipCountLabel}
                    </div>
                    {hasSystemAutoLaunch && (
                      <div className="mt-0.5 flex items-center gap-1 text-[10.5px] font-semibold text-amber-400">
                        <AlertTriangle className="size-2.5 shrink-0" />
                        <span>Автозапуск ОС</span>
                      </div>
                    )}
                  </div>
                </div>

                <div className="flex shrink-0 items-center gap-2">
                  <RuleStatusBadge allowed={allowed} />
                  <ChevronRight className="size-4 text-white/35 transition-transform group-hover:translate-x-0.5 group-hover:text-white/80" />
                </div>
              </button>
            );
          })}
        </div>
      )}
    </section>
  );
}
