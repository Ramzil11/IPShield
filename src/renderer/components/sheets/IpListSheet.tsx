import { useEffect, useMemo, useRef, useState } from 'react';
import { ChevronRight, Plus } from 'lucide-react';
import { toast } from 'sonner';
import type { RuntimeSnapshot } from '@shared/types';
import { DEFAULT_IP_LABELS, LIMITS } from '@shared/constants';
import { applyIpv4Mask, isValidIpAddress } from '@shared/validation';
import {
  Drawer,
  DrawerBackButton,
  DrawerCloseButton,
  DrawerContent,
  DrawerHeader,
  DrawerTitle
} from '@/components/ui/drawer';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { InlineEditableTitle } from '@/components/InlineEditableTitle';
import { RuleChecklist } from '@/components/SelectionChecklist';
import { cn, getRuleIconUrl, getRulesForIp } from '@/lib/utils';

export type IpSheetView =
  | { mode: 'closed' }
  | { mode: 'list' }
  | { mode: 'detail'; ip: string }
  | { mode: 'add' };

interface IpListSheetProps {
  view: IpSheetView;
  onViewChange: (view: IpSheetView) => void;
  snapshot: RuntimeSnapshot;
  onSnapshotChange: (snap: RuntimeSnapshot) => void;
}

export function IpListSheet({
  view,
  onViewChange,
  snapshot,
  onSnapshotChange
}: IpListSheetProps) {
  const [renamingIp, setRenamingIp] = useState(false);
  const [manualIp, setManualIp] = useState('');
  const [manualLabel, setManualLabel] = useState('');
  const [manualRuleIds, setManualRuleIds] = useState<string[]>([]);
  const [manualError, setManualError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const manualIpRef = useRef<HTMLInputElement>(null);

  const isOpen = view.mode !== 'closed';
  const detailIp = view.mode === 'detail' ? view.ip : '';
  const detailEntry =
    view.mode === 'detail'
      ? snapshot.ips.find(entry => entry.ip === view.ip) ?? null
      : null;
  const hasDetailEntry = Boolean(detailEntry);

  // Reset form/rename state ONLY when sheet view mode or selected IP changes (never on background snapshot ticks)
  useEffect(() => {
    setRenamingIp(false);
    setBusy(false);
    if (view.mode === 'add') {
      setManualIp('');
      setManualLabel('');
      // Fail-closed default: 0 apps checked by default
      setManualRuleIds([]);
      setManualError(null);
      requestAnimationFrame(() => manualIpRef.current?.focus());
    }
  }, [view.mode, detailIp]);

  // Redirect to list only if the inspected IP was removed externally
  useEffect(() => {
    if (view.mode === 'detail' && !hasDetailEntry) {
      onViewChange({ mode: 'list' });
    }
  }, [view.mode, hasDetailEntry, onViewChange]);

  const existingRuleIdSet = useMemo(
    () => new Set(snapshot.rules.map(r => r.id)),
    [snapshot.rules]
  );
  const activeManualRuleIds = useMemo(
    () => manualRuleIds.filter(id => existingRuleIdSet.has(id)),
    [manualRuleIds, existingRuleIdSet]
  );

  const closeSheet = () => onViewChange({ mode: 'closed' });

  const handleSaveIpRename = async (nextLabel: string) => {
    if (!detailEntry || busy) return;
    setBusy(true);
    try {
      const next = await window.ipshield.addOrUpdateIp({
        ip: detailEntry.ip,
        label: nextLabel
      });
      onSnapshotChange(next);
      setRenamingIp(false);
      toast(`Метка обновлена: ${nextLabel}`);
    } catch {
      toast.error('Не удалось обновить метку IP');
    } finally {
      setBusy(false);
    }
  };

  const handleToggleRuleOnDetail = async (ruleId: string) => {
    if (!detailEntry || busy) return;
    setBusy(true);
    try {
      const next = await window.ipshield.toggleRuleOnIp(detailEntry.ip, ruleId);
      onSnapshotChange(next);
    } catch {
      toast.error('Не удалось обновить привязку правила');
    } finally {
      setBusy(false);
    }
  };

  const handleBulkRulesOnDetail = async (ruleIds: string[]) => {
    if (!detailEntry || busy) return;
    setBusy(true);
    try {
      const next = await window.ipshield.addOrUpdateIp({
        ip: detailEntry.ip,
        ruleIds
      });
      onSnapshotChange(next);
    } catch {
      toast.error('Не удалось обновить список правил');
    } finally {
      setBusy(false);
    }
  };

  const handleDeleteIp = async () => {
    if (!detailEntry || busy) return;
    setBusy(true);
    try {
      const removedIp = detailEntry.ip;
      const next = await window.ipshield.removeIp(removedIp);
      onSnapshotChange(next);
      onViewChange({ mode: 'list' });
      toast(`IP ${removedIp} удалён`);
    } catch {
      toast.error('Не удалось удалить IP-адрес');
    } finally {
      setBusy(false);
    }
  };

  const handleSubmitManualIp = async () => {
    if (busy) return;
    const cleanIp = manualIp.trim();
    if (!cleanIp) {
      setManualError('Введите IP-адрес');
      return;
    }
    if (!isValidIpAddress(cleanIp)) {
      setManualError('Некорректный IPv4 адрес. Пример: 185.212.44.19');
      return;
    }
    if (snapshot.ips.some(entry => entry.ip === cleanIp)) {
      setManualError('Этот IP уже есть в списке');
      return;
    }
    setManualError(null);
    setBusy(true);
    try {
      const next = await window.ipshield.addOrUpdateIp({
        ip: cleanIp,
        label:
          manualLabel.trim().slice(0, LIMITS.IP_LABEL_MAX_LENGTH) || DEFAULT_IP_LABELS.STATIC_IP,
        ruleIds: activeManualRuleIds
      });
      onSnapshotChange(next);
      onViewChange({ mode: 'list' });
      toast(`IP ${cleanIp} добавлен в список`);
    } catch {
      toast.error('Не удалось добавить IP-адрес');
    } finally {
      setBusy(false);
    }
  };

  return (
    <Drawer
      open={isOpen}
      onOpenChange={open => {
        if (!open) closeSheet();
      }}
    >
      <DrawerContent
        onEscapeKeyDown={e => {
          if (renamingIp) {
            e.preventDefault();
            setRenamingIp(false);
          }
        }}
      >
        {view.mode === 'list' && (
          <>
            <DrawerHeader>
              <DrawerTitle>Список IP ({snapshot.ips.length})</DrawerTitle>
              <DrawerCloseButton onClick={closeSheet} />
            </DrawerHeader>

            <div className="flex min-h-0 flex-1 flex-col gap-3">
              {snapshot.ips.length === 0 ? (
                <p className="py-2 text-[12.5px] text-white/60">
                  Список IP пуст. Добавьте текущий IP на главном экране или введите адрес вручную.
                </p>
              ) : (
                <div className="thin-scroll flex min-h-0 flex-1 flex-col gap-1.5 overflow-y-auto pr-0.5">
                  {snapshot.ips.map(entry => {
                    const isCurrent = entry.ip === snapshot.currentIp;
                    const linkedRules = getRulesForIp(snapshot.rules, entry);
                    return (
                      <button
                        key={entry.ip}
                        type="button"
                        onClick={() => onViewChange({ mode: 'detail', ip: entry.ip })}
                        className={cn(
                          'group flex w-full cursor-pointer items-center justify-between gap-2 rounded-[11px] border px-3 py-2 text-left transition-colors',
                          isCurrent
                            ? 'border-emerald-400/35 bg-emerald-500/10 hover:bg-emerald-500/15'
                            : 'border-white/[0.08] bg-white/[0.045] hover:border-white/16 hover:bg-white/[0.09]'
                        )}
                      >
                        <div className="min-w-0 flex-1">
                          <div className="flex items-center gap-1.5 truncate text-[12.5px] font-semibold text-white">
                            <span className="truncate">{entry.label}</span>
                            {isCurrent && (
                              <span className="shrink-0 text-[10.5px] font-medium text-emerald-400">
                                · сейчас
                              </span>
                            )}
                          </div>
                          <div className="font-mono text-[11px] text-white/60">{entry.ip}</div>
                        </div>

                        <div className="flex shrink-0 items-center gap-2">
                          {linkedRules.length > 0 ? (
                            <div
                              className="flex items-center -space-x-1"
                              title={linkedRules.map(r => r.name).join(', ')}
                            >
                              {linkedRules.slice(0, 4).map(r => (
                                <img
                                  key={r.id}
                                  src={getRuleIconUrl(r)}
                                  alt={r.name}
                                  className="size-[18px] rounded-[5px] border border-surface-sheet object-cover"
                                />
                              ))}
                              {linkedRules.length > 4 && (
                                <span className="pl-2 text-[10.5px] font-semibold text-white/55">
                                  +{linkedRules.length - 4}
                                </span>
                              )}
                            </div>
                          ) : (
                            <span className="text-[11px] text-white/40">0 правил</span>
                          )}
                          <ChevronRight className="size-4 text-white/35 transition-transform group-hover:translate-x-0.5 group-hover:text-white/80" />
                        </div>
                      </button>
                    );
                  })}
                </div>
              )}

              <Button
                size="lg"
                onClick={() => onViewChange({ mode: 'add' })}
                className="w-full shrink-0"
              >
                <Plus className="size-4" />
                <span>Добавить IP вручную</span>
              </Button>
            </div>
          </>
        )}

        {view.mode === 'detail' && detailEntry && (
          <>
            <DrawerHeader>
              <div className="flex min-w-0 flex-1 items-center gap-1.5">
                <DrawerBackButton
                  onClick={() => onViewChange({ mode: 'list' })}
                  label="Назад к списку IP"
                />
                <InlineEditableTitle
                  value={detailEntry.label}
                  maxLength={LIMITS.IP_LABEL_MAX_LENGTH}
                  disabled={busy}
                  editing={renamingIp}
                  onEditingChange={setRenamingIp}
                  onSave={handleSaveIpRename}
                />
              </div>
              <DrawerCloseButton onClick={closeSheet} />
            </DrawerHeader>

            <div className="thin-scroll flex min-h-0 flex-1 flex-col gap-3 overflow-y-auto pr-0.5">
              <div className="flex shrink-0 items-center gap-2 font-mono text-[12px] text-white/65">
                <span>{detailEntry.ip}</span>
                {detailEntry.ip === snapshot.currentIp && (
                  <span className="font-sans text-[11px] font-medium text-emerald-400">
                    · текущий IP
                  </span>
                )}
              </div>

              <RuleChecklist
                title="Привязанные правила"
                rules={snapshot.rules}
                selectedRuleIds={detailEntry.ruleIds}
                disabled={busy}
                maxHeightClass="max-h-[200px]"
                emptyText="Пока нет добавленных приложений."
                onToggleRule={ruleId => void handleToggleRuleOnDetail(ruleId)}
                onSelectAll={() => void handleBulkRulesOnDetail(snapshot.rules.map(r => r.id))}
                onClearAll={() => void handleBulkRulesOnDetail([])}
              />
            </div>

            <div className="mt-3 flex shrink-0 justify-end border-t border-white/[0.08] pt-2.5">
              <Button variant="danger" disabled={busy} onClick={() => void handleDeleteIp()}>
                Удалить IP из списка
              </Button>
            </div>
          </>
        )}

        {view.mode === 'add' && (
          <>
            <DrawerHeader>
              <div className="flex min-w-0 items-center gap-1.5">
                <DrawerBackButton
                  onClick={() => onViewChange({ mode: 'list' })}
                  label="Назад к списку IP"
                />
                <DrawerTitle>Добавить IP</DrawerTitle>
              </div>
              <DrawerCloseButton onClick={closeSheet} />
            </DrawerHeader>

            <div className="thin-scroll flex min-h-0 flex-1 flex-col gap-3 overflow-y-auto pr-0.5">
              <div className="flex shrink-0 gap-2">
                <Input
                  ref={manualIpRef}
                  value={manualIp}
                  onChange={e => {
                    setManualIp(applyIpv4Mask(e.target.value));
                    setManualError(null);
                  }}
                  onKeyDown={e => {
                    if (e.key === 'Enter') {
                      e.preventDefault();
                      void handleSubmitManualIp();
                    }
                  }}
                  placeholder="185.212.44.19"
                  className="flex-[1.2] font-mono"
                />
                <Input
                  maxLength={LIMITS.IP_LABEL_MAX_LENGTH}
                  value={manualLabel}
                  onChange={e => setManualLabel(e.target.value)}
                  onKeyDown={e => {
                    if (e.key === 'Enter') {
                      e.preventDefault();
                      void handleSubmitManualIp();
                    }
                  }}
                  placeholder="Метка (Офис)"
                  className="flex-1"
                />
              </div>

              {manualError && (
                <span className="text-[11.5px] font-medium text-rose-400">{manualError}</span>
              )}

              {snapshot.rules.length > 0 && (
                <RuleChecklist
                  title="Привязать к правилам"
                  rules={snapshot.rules}
                  selectedRuleIds={activeManualRuleIds}
                  maxHeightClass="max-h-[175px]"
                  onToggleRule={ruleId =>
                    setManualRuleIds(prev =>
                      prev.includes(ruleId)
                        ? prev.filter(id => id !== ruleId)
                        : [...prev, ruleId]
                    )
                  }
                  onSelectAll={() => setManualRuleIds(snapshot.rules.map(r => r.id))}
                  onClearAll={() => setManualRuleIds([])}
                />
              )}
            </div>

            <div className="mt-3 shrink-0">
              <Button
                size="lg"
                disabled={busy}
                onClick={() => void handleSubmitManualIp()}
                className="w-full"
              >
                <Plus className="size-4" />
                <span>Сохранить IP</span>
              </Button>
            </div>
          </>
        )}
      </DrawerContent>
    </Drawer>
  );
}
