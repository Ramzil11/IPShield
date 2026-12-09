import { useEffect, useState } from 'react';
import { AlertTriangle, ExternalLink, Lock } from 'lucide-react';
import { toast } from 'sonner';
import type { RuntimeSnapshot, ShieldRule } from '@shared/types';
import { LIMITS } from '@shared/constants';
import {
  Drawer,
  DrawerCloseButton,
  DrawerContent,
  DrawerHeader
} from '@/components/ui/drawer';
import { Button } from '@/components/ui/button';
import { Callout } from '@/components/ui/callout';
import { SwitchCard } from '@/components/ui/switch';
import { InlineEditableTitle } from '@/components/InlineEditableTitle';
import { RuleStatusBadge } from '@/components/RuleStatusBadge';
import { BulkSelectHeader, SelectableRow } from '@/components/SelectionChecklist';
import { formatTargetChip, getAllowedIpsForRule, getRuleIconUrl } from '@/lib/utils';

interface RuleInspectorSheetProps {
  rule: ShieldRule | null;
  snapshot: RuntimeSnapshot;
  onClose: () => void;
  onSnapshotChange: (snap: RuntimeSnapshot) => void;
}

export function RuleInspectorSheet({
  rule,
  snapshot,
  onClose,
  onSnapshotChange
}: RuleInspectorSheetProps) {
  // Keep last rendered rule so Bottom Sheet plays its smooth close animation
  const [lastRule, setLastRule] = useState<ShieldRule | null>(rule);
  const [renaming, setRenaming] = useState(false);
  const [busy, setBusy] = useState(false);
  const [manualAutoLaunchHint, setManualAutoLaunchHint] = useState(false);

  useEffect(() => {
    if (rule) {
      setLastRule(rule);
    }
  }, [rule]);

  useEffect(() => {
    setRenaming(false);
    setBusy(false);
    setManualAutoLaunchHint(false);
  }, [rule?.id]);

  const displayRule = rule ?? lastRule;
  const ruleStatus = displayRule ? snapshot.ruleStatuses[displayRule.id] : undefined;
  const allowed = Boolean(ruleStatus?.allowed);
  const hasSystemAutoLaunch = Boolean(ruleStatus?.systemAutoLaunch);
  const canAutoLaunch = Boolean(ruleStatus?.canAutoLaunch);
  const launchOnAllowedIp = Boolean(displayRule?.launchOnAllowedIp);
  const selectedIps = displayRule ? getAllowedIpsForRule(snapshot.ips, displayRule.id) : [];
  const noneSelected = selectedIps.length === 0;
  const loginItemsLabel =
    window.ipshield?.platform === 'win32' ? 'Автозагрузка' : 'Объекты входа';

  useEffect(() => {
    if (!hasSystemAutoLaunch) {
      setManualAutoLaunchHint(false);
    }
  }, [hasSystemAutoLaunch]);

  const targets = displayRule
    ? Array.from(
        new Set([
          ...displayRule.appPaths.map(formatTargetChip),
          ...displayRule.processes,
          ...displayRule.domains
        ])
      )
    : [];

  const handleSaveRename = async (nextName: string) => {
    if (!rule || busy) return;
    setBusy(true);
    try {
      const next = await window.ipshield.updateRule({ ...rule, name: nextName });
      onSnapshotChange(next);
      setRenaming(false);
      toast(`Переименовано: ${nextName}`);
    } catch {
      toast.error('Не удалось переименовать правило');
    } finally {
      setBusy(false);
    }
  };

  const handleToggleIp = async (ip: string) => {
    if (!rule || busy) return;
    setBusy(true);
    try {
      const next = await window.ipshield.toggleRuleOnIp(ip, rule.id);
      onSnapshotChange(next);
    } catch {
      toast.error('Не удалось обновить привязку IP');
    } finally {
      setBusy(false);
    }
  };

  const handleBulkIps = async (ips: string[]) => {
    if (!rule || busy) return;
    setBusy(true);
    try {
      const next = await window.ipshield.setRuleIps(rule.id, ips);
      onSnapshotChange(next);
    } catch {
      toast.error('Не удалось обновить список IP для правила');
    } finally {
      setBusy(false);
    }
  };

  const handleMigrateAutoLaunch = async () => {
    if (!rule || busy) return;
    setBusy(true);
    try {
      const res = await window.ipshield.migrateRuleAutoLaunch(rule.id);
      onSnapshotChange(res.snapshot);
      if (res.requiresManualAction || res.remainingSystemAutoLaunch) {
        setManualAutoLaunchHint(true);
        toast('Запуск через IPShield включён. Отключите системный автозапуск в настройках ОС');
      } else {
        setManualAutoLaunchHint(false);
        toast(`${rule.name}: системный автозапуск отключён, запуск перенесён в IPShield`);
      }
    } catch {
      toast.error('Не удалось перенести автозапуск в IPShield');
    } finally {
      setBusy(false);
    }
  };

  const handleOpenSystemLoginItems = async () => {
    try {
      const opened = await window.ipshield.openSystemLoginItems();
      if (!opened) {
        toast.error('Не удалось открыть настройки автозапуска ОС');
      }
    } catch {
      toast.error('Не удалось открыть настройки автозапуска ОС');
    }
  };

  const handleToggleLaunchOnAllowedIp = async () => {
    if (!rule || busy) return;
    const nextEnabled = !Boolean(rule.launchOnAllowedIp);
    setBusy(true);
    try {
      const next = await window.ipshield.setRuleLaunchOnAllowedIp(rule.id, nextEnabled);
      onSnapshotChange(next);
      toast(
        nextEnabled
          ? `${rule.name}: будет запускаться после проверки IP`
          : `${rule.name}: автозапуск через IPShield выключен`
      );
    } catch {
      toast.error('Не удалось обновить настройку автозапуска');
    } finally {
      setBusy(false);
    }
  };

  const handleDelete = async () => {
    if (!rule || busy) return;
    setBusy(true);
    try {
      const removedName = rule.name;
      const next = await window.ipshield.removeRule(rule.id);
      onSnapshotChange(next);
      onClose();
      toast(`Удалено: ${removedName}`);
    } catch {
      toast.error('Не удалось удалить правило');
    } finally {
      setBusy(false);
    }
  };

  return (
    <Drawer
      open={Boolean(rule)}
      onOpenChange={open => {
        if (!open) onClose();
      }}
    >
      <DrawerContent
        onEscapeKeyDown={e => {
          if (renaming) {
            e.preventDefault();
            setRenaming(false);
          }
        }}
      >
        {displayRule && (
          <>
            <DrawerHeader>
              <div className="flex min-w-0 flex-1 items-center gap-2">
                <img
                  src={getRuleIconUrl(displayRule)}
                  alt={displayRule.name}
                  className="size-6 shrink-0 rounded-[6px] object-cover"
                />

                <InlineEditableTitle
                  value={displayRule.name}
                  maxLength={LIMITS.RULE_NAME_MAX_LENGTH}
                  disabled={busy}
                  editing={renaming}
                  onEditingChange={setRenaming}
                  onSave={handleSaveRename}
                />

                {!renaming && <RuleStatusBadge allowed={allowed} className="shrink-0" />}
              </div>

              <DrawerCloseButton onClick={onClose} />
            </DrawerHeader>

            <div className="thin-scroll flex min-h-0 flex-1 flex-col gap-3 overflow-y-auto pr-0.5">
              {hasSystemAutoLaunch && !manualAutoLaunchHint && (
                <Callout variant="warning" layout="stack">
                  <div className="flex items-start gap-2">
                    <AlertTriangle className="mt-0.5 size-3.5 shrink-0 text-amber-400" />
                    <div className="min-w-0 flex-1">
                      <div className="text-[12px] font-bold text-amber-100">
                        Неполная защита
                      </div>
                      <p className="mt-0.5 text-[11.5px] leading-snug text-amber-200/85">
                        После перезагрузки приложение может запуститься раньше VPN и IPShield. Для полной защиты передайте запуск приложения IPShield.
                      </p>
                    </div>
                  </div>
                  <div className="flex justify-end">
                    <Button
                      variant="amber"
                      size="sm"
                      disabled={busy}
                      onClick={() => void handleMigrateAutoLaunch()}
                    >
                      Перенести в IPShield
                    </Button>
                  </div>
                </Callout>
              )}

              {hasSystemAutoLaunch && manualAutoLaunchHint && (
                <Callout variant="warning" layout="stack">
                  <div className="flex items-start gap-2">
                    <AlertTriangle className="mt-0.5 size-3.5 shrink-0 text-amber-400" />
                    <div className="min-w-0 flex-1">
                      <div className="text-[12px] font-bold text-amber-100">
                        Неполная защита — отключите в системе
                      </div>
                      <p className="mt-0.5 text-[11.5px] leading-snug text-amber-200/85">
                        Система не даёт убрать этот автозапуск автоматически. Отключите «{displayRule.name}» в «{loginItemsLabel}», чтобы приложение запускалось только после IPShield.
                      </p>
                    </div>
                  </div>
                  <div className="flex justify-end">
                    <Button
                      size="sm"
                      onClick={() => void handleOpenSystemLoginItems()}
                      className="gap-1"
                    >
                      <span>Открыть «{loginItemsLabel}»</span>
                      <ExternalLink className="size-3" />
                    </Button>
                  </div>
                </Callout>
              )}

              {(canAutoLaunch || launchOnAllowedIp) &&
                (!hasSystemAutoLaunch || manualAutoLaunchHint) && (
                  <SwitchCard
                    checked={launchOnAllowedIp}
                    disabled={busy}
                    onClick={() => void handleToggleLaunchOnAllowedIp()}
                    title="Запускать после проверки IP"
                    description="IPShield сам откроет приложение, когда подключится разрешённый IP"
                  />
                )}

              {noneSelected && (
                <Callout variant="warning" layout="inline">
                  <Lock className="mt-0.5 size-3.5 shrink-0 text-amber-400" />
                  <span>
                    Доступ заблокирован со всех IP. Выберите разрешённые IP ниже, чтобы пользоваться приложением.
                  </span>
                </Callout>
              )}

              <BulkSelectHeader
                title="Разрешённые IP"
                selectedCount={selectedIps.length}
                totalCount={snapshot.ips.length}
                disabled={busy}
                onSelectAll={() => void handleBulkIps(snapshot.ips.map(i => i.ip))}
                onClearAll={() => void handleBulkIps([])}
              />

              {snapshot.ips.length === 0 ? (
                <div className="rounded-[10px] bg-white/[0.04] px-3 py-2.5 text-[12px] text-white/60">
                  Список IP пуст. Добавьте текущий IP на главном экране или через «Список IP».
                </div>
              ) : (
                <div className="thin-scroll flex max-h-[180px] shrink-0 flex-col gap-1.5 overflow-y-auto pr-0.5">
                  {snapshot.ips.map(entry => {
                    const checked = entry.ruleIds.includes(displayRule.id);
                    const isCurrent = entry.ip === snapshot.currentIp;
                    return (
                      <SelectableRow
                        key={entry.ip}
                        checked={checked}
                        disabled={busy}
                        onToggle={() => void handleToggleIp(entry.ip)}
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
                      </SelectableRow>
                    );
                  })}
                </div>
              )}

              {targets.length > 0 && (
                <div className="flex shrink-0 flex-col gap-1.5 border-t border-white/[0.08] pt-2.5">
                  <span className="text-[11px] font-medium text-white/40">
                    Защищаемые цели:
                  </span>
                  <div className="thin-scroll flex max-h-[76px] flex-wrap gap-1.5 overflow-y-auto">
                    {targets.map(target => (
                      <span
                        key={target}
                        className="rounded-[6px] border border-white/10 bg-white/[0.06] px-2 py-0.5 font-mono text-[10.5px] text-white/65"
                      >
                        {target}
                      </span>
                    ))}
                  </div>
                </div>
              )}
            </div>

            <div className="mt-3 flex shrink-0 justify-end border-t border-white/[0.08] pt-2.5">
              <Button variant="danger" disabled={busy} onClick={() => void handleDelete()}>
                Удалить правило
              </Button>
            </div>
          </>
        )}
      </DrawerContent>
    </Drawer>
  );
}
