import { useEffect, useMemo, useRef, useState } from 'react';
import { AlertTriangle } from 'lucide-react';
import { toast } from 'sonner';
import type { RuntimeSnapshot } from '@shared/types';
import { DEFAULT_IP_LABELS, LIMITS } from '@shared/constants';
import { isValidIpAddress } from '@shared/validation';
import {
  Drawer,
  DrawerCloseButton,
  DrawerContent,
  DrawerHeader,
  DrawerTitle
} from '@/components/ui/drawer';
import { Button } from '@/components/ui/button';
import { Callout } from '@/components/ui/callout';
import { Input } from '@/components/ui/input';
import { RuleChecklist } from '@/components/SelectionChecklist';

interface QuickAllowIpSheetProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  snapshot: RuntimeSnapshot;
  onSnapshotChange: (snap: RuntimeSnapshot) => void;
}

export function QuickAllowIpSheet({
  open,
  onOpenChange,
  snapshot,
  onSnapshotChange
}: QuickAllowIpSheetProps) {
  // Capture IP at open time so a background VPN drop never whitelists the wrong IP
  const [capturedIp, setCapturedIp] = useState('');
  const [label, setLabel] = useState('');
  // Fail-closed default: 0 apps selected when adding a new IP
  const [selectedRuleIds, setSelectedRuleIds] = useState<string[]>([]);
  const [submitting, setSubmitting] = useState(false);
  const labelInputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    if (open) {
      setCapturedIp(snapshot.currentIp);
      setLabel('');
      setSelectedRuleIds([]);
      setSubmitting(false);
    }
  }, [open]);

  const existingRuleIdSet = useMemo(
    () => new Set(snapshot.rules.map(r => r.id)),
    [snapshot.rules]
  );
  const activeSelectedIds = useMemo(
    () => selectedRuleIds.filter(id => existingRuleIdSet.has(id)),
    [selectedRuleIds, existingRuleIdSet]
  );

  const ipChangedInBackground =
    Boolean(capturedIp) && snapshot.currentIp !== capturedIp;

  const toggleRule = (ruleId: string) => {
    setSelectedRuleIds(prev =>
      prev.includes(ruleId) ? prev.filter(id => id !== ruleId) : [...prev, ruleId]
    );
  };

  const handleSubmit = async () => {
    if (!isValidIpAddress(capturedIp)) {
      toast.error('Дождитесь определения корректного IP-адреса');
      return;
    }
    if (submitting) return;
    setSubmitting(true);
    try {
      const next = await window.ipshield.addOrUpdateIp({
        ip: capturedIp,
        label: label.trim().slice(0, LIMITS.IP_LABEL_MAX_LENGTH) || DEFAULT_IP_LABELS.MY_IP,
        ruleIds: activeSelectedIds
      });
      onSnapshotChange(next);
      onOpenChange(false);
      toast(
        activeSelectedIds.length > 0
          ? `${capturedIp} добавлен и разрешён (${activeSelectedIds.length})`
          : `${capturedIp} добавлен в список IP`
      );
    } catch {
      toast.error('Не удалось сохранить IP-адрес');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <Drawer open={open} onOpenChange={onOpenChange}>
      <DrawerContent
        onOpenAutoFocus={e => {
          e.preventDefault();
          labelInputRef.current?.focus();
        }}
      >
        <DrawerHeader>
          <DrawerTitle className="flex items-center gap-1.5">
            <span>Добавить IP</span>
            <span className="font-mono text-sky-300">{capturedIp}</span>
          </DrawerTitle>
          <DrawerCloseButton onClick={() => onOpenChange(false)} />
        </DrawerHeader>

        <div className="thin-scroll flex min-h-0 flex-1 flex-col gap-3 overflow-y-auto pr-0.5">
          {ipChangedInBackground && (
            <Callout variant="warning" layout="inline">
              <AlertTriangle className="mt-0.5 size-3.5 shrink-0 text-amber-400" />
              <span>
                Внешний IP сменился на <strong className="font-mono">{snapshot.currentIp}</strong>. Будет добавлен зафиксированный <strong className="font-mono">{capturedIp}</strong>.
              </span>
            </Callout>
          )}

          <Input
            ref={labelInputRef}
            maxLength={LIMITS.IP_LABEL_MAX_LENGTH}
            value={label}
            onChange={e => setLabel(e.target.value)}
            onKeyDown={e => {
              if (e.key === 'Enter') {
                e.preventDefault();
                void handleSubmit();
              }
            }}
            placeholder="Название IP (напр. Дом, Офис, США #1)"
          />

          {snapshot.rules.length > 0 ? (
            <RuleChecklist
              title="Разрешить для приложений"
              rules={snapshot.rules}
              selectedRuleIds={activeSelectedIds}
              maxHeightClass="max-h-[210px]"
              onToggleRule={toggleRule}
              onSelectAll={() => setSelectedRuleIds(snapshot.rules.map(r => r.id))}
              onClearAll={() => setSelectedRuleIds([])}
            />
          ) : (
            <p className="text-[12px] text-white/60">
              IP сохранится в «Список IP». Приложения можно будет привязать к нему позже.
            </p>
          )}
        </div>

        <div className="mt-3 shrink-0">
          <Button
            variant="emerald"
            size="lg"
            disabled={submitting || !isValidIpAddress(capturedIp)}
            onClick={() => void handleSubmit()}
            className="w-full"
          >
            {activeSelectedIds.length > 0
              ? `Сохранить и разрешить (${activeSelectedIds.length})`
              : 'Сохранить IP'}
          </Button>
        </div>
      </DrawerContent>
    </Drawer>
  );
}
