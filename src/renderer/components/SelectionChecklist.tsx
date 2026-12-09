import * as React from 'react';
import type { ShieldRule } from '@shared/types';
import { Button } from '@/components/ui/button';
import { Checkbox } from '@/components/ui/checkbox';
import { cn, getRuleCategoryLabel, getRuleIconUrl } from '@/lib/utils';

interface BulkSelectHeaderProps {
  title: string;
  selectedCount: number;
  totalCount: number;
  disabled?: boolean;
  onSelectAll: () => void;
  onClearAll: () => void;
}

export function BulkSelectHeader({
  title,
  selectedCount,
  totalCount,
  disabled = false,
  onSelectAll,
  onClearAll
}: BulkSelectHeaderProps) {
  const allSelected = totalCount > 0 && selectedCount === totalCount;
  const noneSelected = selectedCount === 0;

  return (
    <div className="flex shrink-0 items-center justify-between gap-2">
      <span className="text-[11.5px] font-semibold text-white/65">
        {title} ({selectedCount} из {totalCount})
      </span>
      <div className="flex items-center gap-2">
        <Button
          variant="linkSky"
          size="none"
          disabled={allSelected || totalCount === 0 || disabled}
          onClick={onSelectAll}
        >
          Выбрать все
        </Button>
        <Button
          variant="linkMuted"
          size="none"
          disabled={noneSelected || disabled}
          onClick={onClearAll}
        >
          Убрать все
        </Button>
      </div>
    </div>
  );
}

interface SelectableRowProps {
  checked: boolean;
  disabled?: boolean;
  onToggle: () => void;
  children: React.ReactNode;
}

export function SelectableRow({
  checked,
  disabled = false,
  onToggle,
  children
}: SelectableRowProps) {
  return (
    <label
      className={cn(
        'flex cursor-pointer items-center gap-2.5 rounded-[10px] border px-2.5 py-2 transition-colors',
        checked
          ? 'border-emerald-400/35 bg-emerald-500/11'
          : 'border-white/[0.08] bg-white/[0.045] hover:bg-white/[0.085]'
      )}
    >
      <Checkbox checked={checked} disabled={disabled} onCheckedChange={() => onToggle()} />
      {children}
    </label>
  );
}

interface RuleChecklistProps {
  title: string;
  rules: ShieldRule[];
  selectedRuleIds: readonly string[];
  disabled?: boolean;
  maxHeightClass?: string;
  emptyText?: string;
  onToggleRule: (ruleId: string) => void;
  onSelectAll: () => void;
  onClearAll: () => void;
}

export function RuleChecklist({
  title,
  rules,
  selectedRuleIds,
  disabled = false,
  maxHeightClass = 'max-h-[200px]',
  emptyText,
  onToggleRule,
  onSelectAll,
  onClearAll
}: RuleChecklistProps) {
  const selectedSet = new Set(selectedRuleIds);
  const selectedCount = rules.filter(r => selectedSet.has(r.id)).length;

  return (
    <>
      <BulkSelectHeader
        title={title}
        selectedCount={selectedCount}
        totalCount={rules.length}
        disabled={disabled}
        onSelectAll={onSelectAll}
        onClearAll={onClearAll}
      />

      {rules.length === 0 ? (
        emptyText ? <p className="text-[12px] text-white/60">{emptyText}</p> : null
      ) : (
        <div
          className={cn(
            'thin-scroll flex shrink-0 flex-col gap-1.5 overflow-y-auto pr-0.5',
            maxHeightClass
          )}
        >
          {rules.map(rule => {
            const checked = selectedSet.has(rule.id);
            return (
              <SelectableRow
                key={rule.id}
                checked={checked}
                disabled={disabled}
                onToggle={() => onToggleRule(rule.id)}
              >
                <img
                  src={getRuleIconUrl(rule)}
                  alt={rule.name}
                  className="size-5.5 shrink-0 rounded-[6px] object-cover"
                />
                <div className="min-w-0 flex-1">
                  <div className="truncate text-[12.5px] font-semibold text-white">
                    {rule.name}
                  </div>
                  <div className="truncate text-[11px] text-white/55">
                    {getRuleCategoryLabel(rule)}
                  </div>
                </div>
              </SelectableRow>
            );
          })}
        </div>
      )}
    </>
  );
}
