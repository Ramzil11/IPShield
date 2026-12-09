import { clsx, type ClassValue } from 'clsx';
import { twMerge } from 'tailwind-merge';
import type { AllowedIpEntry, DetectedAppItem, ShieldRule } from '@shared/types';
import { BRAND_ICONS } from '@shared/brandIcons';

export function cn(...inputs: ClassValue[]): string {
  return twMerge(clsx(inputs));
}

export type RuleCategoryLabel = 'Приложение' | 'Приложение + домен' | 'Домен';

/**
 * Classifies any rule or detected app item into one of the 3 user-facing categories.
 */
export function getRuleCategoryLabel(
  item: Pick<ShieldRule, 'appPaths' | 'processes' | 'domains'>
): RuleCategoryLabel {
  const hasApp = item.appPaths.length > 0 || item.processes.length > 0;
  const hasDomain = item.domains.length > 0;
  if (hasApp && hasDomain) return 'Приложение + домен';
  if (hasDomain) return 'Домен';
  return 'Приложение';
}

export function getRuleIconUrl(
  item: Pick<ShieldRule, 'iconDataUrl' | 'appPaths' | 'processes' | 'domains'>
): string {
  if (item.iconDataUrl) return item.iconDataUrl;
  const hasApp = item.appPaths.length > 0 || item.processes.length > 0;
  return hasApp ? BRAND_ICONS.app : BRAND_ICONS.domain;
}

export function getAllowedIpsForRule(ips: AllowedIpEntry[], ruleId: string): AllowedIpEntry[] {
  return ips.filter(entry => entry.ruleIds.includes(ruleId));
}

export function getRuleIpCountLabel(ips: AllowedIpEntry[], ruleId: string): string {
  const count = getAllowedIpsForRule(ips, ruleId).length;
  return count === 0 ? 'IP не выбраны' : `${count} IP`;
}

export function getRulesForIp(rules: ShieldRule[], ipEntry: AllowedIpEntry): ShieldRule[] {
  return rules.filter(r => ipEntry.ruleIds.includes(r.id));
}

export function formatTargetChip(target: string): string {
  if (target.startsWith('/') || target.includes(':\\')) {
    return target.split(/[/\\]/).pop() || target;
  }
  return target;
}

export function getDetectedItemDisplayName(item: DetectedAppItem): string {
  if (item.shortName) return item.shortName;
  return item.isPreset ? item.name.split(' (')[0] : item.name;
}

export function isDetectedItemAlreadyAdded(
  item: DetectedAppItem,
  rules: ShieldRule[]
): boolean {
  if (item.isPreset && item.presetKey) {
    return rules.some(r => r.presetKey === item.presetKey);
  }
  const itemTargets = new Set([...item.appPaths, ...item.processes]);
  if (itemTargets.size === 0) return false;
  return rules.some(rule => {
    const ruleTargets = [...rule.appPaths, ...rule.processes];
    return ruleTargets.some(t => itemTargets.has(t));
  });
}
