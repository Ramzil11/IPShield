import { SHIELD_TRAY_COLORS } from './constants';
import type { RuleRuntimeStatus, ShieldRule } from './types';

export type ShieldOverallState = 'idle' | 'open' | 'partial' | 'blocked';

export interface ShieldSummary {
  state: ShieldOverallState;
  totalRules: number;
  openCount: number;
  statusText: string;
  trayColor: string;
}

/**
 * Prototype-safe check that a ruleId is explicitly allowed in an allowedMap.
 */
export function isRuleAllowed(
  allowedMap: Record<string, boolean>,
  ruleId: string
): boolean {
  return Object.prototype.hasOwnProperty.call(allowedMap, ruleId) && allowedMap[ruleId] === true;
}

/**
 * Single source of truth for overall protection state, text, and tray color
 * shared between the Electron tray menu (main) and IpStatusCard (renderer).
 */
export function computeShieldSummary(
  rules: readonly Pick<ShieldRule, 'id'>[],
  ruleStatuses: Record<string, Pick<RuleRuntimeStatus, 'allowed'> | undefined>
): ShieldSummary {
  const totalRules = rules.length;
  const openCount = rules.filter(r => ruleStatuses[r.id]?.allowed === true).length;

  if (totalRules === 0) {
    return {
      state: 'idle',
      totalRules,
      openCount,
      statusText: 'Нет правил',
      trayColor: SHIELD_TRAY_COLORS.IDLE
    };
  }

  if (openCount === totalRules) {
    return {
      state: 'open',
      totalRules,
      openCount,
      statusText: 'Активен',
      trayColor: SHIELD_TRAY_COLORS.OPEN
    };
  }

  if (openCount > 0) {
    return {
      state: 'partial',
      totalRules,
      openCount,
      statusText: `Открыто ${openCount} из ${totalRules}`,
      trayColor: SHIELD_TRAY_COLORS.PARTIAL
    };
  }

  return {
    state: 'blocked',
    totalRules,
    openCount,
    statusText: 'Заблокировано',
    trayColor: SHIELD_TRAY_COLORS.BLOCKED
  };
}
