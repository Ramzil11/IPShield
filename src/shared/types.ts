import type { PRESET_KEYS } from './constants';

export type RuleType = 'app' | 'domain' | 'preset';

export type PresetKey = (typeof PRESET_KEYS)[number] | null;

export interface ShieldRule {
  id: string;
  name: string;
  type: RuleType;
  presetKey: PresetKey;
  iconDataUrl: string | null;
  appPaths: string[];
  processes: string[];
  domains: string[];
  launchOnAllowedIp?: boolean;
}

export interface AllowedIpEntry {
  ip: string;
  label: string;
  ruleIds: string[];
}

export interface ShieldSettings {
  processGuardEnabled: boolean;
  domainFirewallEnabled: boolean;
  checkIntervalMs: number;
  autoLaunch?: boolean;
}

export interface PersistedState {
  rules: ShieldRule[];
  ips: AllowedIpEntry[];
  settings: ShieldSettings;
}

export interface DetectedAppItem {
  id: string;
  name: string;
  shortName?: string;
  subtitle: string;
  isPreset: boolean;
  presetKey: PresetKey;
  iconDataUrl: string | null;
  appPaths: string[];
  processes: string[];
  domains: string[];
}

export interface RuleRuntimeStatus {
  ruleId: string;
  allowed: boolean;
  frozenPids: number[];
  systemAutoLaunch?: boolean;
  canAutoLaunch?: boolean;
}

export interface MigrateRuleAutoLaunchResponse {
  snapshot: RuntimeSnapshot;
  removedCount: number;
  remainingSystemAutoLaunch: boolean;
  requiresManualAction: boolean;
}

export type UpdatePhase = 'idle' | 'checking' | 'available' | 'downloading' | 'ready' | 'error';

export interface UpdateStatusInfo {
  phase: UpdatePhase;
  currentVersion: string;
  latestVersion: string | null;
  releaseUrl: string | null;
  downloadProgress: number;
  dismissed: boolean;
  error: string | null;
}

export interface RuntimeSnapshot {
  currentIp: string;
  ipChecking: boolean;
  lastCheckedAt: number;
  rules: ShieldRule[];
  ips: AllowedIpEntry[];
  ruleStatuses: Record<string, RuleRuntimeStatus>;
  firewallElevated: boolean;
  firewallError: string | null;
  processGuardError: string | null;
  update?: UpdateStatusInfo;
  autoLaunch?: boolean;
}

export interface IpShieldBridge {
  platform: string;
  getSnapshot: () => Promise<RuntimeSnapshot>;
  onSnapshotUpdate: (callback: (snapshot: RuntimeSnapshot) => void) => () => void;
  scanApps: () => Promise<DetectedAppItem[]>;
  addRule: (rule: Omit<ShieldRule, 'id'>) => Promise<RuntimeSnapshot>;
  updateRule: (rule: ShieldRule) => Promise<RuntimeSnapshot>;
  removeRule: (ruleId: string) => Promise<RuntimeSnapshot>;
  addOrUpdateIp: (payload: {
    ip: string;
    label?: string;
    ruleIds?: string[];
  }) => Promise<RuntimeSnapshot>;
  toggleRuleOnIp: (ip: string, ruleId: string) => Promise<RuntimeSnapshot>;
  setRuleIps: (ruleId: string, ips: string[]) => Promise<RuntimeSnapshot>;
  removeIp: (ip: string) => Promise<RuntimeSnapshot>;
  refreshIp: () => Promise<RuntimeSnapshot>;
  enableFirewallAccess: () => Promise<RuntimeSnapshot>;
  revokeFirewallAccess: () => Promise<RuntimeSnapshot>;
  checkForUpdates: () => Promise<RuntimeSnapshot>;
  startUpdate: () => Promise<RuntimeSnapshot>;
  applyUpdate: () => Promise<void>;
  dismissUpdate: () => Promise<RuntimeSnapshot>;
  openReleaseUrl: () => Promise<void>;
  setAutoLaunch: (enabled: boolean) => Promise<RuntimeSnapshot>;
  toggleAutoLaunch: () => Promise<RuntimeSnapshot>;
  setRuleLaunchOnAllowedIp: (ruleId: string, enabled: boolean) => Promise<RuntimeSnapshot>;
  migrateRuleAutoLaunch: (ruleId: string) => Promise<MigrateRuleAutoLaunchResponse>;
  openSystemLoginItems: () => Promise<boolean>;
  quitApp: () => Promise<void>;
}

