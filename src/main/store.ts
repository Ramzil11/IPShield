import fs from 'fs';
import path from 'path';
import { AllowedIpEntry, PersistedState, ShieldRule, ShieldSettings } from '../shared/types';
import { DEFAULT_IP_LABELS, LIMITS, TIMING } from '../shared/constants';
import { getPresetByKey } from '../shared/presets';
import {
  validateAndSanitizeRule,
  validateAndSanitizeIpEntry
} from '../shared/validation';
import { getUserDataDir } from './systemUtils';

export function getDefaultRules(): ShieldRule[] {
  const claude = getPresetByKey('claude');
  const codex = getPresetByKey('codex');

  return [
    {
      id: 'default-claude',
      name: claude.shortName,
      type: 'preset',
      presetKey: claude.presetKey,
      iconDataUrl: claude.defaultIcon,
      appPaths:
        process.platform === 'darwin'
          ? claude.macAppNames.map(appName => path.join('/Applications', appName))
          : [],
      processes: [...claude.processes],
      domains: [...claude.domains]
    },
    {
      id: 'default-codex',
      name: codex.shortName,
      type: 'preset',
      presetKey: codex.presetKey,
      iconDataUrl: codex.defaultIcon,
      appPaths:
        process.platform === 'darwin'
          ? codex.macAppNames.map(appName => path.join('/Applications', appName))
          : [],
      processes: [...codex.processes],
      domains: [...codex.domains]
    }
  ];
}

const DEFAULT_STATE: PersistedState = {
  rules: [],
  ips: [],
  settings: {
    processGuardEnabled: true,
    domainFirewallEnabled: true,
    checkIntervalMs: TIMING.DEFAULT_IP_POLL_MS,
    autoLaunch: true
  }
};

export class Store {
  private filePath: string;
  private data: PersistedState;

  constructor(customFilePath?: string, populateDefaults: boolean = true) {
    if (customFilePath) {
      const dir = path.dirname(customFilePath);
      if (!fs.existsSync(dir)) {
        fs.mkdirSync(dir, { recursive: true });
      }
      this.filePath = customFilePath;
    } else {
      this.filePath = path.join(getUserDataDir(), 'ipshield-config.json');
    }
    this.data = this.load(populateDefaults);
  }

  private load(populateDefaults: boolean = true): PersistedState {
    try {
      if (fs.existsSync(this.filePath)) {
        const raw = fs.readFileSync(this.filePath, 'utf-8');
        const parsed = JSON.parse(raw) as Partial<PersistedState>;

        const validRules: ShieldRule[] = [];
        if (Array.isArray(parsed.rules)) {
          for (const item of parsed.rules) {
            const { valid, rule } = validateAndSanitizeRule(item);
            if (valid && rule) {
              validRules.push(rule);
            }
          }
        }

        const validIps: AllowedIpEntry[] = [];
        if (Array.isArray(parsed.ips)) {
          for (const item of parsed.ips) {
            const { valid, entry } = validateAndSanitizeIpEntry(item);
            if (valid && entry) {
              validIps.push(entry);
            }
          }
        }

        return {
          rules: validRules,
          ips: validIps,
          settings: {
            ...DEFAULT_STATE.settings,
            ...(parsed.settings || {})
          }
        };
      }
    } catch (err) {
      console.error('[Store] Failed to load config, resetting to safe defaults:', err);
    }
    
    const initialRules = populateDefaults ? getDefaultRules() : [];
    const initialState: PersistedState = {
      rules: initialRules,
      ips: [],
      settings: { ...DEFAULT_STATE.settings }
    };
    this.data = initialState;
    this.save();
    return initialState;
  }

  public save(): void {
    const tmpPath = `${this.filePath}.tmp`;
    try {
      const json = JSON.stringify(this.data, null, 2);
      fs.writeFileSync(tmpPath, json, 'utf-8');
      fs.renameSync(tmpPath, this.filePath);
    } catch (err) {
      try {
        if (fs.existsSync(tmpPath)) {
          fs.unlinkSync(tmpPath);
        }
      } catch {
        // ignore
      }
      try {
        fs.writeFileSync(this.filePath, JSON.stringify(this.data, null, 2), 'utf-8');
      } catch (fallbackErr) {
        console.error('[Store] Failed to save config:', fallbackErr);
      }
    }
  }

  /**
   * Returns a structural clone of the current persisted state without expensive JSON serialization (Q-6).
   */
  public getState(): PersistedState {
    return {
      rules: this.data.rules.map(r => ({
        ...r,
        appPaths: [...r.appPaths],
        processes: [...r.processes],
        domains: [...r.domains]
      })),
      ips: this.data.ips.map(i => ({
        ...i,
        ruleIds: [...i.ruleIds]
      })),
      settings: { ...this.data.settings }
    };
  }

  public addRule(input: Omit<ShieldRule, 'id'> & { id?: string }): ShieldRule {
    if (this.data.rules.length >= LIMITS.MAX_RULES) {
      throw new Error('Достигнут лимит количества правил');
    }
    const { valid, rule, error } = validateAndSanitizeRule(input);
    if (!valid || !rule) {
      throw new Error(error || 'Некорректные параметры правила');
    }

    // Guarantee unique ID to prevent colliding with an existing rule and inheriting its IPs
    if (this.data.rules.some(r => r.id === rule.id)) {
      rule.id = `rule-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
    }

    this.data.rules.push(rule);
    this.save();
    return rule;
  }

  public updateRule(updated: ShieldRule): ShieldRule | null {
    const idx = this.data.rules.findIndex(r => r.id === updated.id);
    if (idx === -1) return null;

    const { valid, rule, error } = validateAndSanitizeRule(updated);
    if (!valid || !rule) {
      throw new Error(error || 'Некорректные параметры обновления правила');
    }

    this.data.rules[idx] = rule;
    this.save();
    return rule;
  }

  public setRuleLaunchOnAllowedIp(ruleId: string, enabled: boolean): ShieldRule | null {
    if (typeof ruleId !== 'string') return null;
    const cleanId = ruleId.trim();
    const existing = this.data.rules.find(r => r.id === cleanId);
    if (!existing) return null;

    if (enabled) {
      existing.launchOnAllowedIp = true;
    } else {
      delete existing.launchOnAllowedIp;
    }
    this.save();
    return {
      ...existing,
      appPaths: [...existing.appPaths],
      processes: [...existing.processes],
      domains: [...existing.domains]
    };
  }

  public removeRule(ruleId: string): void {
    if (typeof ruleId !== 'string') return;
    this.data.rules = this.data.rules.filter(r => r.id !== ruleId);
    this.data.ips = this.data.ips.map(entry => ({
      ...entry,
      ruleIds: entry.ruleIds.filter(id => id !== ruleId)
    }));
    this.save();
  }

  public addOrUpdateIp(payload: { ip: string; label?: string; ruleIds?: string[] }): AllowedIpEntry[] {
    const { valid, entry, error } = validateAndSanitizeIpEntry(payload);
    if (!valid || !entry) {
      throw new Error(error || 'Некорректный IP-адрес');
    }

    const hasExplicitRules = Array.isArray(payload.ruleIds);
    const validRuleIdSet = new Set(this.data.rules.map(r => r.id));
    const sanitizedRuleIds = Array.from(
      new Set(entry.ruleIds.filter(id => validRuleIdSet.has(id)))
    );

    const existing = this.data.ips.find(item => item.ip === entry.ip);
    if (existing) {
      if (typeof payload.label === 'string' && entry.label) {
        existing.label = entry.label;
      }
      if (hasExplicitRules) {
        existing.ruleIds = sanitizedRuleIds;
      }
    } else {
      if (this.data.ips.length >= LIMITS.MAX_IPS) {
        throw new Error('Достигнут лимит количества IP-адресов');
      }
      this.data.ips.unshift({
        ip: entry.ip,
        label: entry.label || DEFAULT_IP_LABELS.MY_IP,
        // Fail-closed: new IP starts with explicitly selected rules (0 by default)
        ruleIds: hasExplicitRules ? sanitizedRuleIds : []
      });
    }
    this.save();
    return this.getState().ips;
  }

  public setRuleIps(ruleId: string, ips: string[]): AllowedIpEntry[] {
    if (typeof ruleId !== 'string' || !Array.isArray(ips)) return this.getState().ips;
    const cleanRuleId = ruleId.trim();
    if (!this.data.rules.some(r => r.id === cleanRuleId)) {
      return this.getState().ips;
    }

    const targetIps = new Set(
      ips
        .slice(0, LIMITS.MAX_IPS)
        .filter((ip): ip is string => typeof ip === 'string')
        .map(ip => ip.trim())
        .filter(Boolean)
    );

    this.data.ips = this.data.ips.map(entry => {
      const shouldAllow = targetIps.has(entry.ip);
      const currentlyAllowed = entry.ruleIds.includes(cleanRuleId);
      if (shouldAllow && !currentlyAllowed) {
        return { ...entry, ruleIds: [...entry.ruleIds, cleanRuleId] };
      }
      if (!shouldAllow && currentlyAllowed) {
        return { ...entry, ruleIds: entry.ruleIds.filter(id => id !== cleanRuleId) };
      }
      return entry;
    });

    this.save();
    return this.getState().ips;
  }

  public toggleRuleOnIp(ip: string, ruleId: string): AllowedIpEntry[] {
    if (typeof ip !== 'string' || typeof ruleId !== 'string') return this.getState().ips;
    const entry = this.data.ips.find(item => item.ip === ip.trim());
    if (!entry) return this.getState().ips;

    const cleanRuleId = ruleId.trim();
    if (!cleanRuleId) return this.getState().ips;

    if (entry.ruleIds.includes(cleanRuleId)) {
      entry.ruleIds = entry.ruleIds.filter(id => id !== cleanRuleId);
    } else if (this.data.rules.some(r => r.id === cleanRuleId)) {
      entry.ruleIds.push(cleanRuleId);
    } else {
      return this.getState().ips;
    }
    this.save();
    return this.getState().ips;
  }

  public removeIp(ip: string): AllowedIpEntry[] {
    if (typeof ip !== 'string') return this.getState().ips;
    this.data.ips = this.data.ips.filter(item => item.ip !== ip.trim());
    this.save();
    return this.getState().ips;
  }

  public updateSettings(partial: Partial<ShieldSettings>): ShieldSettings {
    this.data.settings = {
      ...this.data.settings,
      ...partial
    };
    this.save();
    return { ...this.data.settings };
  }
}
