import { execFile, spawn } from 'child_process';
import fs from 'fs';
import os from 'os';
import path from 'path';
import { shell } from 'electron';
import { ShieldRule } from '../shared/types';
import { isRuleAllowed } from '../shared/status';
import { isDeniedSystemProcess } from '../shared/validation';
import { getMacAppSearchDirs } from './systemUtils';

export type SystemAutoLaunchSource =
  | 'macos-login-item'
  | 'macos-launch-agent'
  | 'win-registry'
  | 'win-startup-folder';

export interface SystemAutoLaunchEntry {
  source: SystemAutoLaunchSource;
  /** Unique identifier within the source (login item name, plist path, registry value name, or startup file path) */
  id: string;
  name: string;
  targetPath: string | null;
}

export interface MigrateAutoLaunchResult {
  removedCount: number;
  remainingSystemAutoLaunch: boolean;
  requiresManualAction: boolean;
  error?: string;
}

export interface StartupGuardAdapter {
  listSystemEntries: () => Promise<SystemAutoLaunchEntry[]>;
  removeSystemEntry: (entry: SystemAutoLaunchEntry) => Promise<boolean>;
  isRuleRunning: (rule: ShieldRule) => Promise<boolean>;
  launchAppPath: (appPath: string) => Promise<boolean>;
  openSystemLoginItems: () => Promise<boolean>;
  pathExists: (p: string) => boolean;
}

export interface StartupGuardOptions {
  platform?: NodeJS.Platform;
  cacheTtlMs?: number;
  adapter?: Partial<StartupGuardAdapter>;
}

const JXA_LIST_LOGIN_ITEMS = [
  'function run() {',
  '  const se = Application("System Events");',
  '  const items = se.loginItems();',
  '  const out = [];',
  '  for (let i = 0; i < items.length; i++) {',
  '    try {',
  '      const name = String(items[i].name() || "");',
  '      let p = null;',
  '      try { p = items[i].path() ? String(items[i].path()) : null; } catch (e) {}',
  '      if (name) out.push({ name: name, path: p });',
  '    } catch (e) {}',
  '  }',
  '  return JSON.stringify(out);',
  '}'
].join('\n');

const JXA_DELETE_LOGIN_ITEM = [
  'function run(argv) {',
  '  const target = argv[0];',
  '  if (!target) return "0";',
  '  const se = Application("System Events");',
  '  const items = se.loginItems();',
  '  let removed = 0;',
  '  for (let i = items.length - 1; i >= 0; i--) {',
  '    try {',
  '      if (String(items[i].name() || "") === target) {',
  '        items[i].delete();',
  '        removed++;',
  '      }',
  '    } catch (e) {}',
  '  }',
  '  return String(removed);',
  '}'
].join('\n');

const DEFAULT_CACHE_TTL_MS = 15_000;
const WIN_RUN_KEY = 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run';

function getMacLaunchAgentsDir(): string {
  return path.join(os.homedir(), 'Library', 'LaunchAgents');
}

function getWinStartupFolderDir(): string {
  const appData = process.env.APPDATA || path.join(os.homedir(), 'AppData', 'Roaming');
  return path.join(appData, 'Microsoft', 'Windows', 'Start Menu', 'Programs', 'Startup');
}

function normalizeBaseName(raw: string): string {
  const trimmed = raw.trim().replace(/[/\\]+$/, '');
  const base = trimmed.split(/[/\\]/).pop() || trimmed;
  return base.replace(/\.(app|exe|lnk|plist)$/i, '').trim().toLowerCase();
}

function normalizePathKey(raw: string): string {
  return raw.trim().replace(/[/\\]+$/, '').toLowerCase();
}

function isSelfEntry(entry: SystemAutoLaunchEntry): boolean {
  const nameLower = entry.name.toLowerCase();
  const pathLower = (entry.targetPath || '').toLowerCase();
  if (nameLower === 'ipshield' || pathLower.includes('ipshield.app')) {
    return true;
  }
  if (
    nameLower === 'electron' &&
    (pathLower.includes('ai-trafic-check') || pathLower.includes('ipshield'))
  ) {
    return true;
  }
  return false;
}

/**
 * Pure matching helper: checks whether a detected OS autostart entry belongs to a given ShieldRule.
 */
export function matchRuleToSystemEntries(
  rule: ShieldRule,
  entries: SystemAutoLaunchEntry[]
): SystemAutoLaunchEntry[] {
  if (rule.appPaths.length === 0 && rule.processes.length === 0) {
    return [];
  }

  const rulePathKeys = new Set(
    rule.appPaths.map(normalizePathKey).filter(Boolean)
  );
  const ruleAppBaseNames = new Set(
    rule.appPaths.map(normalizeBaseName).filter(n => n.length >= 2)
  );
  const ruleProcBaseNames = new Set(
    rule.processes.map(normalizeBaseName).filter(n => n.length >= 3)
  );

  const matched: SystemAutoLaunchEntry[] = [];

  for (const entry of entries) {
    if (isSelfEntry(entry)) continue;

    const entryPathKey = entry.targetPath ? normalizePathKey(entry.targetPath) : '';
    const entryNameBase = normalizeBaseName(entry.name);
    const entryPathBase = entry.targetPath ? normalizeBaseName(entry.targetPath) : '';

    let isMatch = false;

    // 1. Exact or nested bundle path match (e.g. /Applications/Claude.app or .../Claude.app/Contents/MacOS/Claude)
    if (entryPathKey) {
      for (const rulePath of rulePathKeys) {
        if (
          entryPathKey === rulePath ||
          entryPathKey.startsWith(`${rulePath}/`) ||
          entryPathKey.startsWith(`${rulePath}\\`)
        ) {
          isMatch = true;
          break;
        }
      }
    }

    // 2. Exact app bundle name match (e.g. rule has /Applications/Claude.app -> "claude" matches login item "Claude")
    if (!isMatch && ruleAppBaseNames.size > 0) {
      if (
        (entryNameBase && ruleAppBaseNames.has(entryNameBase)) ||
        (entryPathBase && ruleAppBaseNames.has(entryPathBase))
      ) {
        isMatch = true;
      }
    }

    // 3. Exact process name match (>= 3 chars to prevent false positives)
    if (!isMatch && ruleProcBaseNames.size > 0) {
      if (
        (entryNameBase.length >= 3 && ruleProcBaseNames.has(entryNameBase)) ||
        (entryPathBase.length >= 3 && ruleProcBaseNames.has(entryPathBase))
      ) {
        isMatch = true;
      }
    }

    if (isMatch) {
      matched.push(entry);
    }
  }

  return matched;
}

/**
 * Resolves the first existing, non-denied launchable application path for a ShieldRule.
 */
export function resolveLaunchableAppPath(
  rule: ShieldRule,
  platform: NodeJS.Platform = process.platform,
  pathExists: (p: string) => boolean = fs.existsSync
): string | null {
  for (const rawPath of rule.appPaths) {
    const trimmed = rawPath.trim().replace(/[/\\]+$/, '');
    if (!trimmed || isDeniedSystemProcess(trimmed)) continue;

    if (platform === 'darwin') {
      if (trimmed.startsWith('/') && trimmed.toLowerCase().endsWith('.app') && pathExists(trimmed)) {
        return trimmed;
      }
      if (!trimmed.includes('/') && trimmed.toLowerCase().endsWith('.app')) {
        for (const dir of getMacAppSearchDirs()) {
          const candidate = path.join(dir, trimmed);
          if (pathExists(candidate)) return candidate;
        }
      }
    } else if (platform === 'win32') {
      if (trimmed.toLowerCase().endsWith('.exe') && pathExists(trimmed)) {
        return trimmed;
      }
    } else if (pathExists(trimmed)) {
      return trimmed;
    }
  }
  return null;
}

export class StartupGuard {
  private platform: NodeJS.Platform;
  private cacheTtlMs: number;
  private adapter: StartupGuardAdapter;

  private cachedEntries: SystemAutoLaunchEntry[] = [];
  private lastScanAt = 0;
  private inFlightScan: Promise<SystemAutoLaunchEntry[]> | null = null;
  private systemEventsDenied = false;

  // Rules already launched (or detected as already running) in the current IPShield session
  private launchedInSession: Set<string> = new Set();
  private launchingNow: Set<string> = new Set();

  constructor(options?: StartupGuardOptions) {
    this.platform = options?.platform || process.platform;
    this.cacheTtlMs = options?.cacheTtlMs ?? DEFAULT_CACHE_TTL_MS;
    this.adapter = {
      listSystemEntries:
        options?.adapter?.listSystemEntries || (() => this.defaultListSystemEntries()),
      removeSystemEntry:
        options?.adapter?.removeSystemEntry || (entry => this.defaultRemoveSystemEntry(entry)),
      isRuleRunning:
        options?.adapter?.isRuleRunning || (rule => this.defaultIsRuleRunning(rule)),
      launchAppPath:
        options?.adapter?.launchAppPath || (appPath => this.defaultLaunchAppPath(appPath)),
      openSystemLoginItems:
        options?.adapter?.openSystemLoginItems || (() => this.defaultOpenSystemLoginItems()),
      pathExists: options?.adapter?.pathExists || (p => fs.existsSync(p))
    };
  }

  public getCachedEntries(): SystemAutoLaunchEntry[] {
    return [...this.cachedEntries];
  }

  public async refreshSystemEntries(force: boolean = false): Promise<SystemAutoLaunchEntry[]> {
    const now = Date.now();
    if (!force && this.lastScanAt > 0 && now - this.lastScanAt < this.cacheTtlMs) {
      return this.cachedEntries;
    }
    if (this.inFlightScan) {
      return this.inFlightScan;
    }

    if (force) {
      // Allow retrying System Events if user explicitly triggered an action after granting permission
      this.systemEventsDenied = false;
    }

    this.inFlightScan = this.adapter
      .listSystemEntries()
      .then(entries => {
        this.cachedEntries = entries;
        this.lastScanAt = Date.now();
        return entries;
      })
      .catch(() => this.cachedEntries)
      .finally(() => {
        this.inFlightScan = null;
      });

    return this.inFlightScan;
  }

  /**
   * Computes a map of ruleId -> true if any OS-level autostart entry is detected for that rule.
   */
  public getSystemAutoLaunchMap(rules: ShieldRule[]): Record<string, boolean> {
    const out: Record<string, boolean> = Object.create(null);
    for (const rule of rules) {
      out[rule.id] = matchRuleToSystemEntries(rule, this.cachedEntries).length > 0;
    }
    return out;
  }

  /**
   * Checks if a rule has a concrete launchable app path on this OS.
   */
  public canLaunchRule(rule: ShieldRule): boolean {
    return resolveLaunchableAppPath(rule, this.platform, this.adapter.pathExists) !== null;
  }

  /**
   * Removes OS-level autostart entries matching the given rule and re-verifies.
   */
  public async removeSystemAutoLaunchForRule(rule: ShieldRule): Promise<MigrateAutoLaunchResult> {
    const entries = await this.refreshSystemEntries(true);
    const matches = matchRuleToSystemEntries(rule, entries);

    if (matches.length === 0) {
      return {
        removedCount: 0,
        remainingSystemAutoLaunch: false,
        requiresManualAction: false
      };
    }

    let removedCount = 0;
    let anyFailed = false;
    for (const entry of matches) {
      try {
        const ok = await this.adapter.removeSystemEntry(entry);
        if (ok) {
          removedCount++;
        } else {
          anyFailed = true;
        }
      } catch {
        anyFailed = true;
      }
    }

    const updated = await this.refreshSystemEntries(true);
    const remaining = matchRuleToSystemEntries(rule, updated).length > 0;

    return {
      removedCount,
      remainingSystemAutoLaunch: remaining,
      requiresManualAction: remaining || anyFailed
    };
  }

  public openSystemLoginItems(): Promise<boolean> {
    return this.adapter.openSystemLoginItems();
  }

  /**
   * Clears the per-session launch memory for a rule (e.g. when the rule is removed).
   */
  public forgetRule(ruleId: string): void {
    this.launchedInSession.delete(ruleId);
    this.launchingNow.delete(ruleId);
  }

  /**
   * Launches rules that have `launchOnAllowedIp: true` once their current IP is verified & allowed,
   * skipping any app that is already running or already launched during this IPShield session.
   */
  public async launchManagedAppsIfNeeded(
    rules: ShieldRule[],
    allowedMap: Record<string, boolean>
  ): Promise<string[]> {
    const launchedRuleIds: string[] = [];

    for (const rule of rules) {
      if (!rule.launchOnAllowedIp) continue;
      if (this.launchedInSession.has(rule.id) || this.launchingNow.has(rule.id)) continue;

      if (!isRuleAllowed(allowedMap, rule.id)) continue;

      const appPath = resolveLaunchableAppPath(rule, this.platform, this.adapter.pathExists);
      if (!appPath) continue;

      this.launchingNow.add(rule.id);
      try {
        const running = await this.adapter.isRuleRunning(rule);
        if (running) {
          this.launchedInSession.add(rule.id);
          continue;
        }

        const launched = await this.adapter.launchAppPath(appPath);
        if (launched) {
          this.launchedInSession.add(rule.id);
          launchedRuleIds.push(rule.id);
        }
      } catch {
        // Ignore launch errors and try again on next cycle if needed
      } finally {
        this.launchingNow.delete(rule.id);
      }
    }

    return launchedRuleIds;
  }

  private async defaultListSystemEntries(): Promise<SystemAutoLaunchEntry[]> {
    if (this.platform === 'darwin') {
      const [loginItems, launchAgents] = await Promise.all([
        this.listMacLoginItems(),
        this.listMacLaunchAgents()
      ]);
      return [...loginItems, ...launchAgents];
    }

    if (this.platform === 'win32') {
      const [regEntries, folderEntries] = await Promise.all([
        this.listWinRegistryRunEntries(),
        this.listWinStartupFolderEntries()
      ]);
      return [...regEntries, ...folderEntries];
    }

    return [];
  }

  private listMacLoginItems(): Promise<SystemAutoLaunchEntry[]> {
    if (this.systemEventsDenied) return Promise.resolve([]);

    return new Promise(resolve => {
      execFile(
        '/usr/bin/osascript',
        ['-l', 'JavaScript', '-e', JXA_LIST_LOGIN_ITEMS],
        { timeout: 3500 },
        (err, stdout, stderr) => {
          if (err || !stdout) {
            const msg = `${err?.message || ''} ${stderr || ''}`.toLowerCase();
            if (msg.includes('-1743') || msg.includes('not authorized') || msg.includes('not permitted')) {
              this.systemEventsDenied = true;
            }
            return resolve([]);
          }
          try {
            const parsed = JSON.parse(stdout) as Array<{ name?: string; path?: string | null }>;
            if (!Array.isArray(parsed)) return resolve([]);
            const entries: SystemAutoLaunchEntry[] = [];
            for (const item of parsed) {
              if (!item || typeof item.name !== 'string' || !item.name.trim()) continue;
              entries.push({
                source: 'macos-login-item',
                id: item.name,
                name: item.name,
                targetPath: typeof item.path === 'string' && item.path.trim() ? item.path : null
              });
            }
            resolve(entries);
          } catch {
            resolve([]);
          }
        }
      );
    });
  }

  private async listMacLaunchAgents(): Promise<SystemAutoLaunchEntry[]> {
    const dir = getMacLaunchAgentsDir();
    if (!fs.existsSync(dir)) return [];

    let files: string[] = [];
    try {
      files = fs.readdirSync(dir).filter(f => f.endsWith('.plist'));
    } catch {
      return [];
    }

    const entries: SystemAutoLaunchEntry[] = [];
    for (const file of files) {
      const fullPath = path.join(dir, file);
      const parsed = await this.parseMacPlistJson(fullPath);
      if (!parsed) continue;
      if (parsed.Disabled === true) continue;
      if (parsed.RunAtLoad !== true && !parsed.KeepAlive) continue;

      const label = typeof parsed.Label === 'string' ? parsed.Label : file.replace(/\.plist$/i, '');
      let targetPath: string | null = null;
      if (typeof parsed.Program === 'string' && parsed.Program.trim()) {
        targetPath = parsed.Program.trim();
      } else if (Array.isArray(parsed.ProgramArguments) && typeof parsed.ProgramArguments[0] === 'string') {
        targetPath = parsed.ProgramArguments[0].trim();
      }

      const appBundleMatch = targetPath?.match(/^(.*?\.app)(?:\/|$)/i);
      const normalizedTarget = appBundleMatch ? appBundleMatch[1] : targetPath;
      const displayName = normalizedTarget ? normalizeBaseName(normalizedTarget) : label;

      entries.push({
        source: 'macos-launch-agent',
        id: fullPath,
        name: displayName || label,
        targetPath: normalizedTarget
      });
    }

    return entries;
  }

  private parseMacPlistJson(plistPath: string): Promise<Record<string, unknown> | null> {
    return new Promise(resolve => {
      execFile(
        '/usr/bin/plutil',
        ['-convert', 'json', '-o', '-', plistPath],
        { timeout: 2000 },
        (err, stdout) => {
          if (err || !stdout) return resolve(null);
          try {
            const parsed = JSON.parse(stdout) as Record<string, unknown>;
            resolve(parsed && typeof parsed === 'object' ? parsed : null);
          } catch {
            resolve(null);
          }
        }
      );
    });
  }

  private listWinRegistryRunEntries(): Promise<SystemAutoLaunchEntry[]> {
    return new Promise(resolve => {
      execFile(
        'reg.exe',
        ['query', WIN_RUN_KEY],
        { timeout: 3000, windowsHide: true },
        (err, stdout) => {
        if (err || !stdout) return resolve([]);
        const entries: SystemAutoLaunchEntry[] = [];
        for (const line of stdout.split(/\r?\n/)) {
          const match = line.match(/^\s+(.+?)\s+REG_(?:SZ|EXPAND_SZ)\s+(.+)$/i);
          if (!match) continue;
          const valueName = match[1].trim();
          const rawCmd = match[2].trim();
          const quotedExe = rawCmd.match(/^"([^"]+)"/);
          const unquotedExe = rawCmd.match(/^([^\s]+)/);
          const targetPath = (quotedExe ? quotedExe[1] : unquotedExe ? unquotedExe[1] : '').trim() || null;
          entries.push({
            source: 'win-registry',
            id: valueName,
            name: valueName,
            targetPath
          });
        }
        resolve(entries);
      });
    });
  }

  private async listWinStartupFolderEntries(): Promise<SystemAutoLaunchEntry[]> {
    const dir = getWinStartupFolderDir();
    if (!fs.existsSync(dir)) return [];

    try {
      const files = fs.readdirSync(dir);
      return files
        .filter(f => /\.(lnk|exe|bat|cmd)$/i.test(f))
        .map(f => ({
          source: 'win-startup-folder' as const,
          id: path.join(dir, f),
          name: f.replace(/\.(lnk|exe|bat|cmd)$/i, ''),
          targetPath: path.join(dir, f)
        }));
    } catch {
      return [];
    }
  }

  private async defaultRemoveSystemEntry(entry: SystemAutoLaunchEntry): Promise<boolean> {
    if (entry.source === 'macos-login-item') {
      return new Promise(resolve => {
        execFile(
          '/usr/bin/osascript',
          ['-l', 'JavaScript', '-e', JXA_DELETE_LOGIN_ITEM, '--', entry.id],
          { timeout: 4000 },
          (err, stdout) => {
            if (err) return resolve(false);
            resolve(Number((stdout || '').trim()) > 0);
          }
        );
      });
    }

    if (entry.source === 'macos-launch-agent') {
      const agentsDir = path.resolve(getMacLaunchAgentsDir());
      const resolved = path.resolve(entry.id);
      if (!resolved.startsWith(`${agentsDir}${path.sep}`) || !resolved.endsWith('.plist')) {
        return false;
      }
      const uid = typeof process.getuid === 'function' ? process.getuid() : null;
      if (uid !== null) {
        await new Promise<void>(resolve => {
          execFile('/bin/launchctl', ['bootout', `gui/${uid}`, resolved], { timeout: 3000 }, () =>
            resolve()
          );
        });
      }
      try {
        if (fs.existsSync(resolved)) {
          fs.unlinkSync(resolved);
        }
        return true;
      } catch {
        return false;
      }
    }

    if (entry.source === 'win-registry') {
      return new Promise(resolve => {
        execFile(
          'reg.exe',
          ['delete', WIN_RUN_KEY, '/v', entry.id, '/f'],
          { timeout: 3000, windowsHide: true },
          err => resolve(!err)
        );
      });
    }

    if (entry.source === 'win-startup-folder') {
      const startupDir = path.resolve(getWinStartupFolderDir());
      const resolved = path.resolve(entry.id);
      if (!resolved.startsWith(`${startupDir}${path.sep}`)) return false;
      try {
        if (fs.existsSync(resolved)) {
          fs.unlinkSync(resolved);
        }
        return true;
      } catch {
        return false;
      }
    }

    return false;
  }

  private defaultIsRuleRunning(rule: ShieldRule): Promise<boolean> {
    const pathKeys = rule.appPaths.map(normalizePathKey).filter(Boolean);
    const procBases = rule.processes.map(normalizeBaseName).filter(n => n.length >= 2);

    if (pathKeys.length === 0 && procBases.length === 0) {
      return Promise.resolve(false);
    }

    if (this.platform === 'win32') {
      return new Promise(resolve => {
        execFile(
          'tasklist.exe',
          ['/FO', 'CSV', '/NH'],
          { timeout: 2500, windowsHide: true },
          (err, stdout) => {
          if (err || !stdout) return resolve(false);
          const lower = stdout.toLowerCase();
          for (const base of procBases) {
            if (lower.includes(`"${base}.exe"`) || lower.includes(`"${base}"`)) {
              return resolve(true);
            }
          }
          resolve(false);
        });
      });
    }

    return new Promise(resolve => {
      execFile('/bin/ps', ['-axo', 'comm=,args='], { timeout: 2000 }, (err, stdout) => {
        if (err || !stdout) return resolve(false);
        const lines = stdout.toLowerCase().split('\n');
        for (const line of lines) {
          for (const p of pathKeys) {
            if (line.includes(`${p}/`) || line.endsWith(p)) {
              return resolve(true);
            }
          }
          const firstToken = line.trim().split(/\s+/)[0] || '';
          const commBase = normalizeBaseName(firstToken);
          if (commBase && procBases.includes(commBase)) {
            return resolve(true);
          }
        }
        resolve(false);
      });
    });
  }

  private defaultLaunchAppPath(appPath: string): Promise<boolean> {
    if (this.platform === 'darwin') {
      return new Promise(resolve => {
        execFile('/usr/bin/open', ['-a', appPath], { timeout: 5000 }, err => resolve(!err));
      });
    }

    if (this.platform === 'win32') {
      try {
        const child = spawn(appPath, [], { detached: true, stdio: 'ignore' });
        child.unref();
        return Promise.resolve(true);
      } catch {
        return Promise.resolve(false);
      }
    }

    return Promise.resolve(false);
  }

  private async defaultOpenSystemLoginItems(): Promise<boolean> {
    try {
      if (this.platform === 'darwin') {
        await shell.openExternal('x-apple.systempreferences:com.apple.LoginItems-Settings.extension');
        return true;
      }
      if (this.platform === 'win32') {
        await shell.openExternal('ms-settings:startupapps');
        return true;
      }
    } catch {
      return false;
    }
    return false;
  }
}
