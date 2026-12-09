import { describe, it, expect } from 'vitest';
import fs from 'fs';
import os from 'os';
import path from 'path';
import { spawn } from 'child_process';
import {
  applyIpv4Mask,
  isValidIpAddress,
  normalizeAndValidateDomain,
  parseDomainInput,
  isSafeDataUrl,
  isDeniedSystemProcess,
  validateAndSanitizeRule,
  validateAndSanitizeIpEntry
} from '../shared/validation';
import { BRAND_ICONS } from '../shared/brandIcons';
import { IPC_CHANNELS, PRESET_KEYS } from '../shared/constants';
import { PRESET_DEFINITIONS } from '../shared/presets';
import { computeShieldSummary, isRuleAllowed } from '../shared/status';
import { Store, getDefaultRules } from '../main/store';
import { DomainFirewall } from '../main/domainFirewall';
import { ProcessGuard } from '../main/processGuard';
import { IpMonitor } from '../main/ipMonitor';
import {
  AppUpdater,
  compareSemver,
  normalizeSemver,
  selectBestAsset
} from '../main/updater';
import { AutoLaunchManager } from '../main/autoLaunch';
import {
  StartupGuard,
  SystemAutoLaunchEntry,
  matchRuleToSystemEntries,
  resolveLaunchableAppPath
} from '../main/startupGuard';
import { scanAvailableApps } from '../main/appScanner';
import { ShieldRule } from '../shared/types';

describe('IPShield Test Suite (Vitest)', () => {
  it('1. IPv4 Input Mask & IP Validation', () => {
    expect(applyIpv4Mask('abc185.212.xyz44.19!@#')).toBe('185.212.44.19');
    expect(applyIpv4Mask('19216811')).toBe('192.168.11');
    expect(applyIpv4Mask('999')).toBe('99.9');
    expect(applyIpv4Mask('10.20.30.40.50.60')).toBe('10.20.30.40');
    expect(applyIpv4Mask('185.')).toBe('185.');

    expect(isValidIpAddress('185.212.44.19')).toBe(true);
    expect(isValidIpAddress('0.0.0.0')).toBe(true);
    expect(isValidIpAddress('255.255.255.255')).toBe(true);
    expect(isValidIpAddress('256.1.1.1')).toBe(false);
    expect(isValidIpAddress('185.212.44')).toBe(false);
    expect(isValidIpAddress('randomword')).toBe(false);
    expect(isValidIpAddress('')).toBe(false);
  });

  it('2. Domain Normalization & Validation (Injection Prevention S-2)', () => {
    expect(normalizeAndValidateDomain('claude.ai')).toBe('claude.ai');
    expect(
      normalizeAndValidateDomain('https://api.anthropic.com:443/v1/messages')
    ).toBe('api.anthropic.com');
    expect(normalizeAndValidateDomain('  CHATGPT.COM/c/123 ')).toBe('chatgpt.com');

    expect(normalizeAndValidateDomain('randomword')).toBeNull();
    expect(normalizeAndValidateDomain('12345')).toBeNull();
    expect(normalizeAndValidateDomain('https://')).toBeNull();
    expect(normalizeAndValidateDomain('-bad.com')).toBeNull();

    // Security S-2: Rejects newlines, carriage returns, spaces, or embedded IP records
    expect(normalizeAndValidateDomain('x.com\n6.6.6.6 bank.ru')).toBeNull();
    expect(normalizeAndValidateDomain('evil.com\r\n1.1.1.1 test.com')).toBeNull();
    expect(normalizeAndValidateDomain('example.com 127.0.0.1')).toBeNull();
  });

  it('3. Store & Per-Rule Static IP Binding Matrix + Corruption Resilience (B-5)', () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ipshield-store-test-'));
    const defaultFile = path.join(tmpDir, 'default-config.json');
    const storeWithDefaults = new Store(defaultFile, true);
    expect(storeWithDefaults.getState().rules).toHaveLength(2);
    expect(storeWithDefaults.getState().rules[0].name).toBe('Claude');
    expect(storeWithDefaults.getState().rules[1].name).toBe('Codex & ChatGPT');

    const configFile = path.join(tmpDir, 'config.json');
    const store = new Store(configFile, false);

    expect(store.getState().rules).toHaveLength(0);

    const claudeRule = store.addRule({
      name: 'Claude',
      type: 'preset',
      presetKey: 'claude',
      iconDataUrl: BRAND_ICONS.claude,
      appPaths: ['/Applications/Claude.app'],
      processes: ['Claude', 'claude'],
      domains: ['claude.ai', 'api.anthropic.com']
    });

    const codexRule = store.addRule({
      name: 'Codex',
      type: 'preset',
      presetKey: 'codex',
      iconDataUrl: BRAND_ICONS.codex,
      appPaths: [],
      processes: ['codex'],
      domains: ['chatgpt.com', 'api.openai.com']
    });

    store.addOrUpdateIp({
      ip: '185.212.44.19',
      label: 'VPN #1 (Claude)',
      ruleIds: [claudeRule.id]
    });
    store.addOrUpdateIp({
      ip: '45.132.10.88',
      label: 'VPN #2 (Codex)',
      ruleIds: [codexRule.id]
    });

    const checkAllowed = (currentIp: string, ruleId: string): boolean => {
      const entry = store.getState().ips.find(i => i.ip === currentIp);
      return Boolean(entry && entry.ruleIds.includes(ruleId));
    };

    expect(checkAllowed('91.64.17.203', claudeRule.id)).toBe(false);
    expect(checkAllowed('91.64.17.203', codexRule.id)).toBe(false);

    expect(checkAllowed('185.212.44.19', claudeRule.id)).toBe(true);
    expect(checkAllowed('185.212.44.19', codexRule.id)).toBe(false);

    expect(checkAllowed('45.132.10.88', claudeRule.id)).toBe(false);
    expect(checkAllowed('45.132.10.88', codexRule.id)).toBe(true);

    store.toggleRuleOnIp('185.212.44.19', codexRule.id);
    expect(checkAllowed('185.212.44.19', codexRule.id)).toBe(true);

    store.removeRule(claudeRule.id);
    expect(store.getState().rules).toHaveLength(1);
    expect(store.getState().ips[1].ruleIds.includes(claudeRule.id)).toBe(false);

    // Test B-5: Corrupted JSON recovery
    fs.writeFileSync(configFile, '{"rules": "corrupted", "ips": null}', 'utf-8');
    const recoveredStore = new Store(configFile, false);
    expect(recoveredStore.getState().rules).toEqual([]);
    expect(recoveredStore.getState().ips).toEqual([]);

    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it('4. DomainFirewall Selective Domain Blocking & Cleanup + Backup Verification (B-6)', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ipshield-hosts-test-'));
    const mockHosts = path.join(tmpDir, 'hosts');
    const originalHostsContent = '127.0.0.1 localhost\n::1 localhost\n';
    fs.writeFileSync(mockHosts, originalHostsContent, 'utf-8');

    const firewall = new DomainFirewall(mockHosts, true);

    const rules: ShieldRule[] = [
      {
        id: 'r-claude',
        name: 'Claude',
        type: 'preset',
        presetKey: 'claude',
        iconDataUrl: BRAND_ICONS.claude,
        appPaths: [],
        processes: [],
        domains: ['claude.ai', 'api.anthropic.com']
      },
      {
        id: 'r-codex',
        name: 'Codex',
        type: 'preset',
        presetKey: 'codex',
        iconDataUrl: BRAND_ICONS.codex,
        appPaths: [],
        processes: [],
        domains: ['chatgpt.com', 'api.openai.com']
      }
    ];

    await firewall.syncDomains(rules, { 'r-claude': false, 'r-codex': true });
    const contentWhenClaudeBlocked = fs.readFileSync(mockHosts, 'utf-8');

    expect(contentWhenClaudeBlocked).toContain('127.0.0.1 localhost');
    expect(contentWhenClaudeBlocked).toContain('0.0.0.0 claude.ai');
    expect(contentWhenClaudeBlocked).toContain(':: claude.ai');
    expect(contentWhenClaudeBlocked).toContain('0.0.0.0 www.claude.ai');
    expect(contentWhenClaudeBlocked).toContain('0.0.0.0 api.anthropic.com');
    expect(contentWhenClaudeBlocked).not.toContain('chatgpt.com');
    expect(fs.existsSync(`${mockHosts}.backup`)).toBe(true);

    await firewall.syncDomains(rules, { 'r-claude': true, 'r-codex': true });
    const contentWhenAllAllowed = fs.readFileSync(mockHosts, 'utf-8');
    expect(contentWhenAllAllowed).not.toContain('claude.ai');
    expect(contentWhenAllAllowed).toContain('127.0.0.1 localhost');

    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it('5. ProcessGuard Process Freezing (SIGSTOP) & Resuming (SIGCONT) with Dependency Injection', async () => {
    const dummyChild = spawn(
      process.execPath,
      ['-e', 'setInterval(() => {}, 500)'],
      { stdio: 'ignore' }
    );

    const pid = dummyChild.pid as number;
    expect(pid).toBeGreaterThan(0);

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ipshield-proc-test-'));
    const recoveryFile = path.join(tmpDir, 'frozen-recovery.json');

    const guard = new ProcessGuard({
      recoveryFilePath: recoveryFile,
      customProcessLister: async () => [
        {
          pid,
          ppid: process.pid,
          comm: 'dummy-target-app',
          args: 'dummy-target-app --worker'
        }
      ]
    });

    try {
      const rules: ShieldRule[] = [
        {
          id: 'rule-mock-cli',
          name: 'Mock Target App',
          type: 'app',
          presetKey: null,
          iconDataUrl: null,
          appPaths: [],
          processes: ['dummy-target-app'],
          domains: []
        }
      ];

      const frozenMapBlocked = await guard.enforce(rules, { 'rule-mock-cli': false });
      expect(frozenMapBlocked['rule-mock-cli']).toContain(pid);
      expect(fs.existsSync(recoveryFile)).toBe(true);

      const frozenMapAllowed = await guard.enforce(rules, { 'rule-mock-cli': true });
      expect(frozenMapAllowed['rule-mock-cli'] || []).toHaveLength(0);
      expect(fs.existsSync(recoveryFile)).toBe(false);
    } finally {
      await guard.unfreezeAll();
      dummyChild.kill('SIGKILL');
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('6. Editable Templates & Combined Processes/Domains Update + Brand Icon Persistence (R-1)', () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ipshield-edit-test-'));
    const configFile = path.join(tmpDir, 'config.json');
    const store = new Store(configFile, false);

    const claudeRule = store.addRule({
      name: 'Claude',
      type: 'preset',
      presetKey: 'claude',
      iconDataUrl: BRAND_ICONS.claude,
      appPaths: ['/Applications/Claude.app'],
      processes: ['Claude', 'Claude.exe', 'claude', '@anthropic-ai/claude-code'],
      domains: ['claude.ai', 'api.anthropic.com']
    });

    const updated = store.updateRule({
      ...claudeRule,
      processes: ['Claude', 'claude', '@anthropic-ai/claude-code', 'claude-beta'],
      domains: ['claude.ai', 'api.anthropic.com', 'beta.anthropic.com']
    });

    expect(updated).not.toBeNull();
    expect(updated?.iconDataUrl).toBe(BRAND_ICONS.claude);
    expect(updated?.processes).not.toContain('Claude.exe');
    expect(updated?.processes).toContain('claude-beta');
    expect(updated?.domains).toContain('beta.anthropic.com');

    // Verify persisted state on disk survives reload (R-1)
    const reloaded = new Store(configFile, false);
    expect(reloaded.getState().rules).toHaveLength(1);
    expect(reloaded.getState().rules[0].iconDataUrl).toBe(BRAND_ICONS.claude);
    expect(reloaded.getState().rules[0].processes).toEqual([
      'Claude',
      'claude',
      '@anthropic-ai/claude-code',
      'claude-beta'
    ]);

    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it('7. S-2 Hosts Injection Attack Prevention in DomainFirewall', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ipshield-injection-test-'));
    const mockHosts = path.join(tmpDir, 'hosts');
    fs.writeFileSync(mockHosts, '127.0.0.1 localhost\n', 'utf-8');

    const firewall = new DomainFirewall(mockHosts, true);

    const maliciousRules: ShieldRule[] = [
      {
        id: 'r-malicious',
        name: 'Malicious Rule',
        type: 'domain',
        presetKey: null,
        iconDataUrl: null,
        appPaths: [],
        processes: [],
        domains: [
          'legit.com',
          'x.com\n6.6.6.6 bank.ru',
          'evil.com\r\n1.2.3.4 phish.com',
          'bad domain with spaces.com'
        ]
      }
    ];

    await firewall.syncDomains(maliciousRules, { 'r-malicious': false });
    const hostsContent = fs.readFileSync(mockHosts, 'utf-8');

    expect(hostsContent).toContain('0.0.0.0 legit.com');
    expect(hostsContent).not.toContain('bank.ru');
    expect(hostsContent).not.toContain('6.6.6.6');
    expect(hostsContent).not.toContain('phish.com');
    expect(hostsContent).not.toContain('1.2.3.4');
    expect(hostsContent).not.toContain('bad domain');

    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it('8. R-1, S-3, B-9 & R-3 Security Validation: Brand SVG Icons, Tracker Fallback, and macOS Full-Path Deny-List', async () => {
    // R-1: All BRAND_ICONS (;utf8, SVG) must be accepted
    for (const [key, dataUrl] of Object.entries(BRAND_ICONS)) {
      expect(isSafeDataUrl(dataUrl), `BRAND_ICONS.${key} should be valid`).toBe(true);
    }
    expect(isSafeDataUrl('data:image/png;base64,iVBORw0KGgo=')).toBe(true);
    expect(isSafeDataUrl('https://evil.tracker.com/pixel.png')).toBe(false);
    expect(isSafeDataUrl('data:image/svg+xml;utf8,<svg onload="alert(1)"></svg>')).toBe(false);
    expect(isSafeDataUrl('javascript:alert(1)')).toBe(false);
    expect(isSafeDataUrl(null)).toBe(true);

    // R-1: Invalid icon replaces iconDataUrl with null instead of rejecting the whole rule
    const ruleWithTrackerIcon = validateAndSanitizeRule({
      name: 'Rule With Bad Icon',
      type: 'app',
      iconDataUrl: 'https://tracker.example.com/leak.png',
      processes: ['claude'],
      domains: ['claude.ai']
    });
    expect(ruleWithTrackerIcon.valid).toBe(true);
    expect(ruleWithTrackerIcon.rule?.iconDataUrl).toBeNull();

    // R-3 & B-9: Deny-listed system processes (including macOS full paths and login shells)
    expect(isDeniedSystemProcess('launchd')).toBe(true);
    expect(isDeniedSystemProcess('/sbin/launchd')).toBe(true);
    expect(
      isDeniedSystemProcess('/System/Library/CoreServices/Finder.app/Contents/MacOS/Finder')
    ).toBe(true);
    expect(isDeniedSystemProcess('/bin/zsh')).toBe(true);
    expect(isDeniedSystemProcess('-zsh')).toBe(true);
    expect(isDeniedSystemProcess('C:\\Windows\\explorer.exe')).toBe(true);
    expect(isDeniedSystemProcess('Terminal')).toBe(true);
    expect(isDeniedSystemProcess('/Applications/Claude.app/Contents/MacOS/Claude')).toBe(false);
    expect(isDeniedSystemProcess('codex')).toBe(false);

    // Verify ProcessGuard never freezes a macOS full-path system process even if a child of a matched process
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ipshield-r3-test-'));
    const guard = new ProcessGuard({
      recoveryFilePath: path.join(tmpDir, 'recovery.json'),
      customProcessLister: async () => [
        {
          pid: 99991,
          ppid: 1,
          comm: '/System/Library/CoreServices/Finder.app/Contents/MacOS/Finder',
          args: '/System/Library/CoreServices/Finder.app/Contents/MacOS/Finder'
        },
        {
          pid: 99992,
          ppid: 1,
          comm: '-zsh',
          args: '-zsh'
        }
      ]
    });

    const frozen = await guard.enforce(
      [
        {
          id: 'r-sys',
          name: 'Sys',
          type: 'app',
          presetKey: null,
          iconDataUrl: null,
          appPaths: ['/System/Library/CoreServices/Finder.app'],
          processes: ['Finder', 'zsh'],
          domains: []
        }
      ],
      { 'r-sys': false }
    );
    expect(frozen['r-sys'] || []).toHaveLength(0);
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it('9. B-1 Concurrency Serialization in ProcessGuard (enforce + unfreezeAll)', async () => {
    const dummyChild = spawn(
      process.execPath,
      ['-e', 'setInterval(() => {}, 500)'],
      { stdio: 'ignore' }
    );
    const pid = dummyChild.pid as number;

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ipshield-concurrency-test-'));
    const recoveryFile = path.join(tmpDir, 'frozen-recovery.json');

    const guard = new ProcessGuard({
      recoveryFilePath: recoveryFile,
      customProcessLister: async () => [
        {
          pid,
          ppid: process.pid,
          comm: 'dummy-ai',
          args: 'dummy-ai'
        }
      ]
    });

    const rule: ShieldRule = {
      id: 'r-race',
      name: 'Race Test',
      type: 'app',
      presetKey: null,
      iconDataUrl: null,
      appPaths: [],
      processes: ['dummy-ai'],
      domains: []
    };

    try {
      const p1 = guard.enforce([rule], { 'r-race': false });
      const p2 = guard.enforce([rule], { 'r-race': true });
      const p3 = guard.enforce([rule], { 'r-race': false });
      const pUnfreeze = guard.unfreezeAll();

      await Promise.all([p1, p2, p3, pUnfreeze]);

      // After unfreezeAll(), no processes may remain frozen!
      expect(guard.getFrozenSnapshot()['r-race'] || []).toHaveLength(0);
    } finally {
      await guard.unfreezeAll();
      dummyChild.kill('SIGKILL');
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('10. B-3 ProcessGuard Startup Crash Recovery & R-2 IpMonitor Generation Counter', async () => {
    const dummyChild = spawn(
      process.execPath,
      ['-e', 'setInterval(() => {}, 500)'],
      { stdio: 'ignore' }
    );
    const pid = dummyChild.pid as number;

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ipshield-recovery-test-'));
    const recoveryFile = path.join(tmpDir, 'frozen-recovery.json');

    fs.writeFileSync(
      recoveryFile,
      JSON.stringify([{ pid, comm: 'node', suspendedAt: Date.now() - 5000 }]),
      'utf-8'
    );

    const guard = new ProcessGuard({
      recoveryFilePath: recoveryFile,
      customProcessLister: async () => [
        {
          pid,
          ppid: process.pid,
          comm: process.execPath,
          args: 'node'
        }
      ]
    });

    expect(fs.existsSync(recoveryFile)).toBe(false);

    // R-2: IpMonitor generation increments on interface change and sets fail-closed IP
    const monitor = new IpMonitor(() => ['185.212.44.19']);
    const genBefore = monitor.getGeneration();
    monitor.handleInterfaceChange();
    expect(monitor.getGeneration()).toBeGreaterThan(genBefore);
    expect(monitor.getCurrentIp()).toBe('Смена сети...');

    // Windows Happ split-route / DNS cache resilience:
    // Even if 3 providers return Home IP (91.64.17.203) and only 1 returns VPN IP (185.212.44.19),
    // parallel resolution always selects the VPN IP without 2.5s/7.5s round-robin flapping.
    const resolvedWhenVpnOn = await monitor.selectEffectiveIp({
      cfElectron: { ip: null, isFakeIpRoute: false },
      cfNode: { ip: '91.64.17.203', isFakeIpRoute: false },
      ipify: { ip: '91.64.17.203', isFakeIpRoute: false },
      icanhazip: { ip: '91.64.17.203', isFakeIpRoute: false },
      aws: { ip: '185.212.44.19', isFakeIpRoute: true }
    });
    expect(resolvedWhenVpnOn).toBe('185.212.44.19');

    // Subsequent tick where directIp ('91.64.17.203') is known even without isFakeIpRoute flag:
    const resolvedNextTick = await monitor.selectEffectiveIp({
      cfElectron: { ip: null, isFakeIpRoute: false },
      cfNode: { ip: '185.212.44.19', isFakeIpRoute: false },
      ipify: { ip: '91.64.17.203', isFakeIpRoute: false },
      icanhazip: { ip: '91.64.17.203', isFakeIpRoute: false },
      aws: { ip: '91.64.17.203', isFakeIpRoute: false }
    });
    expect(resolvedNextTick).toBe('185.212.44.19');

    // When VPN disconnects and all providers unanimously return Home IP:
    const resolvedWhenVpnOff = await monitor.selectEffectiveIp({
      cfElectron: { ip: null, isFakeIpRoute: false },
      cfNode: { ip: '91.64.17.203', isFakeIpRoute: false },
      ipify: { ip: '91.64.17.203', isFakeIpRoute: false },
      icanhazip: { ip: '91.64.17.203', isFakeIpRoute: false },
      aws: { ip: '91.64.17.203', isFakeIpRoute: false }
    });
    expect(resolvedWhenVpnOff).toBe('91.64.17.203');

    await guard.unfreezeAll();
    dummyChild.kill('SIGKILL');
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it('11. AppUpdater Semver, Asset Selection, 24h Dismiss & Download Flow', async () => {
    expect(normalizeSemver('v1.0.2')).toBe('1.0.2');
    expect(normalizeSemver('1.2.10-beta')).toBe('1.2.10');
    expect(compareSemver('v1.0.2', '1.0.1')).toBe(1);
    expect(compareSemver('1.0.1', '1.0.1')).toBe(0);
    expect(compareSemver('1.0.10', '1.0.2')).toBe(1);

    const mockAssets = [
      { name: 'IPShield-1.0.5-arm64.dmg', browser_download_url: 'https://example.com/mac-arm64.dmg' },
      { name: 'IPShield-1.0.5-arm64-mac.zip', browser_download_url: 'https://example.com/mac-arm64.zip' },
      { name: 'IPShield-1.0.5-x64.dmg', browser_download_url: 'https://example.com/mac-x64.dmg' },
      { name: 'IPShield-1.0.5-x64-mac.zip', browser_download_url: 'https://example.com/mac-x64.zip' },
      { name: 'IPShield-1.0.5-win-x64-portable.exe', browser_download_url: 'https://example.com/port.exe' },
      { name: 'IPShield-Setup-1.0.5-win-x64.exe', browser_download_url: 'https://example.com/setup.exe' }
    ];

    expect(selectBestAsset(mockAssets, 'darwin', 'arm64')?.name).toBe('IPShield-1.0.5-arm64-mac.zip');
    expect(selectBestAsset(mockAssets, 'darwin', 'x64')?.name).toBe('IPShield-1.0.5-x64-mac.zip');
    expect(selectBestAsset(mockAssets, 'win32', 'x64')?.name).toBe('IPShield-Setup-1.0.5-win-x64.exe');

    let fakeNow = 1_700_000_000_000;
    let remoteTag = 'v1.0.2';

    const updater = new AppUpdater({
      currentVersion: '1.0.1',
      platform: 'darwin',
      arch: 'arm64',
      nowFn: () => fakeNow,
      fetchReleaseFn: async () => ({
        tag_name: remoteTag,
        html_url: `https://github.com/Ramzil11/IPShield/releases/tag/${remoteTag}`,
        assets: mockAssets
      }),
      downloadFileFn: async (_url, destPath, onProgress) => {
        onProgress(45);
        onProgress(100);
        fs.writeFileSync(destPath, 'mock-zip', 'utf-8');
      },
      prepareExtractedAppFn: async downloadedPath => `${downloadedPath}.app`
    });

    const st1 = await updater.checkForUpdates();
    expect(st1.phase).toBe('available');
    expect(st1.latestVersion).toBe('1.0.2');
    expect(st1.dismissed).toBe(false);

    // Dismissing hides the banner for 24 hours
    const stDismissed = updater.dismissUpdate();
    expect(stDismissed.dismissed).toBe(true);

    // 12 hours later: still dismissed
    fakeNow += 12 * 60 * 60 * 1000;
    expect(updater.getStatus().dismissed).toBe(true);

    // 25 hours later: 24h expired, banner becomes visible again
    fakeNow += 13 * 60 * 60 * 1000;
    expect(updater.getStatus().dismissed).toBe(false);

    // Dismiss again, then release a newer version v1.0.3 -> immediately visible
    updater.dismissUpdate();
    expect(updater.getStatus().dismissed).toBe(true);
    remoteTag = 'v1.0.3';
    const stNewVer = await updater.checkForUpdates();
    expect(stNewVer.latestVersion).toBe('1.0.3');
    expect(stNewVer.dismissed).toBe(false);

    // Start download -> transitions to ready
    const stReady = await updater.startDownload();
    expect(stReady.phase).toBe('ready');
    expect(stReady.downloadProgress).toBe(100);
  });

  it('12. AutoLaunchManager Cross-Platform Autostart (macOS, Windows, Linux) & Store Sync', () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ipshield-autolaunch-test-'));
    const configFile = path.join(tmpDir, 'config.json');
    const store = new Store(configFile, false);

    // 1. Default state: autoLaunch is enabled by default
    expect(store.getState().settings.autoLaunch).toBe(true);

    // 2. Test macOS (darwin)
    const darwinCalls: any[] = [];
    const darwinMgr = new AutoLaunchManager(store, {
      appName: 'IPShield',
      platform: 'darwin',
      adapter: {
        setLoginItemSettings: settings => darwinCalls.push(settings),
        getLoginItemSettings: () => ({ openAtLogin: store.getState().settings.autoLaunch ?? true })
      }
    });

    expect(darwinMgr.isEnabled()).toBe(true);
    darwinMgr.init();
    expect(darwinCalls).toHaveLength(1);
    expect(darwinCalls[0]).toEqual({ openAtLogin: true, openAsHidden: true });

    // Disable autostart
    darwinMgr.setEnabled(false);
    expect(darwinMgr.isEnabled()).toBe(false);
    expect(store.getState().settings.autoLaunch).toBe(false);
    expect(darwinCalls[darwinCalls.length - 1]).toEqual({ openAtLogin: false, openAsHidden: true });

    // Enable autostart
    darwinMgr.setEnabled(true);
    expect(darwinMgr.isEnabled()).toBe(true);
    expect(store.getState().settings.autoLaunch).toBe(true);

    // 3. Test Windows (win32)
    const winCalls: any[] = [];
    const winMgr = new AutoLaunchManager(store, {
      appName: 'IPShield',
      platform: 'win32',
      adapter: {
        setLoginItemSettings: settings => winCalls.push(settings),
        getLoginItemSettings: () => ({ openAtLogin: store.getState().settings.autoLaunch ?? true })
      }
    });

    winMgr.setEnabled(true);
    expect(winCalls[winCalls.length - 1]).toEqual({
      openAtLogin: true,
      path: process.execPath,
      args: ['--hidden']
    });

    winMgr.setEnabled(false);
    expect(winCalls[winCalls.length - 1]).toEqual({
      openAtLogin: false,
      path: process.execPath,
      args: ['--hidden']
    });

    // 4. Test Linux (XDG .desktop in ~/.config/autostart)
    const linuxAutostartDir = path.join(tmpDir, 'autostart');
    const linuxMgr = new AutoLaunchManager(store, {
      appName: 'IPShield',
      platform: 'linux',
      linuxAutostartDir,
      adapter: {
        isPackaged: true
      }
    });

    const desktopFile = path.join(linuxAutostartDir, 'ipshield.desktop');
    expect(fs.existsSync(desktopFile)).toBe(false);

    // Enable on Linux -> creates .desktop file
    linuxMgr.setEnabled(true);
    expect(fs.existsSync(desktopFile)).toBe(true);
    const desktopContent = fs.readFileSync(desktopFile, 'utf-8');
    expect(desktopContent).toContain('[Desktop Entry]');
    expect(desktopContent).toContain('Type=Application');
    expect(desktopContent).toContain('Name=IPShield');
    expect(desktopContent).toContain('--hidden');
    expect(linuxMgr.isLinuxDesktopInstalled()).toBe(true);

    // Disable on Linux -> removes .desktop file
    linuxMgr.setEnabled(false);
    expect(fs.existsSync(desktopFile)).toBe(false);
    expect(linuxMgr.isLinuxDesktopInstalled()).toBe(false);

    // Toggle test
    const toggledOn = linuxMgr.toggle();
    expect(toggledOn).toBe(true);
    expect(fs.existsSync(desktopFile)).toBe(true);

    const toggledOff = linuxMgr.toggle();
    expect(toggledOff).toBe(false);
    expect(fs.existsSync(desktopFile)).toBe(false);

    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it('13. Gemini / Antigravity Preset Coverage (App, IDE, agy CLI & API Endpoints)', async () => {
    const detected = await scanAvailableApps();
    const geminiPreset = detected.find(item => item.id === 'preset-gemini');
    expect(geminiPreset).toBeDefined();
    expect(geminiPreset?.name).toBe('Gemini / Antigravity');
    expect(geminiPreset?.presetKey).toBe('gemini');
    expect(geminiPreset?.iconDataUrl).toBe(BRAND_ICONS.gemini);

    // Processes cover Gemini CLI, Antigravity App, Antigravity IDE, Antigravity Manager, agy CLI & language servers
    for (const proc of [
      'gemini',
      'gemini.exe',
      '@google/gemini-cli',
      'Antigravity',
      'Antigravity.exe',
      'Antigravity IDE',
      'Antigravity IDE.exe',
      'antigravity-ide',
      'antigravity-cli',
      'antigravity-cli.exe',
      'agy',
      'agy.exe',
      'agentapi',
      'agy-desktop-helper',
      'agy-desktop-script',
      'agy-desktop-rtc',
      'am-gui',
      'language_server_macos_arm',
      'language_server_windows_x64.exe',
      'language_server_linux_x64'
    ]) {
      expect(geminiPreset?.processes).toContain(proc);
    }

    // All preset domains must be valid and include Gemini + Antigravity API endpoints
    expect(geminiPreset!.domains.length).toBeGreaterThanOrEqual(24);
    for (const domain of geminiPreset!.domains) {
      expect(normalizeAndValidateDomain(domain), `Domain ${domain} should be valid`).toBe(domain);
    }
    for (const expectedDomain of [
      'gemini.google.com',
      'aistudio.google.com',
      'ai.google.dev',
      'generativelanguage.googleapis.com',
      'alkalimakersuiteapplets.pa.googleapis.com',
      'antigravity.google',
      'antigravity.google.com',
      'antigravity.goog',
      'antigravity-unleash.goog',
      'antigravity-pa.googleapis.com',
      'antigravity-cli-auto-updater-974169037036.us-central1.run.app',
      'antigravity-hub-auto-updater-974169037036.us-central1.run.app',
      'antigravity-ide-auto-updater-974169037036.us-central1.run.app',
      'cloudcode-pa.googleapis.com',
      'daily-cloudcode-pa.googleapis.com',
      'daily-cloudcode-pa.sandbox.googleapis.com',
      'preprod-daily-cloudcode-pa.sandbox.googleapis.com',
      'autopush-cloudcode-pa.sandbox.googleapis.com',
      'aicode.googleapis.com',
      'businessaicode.googleapis.com',
      'autopush-aicode.sandbox.googleapis.com',
      'preprod-aicode.sandbox.googleapis.com',
      'cloudaicompanion.googleapis.com',
      'geminicloudassist.googleapis.com',
      'aiplatform.googleapis.com'
    ]) {
      expect(geminiPreset?.domains).toContain(expectedDomain);
    }
    // Must not block generic Google services
    expect(geminiPreset?.domains).not.toContain('accounts.google.com');
    expect(geminiPreset?.domains).not.toContain('www.google.com');
    expect(geminiPreset?.domains).not.toContain('oauth2.googleapis.com');

    // Verify ProcessGuard freezes Antigravity IDE (Electron binary), Antigravity App, language_server & agy CLI
    // without touching unrelated Electron apps (e.g. VS Code)
    const dummyIde = spawn(process.execPath, ['-e', 'setInterval(() => {}, 500)'], { stdio: 'ignore' });
    const dummyApp = spawn(process.execPath, ['-e', 'setInterval(() => {}, 500)'], { stdio: 'ignore' });
    const dummyLs = spawn(process.execPath, ['-e', 'setInterval(() => {}, 500)'], { stdio: 'ignore' });
    const dummyCli = spawn(process.execPath, ['-e', 'setInterval(() => {}, 500)'], { stdio: 'ignore' });
    const dummyRtc = spawn(process.execPath, ['-e', 'setInterval(() => {}, 500)'], { stdio: 'ignore' });
    const dummyManager = spawn(process.execPath, ['-e', 'setInterval(() => {}, 500)'], { stdio: 'ignore' });
    const dummyVsCode = spawn(process.execPath, ['-e', 'setInterval(() => {}, 500)'], { stdio: 'ignore' });

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ipshield-antigravity-test-'));
    const guard = new ProcessGuard({
      recoveryFilePath: path.join(tmpDir, 'recovery.json'),
      customProcessLister: async () => [
        {
          pid: dummyIde.pid as number,
          ppid: 1,
          comm: '/Applications/Antigravity IDE.app/Contents/MacOS/Electron',
          args: '/Applications/Antigravity IDE.app/Contents/MacOS/Electron'
        },
        {
          pid: dummyApp.pid as number,
          ppid: 1,
          comm: '/Applications/Antigravity.app/Contents/MacOS/Antigravity',
          args: '/Applications/Antigravity.app/Contents/MacOS/Antigravity'
        },
        {
          pid: dummyLs.pid as number,
          ppid: 1,
          comm: '/Applications/Antigravity.app/Contents/Resources/bin/language_server',
          args: '/Applications/Antigravity.app/Contents/Resources/bin/language_server --port 12345'
        },
        {
          pid: dummyCli.pid as number,
          ppid: 1,
          comm: '/Users/dev/.local/bin/agy',
          args: '/Users/dev/.local/bin/agy'
        },
        {
          pid: dummyRtc.pid as number,
          ppid: 1,
          comm: '/Applications/Antigravity.app/Contents/Resources/bin/agy-desktop-rtc',
          args: '/Applications/Antigravity.app/Contents/Resources/bin/agy-desktop-rtc'
        },
        {
          pid: dummyManager.pid as number,
          ppid: 1,
          comm: '/Applications/Antigravity Manager.app/Contents/MacOS/am-gui',
          args: '/Applications/Antigravity Manager.app/Contents/MacOS/am-gui'
        },
        {
          pid: dummyVsCode.pid as number,
          ppid: 1,
          comm: '/Applications/Visual Studio Code.app/Contents/MacOS/Electron',
          args: '/Applications/Visual Studio Code.app/Contents/MacOS/Electron'
        }
      ]
    });

    try {
      const rule: ShieldRule = {
        id: 'rule-gemini-antigravity',
        name: geminiPreset!.name,
        type: 'preset',
        presetKey: 'gemini',
        iconDataUrl: geminiPreset!.iconDataUrl,
        appPaths:
          geminiPreset!.appPaths.length > 0
            ? geminiPreset!.appPaths
            : ['Antigravity.app', 'Antigravity IDE.app', 'Antigravity Manager.app'],
        processes: geminiPreset!.processes,
        domains: geminiPreset!.domains
      };

      const frozen = await guard.enforce([rule], { 'rule-gemini-antigravity': false });
      const frozenPids = frozen['rule-gemini-antigravity'] || [];
      expect(frozenPids).toContain(dummyIde.pid);
      expect(frozenPids).toContain(dummyApp.pid);
      expect(frozenPids).toContain(dummyLs.pid);
      expect(frozenPids).toContain(dummyCli.pid);
      expect(frozenPids).toContain(dummyRtc.pid);
      expect(frozenPids).toContain(dummyManager.pid);
      expect(frozenPids).not.toContain(dummyVsCode.pid);

      // Verify DomainFirewall blocks Antigravity endpoints properly
      const mockHosts = path.join(tmpDir, 'hosts');
      fs.writeFileSync(mockHosts, '127.0.0.1 localhost\n', 'utf-8');
      const firewall = new DomainFirewall(mockHosts, true);
      await firewall.syncDomains([rule], { 'rule-gemini-antigravity': false });
      const blockedHosts = fs.readFileSync(mockHosts, 'utf-8');
      expect(blockedHosts).toContain('0.0.0.0 antigravity.google');
      expect(blockedHosts).toContain('0.0.0.0 www.antigravity.google');
      expect(blockedHosts).toContain('0.0.0.0 antigravity.goog');
      expect(blockedHosts).toContain('0.0.0.0 ai.google.dev');
      expect(blockedHosts).toContain('0.0.0.0 cloudcode-pa.googleapis.com');
      expect(blockedHosts).toContain('0.0.0.0 daily-cloudcode-pa.googleapis.com');
      expect(blockedHosts).toContain('0.0.0.0 aicode.googleapis.com');
      expect(blockedHosts).toContain('0.0.0.0 autopush-aicode.sandbox.googleapis.com');
      expect(blockedHosts).toContain('0.0.0.0 antigravity-unleash.goog');
      expect(blockedHosts).toContain(
        '0.0.0.0 antigravity-cli-auto-updater-974169037036.us-central1.run.app'
      );
    } finally {
      await guard.unfreezeAll();
      dummyIde.kill('SIGKILL');
      dummyApp.kill('SIGKILL');
      dummyLs.kill('SIGKILL');
      dummyCli.kill('SIGKILL');
      dummyRtc.kill('SIGKILL');
      dummyManager.kill('SIGKILL');
      dummyVsCode.kill('SIGKILL');
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('14. Fail-Closed IP Binding Defaults, Label Rename, Atomic setRuleIps, Security Hardening & Built Renderer', () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ipshield-ux-store-test-'));
    const configFile = path.join(tmpDir, 'config.json');
    const store = new Store(configFile, false);

    const claude = store.addRule({
      name: 'Claude',
      type: 'preset',
      presetKey: 'claude',
      iconDataUrl: BRAND_ICONS.claude,
      appPaths: ['/Applications/Claude.app'],
      processes: ['Claude'],
      domains: ['claude.ai']
    });
    const cursor = store.addRule({
      name: 'Cursor',
      type: 'preset',
      presetKey: 'cursor',
      iconDataUrl: BRAND_ICONS.cursor,
      appPaths: ['/Applications/Cursor.app'],
      processes: ['Cursor'],
      domains: ['cursor.com']
    });

    // 1. Fail-closed: adding an IP with explicit ruleIds: [] or omitted ruleIds attaches 0 rules
    store.addOrUpdateIp({ ip: '45.91.22.10', label: 'США #1', ruleIds: [] });
    store.addOrUpdateIp({ ip: '212.45.10.8', label: 'Офис' });

    expect(store.getState().ips.find(i => i.ip === '45.91.22.10')?.ruleIds).toEqual([]);
    expect(store.getState().ips.find(i => i.ip === '212.45.10.8')?.ruleIds).toEqual([]);

    // 2. Atomic setRuleIps: select subset, isolate other rules, ignore unknown ruleId/IP
    store.setRuleIps(cursor.id, ['45.91.22.10']);
    store.setRuleIps(claude.id, ['45.91.22.10', '212.45.10.8', '99.99.99.99']);
    expect(store.getState().ips.find(i => i.ip === '45.91.22.10')?.ruleIds).toEqual([
      cursor.id,
      claude.id
    ]);
    expect(store.getState().ips.find(i => i.ip === '212.45.10.8')?.ruleIds).toEqual([claude.id]);
    store.setRuleIps('non-existent-rule', ['45.91.22.10']);
    expect(store.getState().ips.find(i => i.ip === '45.91.22.10')?.ruleIds).toEqual([
      cursor.id,
      claude.id
    ]);

    // 3. Blocker regression: IPC-style validateAndSanitizeIpEntry + label-only rename MUST preserve ruleIds
    const renamePayload: { ip: string; label?: string; ruleIds?: string[] } = {
      ip: '45.91.22.10',
      label: 'США Основной'
    };
    const { valid: renameValid, entry: renameEntry } = validateAndSanitizeIpEntry(renamePayload);
    expect(renameValid).toBe(true);
    store.addOrUpdateIp({
      ip: renameEntry!.ip,
      label: typeof renamePayload.label === 'string' ? renameEntry!.label : undefined,
      ruleIds: Array.isArray(renamePayload.ruleIds) ? renameEntry!.ruleIds : undefined
    });
    const us1Renamed = store.getState().ips.find(i => i.ip === '45.91.22.10');
    expect(us1Renamed?.label).toBe('США Основной');
    expect(us1Renamed?.ruleIds).toEqual([cursor.id, claude.id]);

    // 4. toggleRuleOnIp rejects orphan/unknown ruleId
    store.toggleRuleOnIp('45.91.22.10', 'ghost-rule-id');
    expect(store.getState().ips.find(i => i.ip === '45.91.22.10')?.ruleIds).toEqual([
      cursor.id,
      claude.id
    ]);

    // 5. Explicit ruleIds replacement & clear-all
    store.addOrUpdateIp({ ip: '45.91.22.10', ruleIds: [claude.id, 'invalid-id'] });
    expect(store.getState().ips.find(i => i.ip === '45.91.22.10')?.ruleIds).toEqual([claude.id]);
    store.addOrUpdateIp({ ip: '45.91.22.10', ruleIds: [] });
    expect(store.getState().ips.find(i => i.ip === '45.91.22.10')?.ruleIds).toEqual([]);
    store.setRuleIps(claude.id, []);
    expect(store.getState().ips.every(i => !i.ruleIds.includes(claude.id))).toBe(true);

    // 6. Security High #1: System appPaths / .app / trailing slash deny-list & empty rule rejection
    expect(isDeniedSystemProcess('/System/Library/CoreServices/Finder.app')).toBe(true);
    expect(isDeniedSystemProcess('Finder.app')).toBe(true);
    expect(isDeniedSystemProcess('/System/')).toBe(true);
    expect(isDeniedSystemProcess('/')).toBe(true);
    expect(isDeniedSystemProcess('/Applications/')).toBe(true);
    expect(isDeniedSystemProcess('C:\\Windows\\')).toBe(true);
    expect(isDeniedSystemProcess('C:\\Windows\\explorer.exe\\')).toBe(true);
    expect(isDeniedSystemProcess('/Applications/Claude.app')).toBe(false);

    const maliciousAppPathRule = validateAndSanitizeRule({
      name: 'System DoS',
      type: 'app',
      appPaths: ['/System/Library/CoreServices/Finder.app', '/', '/System/'],
      processes: [],
      domains: []
    });
    expect(maliciousAppPathRule.valid).toBe(false);

    // 7. Security High #2: __proto__ / prototype pollution ID rejection & addRule unique ID guarantee
    const protoRule = validateAndSanitizeRule({
      id: '__proto__',
      name: 'Proto Test',
      type: 'domain',
      domains: ['example.com']
    });
    expect(protoRule.valid).toBe(true);
    expect(protoRule.rule?.id).not.toBe('__proto__');

    const dupRule = store.addRule({
      id: claude.id,
      name: 'Collision Attempt',
      type: 'domain',
      presetKey: null,
      iconDataUrl: null,
      appPaths: [],
      processes: [],
      domains: ['example.org']
    });
    expect(dupRule.id).not.toBe(claude.id);

    // 8. Security Low #5: Base64 SVG with <script> or <foreignObject> rejected; parseDomainInput works
    const evilB64Svg = `data:image/svg+xml;base64,${Buffer.from('<svg><script>alert(1)</script></svg>').toString('base64')}`;
    const evilForeignObjSvg = `data:image/svg+xml;base64,${Buffer.from('<svg><foreignObject></foreignObject></svg>').toString('base64')}`;
    expect(isSafeDataUrl(evilB64Svg)).toBe(false);
    expect(isSafeDataUrl(evilForeignObjSvg)).toBe(false);
    expect(parseDomainInput('https://crm.company.ru/login, api.company.ru')).toEqual([
      'crm.company.ru',
      'api.company.ru'
    ]);
    expect(parseDomainInput('bad domain!')).toBeNull();

    // 9. Verify built React renderer output is file:// & strict-CSP safe
    const builtHtmlPath = path.resolve(__dirname, '../../dist/renderer/index.html');
    expect(fs.existsSync(builtHtmlPath)).toBe(true);
    const html = fs.readFileSync(builtHtmlPath, 'utf-8');
    expect(html).toContain("default-src 'none'");
    expect(html).toContain("script-src 'self'");
    expect(html).toContain("connect-src 'none'");
    expect(html).not.toContain('unsafe-eval');
    expect(html).not.toContain('type="module"');
    expect(html).not.toContain('crossorigin');
    expect(html).toContain('./assets/app.js');
    expect(html).toContain('./assets/style.css');
    expect(fs.existsSync(path.resolve(__dirname, '../../dist/renderer/assets/app.js'))).toBe(true);
    expect(fs.existsSync(path.resolve(__dirname, '../../dist/renderer/assets/style.css'))).toBe(true);

    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it('15. StartupGuard OS Auto-Launch Detection, Migration, Fallback & Managed App Launch', async () => {
    const claudeRule: ShieldRule = {
      id: 'rule-claude',
      name: 'Claude',
      type: 'preset',
      presetKey: 'claude',
      iconDataUrl: BRAND_ICONS.claude,
      appPaths: ['/Applications/Claude.app'],
      processes: ['Claude', 'claude'],
      domains: ['claude.ai'],
      launchOnAllowedIp: true
    };
    const domainRule: ShieldRule = {
      id: 'rule-domain',
      name: 'Корп. админка',
      type: 'domain',
      presetKey: null,
      iconDataUrl: BRAND_ICONS.domain,
      appPaths: [],
      processes: [],
      domains: ['crm.company.ru']
    };

    let mockEntries: SystemAutoLaunchEntry[] = [
      {
        source: 'macos-login-item',
        id: 'Claude',
        name: 'Claude',
        targetPath: '/Applications/Claude.app'
      },
      {
        source: 'macos-login-item',
        id: 'IPShield',
        name: 'IPShield',
        targetPath: '/Applications/IPShield.app'
      },
      {
        source: 'macos-login-item',
        id: 'Raycast',
        name: 'Raycast',
        targetPath: '/Applications/Raycast.app'
      }
    ];

    // 1. Matching accuracy: matches Claude, ignores IPShield & unrelated apps & domain-only rules
    expect(matchRuleToSystemEntries(claudeRule, mockEntries)).toHaveLength(1);
    expect(matchRuleToSystemEntries(domainRule, mockEntries)).toHaveLength(0);
    expect(
      resolveLaunchableAppPath(
        claudeRule,
        'darwin',
        p => p === '/Applications/Claude.app'
      )
    ).toBe('/Applications/Claude.app');
    expect(resolveLaunchableAppPath(domainRule, 'darwin', () => true)).toBeNull();

    // 2. StartupGuard detection + programmatic migration
    const launchedPaths: string[] = [];
    let isClaudeRunning = false;
    const guard = new StartupGuard({
      platform: 'darwin',
      adapter: {
        listSystemEntries: async () => [...mockEntries],
        removeSystemEntry: async entry => {
          mockEntries = mockEntries.filter(e => e.id !== entry.id);
          return true;
        },
        isRuleRunning: async () => isClaudeRunning,
        launchAppPath: async appPath => {
          launchedPaths.push(appPath);
          return true;
        },
        pathExists: p => p === '/Applications/Claude.app'
      }
    });

    await guard.refreshSystemEntries(true);
    expect(guard.getSystemAutoLaunchMap([claudeRule, domainRule])).toEqual({
      'rule-claude': true,
      'rule-domain': false
    });

    const migrated = await guard.removeSystemAutoLaunchForRule(claudeRule);
    expect(migrated.removedCount).toBe(1);
    expect(migrated.remainingSystemAutoLaunch).toBe(false);
    expect(migrated.requiresManualAction).toBe(false);
    expect(guard.getSystemAutoLaunchMap([claudeRule])['rule-claude']).toBe(false);

    // 3. Managed app launch: blocked IP -> no launch; allowed IP -> launches once; repeated calls -> no duplicate
    const launchedWhileBlocked = await guard.launchManagedAppsIfNeeded([claudeRule], {
      'rule-claude': false
    });
    expect(launchedWhileBlocked).toEqual([]);
    expect(launchedPaths).toEqual([]);

    const launchedWhileAllowed = await guard.launchManagedAppsIfNeeded([claudeRule], {
      'rule-claude': true
    });
    expect(launchedWhileAllowed).toEqual(['rule-claude']);
    expect(launchedPaths).toEqual(['/Applications/Claude.app']);

    // Second enforcement cycle must not relaunch
    const launchedAgain = await guard.launchManagedAppsIfNeeded([claudeRule], {
      'rule-claude': true
    });
    expect(launchedAgain).toEqual([]);
    expect(launchedPaths).toHaveLength(1);

    // If app is already running after forgetRule, must mark session and skip launching
    guard.forgetRule('rule-claude');
    isClaudeRunning = true;
    const skippedRunning = await guard.launchManagedAppsIfNeeded([claudeRule], {
      'rule-claude': true
    });
    expect(skippedRunning).toEqual([]);
    expect(launchedPaths).toHaveLength(1);

    // 4. Restricted SMAppService fallback when OS refuses removal
    const restrictedGuard = new StartupGuard({
      platform: 'darwin',
      adapter: {
        listSystemEntries: async () => [
          {
            source: 'macos-login-item',
            id: 'Claude',
            name: 'Claude',
            targetPath: '/Applications/Claude.app'
          }
        ],
        removeSystemEntry: async () => false,
        pathExists: () => true
      }
    });
    const fallbackRes = await restrictedGuard.removeSystemAutoLaunchForRule(claudeRule);
    expect(fallbackRes.remainingSystemAutoLaunch).toBe(true);
    expect(fallbackRes.requiresManualAction).toBe(true);

    // 5. Store persistence & validation for launchOnAllowedIp
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ipshield-startup-store-'));
    const configFile = path.join(tmpDir, 'config.json');
    const store = new Store(configFile, false);
    const added = store.addRule({
      name: 'Claude',
      type: 'app',
      presetKey: null,
      iconDataUrl: BRAND_ICONS.claude,
      appPaths: ['/Applications/Claude.app'],
      processes: ['Claude'],
      domains: []
    });
    expect(added.launchOnAllowedIp).toBeUndefined();

    store.setRuleLaunchOnAllowedIp(added.id, true);
    const reloaded = new Store(configFile, false);
    expect(reloaded.getState().rules[0].launchOnAllowedIp).toBe(true);

    reloaded.setRuleLaunchOnAllowedIp(added.id, false);
    expect(reloaded.getState().rules[0].launchOnAllowedIp).toBeUndefined();

    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it('16. Codex & ChatGPT Preset Coverage (Desktop App, CLI, Daemon, Helpers & OpenAI Endpoints)', async () => {
    const detected = await scanAvailableApps();
    const codexPreset = detected.find(item => item.id === 'preset-codex');
    expect(codexPreset).toBeDefined();
    expect(codexPreset?.name).toBe('Codex & ChatGPT');
    expect(codexPreset?.presetKey).toBe('codex');
    expect(codexPreset?.iconDataUrl).toBe(BRAND_ICONS.codex);

    // Processes cover Codex Desktop, Codex CLI, helper daemons, ChatGPT Desktop
    for (const proc of [
      'Codex',
      'Codex.exe',
      'codex',
      'codex.exe',
      '@openai/codex',
      'codex-exec-server',
      'codex-exec-server.exe',
      'codex-code-mode-host',
      'codex-code-mode-host.exe',
      'codex-voice-host',
      'codex-voice-host.exe',
      'codex-responses-api-proxy',
      'ChatGPT',
      'ChatGPT.exe'
    ]) {
      expect(codexPreset?.processes).toContain(proc);
    }

    // All preset domains must be valid and cover OpenAI / ChatGPT / Codex endpoints
    expect(codexPreset!.domains.length).toBeGreaterThanOrEqual(20);
    for (const domain of codexPreset!.domains) {
      expect(normalizeAndValidateDomain(domain), `Domain ${domain} should be valid`).toBe(domain);
    }
    for (const expectedDomain of [
      'chatgpt.com',
      'www.chatgpt.com',
      'chat.openai.com',
      'ab.chatgpt.com',
      'ws.chatgpt.com',
      'realtime.chatgpt.com',
      'codex-cloud-backend.chatgpt.com',
      'codex-portals.api.openai.com',
      'openai.com',
      'www.openai.com',
      'api.openai.com',
      'platform.openai.com',
      'developers.openai.com',
      'auth.openai.com',
      'auth0.openai.com',
      'api.openai.org',
      'auth.api.openai.org',
      'platform.api.openai.org',
      'cdn.oaistatic.com',
      'persistent.oaistatic.com',
      'files.oaiusercontent.com'
    ]) {
      expect(codexPreset?.domains).toContain(expectedDomain);
    }
    // Must not block unrelated services
    expect(codexPreset?.domains).not.toContain('github.com');
    expect(codexPreset?.domains).not.toContain('api.github.com');

    // Default rule in store.ts stays in sync with preset-codex
    const defaultCodex = getDefaultRules().find(r => r.id === 'default-codex');
    expect(defaultCodex).toBeDefined();
    expect(defaultCodex?.processes).toEqual(codexPreset?.processes);
    expect(defaultCodex?.domains).toEqual(codexPreset?.domains);

    // Verify ProcessGuard freezes Codex CLI, app-server daemon, helper binaries, Codex.app & ChatGPT.app
    // without touching unrelated Electron apps or helpers with --codex-* flags
    const dummyCli = spawn(process.execPath, ['-e', 'setInterval(() => {}, 500)'], { stdio: 'ignore' });
    const dummyDaemon = spawn(process.execPath, ['-e', 'setInterval(() => {}, 500)'], { stdio: 'ignore' });
    const dummyExecServer = spawn(process.execPath, ['-e', 'setInterval(() => {}, 500)'], { stdio: 'ignore' });
    const dummyCodeHost = spawn(process.execPath, ['-e', 'setInterval(() => {}, 500)'], { stdio: 'ignore' });
    const dummyVoiceHost = spawn(process.execPath, ['-e', 'setInterval(() => {}, 500)'], { stdio: 'ignore' });
    const dummyCodexApp = spawn(process.execPath, ['-e', 'setInterval(() => {}, 500)'], { stdio: 'ignore' });
    const dummyChatGpt = spawn(process.execPath, ['-e', 'setInterval(() => {}, 500)'], { stdio: 'ignore' });
    const dummyCmuxCua = spawn(process.execPath, ['-e', 'setInterval(() => {}, 500)'], { stdio: 'ignore' });
    const dummyVsCode = spawn(process.execPath, ['-e', 'setInterval(() => {}, 500)'], { stdio: 'ignore' });

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ipshield-codex-test-'));
    const guard = new ProcessGuard({
      recoveryFilePath: path.join(tmpDir, 'recovery.json'),
      customProcessLister: async () => [
        {
          pid: dummyCli.pid as number,
          ppid: 1,
          comm: '/opt/homebrew/bi',
          args: '/opt/homebrew/bin/codex resume 01a1eebd -a never'
        },
        {
          pid: dummyDaemon.pid as number,
          ppid: 1,
          comm: '/Users/dev/.code',
          args: '/Users/dev/.codex/packages/app-server-daemon/releases/0.175.0-aarch64-apple-darwin/bin/codex app-server --listen unix://'
        },
        {
          pid: dummyExecServer.pid as number,
          ppid: 1,
          comm: '/opt/homebrew/Ca',
          args: '/opt/homebrew/Caskroom/codex/0.170.0/bin/codex-exec-server'
        },
        {
          pid: dummyCodeHost.pid as number,
          ppid: 1,
          comm: '/opt/homebrew/Ca',
          args: '/opt/homebrew/Caskroom/codex/0.170.0/bin/codex-code-mode-host'
        },
        {
          pid: dummyVoiceHost.pid as number,
          ppid: 1,
          comm: '/opt/homebrew/Ca',
          args: '/opt/homebrew/Caskroom/codex/0.170.0/codex-resources/voice/bin/codex-voice-host'
        },
        {
          pid: dummyCodexApp.pid as number,
          ppid: 1,
          comm: '/Applications/Co',
          args: '/Applications/Codex.app/Contents/MacOS/Electron'
        },
        {
          pid: dummyChatGpt.pid as number,
          ppid: 1,
          comm: '/Applications/Ch',
          args: '/Applications/ChatGPT.app/Contents/MacOS/ChatGPT'
        },
        {
          pid: dummyCmuxCua.pid as number,
          ppid: 1,
          comm: '/Users/dev/Libra',
          args: '/Users/dev/Library/Application Support/cmux/cmux-cua serve --codex-computer-use-compat'
        },
        {
          pid: dummyVsCode.pid as number,
          ppid: 1,
          comm: '/Applications/Vi',
          args: '/Applications/Visual Studio Code.app/Contents/MacOS/Electron'
        }
      ]
    });

    try {
      const rule: ShieldRule = {
        id: 'rule-codex-chatgpt',
        name: codexPreset!.name,
        type: 'preset',
        presetKey: 'codex',
        iconDataUrl: codexPreset!.iconDataUrl,
        appPaths:
          codexPreset!.appPaths.length > 0
            ? codexPreset!.appPaths
            : ['Codex.app', 'ChatGPT.app'],
        processes: codexPreset!.processes,
        domains: codexPreset!.domains
      };

      const frozen = await guard.enforce([rule], { 'rule-codex-chatgpt': false });
      const frozenPids = frozen['rule-codex-chatgpt'] || [];
      expect(frozenPids).toContain(dummyCli.pid);
      expect(frozenPids).toContain(dummyDaemon.pid);
      expect(frozenPids).toContain(dummyExecServer.pid);
      expect(frozenPids).toContain(dummyCodeHost.pid);
      expect(frozenPids).toContain(dummyVoiceHost.pid);
      expect(frozenPids).toContain(dummyCodexApp.pid);
      expect(frozenPids).toContain(dummyChatGpt.pid);
      expect(frozenPids).not.toContain(dummyCmuxCua.pid);
      expect(frozenPids).not.toContain(dummyVsCode.pid);

      // Verify DomainFirewall blocks OpenAI / Codex endpoints properly
      const mockHosts = path.join(tmpDir, 'hosts');
      fs.writeFileSync(mockHosts, '127.0.0.1 localhost\n', 'utf-8');
      const firewall = new DomainFirewall(mockHosts, true);
      await firewall.syncDomains([rule], { 'rule-codex-chatgpt': false });
      const blockedHosts = fs.readFileSync(mockHosts, 'utf-8');
      expect(blockedHosts).toContain('0.0.0.0 chatgpt.com');
      expect(blockedHosts).toContain('0.0.0.0 ab.chatgpt.com');
      expect(blockedHosts).toContain('0.0.0.0 codex-cloud-backend.chatgpt.com');
      expect(blockedHosts).toContain('0.0.0.0 codex-portals.api.openai.com');
      expect(blockedHosts).toContain('0.0.0.0 api.openai.com');
      expect(blockedHosts).toContain('0.0.0.0 api.openai.org');
      expect(blockedHosts).toContain('0.0.0.0 auth.api.openai.org');
      expect(blockedHosts).toContain('0.0.0.0 persistent.oaistatic.com');
    } finally {
      await guard.unfreezeAll();
      dummyCli.kill('SIGKILL');
      dummyDaemon.kill('SIGKILL');
      dummyExecServer.kill('SIGKILL');
      dummyCodeHost.kill('SIGKILL');
      dummyVoiceHost.kill('SIGKILL');
      dummyCodexApp.kill('SIGKILL');
      dummyChatGpt.kill('SIGKILL');
      dummyCmuxCua.kill('SIGKILL');
      dummyVsCode.kill('SIGKILL');
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('17. Shared Constants, Status Summary, Preset Consistency & Updater Guardrails', async () => {
    // 1. Every PRESET_DEFINITION key must be registered in PRESET_KEYS and accepted by validateAndSanitizeRule
    expect(PRESET_DEFINITIONS.map(p => p.presetKey)).toEqual([...PRESET_KEYS]);
    for (const preset of PRESET_DEFINITIONS) {
      const { valid, rule } = validateAndSanitizeRule({
        name: preset.shortName,
        type: 'preset',
        presetKey: preset.presetKey,
        iconDataUrl: preset.defaultIcon,
        appPaths: [],
        processes: preset.processes,
        domains: preset.domains
      });
      expect(valid).toBe(true);
      expect(rule?.presetKey).toBe(preset.presetKey);
    }

    // 2. IPC_CHANNELS must have unique channel identifiers
    const channelValues = Object.values(IPC_CHANNELS);
    expect(new Set(channelValues).size).toBe(channelValues.length);

    // 3. isRuleAllowed must be prototype-safe
    expect(isRuleAllowed({ r1: true }, 'r1')).toBe(true);
    expect(isRuleAllowed({ r1: false }, 'r1')).toBe(false);
    expect(isRuleAllowed({}, 'toString')).toBe(false);
    expect(isRuleAllowed({}, '__proto__')).toBe(false);

    // 4. computeShieldSummary must agree across all 4 states
    expect(computeShieldSummary([], {}).state).toBe('idle');
    expect(computeShieldSummary([], {}).statusText).toBe('Нет правил');

    const rules = [{ id: 'a' }, { id: 'b' }];
    expect(computeShieldSummary(rules, { a: { allowed: true }, b: { allowed: true } })).toMatchObject({
      state: 'open',
      openCount: 2,
      totalRules: 2,
      statusText: 'Активен'
    });
    expect(computeShieldSummary(rules, { a: { allowed: true }, b: { allowed: false } })).toMatchObject({
      state: 'partial',
      openCount: 1,
      totalRules: 2,
      statusText: 'Открыто 1 из 2'
    });
    expect(computeShieldSummary(rules, { a: { allowed: false }, b: { allowed: false } })).toMatchObject({
      state: 'blocked',
      openCount: 0,
      totalRules: 2,
      statusText: 'Заблокировано'
    });

    // 5. AppUpdater.applyUpdateAndRestart returns false & skips cleanup when phase !== 'ready'
    const updater = new AppUpdater({ currentVersion: '1.0.6' });
    let cleanupCalled = false;
    const applied = await updater.applyUpdateAndRestart(async () => {
      cleanupCalled = true;
    });
    expect(applied).toBe(false);
    expect(cleanupCalled).toBe(false);
  });

  it('18. Sandboxed Preload Bundle Integrity (no relative require() calls)', async () => {
    const repoRoot = path.resolve(__dirname, '../..');
    const preloadDistPath = path.join(repoRoot, 'dist/main/preload.js');

    if (!fs.existsSync(preloadDistPath)) {
      const { build } = await import('vite');
      await build({
        configFile: path.join(repoRoot, 'vite.preload.config.mts'),
        logLevel: 'silent'
      });
    }

    expect(fs.existsSync(preloadDistPath)).toBe(true);
    const code = fs.readFileSync(preloadDistPath, 'utf-8');

    // Electron sandboxed preloads only allow built-in/electron modules, never relative local requires
    const requireCalls = [...code.matchAll(/\brequire\(\s*['"]([^'"]+)['"]\s*\)/g)].map(m => m[1]);
    expect(requireCalls.length).toBeGreaterThan(0);
    const allowedModules = new Set(['electron', 'events', 'timers', 'url']);
    for (const mod of requireCalls) {
      expect(allowedModules.has(mod)).toBe(true);
    }

    // All IPC channels must be inlined in the bundled preload script
    for (const channel of Object.values(IPC_CHANNELS)) {
      expect(code).toContain(channel);
    }
  });
});

