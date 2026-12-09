import path from 'path';
import fs from 'fs';
import { pathToFileURL } from 'url';
import { app, BrowserWindow, ipcMain, Menu, nativeImage, session, shell, Tray } from 'electron';
import { Store } from './store';
import { IpMonitor } from './ipMonitor';
import { ProcessGuard } from './processGuard';
import { DomainFirewall } from './domainFirewall';
import { AppUpdater } from './updater';
import { AutoLaunchManager } from './autoLaunch';
import { StartupGuard } from './startupGuard';
import { scanAvailableApps } from './appScanner';
import { RuleRuntimeStatus, RuntimeSnapshot, ShieldRule } from '../shared/types';
import { IPC_CHANNELS, SHIELD_TRAY_COLORS, TIMING } from '../shared/constants';
import { computeShieldSummary, isRuleAllowed } from '../shared/status';
import {
  validateAndSanitizeRule,
  validateAndSanitizeIpEntry
} from '../shared/validation';

const ICON_PNG_PATH = path.join(__dirname, '../../assets/icon.png');

if (app && typeof app.setName === 'function') {
  app.setName('IPShield');
}

if (app && typeof app.requestSingleInstanceLock === 'function') {
  const gotTheLock = app.requestSingleInstanceLock();
  if (!gotTheLock) {
    app.quit();
  } else {
    app.on('second-instance', () => {
      showMainWindow();
    });
  }
}

let tray: Tray | null = null;
let mainWindow: BrowserWindow | null = null;
let isQuitting = false;

const store = new Store();
const autoLaunchManager = new AutoLaunchManager(store);
const startupGuard = new StartupGuard();
const ipMonitor = new IpMonitor(() => store.getState().ips.map(e => e.ip));
const processGuard = new ProcessGuard();
const domainFirewall = new DomainFirewall();
const appUpdater = new AppUpdater({
  currentVersion: app && typeof app.getVersion === 'function' ? app.getVersion() : undefined
});

let cachedFrozenByRule: Record<string, number[]> = {};
let enforceTimer: NodeJS.Timeout | null = null;
let enforceInFlight: Promise<RuntimeSnapshot> | null = null;
let pendingEnforce: { forceBroadcast: boolean } | null = null;
let lastBroadcastSignature = '';
let lastTraySignature = '';
let pendingLoginItemsRecheck = false;

/**
 * Generates a crisp Retina 36x36 (@2x -> 18x18pt) Shield icon for the Menu Bar / System Tray,
 * colored dynamically (Green / Amber / Red) based on protection status.
 */
function createShieldTrayIcon(colorHex: string): Electron.NativeImage {
  const size = 36;
  const buf = Buffer.alloc(size * size * 4, 0);

  const hex = colorHex.replace('#', '');
  const r = parseInt(hex.slice(0, 2), 16) || 56;
  const g = parseInt(hex.slice(2, 4), 16) || 189;
  const b = parseInt(hex.slice(4, 6), 16) || 248;

  const setPixel = (x: number, y: number, alpha: number) => {
    if (x < 0 || x >= size || y < 0 || y >= size || alpha <= 0) return;
    const a = Math.min(1, Math.max(0, alpha));
    const idx = (y * size + x) * 4;
    buf[idx] = Math.round(b * a);
    buf[idx + 1] = Math.round(g * a);
    buf[idx + 2] = Math.round(r * a);
    buf[idx + 3] = Math.round(a * 255);
  };

  // Classic heraldic shield SDF:
  // Top y = 4, bottom tip y = 32, center x = 17.5
  const shieldSignedDistance = (px: number, py: number): number => {
    const cx = 17.5;
    const topY = 4.5;
    const botY = 31.5;

    if (py < topY - 2 || py > botY + 2) {
      return Math.max(topY - py, py - botY);
    }

    const t = Math.max(0, Math.min(1, (py - topY) / (botY - topY)));
    // Shield half-width profile: wide at top (12.5px), curving smoothly to a point (0px) at bottom
    const halfWidth = 12.5 * Math.pow(1 - Math.pow(t, 1.85), 0.72);
    const dx = Math.abs(px - cx) - halfWidth;

    // Slight arch on the top edge
    const topArch = topY + 1.2 * Math.pow(Math.abs(px - cx) / 12.5, 2);
    const dyTop = topArch - py;
    const dyBot = py - botY;

    return Math.max(dx, dyTop, dyBot);
  };

  for (let y = 0; y < size; y++) {
    for (let x = 0; x < size; x++) {
      const d = shieldSignedDistance(x, y);
      if (d <= 0.8) {
        // Anti-aliased outer edge
        const edgeCoverage = Math.min(1, Math.max(0, 0.8 - d));

        // Outer border thickness ~ 2.4px
        const isBorder = d >= -2.4;
        // Inner vertical half-shield highlight (classic security shield split)
        const isRightHalfInner = d < -4.2 && x >= 17.5;

        let alpha = 0;
        if (isBorder) {
          alpha = 0.98 * edgeCoverage;
        } else if (isRightHalfInner) {
          alpha = 0.78;
        } else {
          alpha = 0.28;
        }

        setPixel(x, y, alpha);
      }
    }
  }

  return nativeImage.createFromBitmap(buf, {
    width: size,
    height: size,
    scaleFactor: 2.0
  });
}

function computeAllowedMap(currentIp: string): Record<string, boolean> {
  const { rules, ips } = store.getState();
  const map: Record<string, boolean> = Object.create(null);
  const matchedIpEntry = ips.find(item => item.ip === currentIp);

  for (const rule of rules) {
    if (matchedIpEntry && matchedIpEntry.ruleIds.includes(rule.id)) {
      map[rule.id] = true;
    } else {
      map[rule.id] = false;
    }
  }
  return map;
}

function buildSnapshot(): RuntimeSnapshot {
  const { rules, ips } = store.getState();
  const currentIp = ipMonitor.getCurrentIp();
  const allowedMap = computeAllowedMap(currentIp);
  const systemAutoLaunchMap = startupGuard.getSystemAutoLaunchMap(rules);
  const ruleStatuses: Record<string, RuleRuntimeStatus> = Object.create(null);

  for (const r of rules) {
    ruleStatuses[r.id] = {
      ruleId: r.id,
      allowed: isRuleAllowed(allowedMap, r.id),
      frozenPids: cachedFrozenByRule[r.id] || [],
      systemAutoLaunch: Boolean(systemAutoLaunchMap[r.id]),
      canAutoLaunch: startupGuard.canLaunchRule(r)
    };
  }

  return {
    currentIp,
    ipChecking: ipMonitor.isBusy(),
    lastCheckedAt: Date.now(),
    rules,
    ips,
    ruleStatuses,
    firewallElevated: domainFirewall.isElevated(),
    firewallError: domainFirewall.getLastError(),
    processGuardError: processGuard.getLastError(),
    update: appUpdater.getStatus(),
    autoLaunch: autoLaunchManager.isEnabled()
  };
}

function updateTrayAppearance(snapshot: RuntimeSnapshot): void {
  if (!tray) return;

  const summary = computeShieldSummary(snapshot.rules, snapshot.ruleStatuses);
  const color = summary.trayColor;
  const statusText = summary.statusText;

  const autoLaunchEnabled = autoLaunchManager.isEnabled();
  const traySignature = `${color}|${statusText}|${snapshot.currentIp}|${snapshot.firewallElevated}|${autoLaunchEnabled}`;
  if (traySignature === lastTraySignature) {
    return;
  }
  lastTraySignature = traySignature;

  try {
    tray.setImage(createShieldTrayIcon(color));
  } catch {
    // ignore
  }

  if (process.platform === 'darwin') {
    tray.setTitle('');
  }
  tray.setToolTip(`IPShield • ${statusText} (${snapshot.currentIp})`);

  const menuTemplate: Electron.MenuItemConstructorOptions[] = [
    {
      label: statusText,
      enabled: false
    },
    {
      label: `IP: ${snapshot.currentIp}`,
      enabled: false
    },
    { type: 'separator' },
    {
      label: 'Открыть IPShield',
      click: () => {
        void ipMonitor.checkNow(true, true).then(() => runEnforcementCycle());
        showMainWindow();
      }
    },
    {
      label: 'Автозапуск при старте системы',
      type: 'checkbox',
      checked: autoLaunchEnabled,
      click: menuItem => {
        autoLaunchManager.setEnabled(menuItem.checked);
        broadcastSnapshot(true);
      }
    },
    {
      label: 'Проверить обновления',
      click: () => {
        showMainWindow();
        void appUpdater.checkForUpdates(true).then(() => broadcastSnapshot(true));
      }
    }
  ];

  if (snapshot.firewallElevated) {
    menuTemplate.push({
      label: 'Отозвать разрешение',
      click: () => {
        void domainFirewall.revokeElevation().then(() => runEnforcementCycle(true));
      }
    });
  }

  menuTemplate.push(
    { type: 'separator' },
    {
      label: 'Выйти',
      accelerator: process.platform === 'darwin' ? 'Command+Q' : 'Ctrl+Q',
      click: () => {
        void shutdown();
      }
    }
  );

  const contextMenu = Menu.buildFromTemplate(menuTemplate);

  tray.setContextMenu(contextMenu);
}

function getSnapshotSignature(snapshot: RuntimeSnapshot): string {
  // Avoid serializing multi-KB base64 iconDataUrl blobs every 1.5s
  const compactRules = snapshot.rules.map(r => ({
    id: r.id,
    name: r.name,
    type: r.type,
    presetKey: r.presetKey,
    iconLen: r.iconDataUrl?.length ?? 0,
    appPaths: r.appPaths,
    processes: r.processes,
    domains: r.domains,
    launchOnAllowedIp: Boolean(r.launchOnAllowedIp)
  }));
  return JSON.stringify({
    currentIp: snapshot.currentIp,
    ipChecking: snapshot.ipChecking,
    rules: compactRules,
    ips: snapshot.ips,
    ruleStatuses: snapshot.ruleStatuses,
    firewallElevated: snapshot.firewallElevated,
    firewallError: snapshot.firewallError,
    processGuardError: snapshot.processGuardError,
    update: snapshot.update,
    autoLaunch: snapshot.autoLaunch
  });
}

function broadcastSnapshot(force: boolean = false): RuntimeSnapshot {
  const snapshot = buildSnapshot();
  updateTrayAppearance(snapshot);

  const sig = getSnapshotSignature(snapshot);
  if (!force && sig === lastBroadcastSignature) {
    return snapshot;
  }
  lastBroadcastSignature = sig;

  if (mainWindow && !mainWindow.isDestroyed() && !mainWindow.webContents.isDestroyed()) {
    try {
      if (!mainWindow.webContents.isLoadingMainFrame()) {
        mainWindow.webContents.send(IPC_CHANNELS.SNAPSHOT_UPDATE, snapshot);
      }
    } catch {
      // Ignore if renderer frame is not ready yet
    }
  }
  return snapshot;
}

async function executeEnforcementPass(forceBroadcast: boolean): Promise<RuntimeSnapshot> {
  const { rules, settings } = store.getState();
  const currentIp = ipMonitor.getCurrentIp();
  const allowedMap = computeAllowedMap(currentIp);

  // Exclude current Electron application and helper processes by PID (S-5)
  const selfPids: number[] = [process.pid];
  try {
    const metrics = app.getAppMetrics();
    for (const m of metrics) {
      if (m.pid > 0) selfPids.push(m.pid);
    }
  } catch {
    // ignore
  }
  processGuard.setIgnoredPids(selfPids);

  if (settings.processGuardEnabled !== false) {
    cachedFrozenByRule = await processGuard.enforce(rules, allowedMap);
  } else {
    await processGuard.unfreezeAll();
    cachedFrozenByRule = {};
  }

  if (settings.domainFirewallEnabled !== false) {
    await domainFirewall.syncDomains(rules, allowedMap);
  } else {
    await domainFirewall.clearAllBlocks();
  }

  // Launch managed apps only after processes are unfrozen and domains are allowed
  void startupGuard.launchManagedAppsIfNeeded(rules, allowedMap).catch(() => {});

  // Keep OS autostart detection fresh on its own TTL without blocking enforcement
  void startupGuard.refreshSystemEntries(false).then(() => broadcastSnapshot());

  return broadcastSnapshot(forceBroadcast);
}

/**
 * Serializes and coalesces concurrent enforcement cycles triggered by the periodic timer,
 * IP changes, and IPC mutations so cachedFrozenByRule and hosts writes never race.
 */
async function runEnforcementCycle(forceBroadcast: boolean = false): Promise<RuntimeSnapshot> {
  if (enforceInFlight) {
    pendingEnforce = {
      forceBroadcast: Boolean(pendingEnforce?.forceBroadcast || forceBroadcast)
    };
    return enforceInFlight;
  }

  const runner = (async (): Promise<RuntimeSnapshot> => {
    let nextForce = forceBroadcast;
    let latestSnapshot = await executeEnforcementPass(nextForce);

    while (pendingEnforce) {
      nextForce = pendingEnforce.forceBroadcast;
      pendingEnforce = null;
      latestSnapshot = await executeEnforcementPass(nextForce);
    }
    return latestSnapshot;
  })();

  enforceInFlight = runner;
  try {
    return await runner;
  } finally {
    if (enforceInFlight === runner) {
      enforceInFlight = null;
    }
  }
}

const expectedRendererHref = pathToFileURL(path.join(__dirname, '../renderer/index.html')).href;

function isAuthorizedSender(event: Electron.IpcMainInvokeEvent): boolean {
  if (!mainWindow || event.senderFrame !== mainWindow.webContents.mainFrame) {
    return false;
  }
  const url = (event.senderFrame?.url || '').split(/[?#]/)[0];
  // Strictly compare against the exact file URL of our renderer index.html (S-3)
  return url === expectedRendererHref;
}

function createMainWindow(): void {
  const isMac = process.platform === 'darwin';
  const isWin = process.platform === 'win32';

  mainWindow = new BrowserWindow({
    width: 440,
    height: 600,
    minWidth: 380,
    minHeight: 480,
    show: false,
    title: 'IPShield',
    icon: fs.existsSync(ICON_PNG_PATH) ? ICON_PNG_PATH : undefined,
    titleBarStyle: isMac ? 'hiddenInset' : 'default',
    trafficLightPosition: isMac ? { x: 14, y: 14 } : undefined,
    transparent: isMac,
    resizable: true,
    minimizable: true,
    maximizable: true,
    fullscreenable: true,
    closable: true,
    hasShadow: true,
    vibrancy: isMac ? 'under-window' : undefined,
    visualEffectState: isMac ? 'active' : undefined,
    backgroundMaterial: isWin ? 'acrylic' : undefined,
    backgroundColor: isMac ? '#00000000' : '#0d121c',
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
      webSecurity: true
    }
  });

  if (isWin) {
    mainWindow.setMenuBarVisibility(false);
  }

  // Prevent arbitrary navigation away from renderer (S-4)
  mainWindow.webContents.on('will-navigate', event => {
    event.preventDefault();
  });

  // Block opening external windows / popups from renderer (S-4)
  mainWindow.webContents.setWindowOpenHandler(() => {
    return { action: 'deny' };
  });

  const htmlPath = path.join(__dirname, '../renderer/index.html');
  void mainWindow.loadFile(htmlPath);

  // Clicking the native Close button hides the window to Tray instead of stopping protection
  mainWindow.on('close', event => {
    if (!isQuitting && mainWindow) {
      event.preventDefault();
      mainWindow.hide();
    }
  });

  const isPackaged = app && typeof app.isPackaged === 'boolean' ? app.isPackaged : false;
  const loginSettings = typeof app.getLoginItemSettings === 'function' ? app.getLoginItemSettings() : null;
  const wasOpenedAtLogin = Boolean(
    loginSettings?.wasOpenedAtLogin || (loginSettings as Record<string, unknown> | null)?.wasOpenedAsHidden
  );
  const isStartedAtLogin = process.argv.includes('--hidden') || (isPackaged && wasOpenedAtLogin);

  mainWindow.once('ready-to-show', () => {
    if (!isStartedAtLogin) {
      showMainWindow();
    }
    broadcastSnapshot();
  });

  // Re-check OS login items when returning from macOS/Windows System Settings or if a conflict is active
  mainWindow.on('focus', () => {
    const hasActiveConflict = Object.values(
      startupGuard.getSystemAutoLaunchMap(store.getState().rules)
    ).some(Boolean);
    const shouldForce = pendingLoginItemsRecheck || hasActiveConflict;
    pendingLoginItemsRecheck = false;
    void startupGuard.refreshSystemEntries(shouldForce).then(() => broadcastSnapshot());
  });
}

function showMainWindow(): void {
  if (!mainWindow) return;
  if (mainWindow.isMinimized()) {
    mainWindow.restore();
  }
  mainWindow.show();
  mainWindow.focus();
}

function setupIpcHandlers(): void {
  ipcMain.handle(IPC_CHANNELS.GET_SNAPSHOT, async event => {
    if (!isAuthorizedSender(event)) throw new Error('Unauthorized sender');
    return buildSnapshot();
  });

  ipcMain.handle(IPC_CHANNELS.SCAN_APPS, async event => {
    if (!isAuthorizedSender(event)) throw new Error('Unauthorized sender');
    return scanAvailableApps();
  });

  ipcMain.handle(IPC_CHANNELS.ADD_RULE, async (event, ruleInput: Omit<ShieldRule, 'id'>) => {
    if (!isAuthorizedSender(event)) throw new Error('Unauthorized sender');
    const safeInput =
      ruleInput && typeof ruleInput === 'object' ? { ...ruleInput, id: undefined } : ruleInput;
    const { valid, rule, error } = validateAndSanitizeRule(safeInput);
    if (!valid || !rule) {
      throw new Error(error || 'Некорректные параметры правила');
    }
    store.addRule(rule);
    return runEnforcementCycle();
  });

  ipcMain.handle(IPC_CHANNELS.UPDATE_RULE, async (event, rule: ShieldRule) => {
    if (!isAuthorizedSender(event)) throw new Error('Unauthorized sender');
    const { valid, rule: cleanRule, error } = validateAndSanitizeRule(rule);
    if (!valid || !cleanRule) {
      throw new Error(error || 'Некорректные параметры обновления правила');
    }
    store.updateRule(cleanRule);
    return runEnforcementCycle();
  });

  ipcMain.handle(IPC_CHANNELS.REMOVE_RULE, async (event, ruleId: string) => {
    if (!isAuthorizedSender(event)) throw new Error('Unauthorized sender');
    if (typeof ruleId === 'string' && ruleId.trim()) {
      const cleanId = ruleId.trim();
      store.removeRule(cleanId);
      startupGuard.forgetRule(cleanId);
    }
    return runEnforcementCycle();
  });

  ipcMain.handle(
    IPC_CHANNELS.ADD_OR_UPDATE_IP,
    async (event, payload: { ip: string; label?: string; ruleIds?: string[] }) => {
      if (!isAuthorizedSender(event)) throw new Error('Unauthorized sender');
      const { valid, entry, error } = validateAndSanitizeIpEntry(payload);
      if (!valid || !entry) {
        throw new Error(error || 'Некорректный IP-адрес');
      }
      // Preserve explicit presence of optional fields so label-only rename never clears ruleIds
      store.addOrUpdateIp({
        ip: entry.ip,
        label: typeof payload?.label === 'string' ? entry.label : undefined,
        ruleIds: Array.isArray(payload?.ruleIds) ? entry.ruleIds : undefined
      });
      return runEnforcementCycle();
    }
  );

  ipcMain.handle(IPC_CHANNELS.TOGGLE_RULE_ON_IP, async (event, ip: string, ruleId: string) => {
    if (!isAuthorizedSender(event)) throw new Error('Unauthorized sender');
    if (typeof ip === 'string' && typeof ruleId === 'string') {
      store.toggleRuleOnIp(ip, ruleId);
    }
    return runEnforcementCycle();
  });

  ipcMain.handle(IPC_CHANNELS.SET_RULE_IPS, async (event, ruleId: string, ips: string[]) => {
    if (!isAuthorizedSender(event)) throw new Error('Unauthorized sender');
    if (typeof ruleId === 'string' && Array.isArray(ips)) {
      store.setRuleIps(ruleId, ips);
    }
    return runEnforcementCycle();
  });

  ipcMain.handle(IPC_CHANNELS.REMOVE_IP, async (event, ip: string) => {
    if (!isAuthorizedSender(event)) throw new Error('Unauthorized sender');
    if (typeof ip === 'string') {
      store.removeIp(ip);
    }
    return runEnforcementCycle();
  });

  ipcMain.handle(IPC_CHANNELS.REFRESH_IP, async event => {
    if (!isAuthorizedSender(event)) throw new Error('Unauthorized sender');
    await ipMonitor.checkNow(true, true);
    return runEnforcementCycle();
  });

  ipcMain.handle(IPC_CHANNELS.ENABLE_FIREWALL_ACCESS, async event => {
    if (!isAuthorizedSender(event)) throw new Error('Unauthorized sender');
    await domainFirewall.requestOneTimeElevation();
    return runEnforcementCycle();
  });

  ipcMain.handle(IPC_CHANNELS.REVOKE_FIREWALL_ACCESS, async event => {
    if (!isAuthorizedSender(event)) throw new Error('Unauthorized sender');
    await domainFirewall.revokeElevation();
    return runEnforcementCycle();
  });

  ipcMain.handle(IPC_CHANNELS.CHECK_FOR_UPDATES, async event => {
    if (!isAuthorizedSender(event)) throw new Error('Unauthorized sender');
    await appUpdater.checkForUpdates(true);
    return broadcastSnapshot(true);
  });

  ipcMain.handle(IPC_CHANNELS.START_UPDATE, async event => {
    if (!isAuthorizedSender(event)) throw new Error('Unauthorized sender');
    void appUpdater.startDownload();
    return broadcastSnapshot(true);
  });

  ipcMain.handle(IPC_CHANNELS.APPLY_UPDATE, async event => {
    if (!isAuthorizedSender(event)) throw new Error('Unauthorized sender');
    const applied = await appUpdater.applyUpdateAndRestart(async () => {
      await cleanupBeforeExit();
    });
    if (applied) {
      app.quit();
    }
  });

  ipcMain.handle(IPC_CHANNELS.DISMISS_UPDATE, async event => {
    if (!isAuthorizedSender(event)) throw new Error('Unauthorized sender');
    appUpdater.dismissUpdate();
    return broadcastSnapshot(true);
  });

  ipcMain.handle(IPC_CHANNELS.OPEN_RELEASE_URL, async event => {
    if (!isAuthorizedSender(event)) throw new Error('Unauthorized sender');
    const url = appUpdater.getStatus().releaseUrl;
    if (url && /^https:\/\/github\.com\//i.test(url)) {
      await shell.openExternal(url);
    }
  });

  ipcMain.handle(IPC_CHANNELS.SET_AUTO_LAUNCH, async (event, enabled: boolean) => {
    if (!isAuthorizedSender(event)) throw new Error('Unauthorized sender');
    autoLaunchManager.setEnabled(Boolean(enabled));
    return broadcastSnapshot(true);
  });

  ipcMain.handle(IPC_CHANNELS.TOGGLE_AUTO_LAUNCH, async event => {
    if (!isAuthorizedSender(event)) throw new Error('Unauthorized sender');
    autoLaunchManager.toggle();
    return broadcastSnapshot(true);
  });

  ipcMain.handle(
    IPC_CHANNELS.SET_RULE_LAUNCH_ON_ALLOWED_IP,
    async (event, ruleId: string, enabled: boolean) => {
      if (!isAuthorizedSender(event)) throw new Error('Unauthorized sender');
      if (typeof ruleId === 'string' && ruleId.trim()) {
        store.setRuleLaunchOnAllowedIp(ruleId.trim(), Boolean(enabled));
      }
      return runEnforcementCycle(true);
    }
  );

  ipcMain.handle(IPC_CHANNELS.MIGRATE_RULE_AUTO_LAUNCH, async (event, ruleId: string) => {
    if (!isAuthorizedSender(event)) throw new Error('Unauthorized sender');
    if (typeof ruleId !== 'string' || !ruleId.trim()) {
      throw new Error('Некорректный идентификатор правила');
    }
    const cleanId = ruleId.trim();
    const rule = store.getState().rules.find(r => r.id === cleanId);
    if (!rule) {
      throw new Error('Правило не найдено');
    }

    const result = await startupGuard.removeSystemAutoLaunchForRule(rule);
    store.setRuleLaunchOnAllowedIp(cleanId, true);
    const snapshot = await runEnforcementCycle(true);

    return {
      snapshot,
      removedCount: result.removedCount,
      remainingSystemAutoLaunch: result.remainingSystemAutoLaunch,
      requiresManualAction: result.requiresManualAction
    };
  });

  ipcMain.handle(IPC_CHANNELS.OPEN_SYSTEM_LOGIN_ITEMS, async event => {
    if (!isAuthorizedSender(event)) throw new Error('Unauthorized sender');
    pendingLoginItemsRecheck = true;
    return startupGuard.openSystemLoginItems();
  });

  ipcMain.handle(IPC_CHANNELS.QUIT_APP, async event => {
    if (!isAuthorizedSender(event)) throw new Error('Unauthorized sender');
    await shutdown();
  });
}

let isShuttingDown = false;
async function cleanupBeforeExit(): Promise<void> {
  if ( isShuttingDown ) return;
  isShuttingDown = true;
  isQuitting = true;

  if (enforceTimer) {
    clearInterval(enforceTimer);
    enforceTimer = null;
  }
  ipMonitor.stop();
  appUpdater.stop();

  try {
    await processGuard.unfreezeAll();
  } catch (err) {
    console.error('[Main] Failed to unfreeze processes on shutdown:', err);
  }

  try {
    await domainFirewall.clearAllBlocks();
  } catch (err) {
    console.error('[Main] Failed to clear hosts blocks on shutdown:', err);
  }
}

async function shutdown(): Promise<void> {
  if (isShuttingDown) return;
  await cleanupBeforeExit();
  app.quit();
}

app.whenReady().then(() => {
  if (session?.defaultSession?.setPermissionRequestHandler) {
    session.defaultSession.setPermissionRequestHandler((_webContents, _permission, callback) => {
      callback(false);
    });
  }

  if (process.platform === 'darwin' && app.dock && fs.existsSync(ICON_PNG_PATH)) {
    try {
      app.dock.setIcon(ICON_PNG_PATH);
    } catch {
      // ignore
    }
  }

  tray = new Tray(createShieldTrayIcon(SHIELD_TRAY_COLORS.IDLE));
  if (process.platform !== 'darwin') {
    tray.on('click', () => {
      showMainWindow();
    });
  }
  autoLaunchManager.init();
  setupIpcHandlers();
  createMainWindow();

  appUpdater.onStatusChange(() => {
    broadcastSnapshot(true);
  });
  appUpdater.start();

  const configuredPollMs = store.getState().settings.checkIntervalMs;
  const pollIntervalMs =
    typeof configuredPollMs === 'number' && Number.isFinite(configuredPollMs)
      ? Math.max(TIMING.MIN_IP_POLL_MS, Math.min(TIMING.MAX_IP_POLL_MS, configuredPollMs))
      : TIMING.DEFAULT_IP_POLL_MS;

  ipMonitor.onIpChange(() => {
    void runEnforcementCycle();
  });
  ipMonitor.start(pollIntervalMs);

  // Immediately enforce protection on startup without waiting for the first timer tick
  void runEnforcementCycle(true);
  void startupGuard.refreshSystemEntries(true).then(() => broadcastSnapshot());

  enforceTimer = setInterval(() => {
    void runEnforcementCycle();
  }, TIMING.DEFAULT_ENFORCE_INTERVAL_MS);

  // Pre-warm app scanner cache in background so opening "Add App" sheet is instant
  setTimeout(() => {
    void scanAvailableApps().catch(() => {});
  }, TIMING.DEFAULT_ENFORCE_INTERVAL_MS);
});

app.on('activate', () => {
  showMainWindow();
});

app.on('before-quit', async event => {
  if (!isQuitting) {
    event.preventDefault();
    await shutdown();
  }
});

app.on('window-all-closed', () => {
  // Keep running in Menu Bar / System Tray
});
