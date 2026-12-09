#!/usr/bin/env node
/**
 * Real Electron runtime smoke test (runs inside Electron with `sandbox: true`).
 *
 * Catches production-only bugs that Node-based Vitest tests cannot see:
 * - Preload script crashes under `sandbox: true` (e.g. forbidden relative `require()`)
 * - CSP violations or broken `file://` asset loading (`dist/renderer/index.html`)
 * - Uncaught React/renderer exceptions resulting in a blank screen
 * - Broken IPC bridge wiring between `preload.js` and `main`
 */
const fs = require('fs');
const os = require('os');
const path = require('path');

const REPO_ROOT = path.resolve(__dirname, '..');
const PRELOAD_PATH = path.join(REPO_ROOT, 'dist', 'main', 'preload.js');
const RENDERER_HTML_PATH = path.join(REPO_ROOT, 'dist', 'renderer', 'index.html');
const CONSTANTS_PATH = path.join(REPO_ROOT, 'dist', 'shared', 'constants.js');

const EXPECTED_BRIDGE_KEYS = [
  'platform',
  'getSnapshot',
  'onSnapshotUpdate',
  'scanApps',
  'addRule',
  'updateRule',
  'removeRule',
  'addOrUpdateIp',
  'toggleRuleOnIp',
  'setRuleIps',
  'removeIp',
  'refreshIp',
  'enableFirewallAccess',
  'revokeFirewallAccess',
  'checkForUpdates',
  'startUpdate',
  'applyUpdate',
  'dismissUpdate',
  'openReleaseUrl',
  'setAutoLaunch',
  'toggleAutoLaunch',
  'setRuleLaunchOnAllowedIp',
  'migrateRuleAutoLaunch',
  'openSystemLoginItems',
  'quitApp'
];

if (!process.versions.electron) {
  // Parent Node launcher: spawn real Electron pointing back at this script
  const { spawn } = require('child_process');
  const electronPath = require('electron');

  for (const requiredFile of [PRELOAD_PATH, RENDERER_HTML_PATH, CONSTANTS_PATH]) {
    if (!fs.existsSync(requiredFile)) {
      console.error(`[Smoke] Missing build artifact: ${requiredFile}. Run "npm run build" first.`);
      process.exit(1);
    }
  }

  const tmpUserData = fs.mkdtempSync(path.join(os.tmpdir(), 'ipshield-smoke-'));
  const env = { ...process.env };
  delete env.ELECTRON_RUN_AS_NODE;

  const args = [__filename, `--user-data-dir=${tmpUserData}`];
  if (process.platform === 'linux') {
    args.push('--no-sandbox');
  }

  const child = spawn(electronPath, args, { stdio: 'inherit', env });
  const hardTimeout = setTimeout(() => {
    console.error('[Smoke] Timed out waiting for Electron smoke test');
    child.kill('SIGKILL');
  }, 20_000);

  child.on('close', code => {
    clearTimeout(hardTimeout);
    try {
      fs.rmSync(tmpUserData, { recursive: true, force: true });
    } catch {
      // ignore cleanup failures
    }
    process.exit(code ?? 1);
  });
} else {
  // Running inside real Electron Main Process
  const { app, BrowserWindow, ipcMain } = require('electron');
  const { IPC_CHANNELS } = require(CONSTANTS_PATH);

  const errors = [];
  let finished = false;

  const finish = code => {
    if (finished) return;
    finished = true;
    app.exit(code);
  };

  app.whenReady().then(() => {
    const mockSnapshot = {
      currentIp: '185.212.44.19',
      ipChecking: false,
      lastCheckedAt: Date.now(),
      rules: [
        {
          id: 'smoke-claude',
          name: 'Claude',
          type: 'preset',
          presetKey: 'claude',
          appPaths: ['/Applications/Claude.app'],
          processes: ['Claude', 'claude'],
          domains: ['claude.ai', 'api.anthropic.com'],
          launchOnAllowedIp: false
        }
      ],
      ips: [
        {
          ip: '185.212.44.19',
          label: 'Smoke VPN',
          ruleIds: ['smoke-claude']
        }
      ],
      ruleStatuses: {
        'smoke-claude': {
          ruleId: 'smoke-claude',
          allowed: true,
          frozenPids: [],
          systemAutoLaunch: false,
          canAutoLaunch: false
        }
      },
      firewallElevated: true,
      firewallError: null,
      processGuardError: null,
      update: {
        phase: 'idle',
        currentVersion: '1.1.1',
        latestVersion: null,
        releaseUrl: null,
        downloadProgress: 0,
        dismissed: false,
        error: null
      },
      autoLaunch: false
    };

    ipcMain.handle(IPC_CHANNELS.GET_SNAPSHOT, () => mockSnapshot);

    const win = new BrowserWindow({
      width: 440,
      height: 600,
      show: false,
      webPreferences: {
        preload: PRELOAD_PATH,
        contextIsolation: true,
        nodeIntegration: false,
        sandbox: true,
        webSecurity: true
      }
    });

    win.webContents.on('preload-error', (_event, preloadPath, err) => {
      errors.push(`preload-error (${preloadPath}): ${err?.message || String(err)}`);
    });

    win.webContents.on('did-fail-load', (_event, errorCode, errorDescription, validatedURL) => {
      errors.push(`did-fail-load (${errorCode}): ${errorDescription} [${validatedURL}]`);
    });

    win.webContents.on('render-process-gone', (_event, details) => {
      errors.push(`render-process-gone: ${details.reason} (exitCode=${details.exitCode})`);
    });

    win.webContents.on('console-message', event => {
      const level = event && typeof event === 'object' ? event.level : undefined;
      const message = event && typeof event === 'object' ? event.message : String(event);
      if (level === 'error' || level === 3) {
        errors.push(`console-error: ${message}`);
      }
    });

    win.webContents.on('did-finish-load', async () => {
      try {
        const deadline = Date.now() + 6000;
        let result = null;

        while (Date.now() < deadline) {
          result = await win.webContents.executeJavaScript(`(() => {
            const bridge = window.ipshield;
            const root = document.getElementById('root');
            return {
              hasBridge: typeof bridge === 'object' && bridge !== null,
              bridgeKeys: bridge ? Object.keys(bridge) : [],
              rootHtmlLen: root ? root.innerHTML.length : 0,
              bodyText: (document.body && document.body.innerText) || ''
            };
          })()`);

          if (
            result.hasBridge &&
            result.rootHtmlLen > 500 &&
            result.bodyText.includes('IPShield') &&
            result.bodyText.includes('185.212.44.19') &&
            result.bodyText.includes('Claude')
          ) {
            break;
          }
          await new Promise(resolve => setTimeout(resolve, 100));
        }

        if (!result || !result.hasBridge) {
          errors.push('window.ipshield bridge was not exposed in renderer');
        } else {
          const missingKeys = EXPECTED_BRIDGE_KEYS.filter(k => !result.bridgeKeys.includes(k));
          if (missingKeys.length > 0) {
            errors.push(`window.ipshield missing keys: ${missingKeys.join(', ')}`);
          }
        }

        if (!result || result.rootHtmlLen <= 500) {
          errors.push(`React #root failed to render (length=${result?.rootHtmlLen ?? 0})`);
        }
        if (
          !result ||
          !result.bodyText.includes('IPShield') ||
          !result.bodyText.includes('185.212.44.19') ||
          !result.bodyText.includes('Claude')
        ) {
          errors.push(
            `Expected rendered UI text missing (got: ${JSON.stringify((result?.bodyText || '').slice(0, 160))})`
          );
        }

        if (errors.length > 0) {
          console.error('[Smoke] FAILED:\n - ' + errors.join('\n - '));
          finish(1);
          return;
        }

        console.log(
          `[Smoke] OK — sandboxed preload (${result.bridgeKeys.length} keys), IPC round-trip, and React UI (${result.rootHtmlLen} bytes) verified.`
        );
        finish(0);
      } catch (err) {
        console.error('[Smoke] Unexpected exception:', err);
        finish(1);
      }
    });

    void win.loadFile(RENDERER_HTML_PATH);
  });

  setTimeout(() => {
    console.error('[Smoke] Electron app timed out after 15s');
    finish(1);
  }, 15_000);
}
