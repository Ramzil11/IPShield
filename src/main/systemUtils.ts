import { execFile } from 'child_process';
import fs from 'fs';
import os from 'os';
import path from 'path';
import { app } from 'electron';

/**
 * Returns the persistent userData directory (falling back to `.data` outside Electron, e.g. in tests)
 * and ensures the directory exists.
 */
export function getUserDataDir(): string {
  const userDataPath =
    app && typeof app.getPath === 'function'
      ? app.getPath('userData')
      : path.join(__dirname, '../../.data');

  if (!fs.existsSync(userDataPath)) {
    try {
      fs.mkdirSync(userDataPath, { recursive: true });
    } catch {
      // ignore mkdir errors in restricted environments
    }
  }
  return userDataPath;
}

/**
 * Standard macOS application bundle search directories.
 */
export function getMacAppSearchDirs(): string[] {
  return ['/Applications', path.join(os.homedir(), 'Applications')];
}

/**
 * Flushes OS user-space DNS cache without requiring sudo/admin privileges.
 * Always passes `windowsHide: true` on Windows so no console window flashes.
 */
export function flushUserDnsCache(): Promise<void> {
  return new Promise(resolve => {
    if (process.platform === 'darwin') {
      execFile('/usr/bin/dscacheutil', ['-flushcache'], { timeout: 1000 }, () => resolve());
    } else if (process.platform === 'win32') {
      execFile('ipconfig', ['/flushdns'], { timeout: 1500, windowsHide: true }, () => resolve());
    } else {
      resolve();
    }
  });
}
