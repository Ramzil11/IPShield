import { contextBridge, ipcRenderer } from 'electron';
import { IPC_CHANNELS } from '../shared/constants';
import type { IpShieldBridge, RuntimeSnapshot } from '../shared/types';

const api: IpShieldBridge = {
  platform: process.platform,
  getSnapshot: () => ipcRenderer.invoke(IPC_CHANNELS.GET_SNAPSHOT),
  onSnapshotUpdate: (callback: (snapshot: RuntimeSnapshot) => void) => {
    const handler = (_event: Electron.IpcRendererEvent, snapshot: RuntimeSnapshot) => {
      callback(snapshot);
    };
    ipcRenderer.on(IPC_CHANNELS.SNAPSHOT_UPDATE, handler);
    return () => {
      ipcRenderer.removeListener(IPC_CHANNELS.SNAPSHOT_UPDATE, handler);
    };
  },
  scanApps: () => ipcRenderer.invoke(IPC_CHANNELS.SCAN_APPS),
  addRule: rule => ipcRenderer.invoke(IPC_CHANNELS.ADD_RULE, rule),
  updateRule: rule => ipcRenderer.invoke(IPC_CHANNELS.UPDATE_RULE, rule),
  removeRule: ruleId => ipcRenderer.invoke(IPC_CHANNELS.REMOVE_RULE, ruleId),
  addOrUpdateIp: payload => ipcRenderer.invoke(IPC_CHANNELS.ADD_OR_UPDATE_IP, payload),
  toggleRuleOnIp: (ip, ruleId) => ipcRenderer.invoke(IPC_CHANNELS.TOGGLE_RULE_ON_IP, ip, ruleId),
  setRuleIps: (ruleId, ips) => ipcRenderer.invoke(IPC_CHANNELS.SET_RULE_IPS, ruleId, ips),
  removeIp: ip => ipcRenderer.invoke(IPC_CHANNELS.REMOVE_IP, ip),
  refreshIp: () => ipcRenderer.invoke(IPC_CHANNELS.REFRESH_IP),
  enableFirewallAccess: () => ipcRenderer.invoke(IPC_CHANNELS.ENABLE_FIREWALL_ACCESS),
  revokeFirewallAccess: () => ipcRenderer.invoke(IPC_CHANNELS.REVOKE_FIREWALL_ACCESS),
  checkForUpdates: () => ipcRenderer.invoke(IPC_CHANNELS.CHECK_FOR_UPDATES),
  startUpdate: () => ipcRenderer.invoke(IPC_CHANNELS.START_UPDATE),
  applyUpdate: () => ipcRenderer.invoke(IPC_CHANNELS.APPLY_UPDATE),
  dismissUpdate: () => ipcRenderer.invoke(IPC_CHANNELS.DISMISS_UPDATE),
  openReleaseUrl: () => ipcRenderer.invoke(IPC_CHANNELS.OPEN_RELEASE_URL),
  setAutoLaunch: enabled => ipcRenderer.invoke(IPC_CHANNELS.SET_AUTO_LAUNCH, enabled),
  toggleAutoLaunch: () => ipcRenderer.invoke(IPC_CHANNELS.TOGGLE_AUTO_LAUNCH),
  setRuleLaunchOnAllowedIp: (ruleId, enabled) =>
    ipcRenderer.invoke(IPC_CHANNELS.SET_RULE_LAUNCH_ON_ALLOWED_IP, ruleId, enabled),
  migrateRuleAutoLaunch: ruleId =>
    ipcRenderer.invoke(IPC_CHANNELS.MIGRATE_RULE_AUTO_LAUNCH, ruleId),
  openSystemLoginItems: () => ipcRenderer.invoke(IPC_CHANNELS.OPEN_SYSTEM_LOGIN_ITEMS),
  quitApp: () => ipcRenderer.invoke(IPC_CHANNELS.QUIT_APP)
};

contextBridge.exposeInMainWorld('ipshield', api);
