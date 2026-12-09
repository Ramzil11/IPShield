export const PRESET_KEYS = ['claude', 'codex', 'cursor', 'perplexity', 'gemini'] as const;

export const IPV4_REGEX =
  /^((25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/;

export const LIMITS = {
  RULE_NAME_MAX_LENGTH: 100,
  IP_LABEL_MAX_LENGTH: 80,
  MAX_RULES: 500,
  MAX_IPS: 500,
  MAX_RULE_TARGETS: 100,
  MAX_DOMAIN_LENGTH: 253,
  MAX_APP_PATH_LENGTH: 512,
  MAX_PROC_NAME_LENGTH: 100,
  MAX_ICON_DATA_URL_BYTES: 1024 * 1024
} as const;

export const DEFAULT_IP_LABELS = {
  MY_IP: 'Мой IP',
  STATIC_IP: 'Статический IP'
} as const;

export const IP_STATUS_TEXT = {
  DETECTING: 'Определение...',
  NETWORK_CHANGE: 'Смена сети...',
  NO_NETWORK: 'Нет сети'
} as const;

export const SHIELD_TRAY_COLORS = {
  IDLE: '#F59E0B',
  OPEN: '#10B981',
  PARTIAL: '#F59E0B',
  BLOCKED: '#EF4444'
} as const;

export const TIMING = {
  DEFAULT_IP_POLL_MS: 2500,
  DEFAULT_ENFORCE_INTERVAL_MS: 1500,
  MIN_IP_POLL_MS: 1000,
  MAX_IP_POLL_MS: 60_000,
  IFACE_POLL_MS: 200
} as const;

export const IPC_CHANNELS = {
  SNAPSHOT_UPDATE: 'ipshield:snapshot',
  GET_SNAPSHOT: 'ipshield:getSnapshot',
  SCAN_APPS: 'ipshield:scanApps',
  ADD_RULE: 'ipshield:addRule',
  UPDATE_RULE: 'ipshield:updateRule',
  REMOVE_RULE: 'ipshield:removeRule',
  ADD_OR_UPDATE_IP: 'ipshield:addOrUpdateIp',
  TOGGLE_RULE_ON_IP: 'ipshield:toggleRuleOnIp',
  SET_RULE_IPS: 'ipshield:setRuleIps',
  REMOVE_IP: 'ipshield:removeIp',
  REFRESH_IP: 'ipshield:refreshIp',
  ENABLE_FIREWALL_ACCESS: 'ipshield:enableFirewallAccess',
  REVOKE_FIREWALL_ACCESS: 'ipshield:revokeFirewallAccess',
  CHECK_FOR_UPDATES: 'ipshield:checkForUpdates',
  START_UPDATE: 'ipshield:startUpdate',
  APPLY_UPDATE: 'ipshield:applyUpdate',
  DISMISS_UPDATE: 'ipshield:dismissUpdate',
  OPEN_RELEASE_URL: 'ipshield:openReleaseUrl',
  SET_AUTO_LAUNCH: 'ipshield:setAutoLaunch',
  TOGGLE_AUTO_LAUNCH: 'ipshield:toggleAutoLaunch',
  SET_RULE_LAUNCH_ON_ALLOWED_IP: 'ipshield:setRuleLaunchOnAllowedIp',
  MIGRATE_RULE_AUTO_LAUNCH: 'ipshield:migrateRuleAutoLaunch',
  OPEN_SYSTEM_LOGIN_ITEMS: 'ipshield:openSystemLoginItems',
  QUIT_APP: 'ipshield:quitApp'
} as const;
