import { ShieldRule, AllowedIpEntry, RuleType, PresetKey } from './types';
import { IPV4_REGEX, LIMITS, PRESET_KEYS } from './constants';

const VALID_PRESET_KEY_SET: ReadonlySet<string> = new Set(PRESET_KEYS);

/**
 * Applies a live IPv4 input mask as the user types:
 * - Strips any non-digit / non-dot characters
 * - Prevents leading dots or consecutive dots
 * - Clamps/blocks octets > 255
 * - Automatically inserts a dot after a 3-digit octet (for the first 3 octets)
 * - Limits total octets to 4
 */
export function applyIpv4Mask(rawInput: string): string {
  const cleaned = rawInput.replace(/[^0-9.]/g, '');
  const rawParts = cleaned.split('.');
  const outOctets: string[] = [];

  for (let i = 0; i < rawParts.length && outOctets.length < 4; i++) {
    const part = rawParts[i];
    if (part === '') {
      if (i > 0 && i === rawParts.length - 1 && outOctets.length > 0 && outOctets.length < 4) {
        return outOctets.join('.') + '.';
      }
      continue;
    }

    let current = '';
    for (const ch of part) {
      const candidate = current + ch;
      const num = Number(candidate);

      if (candidate.length <= 3 && num <= 255) {
        current = candidate;
      } else {
        if (current.length > 0) {
          outOctets.push(current);
          if (outOctets.length >= 4) break;
        }
        current = ch;
      }
    }

    if (current.length > 0 && outOctets.length < 4) {
      outOctets.push(current);
    }
  }

  return outOctets.join('.');
}

export function isValidIpAddress(raw: string): boolean {
  if (typeof raw !== 'string') return false;
  return IPV4_REGEX.test(raw.trim());
}

export function normalizeAndValidateDomain(raw: string): string | null {
  if (typeof raw !== 'string') return null;
  const cleaned = raw
    .trim()
    .toLowerCase()
    .replace(/^https?:\/\//, '')
    .replace(/\/.*$/, '')
    .replace(/:\d+$/, '');

  if (!cleaned || cleaned.length > LIMITS.MAX_DOMAIN_LENGTH) return null;

  // Strict check: no newlines, carriage returns, spaces, or tabs (S-2 hosts injection fix)
  if (/[\s\r\n\t]/.test(cleaned)) {
    return null;
  }

  const domainRegex = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i;
  if (!domainRegex.test(cleaned)) {
    return null;
  }
  return cleaned;
}

/**
 * Splits comma/whitespace-separated domain input into normalized unique domains.
 * Returns null if empty or if any token is not a valid domain.
 */
export function parseDomainInput(raw: string): string[] | null {
  if (typeof raw !== 'string') return null;
  const tokens = raw
    .split(/[\s,]+/)
    .map(t => t.trim())
    .filter(Boolean);
  if (tokens.length === 0 || tokens.length > LIMITS.MAX_RULE_TARGETS) return null;

  const valid: string[] = [];
  for (const token of tokens) {
    const normalized = normalizeAndValidateDomain(token);
    if (!normalized) return null;
    if (!valid.includes(normalized)) {
      valid.push(normalized);
    }
  }
  return valid;
}

/**
 * Deny-list of critical system binaries to protect against accidental freeze (B-9, R-3).
 */
export const SYSTEM_PROCESS_DENYLIST: ReadonlySet<string> = new Set([
  'launchd',
  'kernel_task',
  'systemd',
  'init',
  'loginwindow',
  'finder',
  'dock',
  'windowserver',
  'controlcenter',
  'systemuiserver',
  'explorer',
  'explorer.exe',
  'terminal',
  'iterm2',
  'iterm',
  'alacritty',
  'warp',
  'bash',
  'zsh',
  'sh',
  'fish',
  'pwsh',
  'powershell',
  'powershell.exe',
  'cmd.exe',
  'taskmgr.exe',
  'services.exe',
  'csrss.exe',
  'lsass.exe',
  'svchost.exe',
  'system'
]);

const DENIED_SYSTEM_PATH_PREFIXES = [
  '/system',
  '/usr',
  '/bin',
  '/sbin',
  '/library/apple',
  'c:\\windows',
  'c:/windows'
];

const DENIED_BARE_DIRS = new Set([
  '/',
  '\\',
  '/applications',
  '/library',
  '/users',
  'c:',
  'c:\\',
  'c:\\program files',
  'c:\\program files (x86)'
]);

/**
 * Checks whether a process name or full executable/app bundle path belongs to a protected
 * system binary, system directory, or shell. Strips trailing slashes, leading `-`, and `.exe`/`.app` (R-3, B-9).
 */
export function isDeniedSystemProcess(procName: string): boolean {
  if (typeof procName !== 'string') return true;
  const trimmed = procName.trim().toLowerCase();
  if (!trimmed) return true;

  const noTrailing = trimmed.replace(/[/\\]+$/, '');
  if (!noTrailing || noTrailing.length < 2) return true;
  if (DENIED_BARE_DIRS.has(noTrailing)) return true;

  for (const prefix of DENIED_SYSTEM_PATH_PREFIXES) {
    if (
      noTrailing === prefix ||
      noTrailing.startsWith(`${prefix}/`) ||
      noTrailing.startsWith(`${prefix}\\`)
    ) {
      return true;
    }
  }

  // Extract basename across POSIX (/) and Windows (\) paths, strip leading '-' (e.g. -zsh), and strip .exe / .app
  const base = (noTrailing.split(/[/\\]/).pop() || noTrailing)
    .replace(/^-+/, '')
    .replace(/\.(exe|app)$/, '');

  if (!base || base.length < 2) return true;

  return (
    SYSTEM_PROCESS_DENYLIST.has(base) ||
    SYSTEM_PROCESS_DENYLIST.has(`${base}.exe`) ||
    SYSTEM_PROCESS_DENYLIST.has(noTrailing)
  );
}

function isSafeSvgPayload(decoded: string): boolean {
  if (/<script[\s>]|<foreignobject[\s>]|on[a-z]+\s*=|javascript:|&#/i.test(decoded)) {
    return false;
  }
  const strippedXmlns = decoded
    .replace(/http:\/\/www\.w3\.org\/2000\/svg/gi, '')
    .replace(/http:\/\/www\.w3\.org\/1999\/xlink/gi, '');
  if (/https?:\/\/|\/\//i.test(strippedXmlns)) {
    return false;
  }
  return true;
}

/**
 * Validates that an iconDataUrl is a safe embedded image (`base64` raster or sanitized SVG)
 * and not an external tracker URL or script payload (S-3, R-1).
 */
export function isSafeDataUrl(url: unknown): boolean {
  if (url === null || url === undefined) return true;
  if (typeof url !== 'string') return false;
  // Maximum length: 1MB to prevent memory exhaustion
  if (url.length === 0 || url.length > LIMITS.MAX_ICON_DATA_URL_BYTES) return false;

  // 1. Base64-encoded raster image only (never blind-accept base64 SVG)
  if (/^data:image\/(png|jpeg|jpg|webp|x-icon);base64,[A-Za-z0-9+/=]+$/.test(url)) {
    return true;
  }

  // 2. Base64-encoded SVG: decode and run strict SVG payload sanitization
  if (/^data:image\/svg\+xml;base64,[A-Za-z0-9+/=]+$/i.test(url)) {
    try {
      const b64 = url.slice(url.indexOf(',') + 1);
      const decoded = atob(b64);
      return isSafeSvgPayload(decoded);
    } catch {
      return false;
    }
  }

  // 3. UTF-8 / URI-encoded SVG image (used by BRAND_ICONS)
  if (/^data:image\/svg\+xml;(utf8|charset=utf-8),/i.test(url)) {
    const rawPayload = url.replace(/^data:image\/svg\+xml;(utf8|charset=utf-8),/i, '');
    let decoded = rawPayload;
    try {
      decoded = decodeURIComponent(rawPayload);
    } catch {
      // keep rawPayload if not percent-encoded
    }
    return isSafeSvgPayload(decoded);
  }

  return false;
}

const SAFE_RULE_ID_REGEX = /^[a-zA-Z0-9][a-zA-Z0-9_-]{0,79}$/;
const RESERVED_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

export function isSafeRuleId(raw: unknown): raw is string {
  return (
    typeof raw === 'string' &&
    SAFE_RULE_ID_REGEX.test(raw) &&
    !RESERVED_KEYS.has(raw)
  );
}

/**
 * Validates and sanitizes a ShieldRule object coming from IPC or file store (S-3, B-5, R-1).
 * Invalid icons are replaced with `null` rather than discarding the entire rule.
 */
export function validateAndSanitizeRule(
  raw: unknown
): { valid: boolean; error?: string; rule?: ShieldRule } {
  if (!raw || typeof raw !== 'object') {
    return { valid: false, error: 'Некорректный объект правила' };
  }

  const obj = raw as Record<string, unknown>;

  const name =
    typeof obj.name === 'string' ? obj.name.trim().slice(0, LIMITS.RULE_NAME_MAX_LENGTH) : '';
  if (!name) {
    return { valid: false, error: 'Имя правила обязательно' };
  }

  const type: RuleType =
    obj.type === 'app' || obj.type === 'domain' || obj.type === 'preset' ? obj.type : 'app';

  const presetKey: PresetKey =
    typeof obj.presetKey === 'string' && VALID_PRESET_KEY_SET.has(obj.presetKey)
      ? (obj.presetKey as PresetKey)
      : null;

  // R-1 fix: if iconDataUrl is invalid, gracefully fall back to null instead of dropping the rule
  const iconDataUrl: string | null =
    typeof obj.iconDataUrl === 'string' && isSafeDataUrl(obj.iconDataUrl)
      ? obj.iconDataUrl
      : null;

  const rawAppPaths = Array.isArray(obj.appPaths)
    ? obj.appPaths
        .filter((p): p is string => typeof p === 'string' && p.trim().length > 0)
        .slice(0, LIMITS.MAX_RULE_TARGETS)
    : [];

  // Filter out denied system paths / broad root prefixes from appPaths (B-9, R-3)
  const appPaths: string[] = [];
  for (const p of rawAppPaths) {
    const trimmed = p.trim().replace(/[/\\]+$/, '').slice(0, LIMITS.MAX_APP_PATH_LENGTH);
    if (trimmed && !isDeniedSystemProcess(trimmed) && !appPaths.includes(trimmed)) {
      appPaths.push(trimmed);
    }
  }

  const rawProcesses = Array.isArray(obj.processes)
    ? obj.processes
        .filter((p): p is string => typeof p === 'string' && p.trim().length > 0)
        .slice(0, LIMITS.MAX_RULE_TARGETS)
    : [];

  // Filter out any denied system processes (B-9, R-3)
  const processes: string[] = [];
  for (const p of rawProcesses) {
    const trimmed = p.trim().slice(0, LIMITS.MAX_PROC_NAME_LENGTH);
    if (trimmed && !isDeniedSystemProcess(trimmed) && !processes.includes(trimmed)) {
      processes.push(trimmed);
    }
  }

  const domains: string[] = [];
  if (Array.isArray(obj.domains)) {
    for (const d of obj.domains.slice(0, LIMITS.MAX_RULE_TARGETS)) {
      if (typeof d === 'string') {
        const validated = normalizeAndValidateDomain(d);
        if (validated && !domains.includes(validated)) {
          domains.push(validated);
        }
      }
    }
  }

  if (appPaths.length === 0 && processes.length === 0 && domains.length === 0) {
    return { valid: false, error: 'Правило должно содержать хотя бы одну допустимую цель' };
  }

  const rawId = typeof obj.id === 'string' ? obj.id.trim() : '';
  const id = isSafeRuleId(rawId)
    ? rawId
    : `rule-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`;

  const launchOnAllowedIp = obj.launchOnAllowedIp === true;

  return {
    valid: true,
    rule: {
      id,
      name,
      type,
      presetKey,
      iconDataUrl,
      appPaths,
      processes,
      domains,
      ...(launchOnAllowedIp ? { launchOnAllowedIp: true } : {})
    }
  };
}

/**
 * Validates and sanitizes an AllowedIpEntry object coming from IPC or file store (S-3, B-5).
 */
export function validateAndSanitizeIpEntry(
  raw: unknown
): { valid: boolean; error?: string; entry?: AllowedIpEntry } {
  if (!raw || typeof raw !== 'object') {
    return { valid: false, error: 'Некорректный объект IP-адреса' };
  }

  const obj = raw as Record<string, unknown>;

  if (typeof obj.ip !== 'string' || !isValidIpAddress(obj.ip)) {
    return { valid: false, error: 'Некорректный IPv4 адрес' };
  }
  const ip = obj.ip.trim();

  const label =
    typeof obj.label === 'string' ? obj.label.trim().slice(0, LIMITS.IP_LABEL_MAX_LENGTH) : '';

  const ruleIds: string[] = Array.isArray(obj.ruleIds)
    ? obj.ruleIds
        .filter((id): id is string => typeof id === 'string' && isSafeRuleId(id.trim()))
        .map(id => id.trim())
        .slice(0, LIMITS.MAX_RULES)
    : [];

  return {
    valid: true,
    entry: {
      ip,
      label,
      ruleIds
    }
  };
}
