import { PresetKey } from './types';
import { BRAND_ICONS } from './brandIcons';

export interface PresetDefinition {
  id: string;
  name: string;
  /** Short display name used when creating a rule from this preset. */
  shortName: string;
  subtitle: string;
  presetKey: Exclude<PresetKey, null>;
  defaultIcon: string;
  /** Keep the bundled brand SVG icon instead of replacing it with the macOS app icon. */
  preferDefaultIcon?: boolean;
  macAppNames: string[];
  /**
   * macOS bundle names to include in appPaths even if not currently found in /Applications
   * (important for Electron-based bundles like Antigravity IDE.app or Codex.app whose binary
   * may be named `Electron`, or for apps installed after the rule is created).
   */
  fallbackMacAppBundles?: string[];
  winExeNames: string[];
  processes: string[];
  domains: string[];
}

export const PRESET_DEFINITIONS: readonly PresetDefinition[] = [
  {
    id: 'preset-claude',
    name: 'Claude (Desktop + Claude Code)',
    shortName: 'Claude',
    subtitle: 'Claude App, claude CLI + домены Anthropic',
    presetKey: 'claude',
    defaultIcon: BRAND_ICONS.claude,
    preferDefaultIcon: true,
    macAppNames: ['Claude.app'],
    winExeNames: ['Claude.exe'],
    processes: ['Claude', 'Claude.exe', 'claude', '@anthropic-ai/claude-code'],
    domains: [
      'claude.ai',
      'www.claude.ai',
      'anthropic.com',
      'www.anthropic.com',
      'api.anthropic.com',
      'console.anthropic.com',
      'statsig.anthropic.com'
    ]
  },
  {
    id: 'preset-codex',
    name: 'Codex & ChatGPT',
    shortName: 'Codex & ChatGPT',
    subtitle: 'Codex App & CLI, ChatGPT App + домены OpenAI',
    presetKey: 'codex',
    defaultIcon: BRAND_ICONS.codex,
    preferDefaultIcon: true,
    macAppNames: ['Codex.app', 'ChatGPT.app'],
    fallbackMacAppBundles: ['Codex.app', 'ChatGPT.app'],
    winExeNames: [
      'Codex.exe',
      'codex.exe',
      'ChatGPT.exe',
      'codex-exec-server.exe',
      'codex-code-mode-host.exe',
      'codex-voice-host.exe'
    ],
    processes: [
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
    ],
    domains: [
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
    ]
  },
  {
    id: 'preset-cursor',
    name: 'Cursor',
    shortName: 'Cursor',
    subtitle: 'Cursor IDE + домены cursor.com / cursor.sh',
    presetKey: 'cursor',
    defaultIcon: BRAND_ICONS.cursor,
    macAppNames: ['Cursor.app'],
    winExeNames: ['Cursor.exe'],
    processes: ['Cursor', 'Cursor.exe'],
    domains: ['cursor.com', 'www.cursor.com', 'api2.cursor.sh', 'cursor.sh']
  },
  {
    id: 'preset-perplexity',
    name: 'Perplexity',
    shortName: 'Perplexity',
    subtitle: 'Perplexity App + домены perplexity.ai',
    presetKey: 'perplexity',
    defaultIcon: BRAND_ICONS.perplexity,
    macAppNames: ['Perplexity.app'],
    winExeNames: ['Perplexity.exe'],
    processes: ['Perplexity', 'Perplexity.exe'],
    domains: ['perplexity.ai', 'www.perplexity.ai', 'api.perplexity.ai']
  },
  {
    id: 'preset-gemini',
    name: 'Gemini / Antigravity',
    shortName: 'Gemini / Antigravity',
    subtitle: 'Gemini CLI, Antigravity App/IDE/CLI (agy) + домены Google AI',
    presetKey: 'gemini',
    defaultIcon: BRAND_ICONS.gemini,
    preferDefaultIcon: true,
    macAppNames: [
      'Gemini.app',
      'Antigravity.app',
      'Antigravity IDE.app',
      'Antigravity Manager.app'
    ],
    fallbackMacAppBundles: [
      'Antigravity.app',
      'Antigravity IDE.app',
      'Antigravity Manager.app'
    ],
    winExeNames: [
      'Gemini.exe',
      'gemini.exe',
      'Antigravity.exe',
      'Antigravity IDE.exe',
      'agy.exe',
      'agy-desktop-helper.exe',
      'agy-desktop-script.exe',
      'agy-desktop-rtc.exe',
      'antigravity-cli.exe'
    ],
    processes: [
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
      'agy-desktop-helper.exe',
      'agy-desktop-script',
      'agy-desktop-script.exe',
      'agy-desktop-rtc',
      'agy-desktop-rtc.exe',
      'am-gui',
      'language_server_macos_arm',
      'language_server_macos_x64',
      'language_server_windows_x64.exe',
      'language_server_linux_x64',
      'language_server_linux_arm'
    ],
    domains: [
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
    ]
  }
];

export function getPresetByKey(key: Exclude<PresetKey, null>): PresetDefinition {
  const found = PRESET_DEFINITIONS.find(p => p.presetKey === key);
  if (!found) {
    throw new Error(`Unknown preset key: ${key}`);
  }
  return found;
}
