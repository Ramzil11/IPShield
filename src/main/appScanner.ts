import { execFile } from 'child_process';
import fs from 'fs';
import os from 'os';
import path from 'path';
import { app } from 'electron';
import { DetectedAppItem } from '../shared/types';
import { BRAND_ICONS } from '../shared/brandIcons';
import { PRESET_DEFINITIONS, PresetDefinition } from '../shared/presets';
import { isSafeDataUrl } from '../shared/validation';
import { getMacAppSearchDirs } from './systemUtils';

const SCAN_CACHE_TTL_MS = 60_000;
const ICON_CONCURRENCY = 8;
const MAC_ICON_BATCH_SIZE = 120;

const MAC_NSWORKSPACE_ICON_JXA = [
  'ObjC.import("AppKit");',
  'ObjC.import("Foundation");',
  'function run(argv) {',
  '  const ws = $.NSWorkspace.sharedWorkspace;',
  '  const emptyDict = $.NSDictionary.dictionary;',
  '  const out = {};',
  '  for (let i = 0; i < argv.length; i++) {',
  '    const p = argv[i];',
  '    try {',
  '      const img = ws.iconForFile(p);',
  '      if (!img) continue;',
  '      const rep = $.NSBitmapImageRep.alloc.initWithBitmapDataPlanesPixelsWidePixelsHighBitsPerSampleSamplesPerPixelHasAlphaIsPlanarColorSpaceNameBytesPerRowBitsPerPixel(',
  '        null, 56, 56, 8, 4, true, false, $.NSCalibratedRGBColorSpace, 0, 0',
  '      );',
  '      rep.size = $.NSMakeSize(56, 56);',
  '      $.NSGraphicsContext.saveGraphicsState;',
  '      const ctx = $.NSGraphicsContext.graphicsContextWithBitmapImageRep(rep);',
  '      ctx.imageInterpolation = $.NSImageInterpolationHigh;',
  '      $.NSGraphicsContext.setCurrentContext(ctx);',
  '      img.drawInRectFromRectOperationFraction($.NSMakeRect(0, 0, 56, 56), $.NSZeroRect, $.NSCompositingOperationSourceOver, 1.0);',
  '      $.NSGraphicsContext.restoreGraphicsState;',
  '      const png = rep.representationUsingTypeProperties($.NSBitmapImageFileTypePNG, emptyDict);',
  '      if (png) {',
  '        out[p] = "data:image/png;base64," + ObjC.unwrap(png.base64EncodedStringWithOptions(0));',
  '      }',
  '    } catch (e) {}',
  '  }',
  '  return JSON.stringify(out);',
  '}'
].join('\n');

let cachedScanResults: DetectedAppItem[] | null = null;
let cachedScanTimestamp = 0;
let inFlightScanPromise: Promise<DetectedAppItem[]> | null = null;

/**
 * Extracts authentic 56x56 Retina PNG icons for macOS .app bundles via NSWorkspace.iconForFile
 * in a single async osascript (JXA) batch call. Works for both .icns and Assets.car bundles,
 * bypassing Electron's app.getFileIcon() macOS bug that returns a generic placeholder for .app bundles.
 */
async function extractMacAppIconsBatch(appPaths: string[]): Promise<Map<string, string>> {
  const iconMap = new Map<string, string>();
  const uniquePaths = Array.from(new Set(appPaths.filter(p => p && fs.existsSync(p))));
  if (uniquePaths.length === 0) return iconMap;

  for (let offset = 0; offset < uniquePaths.length; offset += MAC_ICON_BATCH_SIZE) {
    const chunk = uniquePaths.slice(offset, offset + MAC_ICON_BATCH_SIZE);
    const chunkResult = await new Promise<Record<string, unknown>>(resolve => {
      execFile(
        '/usr/bin/osascript',
        ['-l', 'JavaScript', '-e', MAC_NSWORKSPACE_ICON_JXA, '--', ...chunk],
        { timeout: 8000, maxBuffer: 32 * 1024 * 1024 },
        (err, stdout) => {
          if (err || !stdout) return resolve({});
          try {
            const parsed = JSON.parse(stdout) as Record<string, unknown>;
            resolve(parsed && typeof parsed === 'object' ? parsed : {});
          } catch {
            resolve({});
          }
        }
      );
    });

    for (const [appPath, dataUrl] of Object.entries(chunkResult)) {
      if (typeof dataUrl === 'string' && isSafeDataUrl(dataUrl)) {
        iconMap.set(appPath, dataUrl);
      }
    }
  }

  return iconMap;
}

async function getNativeIconDataUrl(targetPath: string): Promise<string | null> {
  try {
    if (!app || !fs.existsSync(targetPath)) return null;
    const icon = await app.getFileIcon(targetPath, { size: 'normal' });
    if (icon && !icon.isEmpty()) {
      return icon.toDataURL();
    }
  } catch {
    // Fallback to brand/default icon
  }
  return null;
}

async function mapWithConcurrency<T, R>(
  items: T[],
  limit: number,
  worker: (item: T) => Promise<R>
): Promise<R[]> {
  const out = new Array<R>(items.length);
  let nextIdx = 0;

  async function runWorker(): Promise<void> {
    while (nextIdx < items.length) {
      const idx = nextIdx++;
      out[idx] = await worker(items[idx]);
    }
  }

  const workers = Array.from({ length: Math.min(limit, items.length) }, () => runWorker());
  await Promise.all(workers);
  return out;
}

function buildPresetDetectedItem(
  preset: PresetDefinition,
  foundPaths: string[],
  resolvedIcon?: string
): DetectedAppItem {
  return {
    id: preset.id,
    name: preset.name,
    shortName: preset.shortName,
    subtitle: preset.subtitle,
    isPreset: true,
    presetKey: preset.presetKey,
    iconDataUrl: resolvedIcon || preset.defaultIcon,
    appPaths: foundPaths,
    processes: [...preset.processes],
    domains: [...preset.domains]
  };
}

async function runScanAvailableApps(): Promise<DetectedAppItem[]> {
  const results: DetectedAppItem[] = [];
  const platform = process.platform;
  const seenAppPaths = new Set<string>();
  const macAppDirs = platform === 'darwin' ? getMacAppSearchDirs() : [];

  // 1. Collect preset paths & installed native applications
  const presetItems: Array<{
    preset: PresetDefinition;
    foundPaths: string[];
    nativeIconPath: string | null;
  }> = [];

  for (const preset of PRESET_DEFINITIONS) {
    const foundPaths: string[] = [];
    let nativeIconPath: string | null = null;

    if (platform === 'darwin') {
      for (const dir of macAppDirs) {
        for (const appName of preset.macAppNames) {
          const full = path.join(dir, appName);
          if (fs.existsSync(full)) {
            foundPaths.push(full);
            seenAppPaths.add(full);
            if (!nativeIconPath && !preset.preferDefaultIcon) {
              nativeIconPath = full;
            }
          }
        }
      }

      if (preset.fallbackMacAppBundles) {
        for (const bundleName of preset.fallbackMacAppBundles) {
          const alreadyFound = foundPaths.some(
            p => path.basename(p).toLowerCase() === bundleName.toLowerCase()
          );
          if (!alreadyFound) {
            foundPaths.push(bundleName);
          }
        }
      }
    }

    presetItems.push({ preset, foundPaths, nativeIconPath });
  }

  // 2. Scan installed native applications
  if (platform === 'darwin') {
    const candidates: Array<{ cleanName: string; fullPath: string }> = [];

    for (const dir of macAppDirs) {
      if (!fs.existsSync(dir)) continue;
      let entries: string[] = [];
      try {
        entries = fs.readdirSync(dir);
      } catch {
        continue;
      }

      for (const entry of entries) {
        if (!entry.endsWith('.app')) continue;
        const fullPath = path.join(dir, entry);
        if (seenAppPaths.has(fullPath)) continue;
        seenAppPaths.add(fullPath);
        candidates.push({
          cleanName: entry.replace(/\.app$/i, ''),
          fullPath
        });
      }
    }

    candidates.sort((a, b) => a.cleanName.localeCompare(b.cleanName));

    // Extract authentic icons for presets + all discovered apps in one fast NSWorkspace batch (~200ms)
    const iconPathsToExtract: string[] = [
      ...presetItems
        .map(item => item.nativeIconPath)
        .filter((p): p is string => Boolean(p)),
      ...candidates.map(c => c.fullPath)
    ];
    const macIcons = await extractMacAppIconsBatch(iconPathsToExtract);

    for (const { preset, foundPaths, nativeIconPath } of presetItems) {
      const resolvedIcon = (nativeIconPath && macIcons.get(nativeIconPath)) || undefined;
      results.push(buildPresetDetectedItem(preset, foundPaths, resolvedIcon));
    }

    for (const candidate of candidates) {
      results.push({
        id: `app-${candidate.cleanName.toLowerCase().replace(/[^a-z0-9]+/g, '-')}`,
        name: candidate.cleanName,
        subtitle: candidate.fullPath,
        isPreset: false,
        presetKey: null,
        iconDataUrl: macIcons.get(candidate.fullPath) || BRAND_ICONS.app,
        appPaths: [candidate.fullPath],
        processes: [candidate.cleanName],
        domains: []
      });
    }
  } else {
    for (const { preset, foundPaths } of presetItems) {
      results.push(buildPresetDetectedItem(preset, foundPaths));
    }

    if (platform === 'win32') {
      const localAppData = process.env.LOCALAPPDATA || path.join(os.homedir(), 'AppData', 'Local');
      const progFiles = process.env.ProgramFiles || 'C:\\Program Files';
      const searchRoots = [path.join(localAppData, 'Programs'), progFiles];
      const candidates: Array<{ cleanName: string; exe: string; fullExe: string }> = [];

      for (const root of searchRoots) {
        if (!fs.existsSync(root)) continue;
        let subdirs: string[] = [];
        try {
          subdirs = fs.readdirSync(root).slice(0, 40);
        } catch {
          continue;
        }
        for (const sub of subdirs) {
          const subPath = path.join(root, sub);
          try {
            if (!fs.statSync(subPath).isDirectory()) continue;
            const files = fs.readdirSync(subPath);
            const exe = files.find(
              f => f.toLowerCase().endsWith('.exe') && !f.toLowerCase().includes('uninstall')
            );
            if (exe) {
              const fullExe = path.join(subPath, exe);
              if (seenAppPaths.has(fullExe)) continue;
              seenAppPaths.add(fullExe);
              candidates.push({
                cleanName: exe.replace(/\.exe$/i, ''),
                exe,
                fullExe
              });
            }
          } catch {
            // ignore permission errors
          }
        }
      }

      const detected = await mapWithConcurrency(candidates, ICON_CONCURRENCY, async candidate => {
        const nativeIcon = await getNativeIconDataUrl(candidate.fullExe);
        return {
          id: `win-${candidate.cleanName.toLowerCase()}`,
          name: candidate.cleanName,
          subtitle: candidate.fullExe,
          isPreset: false,
          presetKey: null,
          iconDataUrl: nativeIcon || BRAND_ICONS.app,
          appPaths: [candidate.fullExe],
          processes: [candidate.cleanName, candidate.exe],
          domains: []
        } satisfies DetectedAppItem;
      });

      results.push(...detected);
    }
  }

  return results;
}

export async function scanAvailableApps(forceRefresh: boolean = false): Promise<DetectedAppItem[]> {
  const now = Date.now();
  if (!forceRefresh && cachedScanResults && now - cachedScanTimestamp < SCAN_CACHE_TTL_MS) {
    return cachedScanResults;
  }

  if (inFlightScanPromise) {
    return inFlightScanPromise;
  }

  inFlightScanPromise = runScanAvailableApps()
    .then(items => {
      cachedScanResults = items;
      cachedScanTimestamp = Date.now();
      return items;
    })
    .finally(() => {
      inFlightScanPromise = null;
    });

  return inFlightScanPromise;
}

