import path from 'node:path';
import { defineConfig } from 'vite';

const ROOT_DIR = import.meta.dirname;

/**
 * Bundles `src/main/preload.ts` into a self-contained CommonJS file (`dist/main/preload.js`).
 *
 * Electron BrowserWindows with `sandbox: true` only allow `require('electron')` (and a few
 * built-in polyfills) inside preload scripts — any relative `require('../shared/...')` emitted
 * by plain `tsc` throws `Error: module not found` at runtime and breaks `window.ipshield`.
 */
export default defineConfig({
  build: {
    outDir: path.resolve(ROOT_DIR, 'dist/main'),
    emptyOutDir: false,
    target: 'es2022',
    sourcemap: false,
    minify: false,
    lib: {
      entry: path.resolve(ROOT_DIR, 'src/main/preload.ts'),
      formats: ['cjs'],
      fileName: () => 'preload.js'
    },
    rollupOptions: {
      external: ['electron']
    }
  }
});
