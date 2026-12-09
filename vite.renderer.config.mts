import path from 'node:path';
import { defineConfig, type Plugin } from 'vite';
import react from '@vitejs/plugin-react';
import tailwindcss from '@tailwindcss/vite';

/**
 * Strips `type="module"` and `crossorigin` from emitted script/link tags so Electron
 * can load `dist/renderer/index.html` cleanly over `file://` with `webSecurity: true`
 * and strict CSP (`script-src 'self'`, without `unsafe-eval`).
 */
function electronFileProtocolPlugin(): Plugin {
  return {
    name: 'ipshield-electron-file-protocol',
    enforce: 'post',
    transformIndexHtml(html) {
      return html
        .replace(/<script\b([^>]*?)\btype="module"([^>]*?)>/gi, (_match, before: string, after: string) => {
          const attrs = `${before}${after}`.replace(/\s+crossorigin(?:="[^"]*")?/gi, '').trim();
          return `<script defer ${attrs}>`;
        })
        .replace(/<link\b([^>]*?)\s+crossorigin(?:="[^"]*")?([^>]*?)>/gi, '<link$1$2>');
    }
  };
}

const ROOT_DIR = import.meta.dirname;

export default defineConfig({
  root: path.resolve(ROOT_DIR, 'src/renderer'),
  base: './',
  plugins: [react(), tailwindcss(), electronFileProtocolPlugin()],
  resolve: {
    alias: {
      '@': path.resolve(ROOT_DIR, 'src/renderer'),
      '@shared': path.resolve(ROOT_DIR, 'src/shared')
    }
  },
  build: {
    outDir: path.resolve(ROOT_DIR, 'dist/renderer'),
    emptyOutDir: true,
    target: 'es2022',
    sourcemap: false,
    cssCodeSplit: false,
    rollupOptions: {
      output: {
        format: 'iife',
        codeSplitting: false,
        entryFileNames: 'assets/app.js',
        assetFileNames: 'assets/[name][extname]'
      }
    }
  }
});
