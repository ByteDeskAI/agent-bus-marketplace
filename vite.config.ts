import { resolve } from 'node:path';
import react from '@vitejs/plugin-react';
import { defineConfig } from 'vite';

export default defineConfig({
  root: resolve(__dirname, 'web'),
  base: '/marketplace/',
  plugins: [react()],
  build: {
    outDir: resolve(__dirname, 'dist/client/marketplace'),
    emptyOutDir: true,
    sourcemap: false,
  },
  server: {
    port: 5178,
    proxy: {
      '/marketplace/api': 'http://127.0.0.1:8787',
      '/marketplace/index.json': 'http://127.0.0.1:8787',
      '/marketplace/revocations.json': 'http://127.0.0.1:8787',
      '/marketplace/artifacts': 'http://127.0.0.1:8787',
    },
  },
});
