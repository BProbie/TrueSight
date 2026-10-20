import { fileURLToPath, URL } from 'node:url';

import vue from '@vitejs/plugin-vue';
import { defineConfig } from 'vite';

/**
 * 公网侧前端（web-client）。
 *
 * 为什么用相对 base：这一份产物可能挂在任意子路径（`/` 或 `/app/`），
 * 用相对路径能同时适配两种部署方式。
 *
 * 开发代理指向本机后端：公网侧只调用只读脱敏接口与 goto/report，
 * 不代理任何管理后台路径，避免开发期误用管理接口。
 */
export default defineConfig({
  base: './',
  plugins: [vue()],
  resolve: {
    alias: {
      '@truesight/shared': fileURLToPath(
        new URL('../../packages/shared/src/index.ts', import.meta.url),
      ),
    },
  },
  server: {
    port: 5173,
    proxy: {
      '/api/v1/goto': 'http://127.0.0.1:8000',
      '/api/v1/report': 'http://127.0.0.1:8000',
      '/api/v1/dashboard': 'http://127.0.0.1:8000',
    },
  },
  build: {
    outDir: 'dist',
    emptyOutDir: true,
    sourcemap: false,
  },
});
