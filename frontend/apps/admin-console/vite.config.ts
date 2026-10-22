import { readFileSync } from 'node:fs';
import { fileURLToPath, URL } from 'node:url';

import vue from '@vitejs/plugin-vue';
import { defineConfig } from 'vite';

/** 开发端口与后端代理目标统一读取仓库根目录的 truesight.config.json。 */
function readRootConfig(): Record<string, any> {
  try {
    return JSON.parse(
      readFileSync(new URL('../../../truesight.config.json', import.meta.url), 'utf8'),
    );
  } catch {
    return {};
  }
}

const rootConfig = readRootConfig();
const backendPort = Number(rootConfig?.server?.port) || 8000;
const devPort = Number(rootConfig?.frontend?.admin_port) || 5174;
const backendUrl = `http://127.0.0.1:${backendPort}`;

/**
 * 本地管理后台前端（admin-console）。
 *
 * 只在**本机**运行：开发代理把 `/api/v1/admin` 与公网接口都指向本机后端。
 * 生产部署时由本机反向代理（或 FastAPI 静态挂载）提供同源访问。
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
    port: devPort,
    proxy: {
      '/api/v1': backendUrl,
    },
  },
  build: {
    outDir: 'dist',
    emptyOutDir: true,
    sourcemap: false,
  },
});
