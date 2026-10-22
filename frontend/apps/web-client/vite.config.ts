import { readFileSync } from 'node:fs';
import { fileURLToPath, URL } from 'node:url';

import vue from '@vitejs/plugin-vue';
import { defineConfig } from 'vite';

/**
 * 开发端口的唯一来源是仓库根目录的 truesight.config.json：
 * 改一处即可同时调整后端代理目标与前端监听端口。
 */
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
const devPort = Number(rootConfig?.frontend?.web_port) || 5173;
const backendUrl = `http://127.0.0.1:${backendPort}`;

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
    port: devPort,
    proxy: {
      '/api/v1/goto': backendUrl,
      '/api/v1/report': backendUrl,
      '/api/v1/dashboard': backendUrl,
      // 站点 Logo 与公开参数同样走开发代理（不代理任何管理接口）。
      '/api/v1/site-config': backendUrl,
      '/api/v1/site-logo': backendUrl,
    },
  },
  build: {
    outDir: 'dist',
    emptyOutDir: true,
    sourcemap: false,
  },
});
