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
const devPort = Number(rootConfig?.frontend?.root_port) || 5175;
const backendUrl = `http://127.0.0.1:${backendPort}`;

/**
 * A 端平台控制台（root-console）。
 *
 * 只在 internal 构建打包；接口前缀是 `/root/api/v1`，与 B 端完全分离。
 * 生产部署由 FastAPI 挂载在 `/root`，开发时 Vite 代理到本机后端。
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
      '/root/api/v1': backendUrl,
      '/api/v1/site-config': backendUrl,
    },
  },
  build: {
    outDir: 'dist',
    emptyOutDir: true,
    sourcemap: false,
  },
});
