/**
 * A 端平台控制台入口。
 *
 * 接口前缀 `/root/api/v1`：与 B 端 `/api/v1` 分离，Cookie 也只作用于
 * `/root`，两套会话互不干扰。
 */

import { createApp } from 'vue';

import { applySiteFavicon, fetchSiteConfig, initTheme } from '@truesight/shared';

import App from './App.vue';
import '../../../packages/shared/styles.css';

initTheme();
void fetchSiteConfig().then(applySiteFavicon);
createApp(App).mount('#app');
