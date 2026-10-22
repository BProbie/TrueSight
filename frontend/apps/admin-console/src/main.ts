/**
 * 本地管理后台入口（admin-console）。
 *
 * 七个页面全部走 `/api/v1/admin/*`；这些接口只在服务端的 local 模式下存在，
 * 公网模式下连路由都不会挂载（见 server/app/api/router.py）。
 */

import { createApp } from 'vue';

import { applySiteFavicon, fetchSiteConfig, initTheme } from '@truesight/shared';

import App from './App.vue';
import '../../../packages/shared/styles.css';

// 先应用主题再挂载，避免页面先闪一下默认配色。
initTheme();
// 站点配置中的 Logo 同时作为 Favicon；失败时保留 HTML 里的内置图标。
void fetchSiteConfig().then(applySiteFavicon);
createApp(App).mount('#app');
