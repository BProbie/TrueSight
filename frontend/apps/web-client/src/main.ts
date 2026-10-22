/**
 * 公网侧前端入口（web-client）。
 *
 * 只承载三件事：仿冒态势、提交举报、拦截提示（gate）。
 * 管理后台的一切都在这份产物之外（见 `frontend/apps/admin-console`）。
 */

import { createApp } from 'vue';

import { applySiteFavicon, fetchSiteConfig, initTheme } from '@truesight/shared';

import App from './App.vue';
// 样式集中在共享包里，两个应用共用同一套设计变量，避免各写一份而逐渐跑偏。
import '../../../packages/shared/styles.css';

// 先应用主题再挂载，避免页面先闪一下默认配色。
initTheme();
// 站点配置中的 Logo 同时作为 Favicon；失败时保留 HTML 里的内置图标。
void fetchSiteConfig().then(applySiteFavicon);
createApp(App).mount('#app');
