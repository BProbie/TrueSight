/**
 * 本地管理后台入口（admin-console）。
 *
 * 七个页面全部走 `/api/v1/admin/*`；这些接口只在服务端的 local 模式下存在，
 * 公网模式下连路由都不会挂载（见 server/app/api/router.py）。
 */

import { createApp } from 'vue';

import App from './App.vue';
import '../../../packages/shared/styles.css';

createApp(App).mount('#app');
