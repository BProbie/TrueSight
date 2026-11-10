/**
 * 管理后台的页签状态。
 *
 * 单独抽出来是为了让**跨页引导**能真正跳转：服务页发现「没有可用的 AI」时，
 * 可以直接把用户带到模型页，而不是只留一句「请去模型页配置」。
 *
 * 初始页签读自 `?page=`，与后端 `/admin/home` 的页面顺序保持一致。
 */
import { ref } from 'vue';

export type PageKey =
  | 'home'
  | 'announcements'
  | 'services'
  | 'models'
  | 'lists'
  | 'settings'
  | 'logs'
  | 'subscription'
  | 'profile'
  | 'storage'
  | 'updates';

export const PAGE_KEYS: PageKey[] = [
  'home',
  'announcements',
  'services',
  'models',
  'lists',
  'settings',
  'logs',
  'subscription',
  'profile',
  'storage',
  'updates',
];

function initialPage(): PageKey {
  const requested = new URLSearchParams(globalThis.location?.search ?? '').get('page');
  return PAGE_KEYS.includes(requested as PageKey) ? (requested as PageKey) : 'home';
}

/** 当前页签（模块级单例，所有页面共享）。 */
export const activePage = ref<PageKey>(initialPage());

/** 切换到指定页签。 */
export function navigate(page: PageKey): void {
  activePage.value = page;
}
