/**
 * 浅色 / 深色主题的读写与应用（两个前端共用）。
 *
 * 为什么放在 shared：公网侧与管理后台同源，主题偏好应该一致；
 * 用同一个 localStorage 键，用户在一个入口切换后，另一个入口也跟着变。
 *
 * 默认策略：优先用户显式选择，其次跟随系统 `prefers-color-scheme`，
 * 最后回落到深色（项目原有的品牌观感）。
 */

export type ThemeMode = 'light' | 'dark';

const STORAGE_KEY = 'truesight.theme';

/** 读取用户偏好（不写回 localStorage）。 */
export function preferredTheme(): ThemeMode {
  try {
    const saved = globalThis.localStorage?.getItem(STORAGE_KEY);
    if (saved === 'light' || saved === 'dark') return saved;
  } catch {
    // 隐私模式下 localStorage 可能不可用：继续按系统偏好判断。
  }
  try {
    if (globalThis.matchMedia?.('(prefers-color-scheme: light)').matches) return 'light';
  } catch {
    // matchMedia 不可用时按默认深色处理。
  }
  return 'dark';
}

/** 应用主题并记住用户选择。 */
export function applyTheme(theme: ThemeMode): void {
  if (typeof document !== 'undefined') {
    document.documentElement.dataset.theme = theme;
  }
  try {
    globalThis.localStorage?.setItem(STORAGE_KEY, theme);
  } catch {
    // 存不住偏好不是错误：当前页面仍然立即生效。
  }
}

/**
 * 启动期初始化（在挂载 Vue 之前调用，避免先闪一下默认主题）。
 *
 * 注意：这里**不**写回 localStorage，否则「跟随系统」会被第一次访问固化成静态值。
 */
export function initTheme(): ThemeMode {
  const theme = preferredTheme();
  if (typeof document !== 'undefined') {
    document.documentElement.dataset.theme = theme;
  }
  return theme;
}
