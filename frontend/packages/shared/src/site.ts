/**
 * 站点外观配置（Logo、默认统计窗口、公网地址）。
 *
 * 数据来自后端 `/api/v1/site-config`，由仓库根目录的 `truesight.config.json`
 * 驱动。请求失败时使用内置默认值，页面照常渲染，不把配置错误升级成白屏。
 */

export interface SiteConfig {
  /** 可直接用于 img src 的 Logo 地址；空串表示使用字形回退。 */
  logo_url: string;
  /** 图片不可用时的字形回退。 */
  logo_fallback_glyph: string;
  /** 字形无法渲染时的字母回退。 */
  logo_fallback_letter: string;
  /** 仿冒态势的默认统计窗口（7 / 30 / 90）。 */
  dashboard_days: number;
  /** 对外访问地址，仅用于展示。 */
  public_base_url: string;
}

export const DEFAULT_SITE_CONFIG: SiteConfig = {
  logo_url: '',
  logo_fallback_glyph: '👀',
  logo_fallback_letter: 'T',
  dashboard_days: 30,
  public_base_url: '',
};

let cached: Promise<SiteConfig> | null = null;

const FAVICON_TYPES: Record<string, string> = {
  png: 'image/png',
  jpg: 'image/jpeg',
  jpeg: 'image/jpeg',
  webp: 'image/webp',
  gif: 'image/gif',
  svg: 'image/svg+xml',
  ico: 'image/x-icon',
};

/**
 * 把配置的 Logo 同步到浏览器 Favicon。
 *
 * 页面 HTML 里先放一个内置的「T」图标，配置加载后替换为正式 Logo；
 * 没有配置图片时保留内置图标，避免浏览器去请求不存在的 /favicon.ico。
 */
export function applySiteFavicon(config: SiteConfig): void {
  if (!config.logo_url || typeof document === 'undefined') return;
  let link = document.querySelector<HTMLLinkElement>('link[rel="icon"]');
  if (!link) {
    link = document.createElement('link');
    link.rel = 'icon';
    document.head.appendChild(link);
  }
  link.href = config.logo_url;
  const extension = config.logo_url.split('?')[0].split('.').pop()?.toLowerCase() ?? '';
  const type = FAVICON_TYPES[extension];
  if (type) {
    link.type = type;
  } else {
    link.removeAttribute('type');
  }
}

/** 读取站点配置；同一页面生命周期内只请求一次。 */
export function fetchSiteConfig(): Promise<SiteConfig> {
  if (!cached) {
    cached = fetch('/api/v1/site-config', { headers: { Accept: 'application/json' } })
      .then((response) => {
        if (!response.ok) throw new Error(`HTTP ${response.status}`);
        return response.json() as Promise<unknown>;
      })
      .then(normalizeSiteConfig)
      .catch(() => DEFAULT_SITE_CONFIG);
  }
  return cached;
}

function normalizeSiteConfig(raw: unknown): SiteConfig {
  if (!raw || typeof raw !== 'object') return DEFAULT_SITE_CONFIG;
  const data = raw as Record<string, unknown>;
  return {
    logo_url: safeLogoUrl(data.logo_url),
    logo_fallback_glyph: safeText(data.logo_fallback_glyph, 4, DEFAULT_SITE_CONFIG.logo_fallback_glyph),
    logo_fallback_letter: safeText(
      data.logo_fallback_letter,
      2,
      DEFAULT_SITE_CONFIG.logo_fallback_letter,
    ),
    dashboard_days: safeDays(data.dashboard_days),
    public_base_url: safeBaseUrl(data.public_base_url),
  };
}

/** Logo 只允许站内路径或 http(s) 地址，阻止 javascript: 等协议。 */
function safeLogoUrl(value: unknown): string {
  if (typeof value !== 'string') return '';
  const url = value.trim();
  if (url.startsWith('/') && !url.startsWith('//')) return url;
  if (/^https?:\/\//i.test(url)) return url;
  return '';
}

function safeText(value: unknown, limit: number, fallback: string): string {
  if (typeof value !== 'string') return fallback;
  const text = Array.from(value.trim()).slice(0, limit).join('');
  return text || fallback;
}

function safeDays(value: unknown): number {
  const days = Number(value);
  return [7, 30, 90].includes(days) ? days : DEFAULT_SITE_CONFIG.dashboard_days;
}

function safeBaseUrl(value: unknown): string {
  if (typeof value !== 'string') return '';
  const url = value.trim();
  return /^https?:\/\//i.test(url) ? url : '';
}
