/**
 * 后端 API 客户端（两个前端共用）。
 *
 * 设计要点
 * --------
 * 1. **错误信封统一解析**：后端所有错误都是 `{"error": {code, message}}`，
 *    这里转成 `ApiError`，页面只需 `catch (e) { e.message }` 即可展示人话。
 * 2. **baseURL 可注入**：开发时走 Vite 代理（同源 `/api`），部署时可由
 *    反向代理或环境变量指定，前端代码不需要改动。
 * 3. **同源凭据 + CSRF**：二期引入登录后，管理接口依赖 HttpOnly 会话
 *    Cookie；`credentials: 'same-origin'` 保证 Cookie 只发给同源后端，
 *    写操作再附带会话绑定的 `X-CSRF-Token`（双提交防御）。
 */

import { ApiError, type ApiErrorBody } from './types';

/** 接口前缀（同源 `/api/v1`）。 */
export const API_BASE = '/api/v1';

/** 当前会话的 CSRF 令牌（登录/状态接口返回后由外壳写入）。 */
let csrfToken = '';

/** 更新 CSRF 令牌；传空值表示登出。 */
export function setCsrfToken(token: string | null | undefined): void {
  csrfToken = token ?? '';
}

/** 读取当前 CSRF 令牌（测试与调试用）。 */
export function getCsrfToken(): string {
  return csrfToken;
}

/**
 * 拼接一个可直接访问的接口地址（导出下载用）。
 *
 * 导出接口返回的是附件（`Content-Disposition: attachment`），走浏览器原生下载
 * 才能拿到文件名与进度，因此这里不做 `fetch`，只拼 URL。
 */
export function apiUrl(
  path: string,
  params?: Record<string, string | number | undefined | null>,
): string {
  const url = new URL(
    `${API_BASE}${path}`,
    globalThis.location?.origin ?? 'http://localhost',
  );
  for (const [key, value] of Object.entries(params ?? {})) {
    if (value === undefined || value === null || value === '') continue;
    url.searchParams.set(key, String(value));
  }
  return url.toString();
}

/** 触发一次浏览器下载（用于导出接口）。 */
export function downloadFile(url: string): void {
  const link = document.createElement('a');
  link.href = url;
  link.rel = 'noopener';
  document.body.appendChild(link);
  link.click();
  link.remove();
}

export interface ApiClientOptions {
  /** 接口前缀，默认同源 `/api/v1`。 */
  baseUrl?: string;
  /** 自定义 fetch（测试可注入）。 */
  fetchImpl?: typeof fetch;
}

export class ApiClient {
  private readonly baseUrl: string;
  private readonly fetchImpl: typeof fetch;

  constructor(options: ApiClientOptions = {}) {
    this.baseUrl = (options.baseUrl ?? API_BASE).replace(/\/$/, '');
    this.fetchImpl = options.fetchImpl ?? fetch.bind(globalThis);
  }

  async get<T>(path: string, params?: Record<string, string | number | undefined>): Promise<T> {
    return this.request<T>('GET', path, undefined, params);
  }

  async post<T>(path: string, body?: unknown): Promise<T> {
    return this.request<T>('POST', path, body);
  }

  async put<T>(path: string, body?: unknown): Promise<T> {
    return this.request<T>('PUT', path, body);
  }

  async patch<T>(path: string, body?: unknown): Promise<T> {
    return this.request<T>('PATCH', path, body);
  }

  async del<T>(path: string, params?: Record<string, string | number | undefined>): Promise<T> {
    return this.request<T>('DELETE', path, undefined, params);
  }

  private async request<T>(
    method: string,
    path: string,
    body?: unknown,
    params?: Record<string, string | number | undefined>,
  ): Promise<T> {
    const url = new URL(`${this.baseUrl}${path}`, globalThis.location?.origin ?? 'http://localhost');
    if (params) {
      for (const [key, value] of Object.entries(params)) {
        if (value === undefined || value === '') continue;
        url.searchParams.set(key, String(value));
      }
    }

    const headers: Record<string, string> = {};
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    if (csrfToken && method !== 'GET' && method !== 'HEAD') {
      headers['X-CSRF-Token'] = csrfToken;
    }

    const response = await this.fetchImpl(url.toString(), {
      method,
      credentials: 'same-origin',
      headers: Object.keys(headers).length ? headers : undefined,
      body: body === undefined ? undefined : JSON.stringify(body),
    });

    const text = await response.text();
    const parsed: unknown = text ? safeParse(text) : {};

    if (!response.ok) {
      const envelope = (parsed ?? {}) as Partial<ApiErrorBody>;
      const code = envelope.error?.code ?? 'unknown';
      const message = envelope.error?.message ?? `请求失败（HTTP ${response.status}）`;
      // 会话过期时通知外壳回到登录页；登录接口自身的 401 是正常业务失败。
      if (response.status === 401 && !path.startsWith('/auth/login')) {
        globalThis.dispatchEvent?.(new CustomEvent('truesight:unauthorized'));
      }
      throw new ApiError(response.status, code, message, envelope.error?.detail ?? {});
    }
    return parsed as T;
  }
}

function safeParse(text: string): unknown {
  try {
    return JSON.parse(text);
  } catch {
    return {};
  }
}

/** 默认客户端（同源 `/api/v1`）。 */
export const api = new ApiClient();
