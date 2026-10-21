/**
 * 后端 API 客户端（两个前端共用）。
 *
 * 设计要点
 * --------
 * 1. **错误信封统一解析**：后端所有错误都是 `{"error": {code, message}}`，
 *    这里转成 `ApiError`，页面只需 `catch (e) { e.message }` 即可展示人话。
 * 2. **baseURL 可注入**：开发时走 Vite 代理（同源 `/api`），部署时可由
 *    反向代理或环境变量指定，前端代码不需要改动。
 * 3. **不缓存、不带凭据**：管理后台是单机本机服务，不需要 cookie；
 *    `credentials: 'omit'` 明确声明，避免误把凭据发到第三方。
 */

import { ApiError, type ApiErrorBody } from './types';

/** 接口前缀（同源 `/api/v1`）。 */
export const API_BASE = '/api/v1';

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

    const response = await this.fetchImpl(url.toString(), {
      method,
      credentials: 'omit',
      headers: body === undefined ? undefined : { 'Content-Type': 'application/json' },
      body: body === undefined ? undefined : JSON.stringify(body),
    });

    const text = await response.text();
    const parsed: unknown = text ? safeParse(text) : {};

    if (!response.ok) {
      const envelope = (parsed ?? {}) as Partial<ApiErrorBody>;
      const code = envelope.error?.code ?? 'unknown';
      const message = envelope.error?.message ?? `请求失败（HTTP ${response.status}）`;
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
