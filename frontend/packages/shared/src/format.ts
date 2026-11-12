/**
 * 展示层格式化与标签映射（两个前端共用）。
 *
 * 标签统一放在这里，避免同一份「风险等级 → 中文」在不同页面里各写一遍而出现分歧。
 */

export const RISK_LABELS: Record<string, string> = {
  critical: '极高',
  high: '高',
  medium: '中',
  low: '低',
  unknown: '未知',
};

export const INTENT_LABELS: Record<string, string> = {
  brand_infringement: '品牌侵权',
  phishing: '钓鱼诈骗',
  investment_fraud: '投资诈骗',
  unknown: '未分类',
};

export const FINDING_STATUS_LABELS: Record<string, string> = {
  new: '新增',
  pending_review: '待审核',
  confirmed: '已确认',
  dismissed: '已排除',
  reported: '已上报',
  resolved: '已处置',
};

export const RISK_CLASSES: Record<string, string> = {
  critical: 'risk-critical',
  high: 'risk-high',
  medium: 'risk-medium',
  low: 'risk-low',
  unknown: 'risk-unknown',
};

export function riskLabel(value: string): string {
  return RISK_LABELS[value] ?? value;
}

export function intentLabel(value: string): string {
  return INTENT_LABELS[value] ?? value;
}

export function statusLabel(value: string): string {
  return FINDING_STATUS_LABELS[value] ?? value;
}

export function riskClass(value: string): string {
  return RISK_CLASSES[value] ?? 'risk-unknown';
}

/** 字节数 → 人类可读（例如 1.2 MB）。 */
export function formatBytes(value: number): string {
  if (!value) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  let size = value;
  let unit = 0;
  while (size >= 1024 && unit < units.length - 1) {
    size /= 1024;
    unit += 1;
  }
  return `${size.toFixed(unit === 0 ? 0 : 1)} ${units[unit]}`;
}

/**
 * 秒数 → 人类可读间隔（例如 3600 → 1 小时）。
 *
 * 周期任务已改为秒级，原始数字可能是 43200 这种不易读的值；
 * 表格里保留秒数、旁边给出人类可读版本，排查与阅读都不牺牲。
 */
export function formatIntervalSeconds(value: number | null | undefined): string {
  if (!value || value <= 0) return '—';
  if (value < 60) return `${value} 秒`;
  const minutes = value / 60;
  if (minutes < 60) return `${Number.isInteger(minutes) ? minutes : minutes.toFixed(1)} 分钟`;
  const hours = minutes / 60;
  if (hours < 24) return `${Number.isInteger(hours) ? hours : hours.toFixed(1)} 小时`;
  const days = hours / 24;
  return `${Number.isInteger(days) ? days : days.toFixed(1)} 天`;
}

/**
 * 后端时间统一是「无时区的 UTC」（例如 `2026-10-20T12:00:00Z`）。
 * 这里显式解析为本地时间展示，绝不做「猜时区」的处理。
 */
export function formatTime(value: string | null | undefined): string {
  if (!value) return '—';
  const normalized = value.endsWith('Z') || value.includes('+') ? value : `${value}Z`;
  const date = new Date(normalized);
  if (Number.isNaN(date.getTime())) return value;
  return date.toLocaleString('zh-CN', { hour12: false });
}

/**
 * 紧凑时间：`2026-12-11 16:32`（本地时区，精确到分钟）。
 *
 * 订阅记录、公告横幅这类场景不需要秒和时区后缀；直接展示 ISO 字符串
 * （`2026-12-11T16:32:15.738817Z`）会让用户读不出重点。
 */
export function formatDateTimeShort(value: string | null | undefined): string {
  if (!value) return '—';
  const normalized = value.endsWith('Z') || value.includes('+') ? value : `${value}Z`;
  const date = new Date(normalized);
  if (Number.isNaN(date.getTime())) return value;
  const pad = (num: number) => String(num).padStart(2, '0');
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())} ${pad(
    date.getHours(),
  )}:${pad(date.getMinutes())}`;
}
