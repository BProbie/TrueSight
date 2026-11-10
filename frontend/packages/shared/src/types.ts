/**
 * 与后端约定的数据契约（TypeScript 视图模型）。
 *
 * 这些类型刻意与后端视图函数一一对应（见 `server/app/services/admin.py` 的
 * 视图函数），前端因此不需要在运行时猜测字段：字段缺失或改名时会在编译期报错。
 */

// ---------------------------------------------------------------------------
// 通用
// ---------------------------------------------------------------------------

export interface ApiErrorBody {
  error: {
    code: string;
    message: string;
    detail?: Record<string, unknown>;
  };
}

/** 后端统一错误信封解析后的结果。 */
export class ApiError extends Error {
  readonly code: string;
  readonly status: number;
  readonly detail: Record<string, unknown>;

  constructor(status: number, code: string, message: string, detail: Record<string, unknown> = {}) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.code = code;
    this.detail = detail;
  }
}

export interface Page<T> {
  items: T[];
  total: number;
}

/** 分页信封（`total` 是**过滤后**的总数，用于计算页数）。 */
export interface Paged<T> extends Page<T> {
  limit: number;
  offset: number;
}

export interface LogPage<T> extends Paged<T> {
  kind: string;
  kinds?: string[];
}

/** 日志导出的可选范围（前端导出面板用）。 */
export interface ExportOptions {
  format: 'csv' | 'json';
  /** 只导出最近 N 天；不传表示不限。 */
  days?: number;
  limit?: number;
  status?: string;
  action?: string;
  channel?: string;
  keyword?: string;
}

// ---------------------------------------------------------------------------
// 公网侧
// ---------------------------------------------------------------------------

export interface DashboardBucket {
  key: string;
  label: string;
  count: number;
}

export interface DashboardTrendPoint {
  date: string;
  count: number;
  average_score: number;
}

export interface DashboardStats {
  window_days: number;
  generated_at: string;
  total: number;
  average_score: number;
  by_risk: DashboardBucket[];
  by_intent: DashboardBucket[];
  by_status: DashboardBucket[];
  by_country: DashboardBucket[];
  trend: DashboardTrendPoint[];
  meta?: { mode: string; desensitized: boolean };
}

export interface ReportSubmitResult {
  submission_id: number;
  status: string;
  status_label?: string;
  target_domain: string;
  reason: string;
  finding_id: number | null;
  duplicate_of: number | null;
}

// ---------------------------------------------------------------------------
// 管理后台
// ---------------------------------------------------------------------------

export interface HomeOverview {
  generated_at: string;
  mode: string;
  protection_level: number;
  counts: Record<string, number>;
  by_risk: Record<string, number>;
  by_status: Record<string, number>;
  by_intent: Record<string, number>;
  tasks: { last_24h: number; failed: number };
  evidence_bytes: number;
  last_finding_at: string | null;
  sequence: string[];
}

export interface CapabilityState {
  capability: string;
  /** 中文主文案（界面优先展示）；`capability` 保留英文稳定标识。 */
  label: string;
  state: string;
  /** 状态的中文名（可用 / 降级运行 / 不可用）。 */
  state_label: string;
  reason: string;
  failures: number;
  manual: boolean;
}

export interface ScheduleJob {
  id: string;
  kind: string;
  interval_seconds: number | null;
  next_run_at: string | null;
  scheduled: boolean;
}

/** 模型层的可用性（服务页与模型页共用同一口径）。 */
export interface LlmStatus {
  providers: number;
  enabled: number;
  available: boolean;
  report_ready: boolean;
  covered_purposes: string[];
  missing_purposes: string[];
  degradation: string[];
}

export interface ServiceState {
  features: Record<string, boolean>;
  protection_level: number;
  capabilities: CapabilityState[];
  services: {
    llm: LlmStatus;
    abuse: Record<string, unknown>;
    scheduler: { enabled?: boolean; running: boolean; jobs?: ScheduleJob[] };
    disposition: Record<string, boolean>;
  };
  warnings: string[];
}

export interface ProviderView {
  name: string;
  base_url: string;
  purpose_models: Record<string, string>;
  enabled: boolean;
  priority: number;
  notes: string;
  api_key: string;
  key_configured: boolean;
}

export interface AssemblyView {
  loaded: string[];
  skipped: { name: string; reason: string }[];
  available: boolean;
  timeout_seconds: number;
  routes: Record<string, Record<string, string>>;
}

export interface ModelsPage {
  providers: ProviderView[];
  assembly: AssemblyView;
  timeout_seconds: number;
  purposes: string[];
  /** 每个分工「做什么、缺了会怎样」的说明。 */
  purpose_guide: PurposeGuideView[];
  /** 未配置 / 未装载 / 缺分工时的引导。 */
  guidance: AiGuidance;
}

export interface PurposeGuideView {
  key: string;
  label: string;
  description: string;
  required: boolean;
  recommended: boolean;
}

export interface AiFeatureView {
  key: string;
  label: string;
  purpose: string;
  /** 该分工缺失时的具体降级结果。 */
  without_ai: string;
}

export interface AiGuidance {
  configured: boolean;
  available: boolean;
  report_ready: boolean;
  missing_purposes: string[];
  message: string;
  steps: string[];
  features: AiFeatureView[];
  fallbacks: string[];
}

export interface AssetView {
  id: number;
  kind: string;
  value: string;
  registrable_domain: string;
  label: string;
  brand_keywords: string[];
  enabled: boolean;
  locked: boolean;
  notes: string;
  created_at: string;
}

export interface ListEntryView {
  /** `manual` = 手动条目；`protected_asset` = 由受保护资产自动合成的白名单行。 */
  source?: 'manual' | 'protected_asset';
  editable?: boolean;
  asset_id?: number;
  id: number;
  list_type: string;
  kind: string;
  value: string;
  reason: string;
  enabled: boolean;
  expires_at: string | null;
}

export interface SettingView {
  key: string;
  label: string;
  value: unknown;
  kind: string;
  scope: string;
  scope_label: string;
  source: string;
  note: string;
  minimum: number | null;
  maximum: number | null;
  unit: string;
  /** 是否要重启服务才真正生效。 */
  restart_required: boolean;
  /** 凭证类设置：前端用密码框展示，审计中值已遮蔽。 */
  secret: boolean;
}

export interface FindingView {
  id: number;
  domain: string;
  url: string;
  protected_asset: string;
  source: string;
  status: string;
  risk_level: string;
  intent: string;
  score: number;
  /** 页面内容是否可访问：true 取得 2xx；false 抓取失败；null 未尝试抓取。 */
  content_accessible: boolean | null;
  reasons: string[];
  fingerprint: string;
  has_report: boolean;
  first_seen_at: string;
  last_seen_at: string;
  reviewed_at: string | null;
  reviewed_by: string;
  /** 确定处理状态：none / processing / processed / failed。 */
  processing_state: string;
  processed_at: string | null;
  processed_by: string;
  /** 处置链是否存在降级（有环节被跳过）。 */
  processing_degraded: boolean;
  processing_trace?: Record<string, unknown>;
  report_markdown?: string;
  score_factors?: Record<string, unknown>;
  evidences?: EvidenceView[];
}

export interface EvidenceView {
  id: number;
  kind: string;
  relative_path: string;
  sha256: string;
  size_bytes: number;
  captured_at: string;
  context: Record<string, unknown>;
}

export interface TaskView {
  id: number;
  kind: string;
  status: string;
  target_value: string;
  protection_level: number;
  executed: string[];
  skipped: string[];
  attempts: number;
  error_code: string;
  error_message: string;
  started_at: string | null;
  finished_at: string | null;
  created_at: string;
  payload: Record<string, unknown>;
}

export interface AuditView {
  id: number;
  actor: string;
  action: string;
  target: string;
  detail: Record<string, unknown>;
  ip_hash_prefix: string;
  created_at: string;
}

export interface DispositionResult {
  finding_id: number;
  degraded: boolean;
  skipped: string[];
  notes: string[];
  report: Record<string, unknown> | null;
  evidence: Record<string, unknown> | null;
  abuse: Record<string, unknown> | null;
}

/** 人工审核命中的响应：确认时会附带本次举报留痕的处置结果。 */
export interface FindingReviewResult extends FindingView {
  disposition?: DispositionResult | null;
}

export interface TaskOutcomeView {
  id: number;
  kind: string;
  status: string;
  scanned: number;
  findings: number;
  dispositioned: number;
  executed: string[];
  skipped: string[];
  notes: string[];
  error_code: string;
  error_message: string;
  details: Record<string, unknown>;
  degraded: boolean;
}

export interface UpdatesView {
  version: string;
  /** 发布阶段：当前为 stable（界面显示「正式版」）。 */
  stage: string;
  mode: string;
  protection_level: number;
  database: {
    url_scheme: string;
    rows: Record<string, number>;
    settings_rows: number;
  };
  evidence: { files: number; bytes: number; path: string };
  checks: { name: string; ok: boolean; detail: string }[];
  notes: string[];
}

/** 「存储」页：数据目录各子目录占用与磁盘余量。 */
export interface StorageScope {
  key: string;
  label: string;
  path: string;
  files: number;
  bytes: number;
  /** 是否允许在界面上清理（仅日志与运行时临时文件为 true）。 */
  cleanable: boolean;
}

export interface StorageStats {
  data_dir: string;
  total: { files: number; bytes: number };
  scopes: StorageScope[];
  disk: { path: string; total_bytes: number; used_bytes: number; free_bytes: number };
  rows: Record<string, number>;
  cleanable: string[];
}

export interface StorageActionResult {
  target: string;
  path: string;
  opened?: boolean;
  message?: string;
  deleted?: number;
  bytes_freed?: number;
  failed?: number;
  errors?: string[];
}
