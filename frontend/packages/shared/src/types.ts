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
  state: string;
  reason: string;
  failures: number;
  manual: boolean;
}

export interface ScheduleJob {
  id: string;
  kind: string;
  interval_minutes: number | null;
  next_run_at: string | null;
  scheduled: boolean;
}

export interface ServiceState {
  features: Record<string, boolean>;
  protection_level: number;
  capabilities: CapabilityState[];
  services: {
    llm: { providers: number; enabled: number };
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
  source: string;
  note: string;
  minimum: number | null;
  maximum: number | null;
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
  reasons: string[];
  fingerprint: string;
  has_report: boolean;
  first_seen_at: string;
  last_seen_at: string;
  reviewed_at: string | null;
  reviewed_by: string;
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
