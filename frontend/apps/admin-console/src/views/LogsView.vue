<script setup lang="ts">
/**
 * 管理后台「日志」页：命中记录（分页 / 筛选 / 导出 / 清空）+ 四类日志。
 *
 * 渲染安全：研判报告正文含**模型生成的文本**，这里只用 `<pre>` 按纯文本展示，
 * 绝不使用 `v-html` —— 否则一次成功的提示词注入就能变成前端 XSS。
 *
 * 分页与筛选都由后端完成：前端的 `total` 是过滤后的总数，避免「先取 50 条再前端筛选」
 * 造成的页数错乱与漏数据。
 */
import { computed, onMounted, ref } from 'vue';

import {
  ApiError,
  api,
  apiUrl,
  downloadFile,
  FINDING_STATUS_LABELS,
  formatBytes,
  formatTime,
  intentLabel,
  RISK_LABELS,
  riskClass,
  riskLabel,
  statusLabel,
  type DispositionResult,
  type FindingView,
  type LogPage,
  type Paged,
  type SettingView,
} from '@truesight/shared';

import PaginationBar from '../components/PaginationBar.vue';

type LogKind = 'tasks' | 'audit' | 'abuse' | 'submissions';
type LogRow = Record<string, unknown>;

/** 读取设置失败时的兜底条数（与后端默认值一致）。 */
const DEFAULT_PAGE_SIZE = 10;
const EXPORT_LIMIT = 1000;

//: 每页条数由「设置 → 界面显示」下发；本页只读不写。
const findingPageSize = ref(DEFAULT_PAGE_SIZE);
const logPageSize = ref(DEFAULT_PAGE_SIZE);
const pageSizeNote = ref('');

const DAY_OPTIONS = [
  { value: '', label: '不限时间' },
  { value: '1', label: '最近 24 小时' },
  { value: '7', label: '最近 7 天' },
  { value: '30', label: '最近 30 天' },
  { value: '90', label: '最近 90 天' },
  { value: '365', label: '最近一年' },
];

const SORT_OPTIONS = [
  { value: 'last_seen_at', label: '最近发现' },
  { value: 'first_seen_at', label: '首次发现' },
  { value: 'score', label: '分数' },
  { value: 'risk_level', label: '风险等级' },
  { value: 'domain', label: '域名' },
];

const ACCESSIBLE_OPTIONS = [
  { value: '', label: '不限可访问性' },
  { value: 'true', label: '已取得页面内容' },
  { value: 'false', label: '未取得页面内容' },
];

const SOURCE_LABELS: Record<string, string> = {
  dga: '域名生成',
  report: '人工举报',
  goto: '中转判定',
  intel: '情报源',
  manual: '手动录入',
};

const TASK_STATUS_LABELS: Record<string, string> = {
  pending: '待执行',
  running: '运行中',
  succeeded: '成功',
  failed: '失败',
  cancelled: '已取消',
  skipped: '已跳过',
};

const ABUSE_STATUS_LABELS: Record<string, string> = {
  dry_run: '演练留痕',
  submitted: '已提交',
  failed: '提交失败',
};

const ABUSE_CHANNEL_LABELS: Record<string, string> = {
  dry_run: '演练通道',
  webhook: 'Webhook',
};

const SUBMISSION_STATUS_LABELS: Record<string, string> = {
  received: '已接收',
  pending_review: '待审核',
  accepted: '已采纳',
  rejected: '已驳回',
  duplicate: '重复投稿',
};

// -- 命中记录 --------------------------------------------------------------

const findings = ref<FindingView[]>([]);
const findingTotal = ref(0);
const findingPage = ref(1);
const findingLoading = ref(false);
const findingStatus = ref('');
const findingRisk = ref('');
const findingSource = ref('');
const findingAccessible = ref('');
const findingKeyword = ref('');
const findingDays = ref('');
const findingSortBy = ref('last_seen_at');
const findingSortOrder = ref<'asc' | 'desc'>('desc');

// 详情内联展开：允许多条同时展开（便于对比），每条各自缓存自己的详情。
const expandedIds = ref<Set<number>>(new Set());
const detailsById = ref<Record<number, FindingView>>({});
const detailLoadingIds = ref<Set<number>>(new Set());

// -- 日志 ------------------------------------------------------------------

const logs = ref<LogRow[]>([]);
const logTotal = ref(0);
const logPage = ref(1);
const logLoading = ref(false);
const logKind = ref<LogKind>('tasks');
const logStatus = ref('');
const logAction = ref('');
const logChannel = ref('');
const logKeyword = ref('');
const logDays = ref('');

const error = ref('');
const notice = ref('');
const busy = ref(false);

const logTabs: { key: LogKind; label: string }[] = [
  { key: 'tasks', label: '后台任务' },
  { key: 'audit', label: '审计日志' },
  { key: 'abuse', label: '举报留痕' },
  { key: 'submissions', label: '举报投稿' },
];

const logColumns = computed<Record<LogKind, { key: string; label: string }[]>>(() => ({
  tasks: [
    { key: 'kind', label: '任务' },
    { key: 'status', label: '状态' },
    { key: 'target_value', label: '目标' },
    { key: 'skipped', label: '跳过步骤' },
    { key: 'created_at', label: '时间' },
  ],
  audit: [
    { key: 'action', label: '动作' },
    { key: 'target', label: '目标' },
    { key: 'actor', label: '操作者' },
    { key: 'ip_hash_prefix', label: '客户端指纹' },
    { key: 'created_at', label: '时间' },
  ],
  abuse: [
    { key: 'channel', label: '通道' },
    { key: 'status', label: '状态' },
    { key: 'finding_id', label: '命中' },
    { key: 'summary', label: '摘要' },
    { key: 'created_at', label: '时间' },
  ],
  submissions: [
    { key: 'target_domain', label: '目标域名' },
    { key: 'status', label: '状态' },
    { key: 'submitter_hash_prefix', label: '举报人指纹' },
    { key: 'created_at', label: '时间' },
  ],
}));

const logRangeLabel = computed(() => {
  const found = DAY_OPTIONS.find((option) => option.value === logDays.value);
  return found && found.value ? found.label : '全部时间';
});

// -- 加载 ------------------------------------------------------------------

/**
 * 从设置页读取每页条数。
 *
 * 读取失败不阻塞日志页：退回默认 10 条，并如实提示（而不是悄悄按默认值显示）。
 */
async function loadPageSizes() {
  try {
    const page = await api.get<{ items: SettingView[] }>('/admin/settings');
    for (const item of page.items) {
      if (item.key === 'ui.findings_page_size' && typeof item.value === 'number') {
        findingPageSize.value = item.value;
      }
      if (item.key === 'ui.log_page_size' && typeof item.value === 'number') {
        logPageSize.value = item.value;
      }
    }
    pageSizeNote.value = '';
  } catch {
    pageSizeNote.value = `未能读取设置中的每页条数，已使用默认 ${DEFAULT_PAGE_SIZE} 条。`;
  }
}

function findingParams(extra: Record<string, string | number | undefined> = {}) {
  return {
    limit: findingPageSize.value,
    offset: (findingPage.value - 1) * findingPageSize.value,
    status: findingStatus.value || undefined,
    risk_level: findingRisk.value || undefined,
    source: findingSource.value || undefined,
    accessible: findingAccessible.value || undefined,
    keyword: findingKeyword.value || undefined,
    days: findingDays.value || undefined,
    sort_by: findingSortBy.value,
    sort_order: findingSortOrder.value,
    ...extra,
  };
}

async function loadFindings() {
  findingLoading.value = true;
  try {
    const page = await api.get<Paged<FindingView>>('/admin/findings', findingParams());
    findings.value = page.items;
    findingTotal.value = page.total;
    if (page.items.length === 0 && findingPage.value > 1) {
      // 过滤后页数变少：回退到最后一页，而不是停在空白页。
      findingPage.value = Math.max(1, Math.ceil(page.total / findingPageSize.value));
      await loadFindings();
    }
  } catch (caught) {
    error.value = caught instanceof ApiError ? caught.message : '加载命中记录失败';
  } finally {
    findingLoading.value = false;
  }
}

function applyFindingFilters() {
  findingPage.value = 1;
  collapseAllDetails();
  void loadFindings();
}

function resetFindingFilters() {
  findingStatus.value = '';
  findingRisk.value = '';
  findingSource.value = '';
  findingAccessible.value = '';
  findingKeyword.value = '';
  findingDays.value = '';
  findingSortBy.value = 'last_seen_at';
  findingSortOrder.value = 'desc';
  applyFindingFilters();
}

function gotoFindingPage(page: number) {
  findingPage.value = page;
  collapseAllDetails();
  void loadFindings();
}

function logParams(extra: Record<string, string | number | undefined> = {}) {
  const kind = logKind.value;
  return {
    limit: logPageSize.value,
    offset: (logPage.value - 1) * logPageSize.value,
    status: kind === 'audit' ? undefined : logStatus.value || undefined,
    action: kind === 'audit' ? logAction.value || undefined : undefined,
    channel: kind === 'abuse' ? logChannel.value || undefined : undefined,
    keyword: logKeyword.value || undefined,
    days: logDays.value || undefined,
    ...extra,
  };
}

async function loadLogs() {
  logLoading.value = true;
  try {
    const page = await api.get<LogPage<LogRow>>(`/admin/logs/${logKind.value}`, logParams());
    logs.value = page.items;
    logTotal.value = page.total;
    if (page.items.length === 0 && logPage.value > 1) {
      logPage.value = Math.max(1, Math.ceil(page.total / logPageSize.value));
      await loadLogs();
    }
  } catch (caught) {
    error.value = caught instanceof ApiError ? caught.message : '加载日志失败';
  } finally {
    logLoading.value = false;
  }
}

function applyLogFilters() {
  logPage.value = 1;
  void loadLogs();
}

function resetLogFilters() {
  logStatus.value = '';
  logAction.value = '';
  logChannel.value = '';
  logKeyword.value = '';
  logDays.value = '';
  applyLogFilters();
}

function gotoLogPage(page: number) {
  logPage.value = page;
  void loadLogs();
}

async function selectLogKind(kind: LogKind) {
  logKind.value = kind;
  resetLogFilters();
}

async function refreshAll() {
  // 先取每页条数：设置页可能刚改过，刷新应当立即按新条数分页。
  await loadPageSizes();
  await Promise.all([loadFindings(), loadLogs()]);
}

// -- 详情与处置 ------------------------------------------------------------

function collapseDetail(id: number) {
  expandedIds.value.delete(id);
  delete detailsById.value[id];
}

/** 筛选 / 翻页 / 清空时统一收起：避免展开内容与当前列表错位。 */
function collapseAllDetails() {
  expandedIds.value.clear();
  detailsById.value = {};
  detailLoadingIds.value.clear();
}

async function loadDetail(id: number) {
  detailLoadingIds.value.add(id);
  try {
    const loaded = await api.get<FindingView>(`/admin/findings/${id}`);
    // 缓存到该条自身：多条同时展开时互不覆盖；收起也不会影响别的行。
    detailsById.value[id] = loaded;
  } catch (caught) {
    error.value = caught instanceof ApiError ? caught.message : '读取详情失败';
    collapseDetail(id);
  } finally {
    detailLoadingIds.value.delete(id);
  }
}

function toggleDetail(finding: FindingView) {
  error.value = '';
  if (expandedIds.value.has(finding.id)) {
    collapseDetail(finding.id);
    return;
  }
  expandedIds.value.add(finding.id);
  void loadDetail(finding.id);
}

async function review(id: number, decision: 'confirmed' | 'dismissed') {
  busy.value = true;
  notice.value = '';
  try {
    await api.post(`/admin/findings/${id}/review`, { decision });
    notice.value = decision === 'confirmed' ? '已确认仿冒' : '已排除误报';
    await loadDetail(id);
    await loadFindings();
  } catch (caught) {
    error.value = caught instanceof ApiError ? caught.message : '审核失败';
  } finally {
    busy.value = false;
  }
}

async function dispose(id: number, submitAbuse: boolean) {
  busy.value = true;
  notice.value = '';
  try {
    const result = await api.post<DispositionResult>(`/admin/findings/${id}/dispose`, {
      collect_evidence: true,
      create_report: true,
      submit_abuse: submitAbuse,
      confirm_abuse: false,
    });
    notice.value = result.degraded
      ? `处置完成（存在降级）：${result.notes.join('；') || result.skipped.join('、')}`
      : '处置完成，未发生降级';
    await loadDetail(id);
    await loadFindings();
  } catch (caught) {
    error.value = caught instanceof ApiError ? caught.message : '处置失败';
  } finally {
    busy.value = false;
  }
}

// -- 导出与清空 ------------------------------------------------------------

function exportFindings(format: 'csv' | 'json') {
  const url = apiUrl('/admin/findings/export', {
    format,
    limit: EXPORT_LIMIT,
    status: findingStatus.value || undefined,
    risk_level: findingRisk.value || undefined,
    source: findingSource.value || undefined,
    accessible: findingAccessible.value || undefined,
    keyword: findingKeyword.value || undefined,
    days: findingDays.value || undefined,
    sort_by: findingSortBy.value,
    sort_order: findingSortOrder.value,
  });
  downloadFile(url);
  notice.value = `已开始导出命中记录（${findingDays.value ? `最近 ${findingDays.value} 天` : '全部时间'}，最多 ${EXPORT_LIMIT} 条）`;
}

function exportLogs(format: 'csv' | 'json') {
  const url = apiUrl(`/admin/logs/${logKind.value}/export`, {
    ...logParams(),
    format,
    limit: EXPORT_LIMIT,
  });
  downloadFile(url);
  const label = logTabs.find((tab) => tab.key === logKind.value)?.label ?? logKind.value;
  notice.value = `已开始导出「${label}」（${logRangeLabel.value}，最多 ${EXPORT_LIMIT} 条）`;
}

async function clearFindings() {
  if (
    !globalThis.confirm(
      '确认清空全部命中记录？\n\n' +
        '这会同时删除证据索引与证据文件，且不可恢复。\n' +
        '举报投稿与举报留痕会保留，但不再关联已删除的命中。',
    )
  ) {
    return;
  }
  busy.value = true;
  error.value = '';
  notice.value = '';
  try {
    const result = await api.del<{
      deleted: number;
      evidence_dirs_removed: number;
      evidence_dirs_failed: number;
    }>('/admin/findings?confirm=true');
    collapseAllDetails();
    findingPage.value = 1;
    const failed = result.evidence_dirs_failed
      ? `（${result.evidence_dirs_failed} 个证据目录清理失败，请查看日志）`
      : '';
    notice.value = `已清空 ${result.deleted} 条命中记录，清理证据目录 ${result.evidence_dirs_removed} 个${failed}`;
    await loadFindings();
    await loadLogs();
  } catch (caught) {
    error.value = caught instanceof ApiError ? caught.message : '清空失败';
  } finally {
    busy.value = false;
  }
}

// -- 展示辅助 --------------------------------------------------------------

function accessibleLabel(value: boolean | null): string {
  if (value === true) return '已取得内容';
  // 「抓取没拿到内容」不等于「站点打不开」：可能是 robots 拒绝、403 反爬或
  // DNS 解析失败。用「未取得内容」描述我们观察到的事实，避免误称站点不可访问。
  if (value === false) return '未取得内容';
  return '未抓取';
}

/** 未取得内容时，把具体原因放到徽标的 title 上，便于一眼看到是反爬还是解析失败。 */
function accessibleHint(finding: FindingView): string {
  if (finding.content_accessible !== false) return '';
  return (
    finding.reasons.find(
      (reason) => reason.includes('未做内容分析') || reason.includes('未取得页面内容'),
    ) ?? '本次未取得页面内容，具体原因见详情。'
  );
}

function accessibleClass(value: boolean | null): string {
  if (value === true) return 'ok';
  if (value === false) return 'warn';
  return '';
}

/**
 * 只允许 http/https 的目标链接。
 *
 * `url` 来自被判定站点（不可信输入）：直接塞进 `href` 会让
 * `javascript:` 之类的值在管理后台里执行，因此这里做一次白名单校验。
 */
function targetUrl(detail: FindingView | undefined): string {
  const raw = (detail?.url ?? '').trim();
  return /^https?:\/\//i.test(raw) ? raw : '';
}

interface ReasonGroup {
  key: string;
  label: string;
  weight: number;
  items: string[];
}

interface RawScoreFactor {
  name?: unknown;
  weight?: unknown;
  details?: unknown;
}

/** 分析层 → 展示名；与 `app/engine/scoring` 产出的 factor.name 对齐。 */
const REASON_GROUP_LABELS: Record<string, string> = {
  domain: '域名特征',
  text: '页面内容',
  tls: '证书与传输',
  icp: 'ICP 备案',
  ai: 'AI 研判',
  blacklist: '名单命中',
  threat_intel: '威胁情报',
  tld_impersonation_floor: '品牌同名策略',
  other: '其它依据',
};

const REASON_GROUP_ORDER = [
  'domain',
  'text',
  'tls',
  'icp',
  'ai',
  'blacklist',
  'threat_intel',
  'tld_impersonation_floor',
  'other',
];

function groupRank(key: string): number {
  const index = REASON_GROUP_ORDER.indexOf(key);
  return index === -1 ? REASON_GROUP_ORDER.length : index;
}

/**
 * 把「结论依据」按分析层拆成整齐的小组。
 *
 * 数据来自 `score_factors.score.factors`（每层一个因子，带该层加分），
 * 不在因子里的条目（如「未配置 ICP 查询」这类降级说明）归到最后一组。
 * 老记录没有结构化因子时退化成「结论依据」一组，信息不丢。
 */
function groupedReasons(detail: FindingView): ReasonGroup[] {
  const score = detail.score_factors?.['score'] as { factors?: RawScoreFactor[] } | undefined;
  const factors = Array.isArray(score?.factors) ? score.factors : [];
  const groups = new Map<string, ReasonGroup>();
  const seen = new Set<string>();

  for (const factor of factors) {
    const key = typeof factor.name === 'string' ? factor.name : 'other';
    const weight = typeof factor.weight === 'number' ? factor.weight : 0;
    let group = groups.get(key);
    if (!group) {
      group = { key, label: REASON_GROUP_LABELS[key] ?? '其它依据', weight: 0, items: [] };
      groups.set(key, group);
    }
    group.weight += weight;
    const details = Array.isArray(factor.details) ? factor.details : [];
    for (const item of details) {
      if (typeof item !== 'string' || seen.has(item)) continue;
      seen.add(item);
      group.items.push(item);
    }
  }

  const leftovers = detail.reasons.filter((item) => !seen.has(item));
  if (leftovers.length > 0) {
    groups.set('notes', {
      key: 'notes',
      // 有结构化因子时，剩余条目通常是「哪一层没跑」的降级说明；老记录则全部落在这里。
      label: factors.length > 0 ? '降级与补充说明' : '结论依据',
      weight: 0,
      items: leftovers,
    });
  }

  return [...groups.values()]
    .filter((group) => group.items.length > 0)
    .sort((left, right) => groupRank(left.key) - groupRank(right.key));
}

function prettify(value: unknown): string {
  if (value === null || value === undefined || value === '') return '—';
  if (Array.isArray(value)) return value.length ? value.join('、') : '—';
  if (typeof value === 'object') return JSON.stringify(value);
  return String(value);
}

function taskStatusLabel(value: unknown): string {
  return TASK_STATUS_LABELS[String(value)] ?? String(value ?? '—');
}

function abuseStatusLabel(value: unknown): string {
  return ABUSE_STATUS_LABELS[String(value)] ?? String(value ?? '—');
}

function abuseChannelLabel(value: unknown): string {
  return ABUSE_CHANNEL_LABELS[String(value)] ?? String(value ?? '—');
}

function submissionStatusLabel(value: unknown): string {
  return SUBMISSION_STATUS_LABELS[String(value)] ?? String(value ?? '—');
}

function logCellLabel(key: string, value: unknown): string {
  if (key === 'status' && logKind.value === 'tasks') return taskStatusLabel(value);
  if (key === 'status' && logKind.value === 'abuse') return abuseStatusLabel(value);
  if (key === 'status' && logKind.value === 'submissions') return submissionStatusLabel(value);
  if (key === 'channel' && logKind.value === 'abuse') return abuseChannelLabel(value);
  return prettify(value);
}

onMounted(refreshAll);
</script>

<template>
  <section class="panel">
    <div class="page-head">
      <div>
        <h2>命中记录与日志</h2>
        <p class="subtle">
          命中支持筛选、分页、导出与清空；四类日志各自独立分页，导出会沿用当前筛选条件。
        </p>
      </div>
      <div class="toolbar">
        <button
          class="ghost"
          :class="{ loading: findingLoading || logLoading }"
          type="button"
          :disabled="findingLoading || logLoading"
          @click="refreshAll"
        >
          刷新
        </button>
      </div>
    </div>
    <p v-if="error" class="bad">{{ error }}</p>
    <p v-if="notice" class="ok">{{ notice }}</p>
    <p v-if="pageSizeNote" class="notice">{{ pageSizeNote }}</p>
    <p class="notice">
      报告正文含模型生成的文本，此处按<strong>纯文本</strong>展示；前端不得以 HTML 方式注入。
    </p>
  </section>

  <section class="panel">
    <div class="page-head">
      <div>
        <h3>命中记录</h3>
        <p class="subtle">
          共 {{ findingTotal }} 条 · 每页 {{ findingPageSize }} 条（可在「设置 → 界面显示」调整）·
          当前第 {{ findingPage }} 页
        </p>
      </div>
      <div class="toolbar">
        <button class="ghost small" type="button" @click="exportFindings('csv')">导出 CSV</button>
        <button class="ghost small" type="button" @click="exportFindings('json')">导出 JSON</button>
        <button
          class="ghost small danger"
          type="button"
          :disabled="busy || findingTotal === 0"
          @click="clearFindings"
        >
          清空命中
        </button>
      </div>
    </div>

    <div class="filter-bar">
      <label>
        <span>处置状态</span>
        <select v-model="findingStatus" @change="applyFindingFilters">
          <option value="">全部状态</option>
          <option v-for="(label, value) in FINDING_STATUS_LABELS" :key="value" :value="value">
            {{ label }}
          </option>
        </select>
      </label>
      <label>
        <span>风险等级</span>
        <select v-model="findingRisk" @change="applyFindingFilters">
          <option value="">全部等级</option>
          <option v-for="(label, value) in RISK_LABELS" :key="value" :value="value">
            {{ label }}
          </option>
        </select>
      </label>
      <label>
        <span>来源</span>
        <select v-model="findingSource" @change="applyFindingFilters">
          <option value="">全部来源</option>
          <option v-for="(label, value) in SOURCE_LABELS" :key="value" :value="value">
            {{ label }}
          </option>
        </select>
      </label>
      <label>
        <span>页面内容</span>
        <select v-model="findingAccessible" @change="applyFindingFilters">
          <option v-for="option in ACCESSIBLE_OPTIONS" :key="option.value" :value="option.value">
            {{ option.label }}
          </option>
        </select>
      </label>
      <label>
        <span>时间范围</span>
        <select v-model="findingDays" @change="applyFindingFilters">
          <option v-for="option in DAY_OPTIONS" :key="option.value" :value="option.value">
            {{ option.label }}
          </option>
        </select>
      </label>
      <label>
        <span>排序</span>
        <select v-model="findingSortBy" @change="applyFindingFilters">
          <option v-for="option in SORT_OPTIONS" :key="option.value" :value="option.value">
            {{ option.label }}
          </option>
        </select>
      </label>
      <label>
        <span>顺序</span>
        <select v-model="findingSortOrder" @change="applyFindingFilters">
          <option value="desc">降序</option>
          <option value="asc">升序</option>
        </select>
      </label>
      <label>
        <span>关键词</span>
        <input
          v-model="findingKeyword"
          type="search"
          placeholder="域名 / URL / 资产"
          @keyup.enter="applyFindingFilters"
        />
      </label>
      <div class="filter-actions">
        <button class="primary small" type="button" @click="applyFindingFilters">查询</button>
        <button class="ghost small" type="button" @click="resetFindingFilters">重置</button>
      </div>
    </div>

    <table class="findings-table">
      <!-- 固定列宽：展开行不参与宽度计算，避免展开/收起时各列左右跳动。 -->
      <colgroup>
        <col style="width: 23%" />
        <col style="width: 9%" />
        <col style="width: 11%" />
        <col style="width: 7%" />
        <col style="width: 11%" />
        <col style="width: 10%" />
        <col style="width: 14%" />
        <col style="width: 15%" />
      </colgroup>
      <thead>
        <tr>
          <th>域名</th>
          <th>风险</th>
          <th>意图</th>
          <th>分数</th>
          <th>页面内容</th>
          <th>状态</th>
          <th>最近发现</th>
          <th>操作</th>
        </tr>
      </thead>
      <tbody>
        <template v-for="finding in findings" :key="finding.id">
          <tr :class="{ 'row-expanded': expandedIds.has(finding.id) }">
            <td>
              {{ finding.domain }}
              <div class="muted">{{ finding.url || '—' }}</div>
            </td>
            <td>
              <span class="badge" :class="riskClass(finding.risk_level)">
                {{ riskLabel(finding.risk_level) }}
              </span>
            </td>
            <td>{{ intentLabel(finding.intent) }}</td>
            <td>{{ finding.score }}</td>
            <td>
              <span
                class="badge"
                :class="accessibleClass(finding.content_accessible)"
                :title="accessibleHint(finding)"
              >
                {{ accessibleLabel(finding.content_accessible) }}
              </span>
            </td>
            <td>{{ statusLabel(finding.status) }}</td>
            <td class="muted">{{ formatTime(finding.last_seen_at) }}</td>
            <td>
              <div class="row-actions">
                <!-- 直接开在条目上：不必先展开详情才能访问目标站点。 -->
                <a
                  v-if="targetUrl(finding)"
                  class="button-link"
                  :href="targetUrl(finding)"
                  target="_blank"
                  rel="noopener noreferrer"
                  referrerpolicy="no-referrer"
                  title="在新标签页打开目标网址；站点内容不可信，请谨慎操作"
                >
                  打开网址
                </a>
                <button class="ghost small" type="button" @click="toggleDetail(finding)">
                  {{ expandedIds.has(finding.id) ? '收起' : '详情' }}
                </button>
              </div>
            </td>
          </tr>
          <tr v-if="expandedIds.has(finding.id)" class="detail-row">
            <td colspan="8">
              <div class="inline-detail">
                <div v-if="detailLoadingIds.has(finding.id)" class="muted">正在加载详情…</div>
                <template v-else-if="detailsById[finding.id]">
                  <div class="detail-actions">
                    <button
                      class="primary small"
                      type="button"
                      :disabled="busy"
                      @click="review(finding.id, 'confirmed')"
                    >
                      确认仿冒
                    </button>
                    <button
                      class="ghost small"
                      type="button"
                      :disabled="busy"
                      @click="review(finding.id, 'dismissed')"
                    >
                      排除误报
                    </button>
                    <button
                      class="ghost small"
                      type="button"
                      :disabled="busy"
                      @click="dispose(finding.id, false)"
                    >
                      重新处置
                    </button>
                    <button
                      class="ghost small"
                      type="button"
                      :disabled="busy"
                      @click="dispose(finding.id, true)"
                    >
                      处置并生成举报留痕
                    </button>
                  </div>

                  <dl class="detail-grid">
                    <div>
                      <dt>目标网址</dt>
                      <dd>{{ detailsById[finding.id].url || '—' }}</dd>
                    </div>
                    <div>
                      <dt>所属品牌资产</dt>
                      <dd>{{ detailsById[finding.id].protected_asset || '—' }}</dd>
                    </div>
                    <div>
                      <dt>首次 / 最近发现</dt>
                      <dd>
                        {{ formatTime(detailsById[finding.id].first_seen_at) }} /
                        {{ formatTime(detailsById[finding.id].last_seen_at) }}
                      </dd>
                    </div>
                    <div>
                      <dt>已审核</dt>
                      <dd>
                        {{
                          detailsById[finding.id].reviewed_at
                            ? `${formatTime(detailsById[finding.id].reviewed_at)}（${detailsById[finding.id].reviewed_by}）`
                            : '—'
                        }}
                      </dd>
                    </div>
                  </dl>

                  <h4 class="detail-subtitle">结论依据</h4>
                  <div class="reason-groups">
                    <div
                      v-for="group in groupedReasons(detailsById[finding.id])"
                      :key="group.key"
                      class="reason-group"
                    >
                      <div class="reason-group-head">
                        <span>{{ group.label }}</span>
                        <span v-if="group.weight > 0" class="badge muted">
                          +{{ group.weight }} 分
                        </span>
                      </div>
                      <ul>
                        <li v-for="(reason, index) in group.items" :key="index">{{ reason }}</li>
                      </ul>
                    </div>
                  </div>

                  <h4 class="detail-subtitle">证据链</h4>
                  <table class="compact">
                    <thead>
                      <tr>
                        <th>类型</th>
                        <th>相对路径</th>
                        <th>大小</th>
                        <th>SHA-256（前 16 位）</th>
                        <th>采集时间</th>
                      </tr>
                    </thead>
                    <tbody>
                      <tr
                        v-for="evidence in detailsById[finding.id].evidences ?? []"
                        :key="evidence.id"
                      >
                        <td>{{ evidence.kind }}</td>
                        <td class="muted">{{ evidence.relative_path || '（内联结构化数据）' }}</td>
                        <td>{{ formatBytes(evidence.size_bytes) }}</td>
                        <td class="muted">{{ evidence.sha256.slice(0, 16) }}</td>
                        <td class="muted">{{ formatTime(evidence.captured_at) }}</td>
                      </tr>
                      <tr v-if="(detailsById[finding.id].evidences ?? []).length === 0">
                        <td colspan="5" class="muted">
                          尚未取证（可在「服务」页执行取证任务，或再次处置）。
                        </td>
                      </tr>
                    </tbody>
                  </table>

                  <h4 class="detail-subtitle">研判报告</h4>
                  <pre class="report">{{
                    detailsById[finding.id].report_markdown || '（尚未生成报告）'
                  }}</pre>
                </template>
              </div>
            </td>
          </tr>
        </template>
        <tr v-if="findings.length === 0">
          <td colspan="8" class="muted">
            {{ findingLoading ? '正在加载…' : '没有符合条件命中记录。' }}
          </td>
        </tr>
      </tbody>
    </table>

    <PaginationBar
      :page="findingPage"
      :total="findingTotal"
      :size="findingPageSize"
      :disabled="findingLoading"
      @change="gotoFindingPage"
    />
  </section>

  <section class="panel">
    <div class="page-head">
      <div>
        <h3>日志</h3>
        <p class="subtle">
          共 {{ logTotal }} 条 · 每页 {{ logPageSize }} 条 · 当前第 {{ logPage }} 页 ·
          {{ logRangeLabel }}
        </p>
      </div>
      <div class="toolbar">
        <div class="segmented">
          <button
            v-for="tab in logTabs"
            :key="tab.key"
            :class="{ active: logKind === tab.key }"
            type="button"
            @click="selectLogKind(tab.key)"
          >
            {{ tab.label }}
          </button>
        </div>
        <button class="ghost" type="button" @click="exportLogs('csv')">导出 CSV</button>
        <button class="ghost" type="button" @click="exportLogs('json')">导出 JSON</button>
      </div>
    </div>

    <div class="filter-bar">
      <label v-if="logKind === 'tasks'">
        <span>任务状态</span>
        <select v-model="logStatus" @change="applyLogFilters">
          <option value="">全部状态</option>
          <option v-for="(label, value) in TASK_STATUS_LABELS" :key="value" :value="value">
            {{ label }}
          </option>
        </select>
      </label>
      <label v-if="logKind === 'audit'">
        <span>审计动作</span>
        <input
          v-model="logAction"
          type="search"
          placeholder="如 settings.update"
          @keyup.enter="applyLogFilters"
        />
      </label>
      <label v-if="logKind === 'abuse'">
        <span>通道</span>
        <select v-model="logChannel" @change="applyLogFilters">
          <option value="">全部通道</option>
          <option v-for="(label, value) in ABUSE_CHANNEL_LABELS" :key="value" :value="value">
            {{ label }}
          </option>
        </select>
      </label>
      <label v-if="logKind === 'abuse'">
        <span>提交状态</span>
        <select v-model="logStatus" @change="applyLogFilters">
          <option value="">全部状态</option>
          <option v-for="(label, value) in ABUSE_STATUS_LABELS" :key="value" :value="value">
            {{ label }}
          </option>
        </select>
      </label>
      <label v-if="logKind === 'submissions'">
        <span>投稿状态</span>
        <select v-model="logStatus" @change="applyLogFilters">
          <option value="">全部状态</option>
          <option v-for="(label, value) in SUBMISSION_STATUS_LABELS" :key="value" :value="value">
            {{ label }}
          </option>
        </select>
      </label>
      <label>
        <span>时间范围</span>
        <select v-model="logDays" @change="applyLogFilters">
          <option v-for="option in DAY_OPTIONS" :key="option.value" :value="option.value">
            {{ option.label }}
          </option>
        </select>
      </label>
      <label>
        <span>关键词</span>
        <input
          v-model="logKeyword"
          type="search"
          placeholder="目标 / 摘要 / 动作"
          @keyup.enter="applyLogFilters"
        />
      </label>
      <div class="filter-actions">
        <button class="primary small" type="button" @click="applyLogFilters">查询</button>
        <button class="ghost small" type="button" @click="resetLogFilters">重置</button>
      </div>
    </div>

    <p class="notice" style="margin-bottom: 12px">
      导出沿用当前筛选（时间范围、状态、通道、关键词），最多 {{ EXPORT_LIMIT }} 条；
      只包含表格中的脱敏列，不含任务入参、举报请求体与审计明细；每次导出写审计。
    </p>

    <table>
      <thead>
        <tr>
          <th v-for="column in logColumns[logKind]" :key="column.key">{{ column.label }}</th>
        </tr>
      </thead>
      <tbody>
        <tr v-for="(row, index) in logs" :key="index">
          <td v-for="column in logColumns[logKind]" :key="column.key">
            <span v-if="column.key === 'created_at'" class="muted">
              {{ formatTime(row[column.key] as string) }}
            </span>
            <span v-else class="muted">{{ logCellLabel(column.key, row[column.key]) }}</span>
          </td>
        </tr>
        <tr v-if="logs.length === 0">
          <td :colspan="logColumns[logKind].length" class="muted">
            {{ logLoading ? '正在加载…' : '没有符合条件的记录。' }}
          </td>
        </tr>
      </tbody>
    </table>

    <PaginationBar
      :page="logPage"
      :total="logTotal"
      :size="logPageSize"
      :disabled="logLoading"
      @change="gotoLogPage"
    />
  </section>
</template>
