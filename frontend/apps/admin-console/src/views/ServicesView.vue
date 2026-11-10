<script setup lang="ts">
/**
 * 管理后台「服务」页：功能开关、能力健康、调度状态与「立即执行任务」。
 *
 * 开关变更会写审计记录；周期任务开关还会联动启停调度器（后端保证）。
 */
import { computed, onActivated, onMounted, ref, watch } from 'vue';

import {
  ApiError,
  api,
  FINDING_STATUS_LABELS,
  formatBytes,
  formatIntervalSeconds,
  formatTime,
  intentLabel,
  RISK_LABELS,
  riskClass,
  riskLabel,
  statusLabel,
  type FindingReviewResult,
  type FindingView,
  type Paged,
  type ServiceState,
  type TaskOutcomeView,
} from '@truesight/shared';

import LoadingBlock from '../components/LoadingBlock.vue';
import MarkdownView from '../components/MarkdownView.vue';
import PaginationBar from '../components/PaginationBar.vue';
import { navigate } from '../nav';

const state = ref<ServiceState | null>(null);
const error = ref('');
const notice = ref('');
/** 数据加载中（与「操作进行中」的 busy 分开，便于给出明确的加载提示）。 */
const loading = ref(false);
const busy = ref(false);
const lastTask = ref<TaskOutcomeView | null>(null);

// -- 「立即执行任务」的本轮成果 --------------------------------------------

const TASK_RESULT_PAGE_SIZE = 10;

const TASK_STATUS_LABELS: Record<string, string> = {
  pending: '待执行',
  running: '运行中',
  succeeded: '成功',
  failed: '失败',
  cancelled: '已取消',
  skipped: '已跳过',
};

/** 任务步骤 → 中文（执行/跳过步骤是排查信息，不该只给英文键）。 */
const STEP_LABELS: Record<string, string> = {
  list_snapshot: '读取名单',
  generate: '生成候选',
  assess: '站点评估',
  record: '落库命中',
  feed: '读取情报源',
  watch: '新域监控',
  load_findings: '读取命中',
  collect: '取证采集',
  dispose: '自动处置',
  abuse: '举报留痕',
  evidence: '证据采集',
  report: '报告生成',
};

const PURPOSE_LABELS: Record<string, string> = {
  VISION: '图像识别',
  SOURCE: '源码分析',
  TEXT: '文本研判',
  REPORT: '报告生成',
  GENERAL: '兜底分工',
};

const TASK_RESULT_SORT_OPTIONS = [
  { value: 'score', label: '分数' },
  { value: 'risk_level', label: '风险等级' },
  { value: 'last_seen_at', label: '最近发现' },
  { value: 'domain', label: '域名' },
];

const taskResults = ref<FindingView[]>([]);
const taskResultTotal = ref(0);
const taskResultPage = ref(1);
const taskResultsLoading = ref(false);
const taskResultStatus = ref('');
const taskResultRisk = ref('');
const taskResultSortBy = ref('score');
const taskResultSortOrder = ref<'asc' | 'desc'>('desc');
const taskResultKeyword = ref('');

//: 本轮成果的内联展开：与日志页一致，允许多条同时展开。
const expandedTaskIds = ref<Set<number>>(new Set());
const taskDetails = ref<Record<number, FindingView>>({});
const taskDetailLoadingIds = ref<Set<number>>(new Set());

/** 已确认仿冒不再出现在本轮任务成果里；确认状态有自己的日志视图。 */
const taskResultStatusOptions = computed(() =>
  Object.entries(FINDING_STATUS_LABELS).filter(([value]) => value !== 'confirmed'),
);

/**
 * 本轮执行结果的记忆：任务可能跑几十秒，刷新后不应该直接消失。
 * 只保存任务摘要与 finding_ids（均为脱敏字段），不保存任何证据正文或请求体。
 */
const TASK_RESULT_KEY = 'truesight.admin.lastTaskResult';

function readStoredTask(): TaskOutcomeView | null {
  try {
    const raw = globalThis.localStorage?.getItem(TASK_RESULT_KEY);
    if (!raw) return null;
    const data = JSON.parse(raw) as TaskOutcomeView;
    if (!data || typeof data !== 'object') return null;
    if (typeof data.status !== 'string' || !data.details || typeof data.details !== 'object') {
      return null;
    }
    return data;
  } catch {
    // 存储损坏时按「没有历史结果」处理，不阻塞页面。
    return null;
  }
}

function persistLastTask() {
  try {
    if (lastTask.value) {
      globalThis.localStorage?.setItem(TASK_RESULT_KEY, JSON.stringify(lastTask.value));
    } else {
      globalThis.localStorage?.removeItem(TASK_RESULT_KEY);
    }
  } catch {
    // 隐私模式 / 配额满：记忆失效不影响当前结果展示。
  }
}

function taskStatusLabel(value: string): string {
  return TASK_STATUS_LABELS[value] ?? value;
}

function purposeLabel(value: string): string {
  return PURPOSE_LABELS[value] ?? value;
}

function stepLabel(value: string): string {
  return STEP_LABELS[value] ?? value;
}

function contentLabel(value: boolean | null): string {
  if (value === true) return '已取得内容';
  if (value === false) return '未取得内容';
  return '未抓取';
}

function contentClass(value: boolean | null): string {
  if (value === true) return 'ok';
  if (value === false) return 'warn';
  return '';
}

/** 后端在任务结果里返回本轮落库的命中 id（没有产出时为空）。 */
function taskFindingIds(): number[] {
  const raw = lastTask.value?.details?.['finding_ids'];
  if (!Array.isArray(raw)) return [];
  return raw.filter((item): item is number => typeof item === 'number');
}

const taskFindingCount = computed(() => taskFindingIds().length);

function taskResultParams(extra: Record<string, string | number | undefined> = {}) {
  return {
    ids: taskFindingIds().join(','),
    limit: TASK_RESULT_PAGE_SIZE,
    offset: (taskResultPage.value - 1) * TASK_RESULT_PAGE_SIZE,
    status: taskResultStatus.value || undefined,
    exclude_status: 'confirmed',
    risk_level: taskResultRisk.value || undefined,
    keyword: taskResultKeyword.value || undefined,
    sort_by: taskResultSortBy.value,
    sort_order: taskResultSortOrder.value,
    ...extra,
  };
}

async function loadTaskResults() {
  if (taskFindingCount.value === 0) {
    taskResults.value = [];
    taskResultTotal.value = 0;
    return;
  }
  taskResultsLoading.value = true;
  try {
    const page = await api.get<Paged<FindingView>>('/admin/findings', taskResultParams());
    taskResults.value = page.items;
    taskResultTotal.value = page.total;
    // 已确认/已排除的条目可能已移出本轮成果，清掉悬空的展开状态。
    const present = new Set(page.items.map((item) => item.id));
    for (const id of [...expandedTaskIds.value]) {
      if (!present.has(id)) {
        expandedTaskIds.value.delete(id);
        delete taskDetails.value[id];
      }
    }
    for (const id of expandedTaskIds.value) {
      if (!taskDetails.value[id] && !taskDetailLoadingIds.value.has(id)) {
        void loadTaskDetail(id);
      }
    }
    if (page.items.length === 0 && taskResultPage.value > 1) {
      taskResultPage.value = Math.max(1, Math.ceil(page.total / TASK_RESULT_PAGE_SIZE));
      await loadTaskResults();
    }
  } catch (caught) {
    error.value = caught instanceof ApiError ? caught.message : '加载任务成果失败';
  } finally {
    taskResultsLoading.value = false;
  }
}

/** 只允许 http/https：目标网址来自被判定站点，属不可信输入。 */
function safeTargetUrl(raw: string | undefined): string {
  const url = (raw ?? '').trim();
  return /^https?:\/\//i.test(url) ? url : '';
}

async function loadTaskDetail(id: number) {
  taskDetailLoadingIds.value.add(id);
  try {
    taskDetails.value[id] = await api.get<FindingView>(`/admin/findings/${id}`);
  } catch (caught) {
    error.value = caught instanceof ApiError ? caught.message : '读取命中详情失败';
    expandedTaskIds.value.delete(id);
  } finally {
    taskDetailLoadingIds.value.delete(id);
  }
}

function toggleTaskDetail(id: number) {
  if (expandedTaskIds.value.has(id)) {
    expandedTaskIds.value.delete(id);
    delete taskDetails.value[id];
    return;
  }
  expandedTaskIds.value.add(id);
  void loadTaskDetail(id);
}

function applyTaskResultFilters() {
  taskResultPage.value = 1;
  void loadTaskResults();
}

function resetTaskResultFilters() {
  taskResultStatus.value = '';
  taskResultRisk.value = '';
  taskResultKeyword.value = '';
  taskResultSortBy.value = 'score';
  taskResultSortOrder.value = 'desc';
  applyTaskResultFilters();
}

function gotoTaskResultPage(page: number) {
  taskResultPage.value = page;
  void loadTaskResults();
}

/** 清除本轮成果，回到最简的执行框（不影响任务记录本身）。 */
function clearTaskResults() {
  lastTask.value = null;
  persistLastTask();
  taskResults.value = [];
  taskResultTotal.value = 0;
  taskResultPage.value = 1;
  expandedTaskIds.value.clear();
  taskDetails.value = {};
  taskDetailLoadingIds.value.clear();
  taskResultStatus.value = '';
  taskResultRisk.value = '';
  taskResultKeyword.value = '';
  taskResultSortBy.value = 'score';
  taskResultSortOrder.value = 'desc';
  error.value = '';
}

async function reviewTaskFinding(id: number, decision: 'confirmed' | 'dismissed') {
  busy.value = true;
  notice.value = '';
  try {
    const payload = await api.post<FindingReviewResult>(`/admin/findings/${id}/review`, {
      decision,
      generate_abuse_trace: decision === 'confirmed',
    });
    if (decision === 'dismissed') {
      notice.value = '已排除误报';
    } else {
      const disposition = payload.disposition;
      notice.value = disposition?.degraded
        ? `已确认仿冒；举报留痕存在降级：${
            [...disposition.notes, ...disposition.skipped].filter(Boolean).join('；') ||
            '请查看审计日志'
          }`
        : '已确认仿冒并生成举报留痕，条目已从本轮成果移入「确认仿冒」';
    }
    await loadTaskResults();
  } catch (caught) {
    error.value = caught instanceof ApiError ? caught.message : '审核失败';
  } finally {
    busy.value = false;
  }
}

const featureLabels: Record<string, string> = {
  goto_enabled: '中转判定（goto）',
  report_enabled: '人工举报（report）',
  dashboard_enabled: '态势看板（dashboard）',
  abuse_channel_enabled: '对外举报通道',
};

const taskOptions = [
  { value: 'typosquat_scan', label: '形近域名扫描' },
  { value: 'new_domain_watch', label: '新注册域名监控' },
  { value: 'content_check', label: '历史命中重扫' },
  { value: 'forensics', label: '取证补齐' },
  { value: 'abuse_report', label: '举报留痕（仅已确认命中）' },
];
const taskLabels: Record<string, string> = Object.fromEntries(
  taskOptions.map((option) => [option.value, option.label]),
);

/** 记住上一次选择的任务类型：刷新页面后不该回到第一个选项。 */
const TASK_MEMORY_KEY = 'truesight.admin.lastTaskKind';

function rememberedTask(): string {
  try {
    const saved = globalThis.localStorage?.getItem(TASK_MEMORY_KEY);
    if (saved && taskOptions.some((option) => option.value === saved)) return saved;
  } catch {
    // 隐私模式下 localStorage 可能不可用：退回默认值即可，不影响功能。
  }
  return taskOptions[0].value;
}

const selectedTask = ref(rememberedTask());

watch(selectedTask, (value) => {
  try {
    globalThis.localStorage?.setItem(TASK_MEMORY_KEY, value);
  } catch {
    // 存不住记忆不是错误，安静降级。
  }
});

const healthClass = computed(() => (value: string) =>
  value === 'available' ? 'ok' : value === 'degraded' ? 'warn' : 'bad',
);

async function load() {
  error.value = '';
  loading.value = true;
  try {
    state.value = await api.get<ServiceState>('/admin/services');
  } catch (caught) {
    error.value = caught instanceof ApiError ? caught.message : '加载失败';
  } finally {
    loading.value = false;
  }
}

async function toggle(key: string, enabled: boolean) {
  busy.value = true;
  notice.value = '';
  try {
    await api.post('/admin/services/toggle', { key, enabled });
    notice.value = `已${enabled ? '开启' : '关闭'}：${featureLabels[key] ?? key}`;
  } catch (caught) {
    error.value = caught instanceof ApiError ? caught.message : '操作失败';
  } finally {
    busy.value = false;
    await load();
  }
}

async function toggleSchedule(enabled: boolean) {
  busy.value = true;
  notice.value = '';
  try {
    const result = await api.post<{ scheduler_note: string }>('/admin/services/toggle', {
      key: 'schedule_enabled',
      enabled,
    });
    notice.value = result.scheduler_note || '周期任务开关已更新';
  } catch (caught) {
    error.value = caught instanceof ApiError ? caught.message : '操作失败';
  } finally {
    busy.value = false;
    await load();
  }
}

async function runTask() {
  busy.value = true;
  notice.value = '';
  lastTask.value = null;
  persistLastTask();
  taskResults.value = [];
  taskResultTotal.value = 0;
  taskResultPage.value = 1;
  try {
    lastTask.value = await api.post<TaskOutcomeView>('/admin/tasks/run', {
      kind: selectedTask.value,
    });
    persistLastTask();
    notice.value = `任务已执行：${taskStatusLabel(lastTask.value.status)}`;
    // 本轮成果按任务返回的 finding_ids 拉取；没有产出时保持空列表。
    await loadTaskResults();
  } catch (caught) {
    error.value = caught instanceof ApiError ? caught.message : '任务执行失败';
  } finally {
    busy.value = false;
    await load();
  }
}

onMounted(() => {
  // 先恢复上一次的执行结果：刷新后结果面板不会凭空消失。
  const stored = readStoredTask();
  if (stored) {
    lastTask.value = stored;
    void loadTaskResults();
  }
});

// KeepAlive 每次回到本页都刷新服务状态；表单与结果面板保持原样。
onActivated(load);
</script>

<template>
  <section class="panel">
    <div class="page-head">
      <div>
        <h2>服务与能力</h2>
        <p class="subtle">功能开关、周期任务、能力健康与 AI 可用性集中在这里。</p>
      </div>
      <div class="toolbar">
        <span v-if="loading && state" class="badge muted">刷新中…</span>
        <button
          class="ghost"
          :class="{ loading: loading || busy }"
          type="button"
          :disabled="loading || busy"
          @click="load"
        >
          刷新
        </button>
      </div>
    </div>
    <p v-if="error" class="bad">{{ error }}</p>
    <p v-if="notice" class="ok">{{ notice }}</p>
    <LoadingBlock v-if="!state && loading" text="正在加载服务状态…" />
  </section>

  <template v-if="state">
    <section class="panel">
      <h3>功能开关</h3>
      <div class="switch-grid">
        <div v-for="(enabled, key) in state.features" :key="key" class="switch-card">
          <div>
            <strong>{{ featureLabels[String(key)] ?? key }}</strong>
            <small>{{ key }}</small>
          </div>
          <button
            class="toggle"
            :class="{ on: enabled }"
            type="button"
            :disabled="busy"
            :aria-pressed="enabled"
            :title="enabled ? '点击关闭' : '点击开启'"
            @click="toggle(String(key), !enabled)"
          />
        </div>
      </div>
      <p class="notice" style="margin-top: 14px">
        关闭接口会返回明确的「功能未启用」（403），而不是难以排查的 404。
      </p>
    </section>

    <section class="panel">
      <h3>AI 模型</h3>
      <template v-if="state.services.llm.available">
        <p class="muted">
          已装载 {{ state.services.llm.enabled }} 个供应商，报告生成
          {{ state.services.llm.report_ready ? '可用' : '尚未覆盖（回落规则模板）' }}。
        </p>
        <p v-if="state.services.llm.missing_purposes.length" class="notice">
          缺少分工：{{ state.services.llm.missing_purposes.map(purposeLabel).join('、') }}。
          <button class="ghost" type="button" @click="navigate('models')">去补充分工</button>
        </p>
      </template>
      <template v-else>
        <p class="warn">
          {{
            state.services.llm.providers === 0
              ? '尚未配置 AI 供应商：报告将回落规则模板，视觉、源码与文本研判会被明确跳过。'
              : '已配置供应商但没有一个装载成功：请检查启用状态、密钥与分工模型。'
          }}
        </p>
        <ul>
          <li v-for="message in state.services.llm.degradation" :key="message" class="muted">
            {{ message }}
          </li>
        </ul>
        <button class="primary" type="button" @click="navigate('models')">去配置 AI</button>
      </template>
    </section>

    <section class="panel">
      <h3>周期任务</h3>
      <p class="muted">
        调度器状态：
        <span class="badge" :class="state.services.scheduler.running ? 'ok' : 'muted'">
          {{ state.services.scheduler.running ? '运行中' : '未启动' }}
        </span>
        · 默认关闭，开启后才会真实发起外部扫描。
      </p>
      <p class="notice">
        各任务的间隔可在「设置 → 周期任务」中调整；保存后调度器会立即按新间隔重建。
        <button class="ghost small" type="button" @click="navigate('settings')">去调整间隔</button>
      </p>
      <table>
        <thead>
          <tr>
            <th>任务</th>
            <th>间隔</th>
            <th>下次触发</th>
            <th>已排期</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="job in state.services.scheduler.jobs ?? []" :key="job.id">
            <td>
              {{ taskLabels[job.kind] ?? job.kind }}
              <div class="muted">{{ job.kind }}</div>
            </td>
            <td>
              {{ job.interval_seconds ?? '—' }} 秒
              <div class="muted">{{ formatIntervalSeconds(job.interval_seconds) }}</div>
            </td>
            <td class="muted">{{ formatTime(job.next_run_at) }}</td>
            <td>
              <span class="badge" :class="job.scheduled ? 'ok' : 'muted'">
                {{ job.scheduled ? '已排期' : '未排期' }}
              </span>
            </td>
          </tr>
        </tbody>
      </table>
      <div class="toolbar" style="margin-top: 14px">
        <button class="primary" type="button" :disabled="busy" @click="toggleSchedule(true)">
          启动调度器
        </button>
        <button class="ghost" type="button" :disabled="busy" @click="toggleSchedule(false)">
          停止调度器
        </button>
      </div>
    </section>

    <section class="panel">
      <h3>能力健康</h3>
      <table>
        <thead>
          <tr>
            <th>能力</th>
            <th>状态</th>
            <th>原因</th>
            <th>连续失败</th>
            <th>管理员操作</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="item in state.capabilities" :key="item.capability">
            <td>
              {{ item.label }}
              <div class="muted"><code>{{ item.capability }}</code></div>
            </td>
            <td>
              <span class="badge" :class="healthClass(item.state)">{{ item.state_label }}</span>
            </td>
            <td class="muted">{{ item.reason || '—' }}</td>
            <td>{{ item.failures }}</td>
            <td>{{ item.manual ? '已手动设置' : '—' }}</td>
          </tr>
        </tbody>
      </table>
    </section>

    <section class="panel">
      <h3>立即执行一次任务</h3>
      <div class="row">
        <label>
          <span>任务类型（会记住上次选择）</span>
          <select v-model="selectedTask">
            <option v-for="option in taskOptions" :key="option.value" :value="option.value">
              {{ option.label }}
            </option>
          </select>
        </label>
        <div style="flex: 0 0 auto">
          <button
            class="primary"
            :class="{ loading: busy }"
            type="button"
            :disabled="busy"
            @click="runTask"
          >
            {{ busy ? '执行中…' : '执行' }}
          </button>
        </div>
      </div>
      <p class="notice">
        任务自带超时与逐项降级：某个站点打不开只会让该条被跳过，不会让任务失败。
      </p>

      <div v-if="lastTask" class="task-result">
        <div class="page-head" style="margin-top: 18px">
          <div>
            <h4>本次执行结果</h4>
            <p class="subtle">
              状态：{{ taskStatusLabel(lastTask.status) }}
              <span class="muted">（{{ lastTask.status }}）</span>
              · 处理目标 {{ lastTask.scanned }} · 落库命中 {{ lastTask.findings }} ·
              已处置 {{ lastTask.dispositioned }}
            </p>
          </div>
          <div class="toolbar">
            <button class="ghost small" type="button" @click="clearTaskResults">清除结果</button>
          </div>
        </div>
        <p class="notice" style="margin-bottom: 12px">
          本轮结果会保存在本机浏览器中，刷新页面后仍在；「清除结果」会同时移除这份记忆。
        </p>

        <table>
          <tbody>
            <tr>
              <th>已执行步骤</th>
              <td>{{ lastTask.executed.map(stepLabel).join('、') || '—' }}</td>
            </tr>
            <tr>
              <th>跳过步骤</th>
              <td class="warn">{{ lastTask.skipped.map(stepLabel).join('、') || '—' }}</td>
            </tr>
            <tr v-if="lastTask.notes.length">
              <th>说明</th>
              <td class="muted">{{ lastTask.notes.join('；') }}</td>
            </tr>
          </tbody>
        </table>

        <template v-if="taskFindingCount > 0">
          <h4 class="detail-subtitle">本轮命中（筛选后 {{ taskResultTotal }} 条）</h4>
          <div class="filter-bar">
            <label>
              <span>处置状态</span>
              <select v-model="taskResultStatus" @change="applyTaskResultFilters">
                <option value="">全部状态</option>
                <option
                  v-for="([value, label], index) in taskResultStatusOptions"
                  :key="`${value}-${index}`"
                  :value="value"
                >
                  {{ label }}
                </option>
              </select>
            </label>
            <label>
              <span>风险等级</span>
              <select v-model="taskResultRisk" @change="applyTaskResultFilters">
                <option value="">全部等级</option>
                <option v-for="(label, value) in RISK_LABELS" :key="value" :value="value">
                  {{ label }}
                </option>
              </select>
            </label>
            <label>
              <span>排序</span>
              <select v-model="taskResultSortBy" @change="applyTaskResultFilters">
                <option
                  v-for="option in TASK_RESULT_SORT_OPTIONS"
                  :key="option.value"
                  :value="option.value"
                >
                  {{ option.label }}
                </option>
              </select>
            </label>
            <label>
              <span>顺序</span>
              <select v-model="taskResultSortOrder" @change="applyTaskResultFilters">
                <option value="desc">降序</option>
                <option value="asc">升序</option>
              </select>
            </label>
            <label>
              <span>关键词</span>
              <input
                v-model="taskResultKeyword"
                type="search"
                placeholder="域名 / URL / 资产"
                @keyup.enter="applyTaskResultFilters"
              />
            </label>
            <div class="filter-actions">
              <button class="primary small" type="button" @click="applyTaskResultFilters">
                查询
              </button>
              <button class="ghost small" type="button" @click="resetTaskResultFilters">
                重置
              </button>
            </div>
          </div>

          <table class="expandable-table">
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
              <template v-for="finding in taskResults" :key="finding.id">
                <tr
                  :class="{
                    'row-expanded': expandedTaskIds.has(finding.id),
                    'row-dismissed': finding.status === 'dismissed',
                  }"
                >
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
                    <span class="badge" :class="contentClass(finding.content_accessible)">
                      {{ contentLabel(finding.content_accessible) }}
                    </span>
                  </td>
                  <td>{{ statusLabel(finding.status) }}</td>
                  <td class="muted">{{ formatTime(finding.last_seen_at) }}</td>
                  <td>
                    <div class="row-actions">
                      <button
                        class="primary small"
                        type="button"
                        :disabled="busy"
                        @click="reviewTaskFinding(finding.id, 'confirmed')"
                      >
                        确认仿冒
                      </button>
                      <button
                        class="ghost small"
                        type="button"
                        :disabled="busy"
                        @click="reviewTaskFinding(finding.id, 'dismissed')"
                      >
                        排除
                      </button>
                      <a
                        v-if="safeTargetUrl(finding.url)"
                        class="button-link"
                        :href="safeTargetUrl(finding.url)"
                        target="_blank"
                        rel="noopener noreferrer"
                        referrerpolicy="no-referrer"
                        title="在新标签页打开目标网址；站点内容不可信，请谨慎操作"
                      >
                        打开网址
                      </a>
                      <button
                        class="ghost small"
                        type="button"
                        @click="toggleTaskDetail(finding.id)"
                      >
                        {{ expandedTaskIds.has(finding.id) ? '收起' : '展开' }}
                      </button>
                    </div>
                  </td>
                </tr>
                <tr v-if="expandedTaskIds.has(finding.id)" class="detail-row">
                  <td colspan="8">
                    <div class="inline-detail">
                      <LoadingBlock
                        v-if="taskDetailLoadingIds.has(finding.id)"
                        compact
                        text="正在加载详情…"
                      />
                      <template v-else-if="taskDetails[finding.id]">
                        <dl class="detail-grid">
                          <div>
                            <dt>目标网址</dt>
                            <dd>{{ taskDetails[finding.id].url || '—' }}</dd>
                          </div>
                          <div>
                            <dt>所属品牌资产</dt>
                            <dd>{{ taskDetails[finding.id].protected_asset || '—' }}</dd>
                          </div>
                          <div>
                            <dt>首次 / 最近发现</dt>
                            <dd>
                              {{ formatTime(taskDetails[finding.id].first_seen_at) }} /
                              {{ formatTime(taskDetails[finding.id].last_seen_at) }}
                            </dd>
                          </div>
                          <div>
                            <dt>已审核</dt>
                            <dd>
                              {{
                                taskDetails[finding.id].reviewed_at
                                  ? `${formatTime(taskDetails[finding.id].reviewed_at)}（${taskDetails[finding.id].reviewed_by}）`
                                  : '—'
                              }}
                            </dd>
                          </div>
                        </dl>

                        <h4 class="detail-subtitle">结论依据</h4>
                        <ul class="task-reason-list">
                          <li v-for="(reason, index) in taskDetails[finding.id].reasons" :key="index">
                            {{ reason }}
                          </li>
                        </ul>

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
                              v-for="evidence in taskDetails[finding.id].evidences ?? []"
                              :key="evidence.id"
                            >
                              <td>{{ evidence.kind }}</td>
                              <td class="muted">{{ evidence.relative_path || '（内联结构化数据）' }}</td>
                              <td>{{ formatBytes(evidence.size_bytes) }}</td>
                              <td class="muted">{{ evidence.sha256.slice(0, 16) }}</td>
                              <td class="muted">{{ formatTime(evidence.captured_at) }}</td>
                            </tr>
                            <tr v-if="(taskDetails[finding.id].evidences ?? []).length === 0">
                              <td colspan="5" class="muted">
                                尚未取证（可在本页执行「取证补齐」，或在日志页处置）。
                              </td>
                            </tr>
                          </tbody>
                        </table>

                        <h4 class="detail-subtitle">研判报告</h4>
                        <MarkdownView
                          v-if="taskDetails[finding.id].report_markdown"
                          :source="taskDetails[finding.id].report_markdown ?? ''"
                        />
                        <p v-else class="muted">（尚未生成报告）</p>
                      </template>
                    </div>
                  </td>
                </tr>
              </template>
              <tr v-if="taskResults.length === 0">
                <td colspan="8">
                  <LoadingBlock
                    v-if="taskResultsLoading"
                    compact
                    text="正在加载本轮命中…"
                  />
                  <span v-else class="muted">没有符合当前筛选条件的命中。</span>
                </td>
              </tr>
            </tbody>
          </table>

          <PaginationBar
            :page="taskResultPage"
            :total="taskResultTotal"
            :size="TASK_RESULT_PAGE_SIZE"
            :disabled="taskResultsLoading"
            @change="gotoTaskResultPage"
          />
        </template>
        <p v-else class="muted">本次任务没有产生可展示的命中记录。</p>
      </div>
    </section>

    <section v-if="state.warnings.length" class="panel">
      <h3 class="warn">配置安全告警</h3>
      <ul>
        <li v-for="warning in state.warnings" :key="warning" class="warn">{{ warning }}</li>
      </ul>
    </section>
  </template>
</template>
