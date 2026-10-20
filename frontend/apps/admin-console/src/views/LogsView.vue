<script setup lang="ts">
/**
 * 管理后台「日志」页：命中记录（含审核与处置）+ 任务 / 审计 / 举报留痕。
 *
 * 渲染安全：研判报告正文含**模型生成的文本**，这里只用 `<pre>` 按纯文本展示，
 * 绝不使用 `v-html` —— 否则一次成功的提示词注入就能变成前端 XSS。
 */
import { computed, onMounted, ref } from 'vue';

import {
  ApiError,
  api,
  formatBytes,
  formatTime,
  intentLabel,
  riskClass,
  riskLabel,
  statusLabel,
  type DispositionResult,
  type FindingView,
  type Page,
} from '@truesight/shared';

type LogKind = 'tasks' | 'audit' | 'abuse' | 'submissions';

const findings = ref<FindingView[]>([]);
const detail = ref<FindingView | null>(null);
const logs = ref<Record<string, unknown>[]>([]);
const logKind = ref<LogKind>('tasks');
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

async function loadFindings() {
  try {
    const page = await api.get<Page<FindingView>>('/admin/findings', { limit: 50 });
    findings.value = page.items;
  } catch (caught) {
    error.value = caught instanceof ApiError ? caught.message : '加载失败';
  }
}

async function loadLogs() {
  try {
    const page = await api.get<Page<Record<string, unknown>>>(`/admin/logs/${logKind.value}`, {
      limit: 50,
    });
    logs.value = page.items;
  } catch (caught) {
    error.value = caught instanceof ApiError ? caught.message : '加载失败';
  }
}

async function openDetail(finding: FindingView) {
  error.value = '';
  try {
    detail.value = await api.get<FindingView>(`/admin/findings/${finding.id}`);
  } catch (caught) {
    error.value = caught instanceof ApiError ? caught.message : '读取详情失败';
  }
}

async function review(decision: 'confirmed' | 'dismissed') {
  if (!detail.value) return;
  busy.value = true;
  notice.value = '';
  try {
    await api.post(`/admin/findings/${detail.value.id}/review`, { decision });
    notice.value = decision === 'confirmed' ? '已确认仿冒' : '已排除误报';
    await openDetail(detail.value);
    await loadFindings();
  } catch (caught) {
    error.value = caught instanceof ApiError ? caught.message : '审核失败';
  } finally {
    busy.value = false;
  }
}

async function dispose(submitAbuse: boolean) {
  if (!detail.value) return;
  busy.value = true;
  notice.value = '';
  try {
    const result = await api.post<DispositionResult>(`/admin/findings/${detail.value.id}/dispose`, {
      collect_evidence: true,
      create_report: true,
      submit_abuse: submitAbuse,
      confirm_abuse: false,
    });
    notice.value = result.degraded
      ? `处置完成（存在降级）：${result.notes.join('；') || result.skipped.join('、')}`
      : '处置完成，未发生降级';
    await openDetail(detail.value);
    await loadFindings();
  } catch (caught) {
    error.value = caught instanceof ApiError ? caught.message : '处置失败';
  } finally {
    busy.value = false;
  }
}

function prettify(value: unknown): string {
  if (value === null || value === undefined || value === '') return '—';
  if (Array.isArray(value)) return value.length ? value.join('、') : '—';
  if (typeof value === 'object') return JSON.stringify(value);
  return String(value);
}

async function refreshAll() {
  await loadFindings();
  await loadLogs();
}

async function selectLogKind(kind: LogKind) {
  logKind.value = kind;
  await loadLogs();
}

/** 导出当前类别的日志（后端负责投影、脱敏与审计）。 */
function exportLogs(format: 'csv' | 'json') {
  notice.value = '';
  const url = `/api/v1/admin/logs/${logKind.value}/export?format=${format}&limit=1000`;
  const link = document.createElement('a');
  link.href = url;
  link.download = '';
  link.rel = 'noopener';
  document.body.appendChild(link);
  link.click();
  link.remove();
  const label = logTabs.find((tab) => tab.key === logKind.value)?.label ?? logKind.value;
  notice.value = `已开始导出「${label}」（最近 1000 条，已脱敏并写入审计）`;
}

onMounted(refreshAll);
</script>

<template>
  <section class="panel">
    <div class="page-head">
      <div>
        <h2>命中记录与日志</h2>
        <p class="subtle">命中审核、处置留痕与四类日志都在这里；导出只含脱敏后的白名单列。</p>
      </div>
      <div class="toolbar">
        <button class="ghost" type="button" @click="refreshAll">刷新</button>
      </div>
    </div>
    <p v-if="error" class="bad">{{ error }}</p>
    <p v-if="notice" class="ok">{{ notice }}</p>
    <p class="notice">
      报告正文含模型生成的文本，此处按<strong>纯文本</strong>展示；前端不得以 HTML 方式注入。
    </p>
  </section>

  <section class="panel">
    <h3>命中记录</h3>
    <table>
      <thead>
        <tr>
          <th>域名</th>
          <th>风险</th>
          <th>意图</th>
          <th>分数</th>
          <th>状态</th>
          <th>最近发现</th>
          <th>操作</th>
        </tr>
      </thead>
      <tbody>
        <tr v-for="finding in findings" :key="finding.id">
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
          <td>{{ statusLabel(finding.status) }}</td>
          <td class="muted">{{ formatTime(finding.last_seen_at) }}</td>
          <td>
            <button class="ghost small" type="button" @click="openDetail(finding)">详情</button>
          </td>
        </tr>
        <tr v-if="findings.length === 0">
          <td colspan="7" class="muted">暂无命中记录。</td>
        </tr>
      </tbody>
    </table>
  </section>

  <section v-if="detail" class="panel">
    <div class="page-head">
      <div>
        <h3>命中详情 #{{ detail.id }}</h3>
        <p class="subtle">{{ detail.domain }} · 分数 {{ detail.score }}</p>
      </div>
      <div class="toolbar">
        <button class="primary" type="button" :disabled="busy" @click="review('confirmed')">
          确认仿冒
        </button>
        <button class="ghost" type="button" :disabled="busy" @click="review('dismissed')">
          排除误报
        </button>
        <button class="ghost" type="button" :disabled="busy" @click="dispose(false)">
          重新处置
        </button>
        <button class="ghost" type="button" :disabled="busy" @click="dispose(true)">
          处置并生成举报留痕
        </button>
      </div>
    </div>

    <table>
      <tbody>
        <tr>
          <th>结论依据</th>
          <td>{{ detail.reasons.join('；') || '—' }}</td>
        </tr>
        <tr>
          <th>所属品牌资产</th>
          <td>{{ detail.protected_asset || '—' }}</td>
        </tr>
        <tr>
          <th>首次 / 最近发现</th>
          <td>{{ formatTime(detail.first_seen_at) }} / {{ formatTime(detail.last_seen_at) }}</td>
        </tr>
        <tr>
          <th>已审核</th>
          <td>{{ detail.reviewed_at ? `${formatTime(detail.reviewed_at)}（${detail.reviewed_by}）` : '—' }}</td>
        </tr>
      </tbody>
    </table>

    <h3>证据链</h3>
    <table>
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
        <tr v-for="evidence in detail.evidences ?? []" :key="evidence.id">
          <td>{{ evidence.kind }}</td>
          <td class="muted">{{ evidence.relative_path || '（内联结构化数据）' }}</td>
          <td>{{ formatBytes(evidence.size_bytes) }}</td>
          <td class="muted">{{ evidence.sha256.slice(0, 16) }}</td>
          <td class="muted">{{ formatTime(evidence.captured_at) }}</td>
        </tr>
        <tr v-if="(detail.evidences ?? []).length === 0">
          <td colspan="5" class="muted">尚未取证（可在「服务」页执行取证任务，或再次处置）。</td>
        </tr>
      </tbody>
    </table>

    <h3>研判报告</h3>
    <pre class="report">{{ detail.report_markdown || '（尚未生成报告）' }}</pre>
  </section>

  <section class="panel">
    <div class="page-head">
      <div>
        <h3>日志</h3>
        <p class="subtle">当前类别：{{ logTabs.find((tab) => tab.key === logKind)?.label }}</p>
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
    <p class="notice" style="margin-bottom: 12px">
      导出只包含当前表格的脱敏列（不含任务入参、举报请求体与审计明细），
      单次最多 1000 条；每次导出都会写入一条审计记录。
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
            <span v-if="column.key === 'created_at'" class="muted">{{
              formatTime(row[column.key] as string)
            }}</span>
            <span v-else class="muted">{{ prettify(row[column.key]) }}</span>
          </td>
        </tr>
        <tr v-if="logs.length === 0">
          <td :colspan="logColumns[logKind].length" class="muted">暂无记录。</td>
        </tr>
      </tbody>
    </table>
  </section>
</template>
