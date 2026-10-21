<script setup lang="ts">
/**
 * 管理后台「服务」页：功能开关、能力健康、调度状态与「立即执行任务」。
 *
 * 开关变更会写审计记录；周期任务开关还会联动启停调度器（后端保证）。
 */
import { computed, onMounted, ref, watch } from 'vue';

import { ApiError, api, formatTime, type ServiceState, type TaskOutcomeView } from '@truesight/shared';

import LoadingBlock from '../components/LoadingBlock.vue';
import { navigate } from '../nav';

const state = ref<ServiceState | null>(null);
const error = ref('');
const notice = ref('');
/** 数据加载中（与「操作进行中」的 busy 分开，便于给出明确的加载提示）。 */
const loading = ref(false);
const busy = ref(false);
const lastTask = ref<TaskOutcomeView | null>(null);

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
  try {
    lastTask.value = await api.post<TaskOutcomeView>('/admin/tasks/run', {
      kind: selectedTask.value,
    });
    notice.value = `任务已执行：${lastTask.value.status}`;
  } catch (caught) {
    error.value = caught instanceof ApiError ? caught.message : '任务执行失败';
  } finally {
    busy.value = false;
    await load();
  }
}

onMounted(load);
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
          缺少分工：{{ state.services.llm.missing_purposes.join('、') }}。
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
            <th>间隔（分钟）</th>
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
            <td>{{ job.interval_minutes ?? '—' }}</td>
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
            <td>{{ item.capability }}</td>
            <td>
              <span class="badge" :class="healthClass(item.state)">{{ item.state }}</span>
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
      <div class="form-grid">
        <label>
          <span>任务类型（会记住上次选择）</span>
          <select v-model="selectedTask">
            <option v-for="option in taskOptions" :key="option.value" :value="option.value">
              {{ option.label }}
            </option>
          </select>
        </label>
        <div class="form-actions">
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

      <table v-if="lastTask">
        <tbody>
          <tr>
            <th>状态</th>
            <td>{{ lastTask.status }}</td>
          </tr>
          <tr>
            <th>处理目标</th>
            <td>{{ lastTask.scanned }}</td>
          </tr>
          <tr>
            <th>落库命中</th>
            <td>{{ lastTask.findings }}</td>
          </tr>
          <tr>
            <th>已处置</th>
            <td>{{ lastTask.dispositioned }}</td>
          </tr>
          <tr>
            <th>已执行步骤</th>
            <td>{{ lastTask.executed.join('、') || '—' }}</td>
          </tr>
          <tr>
            <th>跳过步骤</th>
            <td class="warn">{{ lastTask.skipped.join('、') || '—' }}</td>
          </tr>
          <tr v-if="lastTask.notes.length">
            <th>说明</th>
            <td class="muted">{{ lastTask.notes.join('；') }}</td>
          </tr>
        </tbody>
      </table>
    </section>

    <section v-if="state.warnings.length" class="panel">
      <h3 class="warn">配置安全告警</h3>
      <ul>
        <li v-for="warning in state.warnings" :key="warning" class="warn">{{ warning }}</li>
      </ul>
    </section>
  </template>
</template>
