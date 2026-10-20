<script setup lang="ts">
/**
 * 管理后台「服务」页：功能开关、能力健康、调度状态与「立即执行任务」。
 *
 * 开关变更会写审计记录；周期任务开关还会联动启停调度器（后端保证）。
 */
import { computed, onMounted, ref } from 'vue';

import { ApiError, api, formatTime, type ServiceState, type TaskOutcomeView } from '@truesight/shared';

const state = ref<ServiceState | null>(null);
const error = ref('');
const notice = ref('');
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
const selectedTask = ref(taskOptions[0].value);

const healthClass = computed(() => (value: string) =>
  value === 'available' ? 'ok' : value === 'degraded' ? 'warn' : 'bad',
);

async function load() {
  error.value = '';
  try {
    state.value = await api.get<ServiceState>('/admin/services');
  } catch (caught) {
    error.value = caught instanceof ApiError ? caught.message : '加载失败';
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
    <div class="row">
      <h2 style="flex: 1 1 300px; margin: 0">服务与能力</h2>
      <div style="flex: 0 0 auto">
        <button class="ghost" type="button" @click="load">刷新</button>
      </div>
    </div>
    <p v-if="error" class="bad">{{ error }}</p>
    <p v-if="notice" class="ok">{{ notice }}</p>
  </section>

  <template v-if="state">
    <section class="panel">
      <h3>功能开关</h3>
      <table>
        <thead>
          <tr>
            <th>功能</th>
            <th>状态</th>
            <th>操作</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="(enabled, key) in state.features" :key="key">
            <td>{{ featureLabels[String(key)] ?? key }}</td>
            <td>
              <span class="badge" :class="enabled ? 'ok' : 'muted'">
                {{ enabled ? '已启用' : '已关闭' }}
              </span>
            </td>
            <td>
              <button class="ghost" type="button" :disabled="busy" @click="toggle(String(key), !enabled)">
                {{ enabled ? '关闭' : '开启' }}
              </button>
            </td>
          </tr>
        </tbody>
      </table>
      <p class="notice">
        关闭接口会返回明确的「功能未启用」（403），而不是难以排查的 404。
      </p>
    </section>

    <section class="panel">
      <h3>周期任务</h3>
      <p class="muted">
        调度器状态：{{ state.services.scheduler.running ? '运行中' : '未启动' }} ·
        默认关闭，开启后才会真实发起外部扫描。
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
            <td>{{ job.kind }}</td>
            <td>{{ job.interval_minutes ?? '—' }}</td>
            <td>{{ formatTime(job.next_run_at) }}</td>
            <td>{{ job.scheduled ? '是' : '否' }}</td>
          </tr>
        </tbody>
      </table>
      <div class="row" style="margin-top: 10px">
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
            <td :class="healthClass(item.state)">{{ item.state }}</td>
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
          <span>任务类型</span>
          <select v-model="selectedTask">
            <option v-for="option in taskOptions" :key="option.value" :value="option.value">
              {{ option.label }}
            </option>
          </select>
        </label>
        <div style="flex: 0 0 auto">
          <button class="primary" type="button" :disabled="busy" @click="runTask">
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
