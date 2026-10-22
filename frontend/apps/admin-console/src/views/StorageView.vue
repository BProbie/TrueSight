<script setup lang="ts">
/**
 * 管理后台「存储」页：看清数据目录各部分的占用，并能打开目录或清理可回收空间。
 *
 * 安全取舍：清理只针对运行日志与运行时临时文件；数据库与证据目录
 * **不提供**一键清空 —— 前者会让服务起不来，后者必须与数据库索引同步删除
 * （由「日志 → 清空命中」负责）。因此这里不展示「清理全部」这种按钮。
 */
import { computed, onActivated, onBeforeUnmount, ref, watch } from 'vue';

import {
  ApiError,
  api,
  DonutChart,
  formatBytes,
  type StorageActionResult,
  type StorageStats,
} from '@truesight/shared';

import LoadingBlock from '../components/LoadingBlock.vue';

const stats = ref<StorageStats | null>(null);
const loading = ref(false);
const busy = ref('');
const error = ref('');
const notice = ref('');

//: 成功提示自动消失，避免「已打开目录」之类的一次性消息长期占位。
const NOTICE_TTL_MS = 4000;
let noticeTimer: ReturnType<typeof globalThis.setTimeout> | null = null;

watch(notice, (value) => {
  if (noticeTimer !== null) {
    globalThis.clearTimeout(noticeTimer);
    noticeTimer = null;
  }
  if (!value) return;
  noticeTimer = globalThis.setTimeout(() => {
    notice.value = '';
    noticeTimer = null;
  }, NOTICE_TTL_MS);
});

onBeforeUnmount(() => {
  if (noticeTimer !== null) {
    globalThis.clearTimeout(noticeTimer);
    noticeTimer = null;
  }
});

const diskPercent = computed(() => {
  if (!stats.value) return 0;
  const { total_bytes: total, used_bytes: used } = stats.value.disk;
  return total > 0 ? Math.min(100, Math.round((used / total) * 100)) : 0;
});

/** 数据目录构成：按占用从大到小，颜色跟随主题变量。 */
const SCOPE_COLORS = [
  'var(--accent)',
  'var(--accent-strong)',
  'var(--ok)',
  'var(--warning)',
  'var(--risk-high)',
  'var(--muted)',
];

const scopeSegments = computed(() =>
  [...(stats.value?.scopes ?? [])]
    .filter((scope) => scope.bytes > 0)
    .sort((left, right) => right.bytes - left.bytes)
    .map((scope, index) => ({
      label: scope.label,
      value: scope.bytes,
      color: SCOPE_COLORS[index % SCOPE_COLORS.length],
    })),
);

async function load() {
  loading.value = true;
  error.value = '';
  try {
    stats.value = await api.get<StorageStats>('/admin/storage');
  } catch (caught) {
    error.value = caught instanceof ApiError ? caught.message : '加载存储信息失败';
  } finally {
    loading.value = false;
  }
}

async function openFolder(target: string) {
  busy.value = target;
  error.value = '';
  notice.value = '';
  try {
    const result = await api.post<StorageActionResult>('/admin/storage/open', { target });
    notice.value = result.opened
      ? `已打开目录：${result.path}`
      : `无法打开目录：${result.message || result.path}`;
  } catch (caught) {
    error.value = caught instanceof ApiError ? caught.message : '打开目录失败';
  } finally {
    busy.value = '';
  }
}

async function clean(target: string, label: string) {
  if (
    !globalThis.confirm(
      `确认清理「${label}」？\n\n` +
        '会删除该目录下的全部文件（数据库与证据不受影响），且不可恢复。\n' +
        '正在被进程占用的文件会如实提示失败。',
    )
  ) {
    return;
  }
  busy.value = target;
  error.value = '';
  notice.value = '';
  try {
    const result = await api.post<StorageActionResult>('/admin/storage/clean', { target });
    const failed = result.failed ? `，${result.failed} 个文件清理失败（可能正被占用）` : '';
    notice.value = `已清理「${label}」：删除 ${result.deleted} 项，释放 ${formatBytes(
      result.bytes_freed ?? 0,
    )}${failed}`;
    await load();
  } catch (caught) {
    error.value = caught instanceof ApiError ? caught.message : '清理失败';
  } finally {
    busy.value = '';
  }
}

// KeepAlive 每次回到本页重新统计占用，避免展示过期的空间数字。
onActivated(load);
</script>

<template>
  <section class="panel">
    <div class="page-head">
      <div>
        <h2>存储与清理</h2>
        <p class="subtle">
          查看数据目录各部分的占用与磁盘余量；日志和临时文件可直接清理，数据库与证据保持受控。
        </p>
      </div>
      <div class="toolbar">
        <span v-if="loading && stats" class="badge muted">刷新中…</span>
        <button
          class="ghost"
          :class="{ loading }"
          type="button"
          :disabled="loading"
          @click="load"
        >
          刷新
        </button>
        <button
          class="ghost"
          type="button"
          :disabled="!!busy"
          @click="openFolder('data')"
        >
          打开数据目录
        </button>
      </div>
    </div>
    <p v-if="error" class="bad">{{ error }}</p>
    <p v-if="notice" class="ok">{{ notice }}</p>

    <LoadingBlock v-if="!stats && loading" text="正在统计存储占用…" />

    <template v-if="stats">
      <div class="grid">
        <div class="stat">
          <div class="value">{{ formatBytes(stats.total.bytes) }}</div>
          <div class="label">数据目录占用（{{ stats.total.files }} 个文件）</div>
        </div>
        <div class="stat">
          <div class="value">{{ formatBytes(stats.disk.free_bytes) }}</div>
          <div class="label">磁盘可用空间</div>
        </div>
        <div class="stat">
          <div class="value">{{ formatBytes(stats.disk.total_bytes) }}</div>
          <div class="label">磁盘总容量</div>
        </div>
        <div class="stat">
          <div class="value">{{ stats.rows.findings ?? 0 }}</div>
          <div class="label">命中记录</div>
        </div>
        <div class="stat">
          <div class="value">{{ stats.rows.audit_logs ?? 0 }}</div>
          <div class="label">审计日志</div>
        </div>
        <div class="stat">
          <div class="value">{{ stats.rows.tasks ?? 0 }}</div>
          <div class="label">后台任务</div>
        </div>
      </div>

      <div class="storage-path">
        <span class="muted">数据目录</span>
        <code>{{ stats.data_dir }}</code>
      </div>

      <div class="chart-card" style="margin-bottom: var(--space-4)">
        <h3>数据目录构成</h3>
        <DonutChart
          :segments="scopeSegments"
          center-label="总占用"
          :center-value="formatBytes(stats.total.bytes)"
          :format-value="formatBytes"
        />
      </div>

      <div class="usage">
        <div class="usage-head">
          <span>磁盘使用率</span>
          <span class="muted">
            {{ formatBytes(stats.disk.used_bytes) }} / {{ formatBytes(stats.disk.total_bytes) }}
            （{{ diskPercent }}%）
          </span>
        </div>
        <div class="usage-track">
          <div class="usage-fill" :style="{ width: `${diskPercent}%` }"></div>
        </div>
      </div>

      <table>
        <thead>
          <tr>
            <th>目录</th>
            <th>文件数</th>
            <th>占用</th>
            <th>可清理</th>
            <th>路径</th>
            <th>操作</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="scope in stats.scopes" :key="scope.key">
            <td>{{ scope.label }}</td>
            <td>{{ scope.files }}</td>
            <td>{{ formatBytes(scope.bytes) }}</td>
            <td>
              <span class="badge" :class="scope.cleanable ? 'ok' : ''">
                {{ scope.cleanable ? '可清理' : '受保护' }}
              </span>
            </td>
            <td class="muted">{{ scope.path }}</td>
            <td>
              <div class="toolbar">
                <button
                  class="ghost small"
                  type="button"
                  :disabled="!!busy"
                  @click="openFolder(scope.key)"
                >
                  打开
                </button>
                <button
                  v-if="scope.cleanable"
                  class="ghost small danger"
                  type="button"
                  :disabled="!!busy"
                  @click="clean(scope.key, scope.label)"
                >
                  清理
                </button>
              </div>
            </td>
          </tr>
        </tbody>
      </table>

      <p class="notice">
        数据库与证据目录不提供一键清空：证据必须与命中索引一起删除，
        请使用「日志 → 清空命中」。清理动作会写入审计日志。
      </p>
    </template>
  </section>
</template>
