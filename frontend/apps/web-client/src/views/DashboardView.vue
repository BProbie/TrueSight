<script setup lang="ts">
/**
 * 仿冒态势看板（公网侧）。
 *
 * 数据来自 `/api/v1/dashboard`：后端只投影脱敏后的聚合值，
 * 因此这里展示的域名是「脱敏域」，也不会出现注册人、IP 与原始证据。
 */
import { computed, onMounted, ref } from 'vue';

import { api, intentLabel, riskLabel, type DashboardStats } from '@truesight/shared';

const days = ref(30);
const stats = ref<DashboardStats | null>(null);
const error = ref('');
const loading = ref(false);

const maxTrend = computed(() =>
  Math.max(1, ...(stats.value?.trend ?? []).map((point) => point.count)),
);

async function load() {
  loading.value = true;
  error.value = '';
  try {
    stats.value = await api.get<DashboardStats>('/dashboard', { days: days.value });
  } catch (caught) {
    error.value = caught instanceof Error ? caught.message : '加载失败';
  } finally {
    loading.value = false;
  }
}

onMounted(load);
</script>

<template>
  <section class="panel">
    <div class="row">
      <label>
        <span>统计窗口（天）</span>
        <input v-model.number="days" type="number" min="1" max="365" />
      </label>
      <div style="flex: 0 0 auto">
        <button class="primary" type="button" :disabled="loading" @click="load">
          {{ loading ? '加载中…' : '刷新' }}
        </button>
      </div>
    </div>
    <p v-if="error" class="bad">{{ error }}</p>
    <div v-if="!stats && loading" class="loading-block">
      <span class="loading-spinner" aria-hidden="true"></span>
      正在读取脱敏态势数据…
    </div>
  </section>

  <template v-if="stats">
    <section class="panel">
      <div class="grid">
        <div class="stat">
          <div class="value">{{ stats.total }}</div>
          <div class="label">窗口内确认仿冒数</div>
        </div>
        <div class="stat">
          <div class="value">{{ stats.average_score }}</div>
          <div class="label">平均风险分</div>
        </div>
        <div class="stat">
          <div class="value">{{ stats.window_days }}</div>
          <div class="label">统计窗口（天）</div>
        </div>
        <div class="stat">
          <div class="value">{{ stats.by_country.length }}</div>
          <div class="label">涉及地区数</div>
        </div>
      </div>
    </section>

    <section class="panel">
      <h2>风险分布</h2>
      <div class="bars">
        <div v-for="item in stats.by_risk" :key="item.key" class="bar">
          <span>{{ riskLabel(item.key) }}</span>
          <div class="track">
            <div
              class="fill"
              :style="{ width: `${(item.count / Math.max(1, stats.total)) * 100}%` }"
            />
          </div>
          <span class="muted">{{ item.count }}</span>
        </div>
      </div>
      <h3>意图分布</h3>
      <div class="bars">
        <div v-for="item in stats.by_intent" :key="item.key" class="bar">
          <span>{{ intentLabel(item.key) }}</span>
          <div class="track">
            <div
              class="fill"
              :style="{ width: `${(item.count / Math.max(1, stats.total)) * 100}%` }"
            />
          </div>
          <span class="muted">{{ item.count }}</span>
        </div>
      </div>
    </section>

    <section class="panel">
      <h2>按天趋势</h2>
      <table>
        <thead>
          <tr>
            <th>日期</th>
            <th>数量</th>
            <th>平均分</th>
            <th style="width: 40%">趋势</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="point in stats.trend" :key="point.date">
            <td>{{ point.date }}</td>
            <td>{{ point.count }}</td>
            <td>{{ point.average_score }}</td>
            <td>
              <div class="track">
                <div class="fill" :style="{ width: `${(point.count / maxTrend) * 100}%` }" />
              </div>
            </td>
          </tr>
          <tr v-if="stats.trend.length === 0">
            <td colspan="4" class="muted">窗口内暂无数据。</td>
          </tr>
        </tbody>
      </table>
    </section>

    <section class="panel">
      <h2>处置状态</h2>
      <table>
        <thead>
          <tr>
            <th>状态</th>
            <th>数量</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="item in stats.by_status" :key="item.key">
            <td>{{ item.label }}</td>
            <td>{{ item.count }}</td>
          </tr>
        </tbody>
      </table>
      <p class="notice">
        看板数据来自单向脱敏投影表：公网侧即使被拖库，也无法还原原始证据与注册人信息。
      </p>
    </section>
  </template>
</template>
