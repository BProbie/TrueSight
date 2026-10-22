<script setup lang="ts">
/**
 * 仿冒态势看板（公网侧）。
 *
 * 对访客只呈现「结论级」信息：近期发现了多少、危险程度如何、趋势怎样，
 * 用大数字 + 环形图 + 趋势柱让非技术用户一眼能懂；不展示原始证据、注册人
 * 或精确 IP。数据全部来自 `/api/v1/dashboard` 的脱敏投影。
 *
 * 刷新按钮在左侧栏（全局操作），本页不再重复放一个；切换统计窗口自动重取。
 */
import { computed, onBeforeUnmount, onMounted, ref } from 'vue';

import {
  api,
  DonutChart,
  fetchSiteConfig,
  formatTime,
  type DashboardBucket,
  type DashboardStats,
} from '@truesight/shared';

const days = ref(30);
const stats = ref<DashboardStats | null>(null);
const error = ref('');
const loading = ref(false);

const RISK_COLORS: Record<string, string> = {
  critical: 'var(--danger)',
  high: 'var(--risk-high)',
  medium: 'var(--warning)',
  low: 'var(--ok)',
  unknown: 'var(--muted)',
};
const INTENT_COLORS: Record<string, string> = {
  phishing: 'var(--danger)',
  investment_fraud: 'var(--risk-high)',
  brand_infringement: 'var(--warning)',
  unknown: 'var(--muted)',
};
const RISK_ORDER = ['critical', 'high', 'medium', 'low', 'unknown'];
const INTENT_ORDER = ['phishing', 'investment_fraud', 'brand_infringement', 'unknown'];

function orderedBuckets(
  source: DashboardBucket[] | undefined,
  order: readonly string[],
  colors: Record<string, string>,
) {
  const rows = source ?? [];
  const byKey = new Map(rows.map((row) => [row.key, row]));
  const keys = [
    ...order.filter((key) => byKey.has(key)),
    ...rows.map((row) => row.key).filter((key) => !order.includes(key)),
  ];
  return keys
    .map((key) => byKey.get(key))
    .filter((row): row is DashboardBucket => Boolean(row))
    .map((row) => ({
      label: row.label,
      value: row.count,
      color: colors[row.key] ?? 'var(--muted)',
    }));
}

const riskSegments = computed(() =>
  orderedBuckets(stats.value?.by_risk, RISK_ORDER, RISK_COLORS),
);
const intentSegments = computed(() =>
  orderedBuckets(stats.value?.by_intent, INTENT_ORDER, INTENT_COLORS),
);

const highRiskCount = computed(() => {
  const rows = stats.value?.by_risk ?? [];
  return rows
    .filter((row) => row.key === 'critical' || row.key === 'high')
    .reduce((sum, row) => sum + row.count, 0);
});

const highRiskShare = computed(() => {
  const total = stats.value?.total ?? 0;
  return total > 0 ? Math.round((highRiskCount.value / total) * 100) : 0;
});

const countryRows = computed(() => (stats.value?.by_country ?? []).slice(0, 8));
const maxCountry = computed(() => Math.max(1, ...countryRows.value.map((row) => row.count)));

const statusRows = computed(() => {
  const total = stats.value?.total ?? 0;
  return (stats.value?.by_status ?? []).map((row) => ({
    ...row,
    share: total > 0 ? Math.round((row.count / total) * 100) : 0,
  }));
});

/** 趋势最多画最近 30 个点，避免一年窗口挤出几百根柱子。 */
const trendPoints = computed(() => (stats.value?.trend ?? []).slice(-30));
const maxTrend = computed(() => Math.max(1, ...trendPoints.value.map((point) => point.count)));

function shortDate(value: string): string {
  const match = /^\d{4}-(\d{2})-(\d{2})/.exec(value);
  return match ? `${match[1]}/${match[2]}` : value;
}

function trendLabel(index: number): string {
  // 点多时每隔 5 个标一次日期，避免文字挤成一片。
  return trendPoints.value.length > 12 && index % 5 !== 0 ? '' : shortDate(
    trendPoints.value[index]?.date ?? '',
  );
}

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

function setWindow(value: number) {
  days.value = value;
  void load();
}

// 脱敏投影会随扫描更新；每 60 秒自动刷新一次，页面切走时清理定时器。
let refreshTimer: ReturnType<typeof globalThis.setInterval> | null = null;

onMounted(async () => {
  // 默认统计窗口来自根配置；接口失败时 fetchSiteConfig 内部回退 30 天。
  const site = await fetchSiteConfig();
  if ([7, 30, 90].includes(site.dashboard_days)) days.value = site.dashboard_days;
  await load();
  refreshTimer = globalThis.setInterval(() => {
    if (document.visibilityState === 'visible') void load();
  }, 60_000);
});

onBeforeUnmount(() => {
  if (refreshTimer !== null) {
    globalThis.clearInterval(refreshTimer);
    refreshTimer = null;
  }
});

/** 侧栏「刷新」直接调用这里，避免把数据请求逻辑搬到外壳里。 */
defineExpose({ reload: load });
</script>

<template>
  <section class="panel">
    <div class="dash-hero">
      <div class="dash-hero-copy">
        <p class="eyebrow">脱敏态势投影</p>
        <h2>
          最近 {{ stats?.window_days ?? days }} 天，共识别
          <strong>{{ stats?.total ?? 0 }}</strong>
          个仿冒站点
        </h2>
        <p class="subtle">
          平均风险分 {{ stats?.average_score ?? 0 }} · 高风险占比 {{ highRiskShare }}% ·
          <template v-if="stats">更新于 {{ formatTime(stats.generated_at) }}</template>
          <template v-else-if="loading">正在读取数据…</template>
        </p>
      </div>
      <div class="dash-hero-controls">
        <div class="segmented" role="group" aria-label="统计窗口">
          <button type="button" :class="{ active: days === 7 }" @click="setWindow(7)">7 天</button>
          <button type="button" :class="{ active: days === 30 }" @click="setWindow(30)">
            30 天
          </button>
          <button type="button" :class="{ active: days === 90 }" @click="setWindow(90)">
            90 天
          </button>
        </div>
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
          <div class="label">窗口内确认仿冒</div>
        </div>
        <div class="stat">
          <div class="value">{{ stats.average_score }}</div>
          <div class="label">平均风险分</div>
        </div>
        <div class="stat">
          <div class="value" :class="{ bad: highRiskCount > 0 }">{{ highRiskCount }}</div>
          <div class="label">高风险 / 极高风险</div>
        </div>
        <div class="stat">
          <div class="value">{{ countryRows.length }}</div>
          <div class="label">涉及地区数</div>
        </div>
      </div>
    </section>

    <section class="panel">
      <h2>风险与意图</h2>
      <div class="chart-row">
        <div class="chart-card">
          <h3>风险等级</h3>
          <DonutChart :segments="riskSegments" center-label="仿冒站点" :size="156" :thickness="17" />
        </div>
        <div class="chart-card">
          <h3>仿冒意图</h3>
          <DonutChart
            :segments="intentSegments"
            center-label="仿冒站点"
            :size="156"
            :thickness="17"
          />
        </div>
      </div>
    </section>

    <section class="panel">
      <h2>按天趋势</h2>
      <p class="subtle">柱高表示当天新增的仿冒站点数；悬停可看当天平均分。</p>
      <div v-if="trendPoints.length > 0" class="trend-chart">
        <div
          v-for="(point, index) in trendPoints"
          :key="point.date"
          class="trend-col"
          :title="`${point.date}：${point.count} 条 · 平均 ${point.average_score} 分`"
        >
          <div class="trend-track">
            <div
              class="trend-fill"
              :style="{ height: `${(point.count / maxTrend) * 100}%` }"
            />
          </div>
          <span class="trend-label">{{ trendLabel(index) }}</span>
        </div>
      </div>
      <p v-else class="muted">窗口内暂无趋势数据。</p>
    </section>

    <section class="panel">
      <h2>处置与地区</h2>
      <div class="chart-row">
        <div class="chart-card">
          <h3>处置状态</h3>
          <div class="bars">
            <div v-for="row in statusRows" :key="row.key" class="bar">
              <span>{{ row.label }}</span>
              <div class="track">
                <div class="fill" :style="{ width: `${row.share}%` }" />
              </div>
              <span class="muted">{{ row.count }}</span>
            </div>
            <p v-if="statusRows.length === 0" class="muted">暂无数据。</p>
          </div>
        </div>
        <div class="chart-card">
          <h3>主要地区</h3>
          <div class="bars">
            <div v-for="row in countryRows" :key="row.key || row.label" class="bar">
              <span>{{ row.label }}</span>
              <div class="track">
                <div class="fill" :style="{ width: `${(row.count / maxCountry) * 100}%` }" />
              </div>
              <span class="muted">{{ row.count }}</span>
            </div>
            <p v-if="countryRows.length === 0" class="muted">暂无地区数据。</p>
          </div>
        </div>
      </div>
    </section>

    <section class="panel">
      <p class="notice">
        看板数据来自单向脱敏投影表：只保留风险等级、意图与聚合计数，
        不含原始证据、注册人信息与精确 IP；公网侧即使被拖库也无法还原。
      </p>
    </section>
  </template>
</template>
