<script setup lang="ts">
/** 管理后台「首页」：命中计数、风险分布与任务健康度。 */
import { computed } from 'vue';

import {
  DonutChart,
  FINDING_STATUS_LABELS,
  formatBytes,
  formatTime,
  INTENT_LABELS,
  RISK_LABELS,
  type HomeOverview,
} from '@truesight/shared';

import LoadingBlock from '../components/LoadingBlock.vue';

const props = defineProps<{ overview: HomeOverview | null; loading: boolean; error: string }>();
defineEmits<{ refresh: [] }>();

const counts = computed(() => props.overview?.counts ?? {});
const total = computed(() => counts.value.findings ?? 0);

/** 分布图的固定顺序：严重 → 轻微，避免每次刷新图例跳来跳去。 */
const RISK_ORDER = ['critical', 'high', 'medium', 'low', 'unknown'];
const STATUS_ORDER = ['new', 'pending_review', 'confirmed', 'reported', 'resolved', 'dismissed'];
const INTENT_ORDER = ['phishing', 'investment_fraud', 'brand_infringement', 'unknown'];

const RISK_COLORS: Record<string, string> = {
  critical: 'var(--danger)',
  high: 'var(--risk-high)',
  medium: 'var(--warning)',
  low: 'var(--ok)',
  unknown: 'var(--muted)',
};
const STATUS_COLORS: Record<string, string> = {
  new: 'var(--accent)',
  pending_review: 'var(--warning)',
  confirmed: 'var(--danger)',
  reported: 'var(--risk-high)',
  resolved: 'var(--ok)',
  dismissed: 'var(--muted)',
};
const INTENT_COLORS: Record<string, string> = {
  phishing: 'var(--danger)',
  investment_fraud: 'var(--risk-high)',
  brand_infringement: 'var(--warning)',
  unknown: 'var(--muted)',
};

function segmentsOf(
  source: Record<string, number> | undefined,
  order: readonly string[],
  labels: Record<string, string>,
  colors: Record<string, string>,
) {
  const data = source ?? {};
  const keys = [
    ...order.filter((key) => key in data),
    ...Object.keys(data).filter((key) => !order.includes(key)),
  ];
  return keys.map((key) => ({
    label: labels[key] ?? key,
    value: Number(data[key] ?? 0),
    color: colors[key] ?? 'var(--muted)',
  }));
}

const riskSegments = computed(() =>
  segmentsOf(props.overview?.by_risk, RISK_ORDER, RISK_LABELS, RISK_COLORS),
);
const statusSegments = computed(() =>
  segmentsOf(props.overview?.by_status, STATUS_ORDER, FINDING_STATUS_LABELS, STATUS_COLORS),
);
const intentSegments = computed(() =>
  segmentsOf(props.overview?.by_intent, INTENT_ORDER, INTENT_LABELS, INTENT_COLORS),
);
</script>

<template>
  <section v-if="!overview && loading" class="panel">
    <LoadingBlock text="正在加载运行总览…" />
  </section>

  <section v-else-if="!overview" class="panel">
    <h2>无法读取总览</h2>
    <p class="bad">
      {{ error || '服务端未返回数据。请确认后端以 local 模式运行，且管理后台路由已挂载。' }}
    </p>
    <button class="ghost" type="button" @click="$emit('refresh')">重新加载</button>
  </section>

  <template v-else>
    <section class="panel">
      <div class="page-head">
        <div>
          <h2>运行概览</h2>
          <p class="subtle">
            统计时间 {{ formatTime(overview.generated_at) }} · 最近一条命中
            {{ formatTime(overview.last_finding_at) }}
          </p>
        </div>
        <div class="toolbar">
          <span v-if="loading" class="badge muted">刷新中…</span>
          <button class="ghost" type="button" :disabled="loading" @click="$emit('refresh')">
            刷新
          </button>
        </div>
      </div>
    </section>

    <section class="panel">
      <div class="grid">
        <div class="stat">
          <div class="value">{{ total }}</div>
          <div class="label">命中记录总数</div>
        </div>
        <div class="stat">
          <div class="value">{{ counts.pending_review ?? 0 }}</div>
          <div class="label">待人工审核</div>
        </div>
        <div class="stat">
          <div class="value">{{ counts.confirmed ?? 0 }}</div>
          <div class="label">已确认仿冒</div>
        </div>
        <div class="stat">
          <div class="value">{{ counts.reported ?? 0 }}</div>
          <div class="label">已上报</div>
        </div>
        <div class="stat">
          <div class="value">{{ counts.submissions ?? 0 }}</div>
          <div class="label">人工举报投稿</div>
        </div>
        <div class="stat">
          <div class="value">{{ counts.evidence_rows ?? 0 }}</div>
          <div class="label">证据链条目</div>
        </div>
        <div class="stat">
          <div class="value">{{ counts.protected_assets ?? 0 }}</div>
          <div class="label">受保护资产</div>
        </div>
        <div class="stat">
          <div class="value">{{ formatBytes(overview.evidence_bytes) }}</div>
          <div class="label">证据占用</div>
        </div>
        <div class="stat">
          <div class="value">{{ overview.tasks.last_24h }}</div>
          <div class="label">24 小时任务数</div>
        </div>
        <div class="stat">
          <div class="value" :class="{ bad: overview.tasks.failed > 0 }">
            {{ overview.tasks.failed }}
          </div>
          <div class="label">失败任务（累计）</div>
        </div>
      </div>
    </section>

    <section class="panel">
      <h2>风险等级分布</h2>
      <div class="chart-card">
        <DonutChart :segments="riskSegments" center-label="命中记录" />
      </div>
    </section>

    <section class="panel">
      <h2>处置状态 / 意图分布</h2>
      <div class="chart-row">
        <div class="chart-card">
          <h3>处置状态</h3>
          <DonutChart
            :segments="statusSegments"
            center-label="命中记录"
            :size="148"
            :thickness="16"
          />
        </div>
        <div class="chart-card">
          <h3>仿冒意图</h3>
          <DonutChart
            :segments="intentSegments"
            center-label="命中记录"
            :size="148"
            :thickness="16"
          />
        </div>
      </div>
    </section>
  </template>
</template>
