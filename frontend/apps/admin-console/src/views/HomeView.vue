<script setup lang="ts">
/** 管理后台「首页」：命中计数、风险分布与任务健康度。 */
import { computed } from 'vue';

import {
  formatBytes,
  formatTime,
  intentLabel,
  riskLabel,
  statusLabel,
  type HomeOverview,
} from '@truesight/shared';

import LoadingBlock from '../components/LoadingBlock.vue';

const props = defineProps<{ overview: HomeOverview | null; loading: boolean; error: string }>();
defineEmits<{ refresh: [] }>();

const counts = computed(() => props.overview?.counts ?? {});
const total = computed(() => counts.value.findings ?? 0);
const maxRisk = computed(() => Math.max(1, ...Object.values(props.overview?.by_risk ?? {})));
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
      <div class="bars">
        <div v-for="(count, key) in overview.by_risk" :key="key" class="bar">
          <span>{{ riskLabel(String(key)) }}</span>
          <div class="track">
            <div class="fill" :style="{ width: `${(count / maxRisk) * 100}%` }" />
          </div>
          <span class="muted">{{ count }}</span>
        </div>
        <p v-if="Object.keys(overview.by_risk).length === 0" class="muted">暂无命中记录。</p>
      </div>
    </section>

    <section class="panel">
      <h2>处置状态 / 意图分布</h2>
      <div class="row" style="align-items: flex-start">
        <div style="flex: 1 1 260px">
          <h3>处置状态</h3>
          <table>
            <tbody>
              <tr v-for="(count, key) in overview.by_status" :key="key">
                <td>{{ statusLabel(String(key)) }}</td>
                <td>{{ count }}</td>
              </tr>
            </tbody>
          </table>
        </div>
        <div style="flex: 1 1 260px">
          <h3>仿冒意图</h3>
          <table>
            <tbody>
              <tr v-for="(count, key) in overview.by_intent" :key="key">
                <td>{{ intentLabel(String(key)) }}</td>
                <td>{{ count }}</td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>
    </section>
  </template>
</template>
