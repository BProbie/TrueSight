<script setup lang="ts">
/**
 * 管理后台「订阅」页：当前权益、套餐选择与历史记录。
 *
 * 支付不在本页完成：这里只开通/续期权益（来源标注 self_service），
 * 真实收款与发票属于外部流程，避免界面假装扣费造成对账黑洞。
 */
import { computed, onActivated, ref } from 'vue';

import { api } from '@truesight/shared';

interface Plan {
  code: string;
  name: string;
  description: string;
  level: number;
  quota_assets: number;
  features: { price_monthly?: number; privileges?: string[] };
}

interface Entitlements {
  plan_code: string;
  plan_name: string;
  quota_assets: number;
  unlimited: boolean;
  expires_at: string | null;
  source: string;
}

interface SubscriptionOverview {
  entitlements: Entitlements;
  assets: { used: number; limit: number; remaining: number | null; unlimited: boolean };
  plans: Plan[];
  durations: number[];
  default_durations: number[];
  history: {
    id: number;
    plan_code: string;
    starts_at: string;
    expires_at: string;
    cancelled_at: string | null;
    source: string;
    active: boolean;
  }[];
  can_manage: boolean;
}

const DURATION_LABELS: Record<number, string> = {
  1: '1 小时',
  24: '1 天',
  72: '3 天',
  168: '7 天',
  720: '30 天',
  2160: '90 天',
  8640: '360 天',
};

const overview = ref<SubscriptionOverview | null>(null);
const loading = ref(false);
const busy = ref('');
const error = ref('');
const notice = ref('');
const duration = ref(720);

const usagePercent = computed(() => {
  const assets = overview.value?.assets;
  if (!assets || assets.unlimited || assets.limit <= 0) return 0;
  return Math.min(100, Math.round((assets.used / assets.limit) * 100));
});

function durationLabel(hours: number): string {
  return DURATION_LABELS[hours] ?? `${hours} 小时`;
}

function planPrice(plan: Plan): string {
  const price = plan.features?.price_monthly;
  return typeof price === "number" && price > 0 ? `¥${price} / 月` : '免费';
}

function planPrivileges(plan: Plan): string[] {
  return Array.isArray(plan.features?.privileges) ? plan.features.privileges : [];
}

const currentPlan = computed(
  () => overview.value?.plans.find((plan) => plan.code === overview.value?.entitlements.plan_code) ?? null,
);

async function load(): Promise<void> {
  loading.value = true;
  error.value = '';
  try {
    overview.value = await api.get<SubscriptionOverview>('/admin/subscription');
    if (overview.value.plans.length && !overview.value.plans.some((p) => p.level > 0)) {
      notice.value = '当前仅提供基础套餐';
    }
  } catch (caught) {
    overview.value = null;
    error.value = caught instanceof Error ? caught.message : '无法读取订阅信息';
  } finally {
    loading.value = false;
  }
}

async function subscribe(planCode: string): Promise<void> {
  if (busy.value) return;
  busy.value = planCode;
  error.value = '';
  notice.value = '';
  try {
    await api.post('/admin/subscription', {
      plan_code: planCode,
      duration_hours: duration.value,
    });
    notice.value = `已开通 ${planCode.toUpperCase()}（${durationLabel(duration.value)}）`;
    await load();
  } catch (caught) {
    error.value = caught instanceof Error ? caught.message : '开通失败，请稍后重试';
  } finally {
    busy.value = '';
  }
}

async function cancel(): Promise<void> {
  if (busy.value) return;
  if (!globalThis.confirm('确定取消当前订阅？取消后立即回落到默认套餐。')) return;
  busy.value = 'cancel';
  error.value = '';
  notice.value = '';
  try {
    await api.post('/admin/subscription/cancel');
    notice.value = '订阅已取消';
    await load();
  } catch (caught) {
    error.value = caught instanceof Error ? caught.message : '取消失败，请稍后重试';
  } finally {
    busy.value = '';
  }
}

onActivated(load);
void load();
</script>

<template>
  <section class="panel">
    <div class="toolbar toolbar-spread">
      <div>
        <p class="eyebrow">套餐与配额</p>
        <h3>当前权益</h3>
      </div>
      <button class="ghost small" type="button" :disabled="loading" @click="load">刷新</button>
    </div>

    <p v-if="error" class="error">{{ error }}</p>
    <p v-if="notice" class="notice">{{ notice }}</p>

    <div v-if="loading && !overview" class="empty">正在读取订阅信息…</div>

    <template v-else-if="overview">
      <div class="quota-grid">
        <div class="quota-card">
          <span class="muted-text">当前套餐</span>
          <strong>{{ overview.entitlements.plan_name }}</strong>
          <span v-if="currentPlan" class="plan-price">{{ planPrice(currentPlan) }}</span>
          <span class="badge" :class="overview.entitlements.plan_code === 'free' ? 'muted' : 'ok'">
            {{ overview.entitlements.plan_code.toUpperCase() }}
          </span>
        </div>
        <div class="quota-card">
          <span class="muted-text">受保护资产</span>
          <strong>
            {{ overview.assets.used }} /
            {{ overview.assets.unlimited ? '不限' : overview.assets.limit }}
          </strong>
          <div v-if="!overview.assets.unlimited" class="quota-bar" aria-hidden="true">
            <span :style="{ width: `${usagePercent}%` }" />
          </div>
        </div>
        <div class="quota-card">
          <span class="muted-text">到期时间</span>
          <strong>{{ overview.entitlements.expires_at ?? '长期有效' }}</strong>
          <span class="muted-text">来源：{{ overview.entitlements.source }}</span>
        </div>
      </div>

      <div class="toolbar">
        <h4>开通 / 续期</h4>
        <div class="duration-group" role="group" aria-label="订阅时长">
          <button
            v-for="hours in overview.default_durations"
            :key="hours"
            type="button"
            class="ghost small"
            :class="{ active: duration === hours }"
            @click="duration = hours"
          >
            {{ durationLabel(hours) }}
          </button>
        </div>
      </div>

      <div class="plan-grid">
        <article v-for="plan in overview.plans" :key="plan.code" class="plan-card">
          <header>
            <h4>{{ plan.name }}</h4>
            <span class="badge muted">{{ plan.quota_assets < 0 ? '不限' : `${plan.quota_assets} 个资产` }}</span>
          </header>
          <div class="plan-price">{{ planPrice(plan) }}</div>
          <p class="plan-desc">{{ plan.description }}</p>
          <ul v-if="planPrivileges(plan).length" class="plan-features">
            <li v-for="item in planPrivileges(plan)" :key="item">{{ item }}</li>
          </ul>
          <button
            class="primary"
            type="button"
            :disabled="!overview.can_manage || busy !== ''"
            @click="subscribe(plan.code)"
          >
            {{ busy === plan.code ? '处理中…' : `开通 ${durationLabel(duration)}` }}
          </button>
        </article>
      </div>

      <div class="toolbar">
        <h4>订阅记录</h4>
        <button class="ghost small" type="button" :disabled="!overview.can_manage || busy !== ''" @click="cancel">
          取消当前订阅
        </button>
      </div>
      <div v-if="overview.history.length" class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>套餐</th>
              <th>开始</th>
              <th>结束</th>
              <th>来源</th>
              <th>状态</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="item in overview.history" :key="item.id">
              <td>{{ item.plan_code.toUpperCase() }}</td>
              <td>{{ item.starts_at }}</td>
              <td>{{ item.expires_at }}</td>
              <td>{{ item.source }}</td>
              <td>{{ item.cancelled_at ? '已取消' : item.active ? '生效中' : '已结束' }}</td>
            </tr>
          </tbody>
        </table>
      </div>
      <p v-else class="empty">还没有订阅记录。</p>
    </template>
  </section>
</template>

<style scoped>
/* 标题在左、刷新在右，避免按钮挤在标题旁边显得局促。 */
.toolbar-spread {
  justify-content: space-between;
}

.quota-grid {
  display: grid;
  gap: 12px;
  grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
  margin-bottom: 18px;
}

.quota-card {
  display: flex;
  flex-direction: column;
  gap: 6px;
  padding: 14px 16px;
  border-radius: 12px;
  border: 1px solid var(--panel-border);
  background: var(--panel-soft);
}

.quota-card strong {
  font-size: 1.15rem;
}

.muted-text {
  color: var(--muted);
  font-size: 0.78rem;
}

.quota-bar {
  height: 6px;
  border-radius: 999px;
  background: var(--panel-border);
  overflow: hidden;
}

.quota-bar span {
  display: block;
  height: 100%;
  border-radius: inherit;
  background: var(--accent);
}

.duration-group {
  display: flex;
  gap: 6px;
  flex-wrap: wrap;
}

.duration-group .active {
  border-color: var(--accent);
  color: var(--accent);
}

.plan-grid {
  display: grid;
  gap: 12px;
  grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
  margin: 12px 0 18px;
}

.plan-card {
  display: flex;
  flex-direction: column;
  gap: 10px;
  padding: 16px;
  border-radius: 14px;
  border: 1px solid var(--panel-border);
  background: var(--panel);
}

.plan-card header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}

.plan-price {
  color: var(--accent);
  font-size: 1.25rem;
  font-weight: 700;
  letter-spacing: -0.01em;
}

.plan-desc {
  margin: 0;
  color: var(--muted);
  font-size: 0.82rem;
  line-height: 1.6;
}

.plan-features {
  margin: 0;
  padding: 0;
  list-style: none;
  display: flex;
  flex-direction: column;
  gap: 6px;
  flex: 1;
}

.plan-features li {
  position: relative;
  padding-left: 16px;
  color: var(--text);
  font-size: 0.82rem;
  line-height: 1.5;
}

.plan-features li::before {
  content: '✓';
  position: absolute;
  left: 0;
  color: var(--ok);
  font-weight: 700;
}

.table-wrap {
  overflow-x: auto;
}

.error {
  color: var(--risk-high);
}

.notice {
  color: var(--ok);
}
</style>
