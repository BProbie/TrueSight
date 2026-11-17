<script setup lang="ts">
/**
 * 拦截中间页（公网侧）。
 *
 * 后端 `/api/v1/goto` 在「需要用户确认」时会把用户 302 到这里，并带上一次性票据
 * （``/gate?ticket=...``）。本页展示风险等级与判定依据，并把票据换成继续访问的许可。
 *
 * 风险展示范围与保护等级一致（后端签发票据时写入）：
 * * 1 级仅高危及以上提示；
 * * 2 级中等及以上查看明细后确认 1 次；
 * * 3 / 4 级需要 2 / 3 次确认；
 * * 5 级直接拦截，不提供继续访问。
 *
 * 票据是**一次性**的，且与人机验证主体绑定；确认接口由后端校验，
 * 前端无法伪造「已确认」。
 */
import { computed, onMounted, ref } from 'vue';

import { ApiError, api, riskLabel } from '@truesight/shared';

interface ConfirmResult {
  action: string;
  allowed: boolean;
  target: string | null;
  reason: string;
  extra?: Record<string, unknown>;
}

interface TicketInfo {
  level: number;
  action: string;
  target_host: string;
  verdict: string;
  risk_level: string;
  score: number;
  reasons: string[];
  confirmations_required: number;
}

const ticket = ref('');
const humanToken = ref('');
const loading = ref(false);
const error = ref('');
const done = ref<ConfirmResult | null>(null);

const info = ref<TicketInfo | null>(null);
const inspectError = ref('');
const clicks = ref(0);

const required = computed(() => Math.max(1, info.value?.confirmations_required ?? 1));
const blocked = computed(() => info.value?.action === 'block');
const riskText = computed(() => {
  if (!info.value) return '';
  const label = riskLabel(info.value.risk_level);
  return info.value.score > 0 ? `${label}（${info.value.score} 分）` : label;
});
const confirmLabel = computed(() => {
  if (clicks.value >= required.value) return '确认风险并继续访问';
  return `我已知晓风险（${clicks.value}/${required.value}）`;
});

onMounted(async () => {
  ticket.value = new URLSearchParams(globalThis.location?.search ?? '').get('ticket') ?? '';
  if (!ticket.value) {
    error.value = '缺少票据参数：该页面应由 /api/v1/goto 的拦截跳转进入。';
    return;
  }
  // 风险明细来自签名票据，不会重新触发一次网络评估。
  try {
    info.value = await api.get<TicketInfo>('/goto/inspect', { ticket: ticket.value });
  } catch (caught) {
    inspectError.value =
      caught instanceof ApiError ? caught.message : '风险明细读取失败，请重新点击原链接。';
  }
  try {
    // 说明：演示部署用「一次性挑战票据」代表人机验证；生产环境应在此接入
    // 真实的人机验证（滑块 / 短信），后端校验逻辑无需改动。
    const challenge = await api.get<{ challenge: string }>('/goto/challenge');
    humanToken.value = challenge.challenge;
  } catch {
    humanToken.value = '';
  }
});

async function proceed() {
  loading.value = true;
  error.value = '';
  try {
    const outcome = await api.post<ConfirmResult>('/goto/confirm', {
      ticket: ticket.value,
      human_token: humanToken.value || null,
      confirmations: required.value,
    });
    done.value = outcome;
    if (outcome.allowed && outcome.target) {
      globalThis.location?.assign(outcome.target);
    }
  } catch (caught) {
    error.value = caught instanceof ApiError ? caught.message : '确认失败，请重新点击原链接。';
  } finally {
    loading.value = false;
  }
}

/**
 * 多次确认：前 N-1 次只记录，最后一次才真正提交。
 *
 * 已经点满次数时再次点击必须直接重试：确认失败（票据过期、网络抖动）后
 * 不能让按钮变成「点了没反应」，否则用户只能重新点击原链接。
 */
function handleConfirm() {
  if (blocked.value || loading.value) return;
  if (clicks.value >= required.value) {
    void proceed();
    return;
  }
  clicks.value += 1;
  if (clicks.value >= required.value) {
    void proceed();
  }
}

/** 返回上一页；模板只能调用 setup 暴露的方法，因此这里包一层。 */
function goBack() {
  globalThis.history?.back();
}
</script>

<template>
  <section class="panel">
    <h2 class="bad">{{ blocked ? '该链接已被拦截' : '该链接指向的目标存在风险' }}</h2>
    <p class="notice">
      {{
        blocked
          ? '当前保护等级为最高强度，该目标已被直接拦截，不提供继续访问。'
          : '你正在离开受保护站点。请阅读下面的风险明细，并完成所有确认后再继续。'
      }}
    </p>

    <table v-if="info">
      <tbody>
        <tr>
          <th>目标域名</th>
          <td>{{ info.target_host }}</td>
        </tr>
        <tr>
          <th>风险等级</th>
          <td class="warn">{{ riskText }}</td>
        </tr>
        <tr>
          <th>保护等级</th>
          <td class="muted">{{ info.level }} 级</td>
        </tr>
        <tr v-if="!blocked">
          <th>确认次数</th>
          <td class="muted">{{ clicks }} / {{ required }}</td>
        </tr>
        <tr>
          <th>人机验证</th>
          <td class="muted">{{ humanToken ? '已获取挑战票据' : '未获取' }}</td>
        </tr>
      </tbody>
    </table>

    <template v-if="info && info.reasons.length">
      <h3>判定依据</h3>
      <ul>
        <li v-for="reason in info.reasons" :key="reason" class="muted">{{ reason }}</li>
      </ul>
    </template>

    <p v-if="inspectError" class="muted">{{ inspectError }}</p>
    <p v-if="error" class="bad">{{ error }}</p>

    <div class="row" style="margin-top: 12px">
      <div v-if="!blocked" style="flex: 0 0 auto">
        <button class="primary" type="button" :disabled="loading || !ticket" @click="handleConfirm">
          {{ loading ? '校验中…' : confirmLabel }}
        </button>
      </div>
      <div style="flex: 0 0 auto">
        <button class="ghost" type="button" @click="goBack()">返回安全页面</button>
      </div>
    </div>

    <p v-if="done && !done.allowed" class="warn">{{ done.reason }}</p>
  </section>
</template>
