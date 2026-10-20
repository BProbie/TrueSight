<script setup lang="ts">
/**
 * 拦截中间页（公网侧）。
 *
 * 后端 `/api/v1/goto` 在「需要用户确认」时会把用户 302 到这里，并带上一次性票据
 * （``/gate?ticket=...``）。本页只做两件事：说明风险、把票据换成继续访问的许可。
 *
 * 票据是**一次性**的，且与人机验证主体绑定；确认接口由后端校验，
 * 前端无法伪造「已确认」。
 */
import { onMounted, ref } from 'vue';

import { ApiError, api } from '@truesight/shared';

interface ConfirmResult {
  action: string;
  allowed: boolean;
  target: string | null;
  reason: string;
  extra?: Record<string, unknown>;
}

const ticket = ref('');
const humanToken = ref('');
const loading = ref(false);
const error = ref('');
const done = ref<ConfirmResult | null>(null);

onMounted(async () => {
  ticket.value = new URLSearchParams(globalThis.location?.search ?? '').get('ticket') ?? '';
  if (!ticket.value) {
    error.value = '缺少票据参数：该页面应由 /api/v1/goto 的拦截跳转进入。';
    return;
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

/** 返回上一页；模板只能调用 setup 暴露的方法，因此这里包一层。 */
function goBack() {
  globalThis.history?.back();
}
</script>

<template>
  <section class="panel">
    <h2 class="bad">该链接指向的目标存在风险</h2>
    <p class="notice">
      你正在离开受保护站点。TrueSight 已对目标做了一次安全判定，但它未能确认对方是安全的，
      因此需要你显式确认后再继续。
    </p>

    <table>
      <tbody>
        <tr>
          <th>一次性票据</th>
          <td class="muted">{{ ticket ? `${ticket.slice(0, 24)}…` : '（缺失）' }}</td>
        </tr>
        <tr>
          <th>人机验证</th>
          <td class="muted">{{ humanToken ? '已获取挑战票据（演示实现）' : '未获取' }}</td>
        </tr>
      </tbody>
    </table>

    <p v-if="error" class="bad">{{ error }}</p>

    <div class="row" style="margin-top: 12px">
      <div style="flex: 0 0 auto">
        <button class="primary" type="button" :disabled="loading || !ticket" @click="proceed">
          {{ loading ? '校验中…' : '我确认风险，继续访问' }}
        </button>
      </div>
      <div style="flex: 0 0 auto">
        <button class="ghost" type="button" @click="goBack()">返回安全页面</button>
      </div>
    </div>

    <p v-if="done && !done.allowed" class="warn">{{ done.reason }}</p>
  </section>
</template>
