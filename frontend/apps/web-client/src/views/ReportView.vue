<script setup lang="ts">
/**
 * 人工举报表单（公网侧）。
 *
 * 合规与隐私说明（页面内也向用户明示）：
 * * 提交的只有被举报网址与补充说明，服务端**不保存举报者的原始 IP**（只落带盐哈希）；
 * * 自动初筛只用于分流，不会被当作对站点违法的最终认定；
 * * 举报内容不会自动外发给任何第三方渠道（对外上报默认只演练，需人工确认）。
 */
import { ref } from 'vue';

import { ApiError, api, type ReportSubmitResult } from '@truesight/shared';

const target = ref('');
const note = ref('');
const humanToken = ref('');
const loading = ref(false);
const error = ref('');
const result = ref<ReportSubmitResult | null>(null);

async function submit() {
  if (!target.value.trim()) {
    error.value = '请填写被举报的网址。';
    return;
  }
  loading.value = true;
  error.value = '';
  result.value = null;
  try {
    result.value = await api.get<ReportSubmitResult>('/report', {
      target: target.value.trim(),
      note: note.value.trim(),
      human: humanToken.value.trim() || undefined,
      // 必须显式要 JSON：否则服务端会按「非 JSON 场景」跳到结果页。
      format: 'json',
    });
  } catch (caught) {
    error.value = caught instanceof ApiError ? caught.message : '提交失败，请稍后重试。';
  } finally {
    loading.value = false;
  }
}
</script>

<template>
  <section class="panel">
    <h2>提交仿冒网站举报</h2>
    <p class="notice">
      请填写你遇到的疑似仿冒网址（例如冒充银行、券商、支付平台的登录页）。
      我们只会使用你提交的网址与说明；你的 IP 不会被记录，仅保存带盐哈希用于防刷。
    </p>

    <label>
      <span>被举报网址（必填）</span>
      <input v-model="target" type="url" placeholder="https://example-login.top/login" />
    </label>
    <label>
      <span>补充说明（选填，最多 2000 字）</span>
      <textarea v-model="note" rows="4" maxlength="2000" placeholder="例如：冒充某银行登录页，要求输入卡号与密码" />
    </label>
    <label>
      <span>人机验证票据（高保护等级下需要，可由管理员提供）</span>
      <input v-model="humanToken" type="text" placeholder="可留空" />
    </label>

    <button class="primary" type="button" :disabled="loading" @click="submit">
      {{ loading ? '提交中…' : '提交举报' }}
    </button>

    <p v-if="error" class="bad">{{ error }}</p>
  </section>

  <section v-if="result" class="panel">
    <h3>受理结果</h3>
    <table>
      <tbody>
        <tr>
          <th>受理号</th>
          <td>{{ result.submission_id }}</td>
        </tr>
        <tr>
          <th>目标域名</th>
          <td>{{ result.target_domain }}</td>
        </tr>
        <tr>
          <th>状态</th>
          <td>{{ result.status }}</td>
        </tr>
        <tr>
          <th>说明</th>
          <td>{{ result.reason }}</td>
        </tr>
        <tr v-if="result.finding_id">
          <th>关联命中记录</th>
          <td>#{{ result.finding_id }}</td>
        </tr>
        <tr v-if="result.duplicate_of">
          <th>重复举报</th>
          <td>已合并至 #{{ result.duplicate_of }}</td>
        </tr>
      </tbody>
    </table>
  </section>
</template>
