<script setup lang="ts">
/**
 * 管理后台「设置」页：白名单参数读写（立即生效）。
 *
 * 界面只呈现后端允许修改的键（`MUTABLE_SETTINGS`）：数据库地址、主密钥、
 * SSRF 策略等部署期参数不在其中 —— 这是有意的边界，不是遗漏。
 */
import { onMounted, ref } from 'vue';

import { ApiError, api, type SettingView } from '@truesight/shared';

const items = ref<SettingView[]>([]);
const drafts = ref<Record<string, unknown>>({});
const error = ref('');
const notice = ref('');
const busy = ref(false);

async function load() {
  error.value = '';
  try {
    const page = await api.get<{ items: SettingView[] }>('/admin/settings');
    items.value = page.items;
    drafts.value = Object.fromEntries(page.items.map((item) => [item.key, item.value]));
  } catch (caught) {
    error.value = caught instanceof ApiError ? caught.message : '加载失败';
  }
}

async function save() {
  busy.value = true;
  error.value = '';
  notice.value = '';
  try {
    const page = await api.put<{ items: SettingView[] }>('/admin/settings', {
      values: drafts.value,
    });
    items.value = page.items;
    notice.value = '设置已保存并立即生效';
  } catch (caught) {
    error.value = caught instanceof ApiError ? caught.message : '保存失败（整批已回滚）';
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
      <h2 style="flex: 1 1 300px; margin: 0">可调设置</h2>
      <div style="flex: 0 0 auto">
        <button class="ghost" type="button" @click="load">重新读取</button>
        <button class="primary" type="button" :disabled="busy" @click="save">保存全部</button>
      </div>
    </div>
    <p v-if="error" class="bad">{{ error }}</p>
    <p v-if="notice" class="ok">{{ notice }}</p>
    <p class="notice">
      保存采用「先全量校验、再统一落库」：任何一项不合法都整批拒绝，
      不会出现一半改了、一半没改的中间状态。
    </p>
  </section>

  <section class="panel">
    <table>
      <thead>
        <tr>
          <th style="width: 30%">设置项</th>
          <th style="width: 26%">值</th>
          <th>来源</th>
          <th>说明</th>
        </tr>
      </thead>
      <tbody>
        <tr v-for="item in items" :key="item.key">
          <td>
            {{ item.label }}
            <div class="muted">{{ item.key }}</div>
          </td>
          <td>
            <select v-if="item.kind === 'bool'" v-model="drafts[item.key]">
              <option :value="true">开启</option>
              <option :value="false">关闭</option>
            </select>
            <input
              v-else
              v-model.number="drafts[item.key]"
              type="number"
              :min="item.minimum ?? undefined"
              :max="item.maximum ?? undefined"
            />
          </td>
          <td>
            <span class="badge" :class="item.source === 'override' ? 'ok' : 'muted'">
              {{ item.source === 'override' ? '界面覆盖' : '进程默认' }}
            </span>
          </td>
          <td class="muted">{{ item.note || '—' }}</td>
        </tr>
      </tbody>
    </table>
  </section>
</template>
