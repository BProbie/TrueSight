<script setup lang="ts">
/**
 * 管理后台「设置」页：白名单参数读写（立即生效）。
 *
 * 界面只呈现后端允许修改的键（`MUTABLE_SETTINGS`）：数据库地址、主密钥、
 * SSRF 策略等部署期参数不在其中 —— 这是有意的边界，不是遗漏。
 *
 * 两点如实呈现：
 * * 按 `scope_label` 分成双列卡片，几十个参数不再平铺成一长条；
 * * 构造期固定的参数标注「重启后生效」，不假装改完立刻有效。
 */
import { computed, onMounted, onUnmounted, ref } from 'vue';

import { ApiError, api, type SettingView } from '@truesight/shared';

import LoadingBlock from '../components/LoadingBlock.vue';

interface SettingGroup {
  scope: string;
  label: string;
  items: SettingView[];
}

const items = ref<SettingView[]>([]);
const drafts = ref<Record<string, unknown>>({});
const error = ref('');
const notice = ref('');
const loading = ref(false);
/** 正在保存/重置的分组键；空串表示空闲。 */
const busyScope = ref('');
const busy = computed(() => busyScope.value !== '');

/** 操作反馈：按钮旁与顶部提示都在几秒后自动消失，避免成功文案常驻。 */
const savedScope = ref('');
let savedTimer: ReturnType<typeof globalThis.setTimeout> | undefined;
let noticeTimer: ReturnType<typeof globalThis.setTimeout> | undefined;

function flashNotice(text: string) {
  notice.value = text;
  if (noticeTimer) globalThis.clearTimeout(noticeTimer);
  noticeTimer = globalThis.setTimeout(() => {
    notice.value = '';
    noticeTimer = undefined;
  }, 4000);
}

function flashSaved(scope: string) {
  savedScope.value = scope;
  if (savedTimer) globalThis.clearTimeout(savedTimer);
  savedTimer = globalThis.setTimeout(() => {
    savedScope.value = '';
    savedTimer = undefined;
  }, 3000);
}

onUnmounted(() => {
  if (savedTimer) globalThis.clearTimeout(savedTimer);
  if (noticeTimer) globalThis.clearTimeout(noticeTimer);
});

/** 按后端给出的顺序分组（后端顺序已是「基础 → 服务 → 抓取 → 周期 → 反滥用 → 举报与验证」）。 */
const groups = computed<SettingGroup[]>(() => {
  const order: string[] = [];
  const grouped = new Map<string, SettingGroup>();
  for (const item of items.value) {
    let group = grouped.get(item.scope);
    if (!group) {
      group = { scope: item.scope, label: item.scope_label, items: [] };
      grouped.set(item.scope, group);
      order.push(item.scope);
    }
    group.items.push(item);
  }
  return order.map((scope) => grouped.get(scope)!);
});

const restartCount = computed(
  () => items.value.filter((item) => item.restart_required).length,
);

async function load() {
  error.value = '';
  loading.value = true;
  try {
    const page = await api.get<{ items: SettingView[] }>('/admin/settings');
    items.value = page.items;
    drafts.value = Object.fromEntries(page.items.map((item) => [item.key, item.value]));
  } catch (caught) {
    error.value = caught instanceof ApiError ? caught.message : '加载失败';
  } finally {
    loading.value = false;
  }
}

/** 只保存当前分类：后端按分组对子集做校验与落库，不影响其他卡片。 */
async function saveGroup(group: SettingGroup) {
  busyScope.value = group.scope;
  error.value = '';
  notice.value = '';
  try {
    const values = Object.fromEntries(
      group.items.map((item) => [item.key, drafts.value[item.key]]),
    );
    await api.put<{ items: SettingView[] }>('/admin/settings', { values });
    const needsRestart = group.items.some((item) => item.restart_required);
    flashNotice(
      `「${group.label}」已保存并生效${
        needsRestart ? '（标注「重启后生效」的项需重启服务）' : ''
      }`,
    );
    flashSaved(group.scope);
  } catch (caught) {
    error.value = caught instanceof ApiError ? caught.message : '保存失败（本组改动已回滚）';
  } finally {
    busyScope.value = '';
    await load();
  }
}

/** 只重置当前分类：后端按 `scope` 清除该组覆盖值，不碰其他分组与业务数据。 */
async function resetGroup(group: SettingGroup) {
  if (
    !globalThis.confirm(
      `确认把「${group.label}」恢复为部署默认值？\n\n` +
        '只清除这一组参数的界面覆盖，不影响其他分类。\n' +
        '资产、名单、模型供应商与日志不会被删除。',
    )
  ) {
    return;
  }
  busyScope.value = group.scope;
  error.value = '';
  notice.value = '';
  try {
    const page = await api.post<{
      items: SettingView[];
      total: number;
      reset: number;
      scheduler_note: string;
    }>(`/admin/settings/reset?confirm=true&scope=${encodeURIComponent(group.scope)}`);
    flashNotice(`已把「${group.label}」恢复为默认值：${page.reset} 项。${page.scheduler_note}`);
  } catch (caught) {
    error.value = caught instanceof ApiError ? caught.message : '重置失败';
  } finally {
    busyScope.value = '';
    await load();
  }
}

onMounted(load);
</script>

<template>
  <section class="panel">
    <div class="page-head">
      <div>
        <h2>可调设置</h2>
        <p class="subtle">
          <template v-if="items.length > 0">
            共 {{ items.length }} 项，其中 {{ restartCount }} 项需重启服务才生效。
          </template>
          <template v-else-if="loading">正在加载可调设置…</template>
          <template v-else>暂无可调设置。</template>
        </p>
      </div>
      <div class="toolbar">
        <span v-if="loading && items.length > 0" class="badge muted">刷新中…</span>
      </div>
    </div>
    <p v-if="error" class="bad">{{ error }}</p>
    <p v-if="notice" class="ok">{{ notice }}</p>
    <p class="notice">
      每个分类卡片有独立的「保存本组 / 重置本组」：保存先校验本组全部字段，任何一项不合法
      都整组拒绝，不会出现一半改了、一半没改；重置只清除本组参数覆盖，不影响其他分类，
      也不删除资产、名单、模型供应商与日志。周期任务间隔与开关保存/重置后立即生效。
    </p>
    <LoadingBlock v-if="items.length === 0 && loading" text="正在加载可调设置…" />
  </section>

  <div class="settings-grid">
    <section v-for="group in groups" :key="group.scope" class="panel">
      <h3>{{ group.label }}</h3>
      <p v-if="group.scope === 'schedule'" class="notice" style="margin-bottom: 12px">
        这些参数直接影响后台扫描的节奏与开销；改完保存即刻生效，无需重启。
      </p>
      <p v-if="group.scope === 'crawler'" class="notice" style="margin-bottom: 12px">
        抓取超时由 HTTP 客户端在建连时固定，修改后需重启服务才真正生效。
      </p>

      <div class="setting-list">
        <div v-for="item in group.items" :key="item.key" class="setting-row">
          <div class="setting-meta">
            <strong>{{ item.label }}</strong>
            <code>{{ item.key }}</code>
            <p>{{ item.note || '—' }}</p>
          </div>
          <div class="setting-control">
            <div class="input-line">
              <select v-if="item.kind === 'bool'" v-model="drafts[item.key]">
                <option :value="true">开启</option>
                <option :value="false">关闭</option>
              </select>
              <template v-else-if="item.kind === 'str'">
                <input
                  v-model="drafts[item.key]"
                  type="text"
                  :maxlength="item.maximum ?? undefined"
                  placeholder="请输入文本"
                />
                <span v-if="item.unit" class="muted">{{ item.unit }}</span>
              </template>
              <template v-else>
                <input
                  v-model.number="drafts[item.key]"
                  type="number"
                  :step="item.kind === 'float' ? 0.1 : 1"
                  :min="item.minimum ?? undefined"
                  :max="item.maximum ?? undefined"
                />
                <span v-if="item.unit" class="muted">{{ item.unit }}</span>
              </template>
            </div>
            <div class="badges">
              <span class="badge" :class="item.source === 'override' ? 'ok' : 'muted'">
                {{ item.source === 'override' ? '界面覆盖' : '进程默认' }}
              </span>
              <span v-if="item.restart_required" class="badge warn">重启后生效</span>
            </div>
          </div>
        </div>
      </div>

      <div class="form-actions">
        <span
          v-if="savedScope === group.scope"
          class="ok saved-flash"
          role="status"
        >
          已保存
        </span>
        <button
          class="ghost small danger"
          :class="{ loading: busyScope === group.scope }"
          type="button"
          :disabled="busy"
          @click="resetGroup(group)"
        >
          重置本组
        </button>
        <button
          class="primary small"
          :class="{ loading: busyScope === group.scope }"
          type="button"
          :disabled="busy"
          @click="saveGroup(group)"
        >
          保存本组
        </button>
      </div>
    </section>
  </div>
</template>
