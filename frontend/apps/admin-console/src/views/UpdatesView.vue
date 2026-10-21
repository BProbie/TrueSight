<script setup lang="ts">
/**
 * 管理后台「更新」页：版本、数据占用与本地自检。
 *
 * 这里没有「检查更新」按钮：向第三方服务询问部署版本会外发部署信息，
 * 与本方案的隐私定位冲突；升级由部署者自行拉取代码完成（见页面底部说明）。
 */
import { computed, onMounted, ref } from 'vue';

import { ApiError, api, formatBytes, type UpdatesView } from '@truesight/shared';

import LoadingBlock from '../components/LoadingBlock.vue';

/** 发布阶段的中文展示；未知值原样显示，方便排查新版后端。 */
const STAGE_LABELS: Record<string, string> = {
  stable: '正式版',
  beta: '公测版',
  MVP: 'MVP（已结束）',
};

const page = ref<UpdatesView | null>(null);
const error = ref('');
const loading = ref(false);

const stageLabel = computed(() => {
  const stage = page.value?.stage;
  if (!stage) return '';
  return STAGE_LABELS[stage] ?? stage;
});

async function load() {
  error.value = '';
  loading.value = true;
  try {
    page.value = await api.get<UpdatesView>('/admin/updates');
  } catch (caught) {
    error.value = caught instanceof ApiError ? caught.message : '加载失败';
  } finally {
    loading.value = false;
  }
}

onMounted(load);
</script>

<template>
  <section class="panel">
    <div class="page-head">
      <div>
        <h2>版本与自检</h2>
        <p class="subtle">单机旁路部署，不联网检查更新；这里给出本地自检与升级说明。</p>
      </div>
      <div class="toolbar">
        <span v-if="loading && page" class="badge muted">刷新中…</span>
        <button
          class="ghost"
          :class="{ loading }"
          type="button"
          :disabled="loading"
          @click="load"
        >
          刷新
        </button>
      </div>
    </div>
    <p v-if="error" class="bad">{{ error }}</p>
    <LoadingBlock v-if="!page && loading" text="正在读取版本与自检信息…" />
  </section>

  <template v-if="page">
    <section class="panel">
      <div class="grid">
        <div class="stat">
          <div class="value">{{ page.version }}</div>
          <div class="label">服务端版本</div>
        </div>
        <div class="stat">
          <div class="value" :title="page.stage">{{ stageLabel }}</div>
          <div class="label">发布阶段</div>
        </div>
        <div class="stat">
          <div class="value">{{ page.mode }}</div>
          <div class="label">运行模式</div>
        </div>
        <div class="stat">
          <div class="value">{{ page.protection_level }}</div>
          <div class="label">保护等级</div>
        </div>
        <div class="stat">
          <div class="value">{{ page.evidence.files }}</div>
          <div class="label">证据文件数</div>
        </div>
        <div class="stat">
          <div class="value">{{ formatBytes(page.evidence.bytes) }}</div>
          <div class="label">证据占用</div>
        </div>
        <div class="stat">
          <div class="value">{{ page.database.settings_rows }}</div>
          <div class="label">界面覆盖的设置项</div>
        </div>
      </div>
    </section>

    <section class="panel">
      <h3>自检结论</h3>
      <table>
        <thead>
          <tr>
            <th>检查项</th>
            <th>结论</th>
            <th>说明</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="check in page.checks" :key="check.name + check.detail">
            <td>{{ check.name }}</td>
            <td :class="check.ok ? 'ok' : 'warn'">{{ check.ok ? '通过' : '需处理' }}</td>
            <td class="muted">{{ check.detail }}</td>
          </tr>
        </tbody>
      </table>
    </section>

    <section class="panel">
      <h3>数据存储</h3>
      <table>
        <tbody>
          <tr>
            <th>数据库类型</th>
            <td class="muted">{{ page.database.url_scheme }}</td>
          </tr>
          <tr v-for="(count, table) in page.database.rows" :key="table">
            <th>{{ table }}</th>
            <td class="muted">{{ count }} 行</td>
          </tr>
          <tr>
            <th>证据目录</th>
            <td class="muted">{{ page.evidence.path }}</td>
          </tr>
        </tbody>
      </table>
    </section>

    <section class="panel">
      <h3>升级说明</h3>
      <ul>
        <li v-for="note in page.notes" :key="note" class="muted">{{ note }}</li>
        <li v-if="page.stage === 'stable'" class="muted">
          当前为 {{ page.version }} 正式版：接口与数据结构遵循语义化版本；升级前仍建议备份。
        </li>
        <li class="muted">升级前建议备份：data/db 下数据库文件与 data/evidence 证据目录。</li>
      </ul>
    </section>
  </template>
</template>
