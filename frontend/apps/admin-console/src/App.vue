<script setup lang="ts">
/**
 * 管理后台外壳：七个页签。
 *
 * 页签顺序与后端 `/api/v1/admin/home` 返回的 `sequence` 一致，
 * 避免前后端对「页面有哪些、叫什么」产生分歧。
 */
import { computed, onMounted, ref } from 'vue';

import { api, type HomeOverview } from '@truesight/shared';

import HomeView from './views/HomeView.vue';
import ListsView from './views/ListsView.vue';
import LogsView from './views/LogsView.vue';
import ModelsView from './views/ModelsView.vue';
import ServicesView from './views/ServicesView.vue';
import SettingsView from './views/SettingsView.vue';
import UpdatesView from './views/UpdatesView.vue';

type TabKey = 'home' | 'services' | 'models' | 'lists' | 'settings' | 'logs' | 'updates';

const tabs: { key: TabKey; label: string }[] = [
  { key: 'home', label: '首页' },
  { key: 'services', label: '服务' },
  { key: 'models', label: '模型' },
  { key: 'lists', label: '名单' },
  { key: 'settings', label: '设置' },
  { key: 'logs', label: '日志' },
  { key: 'updates', label: '更新' },
];

const initial = new URLSearchParams(globalThis.location?.search ?? '').get('page');
const active = ref<TabKey>(
  tabs.some((tab) => tab.key === initial) ? (initial as TabKey) : 'home',
);

const overview = ref<HomeOverview | null>(null);

async function loadOverview() {
  try {
    overview.value = await api.get<HomeOverview>('/admin/home');
  } catch {
    overview.value = null;
  }
}

const headerMeta = computed(() => {
  if (!overview.value) return '无法读取服务端状态（请确认后端在 local 模式运行）';
  return `模式 ${overview.value.mode} · 保护等级 ${overview.value.protection_level}`;
});

onMounted(loadOverview);

/** 切换页面时刷新顶部状态，避免长期停在一个陈旧数字上。 */
function switchTo(key: TabKey) {
  active.value = key;
  loadOverview();
}
</script>

<template>
  <div class="app-shell">
    <header class="app-header">
      <h1>TrueSight / 明鉴 · 本地管理后台</h1>
      <p class="meta">{{ headerMeta }}</p>
    </header>

    <nav class="tabs">
      <button
        v-for="tab in tabs"
        :key="tab.key"
        :class="{ active: active === tab.key }"
        type="button"
        @click="switchTo(tab.key)"
      >
        {{ tab.label }}
      </button>
    </nav>

    <HomeView v-if="active === 'home'" :overview="overview" @refresh="loadOverview" />
    <ServicesView v-else-if="active === 'services'" />
    <ModelsView v-else-if="active === 'models'" />
    <ListsView v-else-if="active === 'lists'" />
    <SettingsView v-else-if="active === 'settings'" />
    <LogsView v-else-if="active === 'logs'" />
    <UpdatesView v-else />
  </div>
</template>
