<script setup lang="ts">
/**
 * 公网侧外壳：三页签 + 顶部说明。
 *
 * 页面切换用本地状态而不是 vue-router：公网侧只有三个视图，
 * 引入路由只会增加一份依赖与一份部署配置，收益为零。
 */
import { computed, ref } from 'vue';

import { applyTheme, preferredTheme, type ThemeMode } from '@truesight/shared';

import DashboardView from './views/DashboardView.vue';
import GateView from './views/GateView.vue';
import ReportView from './views/ReportView.vue';

type TabKey = 'dashboard' | 'report' | 'gate';

const tabs: { key: TabKey; label: string }[] = [
  { key: 'dashboard', label: '仿冒态势' },
  { key: 'report', label: '提交举报' },
  { key: 'gate', label: '拦截提示页' },
];

/** 支持 `?view=report` 直接定位到某一页（拦截页就是靠它跳过来的）。 */
const initial = new URLSearchParams(globalThis.location?.search ?? '').get('view');
const active = ref<TabKey>(
  initial === 'report' || initial === 'gate' ? (initial as TabKey) : 'dashboard',
);

const activeLabel = computed(() => tabs.find((tab) => tab.key === active.value)?.label ?? '');

const theme = ref<ThemeMode>(preferredTheme());

function setTheme(next: ThemeMode) {
  applyTheme(next);
  theme.value = next;
}
</script>

<template>
  <div class="app-shell">
    <header class="app-header">
      <div>
        <h1>TrueSight / 明鉴</h1>
        <p class="meta">
          旁路式金融品牌仿冒防护 · 当前视图：{{ activeLabel }} · 数据仅含脱敏投影，不含原始证据
        </p>
      </div>
      <div class="theme-switch" role="group" aria-label="主题选择">
        <button type="button" :class="{ active: theme === 'light' }" @click="setTheme('light')">
          浅色
        </button>
        <button type="button" :class="{ active: theme === 'dark' }" @click="setTheme('dark')">
          深色
        </button>
      </div>
    </header>

    <nav class="tabs">
      <button
        v-for="tab in tabs"
        :key="tab.key"
        :class="{ active: active === tab.key }"
        type="button"
        @click="active = tab.key"
      >
        {{ tab.label }}
      </button>
    </nav>

    <DashboardView v-if="active === 'dashboard'" />
    <ReportView v-else-if="active === 'report'" />
    <GateView v-else />
  </div>
</template>
