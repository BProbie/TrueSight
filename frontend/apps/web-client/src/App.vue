<script setup lang="ts">
/**
 * 公网侧外壳：三页签 + 顶部说明。
 *
 * 页面切换用本地状态而不是 vue-router：公网侧只有三个视图，
 * 引入路由只会增加一份依赖与一份部署配置，收益为零。
 */
import { computed, nextTick, onUnmounted, ref } from 'vue';

import {
  applyTheme,
  preferredTheme,
  randomBurstParticles,
  type BurstParticle,
  type ThemeMode,
} from '@truesight/shared';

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

const randomJumping = ref(false);
const particles = ref<BurstParticle[]>([]);
let jumpTimer: number | undefined;
let particleTimer: number | undefined;

async function setTheme(next: ThemeMode) {
  applyTheme(next, { regenerate: next === 'random' });
  theme.value = next;
  if (next !== 'random') return;
  // 先复位再触发，连续点击也能重新播放跳跃动画。
  randomJumping.value = false;
  await nextTick();
  randomJumping.value = true;
  globalThis.clearTimeout(jumpTimer);
  jumpTimer = globalThis.setTimeout(() => {
    randomJumping.value = false;
  }, 460);
  particles.value = randomBurstParticles(9);
  globalThis.clearTimeout(particleTimer);
  particleTimer = globalThis.setTimeout(() => {
    particles.value = [];
  }, 820);
}

onUnmounted(() => {
  globalThis.clearTimeout(jumpTimer);
  globalThis.clearTimeout(particleTimer);
});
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
      <div class="theme-group">
        <div class="theme-switch" role="group" aria-label="固定主题">
          <button type="button" :class="{ active: theme === 'light' }" @click="setTheme('light')">
            浅色
          </button>
          <button type="button" :class="{ active: theme === 'dark' }" @click="setTheme('dark')">
            深色
          </button>
        </div>
        <button
          type="button"
          class="theme-random"
          :class="{ active: theme === 'random', jumping: randomJumping }"
          title="每次点击都会生成一组新的和谐配色"
          @click="setTheme('random')"
        >
          随机
          <span class="theme-particles" aria-hidden="true">
            <span
              v-for="particle in particles"
              :key="particle.id"
              class="theme-particle"
              :style="particle.style"
            />
          </span>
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
