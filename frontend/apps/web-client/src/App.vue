<script setup lang="ts">
/**
 * 公网侧外壳：左侧导航 + 主内容区。
 *
 * 为什么改成左侧菜单：与本地管理后台同一套视觉语言，访客不需要重新学习
 * 「刷新 / 主题 / 首页」在哪里；侧栏底部固定这些全局操作，主区只承载当前视图。
 * 气泡、Logo 抖动与随机主题粒子都复用共享组件/同一套实现，避免两个入口观感分叉。
 */
import { computed, nextTick, onUnmounted, ref } from 'vue';

import {
  applyTheme,
  BrandLogo,
  preferredTheme,
  randomBurstParticles,
  SidebarBubbles,
  type BurstParticle,
  type ThemeMode,
} from '@truesight/shared';

import DashboardView from './views/DashboardView.vue';
import GateView from './views/GateView.vue';
import ReportView from './views/ReportView.vue';

type TabKey = 'dashboard' | 'report' | 'gate';

const tabs: { key: TabKey; label: string; hint: string }[] = [
  { key: 'dashboard', label: '仿冒态势', hint: '近期态势' },
  { key: 'report', label: '提交举报', hint: '人工举报' },
  { key: 'gate', label: '拦截提示', hint: '风险确认' },
];

/** 支持 `?view=report` 直接定位到某一页（拦截页就是靠它跳过来的）。 */
const initial = new URLSearchParams(globalThis.location?.search ?? '').get('view');
const active = ref<TabKey>(
  initial === 'report' || initial === 'gate' ? (initial as TabKey) : 'dashboard',
);

const activeLabel = computed(() => tabs.find((tab) => tab.key === active.value)?.label ?? '');
const activeHint = computed(() => tabs.find((tab) => tab.key === active.value)?.hint ?? '');

const dashboardRef = ref<InstanceType<typeof DashboardView> | null>(null);
const refreshing = ref(false);
const logoFlash = ref(false);

/**
 * 三个页面用 KeepAlive 缓存：切换菜单时统计窗口（7/30/90 天）、举报表单
 * 与拦截页输入都会保留，只有刷新页面才重置。
 */
const viewMap = {
  dashboard: DashboardView,
  report: ReportView,
  gate: GateView,
} as const;

const currentView = computed(() => viewMap[active.value]);

/** 点击 Logo：先抖一下作为反馈，再回到仿冒态势。 */
function goHome() {
  active.value = 'dashboard';
  logoFlash.value = true;
  globalThis.setTimeout(() => {
    logoFlash.value = false;
  }, 380);
}

/** 侧栏「刷新」：任何页签下都回到态势页并重新拉取脱敏数据。 */
async function refreshView() {
  if (active.value !== 'dashboard') active.value = 'dashboard';
  await nextTick();
  if (!dashboardRef.value) return;
  refreshing.value = true;
  try {
    await dashboardRef.value.reload();
  } finally {
    refreshing.value = false;
  }
}

// -- 主题（与管理后台同一套：浅色 / 深色 / 随机） -------------------------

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
  <div class="admin-shell" :style="{ '--sidebar-width': '244px' }">
    <aside class="admin-sidebar">
      <button
        class="brand"
        :class="{ flash: logoFlash }"
        type="button"
        title="返回仿冒态势"
        @click="goHome"
      >
        <BrandLogo />
        <div>
          <h1>TrueSight</h1>
          <p>明鉴 · 仿冒防护</p>
        </div>
      </button>

      <nav class="side-nav">
        <button
          v-for="(tab, index) in tabs"
          :key="tab.key"
          class="nav-item"
          :class="{ active: active === tab.key }"
          type="button"
          @click="active = tab.key"
        >
          <span class="nav-index">{{ String(index + 1).padStart(2, '0') }}</span>
          <span>{{ tab.label }}</span>
        </button>
      </nav>

      <!-- 菜单与页脚之间的装饰气泡，与管理后台同款。 -->
      <SidebarBubbles />

      <div class="sidebar-foot">
        <div class="theme-line">
          <span>主题</span>
          <div class="theme-group">
            <div class="theme-switch" role="group" aria-label="固定主题">
              <button
                type="button"
                :class="{ active: theme === 'light' }"
                @click="setTheme('light')"
              >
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
        </div>
        <button
          class="ghost small"
          :class="{ loading: refreshing }"
          type="button"
          :disabled="refreshing"
          @click="refreshView"
        >
          {{ refreshing ? '刷新中…' : '刷新' }}
        </button>
        <p class="meta">数据仅含脱敏投影，不含原始证据。</p>
      </div>
    </aside>

    <main class="admin-main">
      <header class="topbar">
        <div>
          <p class="eyebrow">仿冒防护 · {{ activeHint }}</p>
          <h2>{{ activeLabel }}</h2>
        </div>
        <span class="badge muted">脱敏数据</span>
      </header>

      <KeepAlive>
        <component :is="currentView" ref="dashboardRef" />
      </KeepAlive>
    </main>
  </div>
</template>
