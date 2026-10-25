<script setup lang="ts">
/**
 * 管理后台外壳：左侧导航 + 顶部页面标题。
 *
 * 页签顺序与后端 `/api/v1/admin/home` 返回的 `sequence` 一致，
 * 避免前后端对「页面有哪些、叫什么」产生分歧。
 *
 * 为什么改成侧栏：八页平铺在顶部时，页面一长就找不到当前位置；
 * 侧栏把「我在哪 / 还能去哪」固定在视野内，主区只承载当前页的内容。
 */
import { computed, nextTick, onMounted, onUnmounted, ref } from 'vue';

import {
  api,
  applyTheme,
  BrandLogo,
  preferredTheme,
  randomBurstParticles,
  SidebarBubbles,
  type BurstParticle,
  type HomeOverview,
  type ThemeMode,
} from '@truesight/shared';

import { activePage, navigate, type PageKey } from './nav';
import HomeView from './views/HomeView.vue';
import ListsView from './views/ListsView.vue';
import LogsView from './views/LogsView.vue';
import ModelsView from './views/ModelsView.vue';
import ServicesView from './views/ServicesView.vue';
import SettingsView from './views/SettingsView.vue';
import StorageView from './views/StorageView.vue';
import UpdatesView from './views/UpdatesView.vue';

const tabs: { key: PageKey; label: string; hint: string }[] = [
  { key: 'home', label: '首页', hint: '总览' },
  { key: 'lists', label: '名单', hint: '资产与黑白名单' },
  { key: 'models', label: '模型', hint: 'AI 与分工' },
  { key: 'services', label: '服务', hint: '开关与任务' },
  { key: 'logs', label: '日志', hint: '命中与导出' },
  { key: 'settings', label: '设置', hint: '参数调优' },
  { key: 'storage', label: '存储', hint: '空间与清理' },
  { key: 'updates', label: '检查', hint: '版本与自检' },
];

const active = activePage;
const currentTab = computed(() => tabs.find((tab) => tab.key === active.value) ?? tabs[0]);

const overview = ref<HomeOverview | null>(null);
const overviewLoading = ref(false);
const overviewError = ref('');
const logoFlash = ref(false);

/**
 * 页面实例交给 KeepAlive 缓存：来回切换菜单时，名单表单、筛选关键词等
 * 未提交的输入会保留；刷新页面才重置。数据页在 onActivated 时重新拉取，
 * 避免长期停留在旧数据上。
 *
 * 设置页**不缓存**：它保存的是会影响服务行为的真实参数，用户很容易
 * 把「草稿还在」误认为「已经保存」。每次进入都重新读取后端值。
 */
const viewMap = {
  home: HomeView,
  services: ServicesView,
  models: ModelsView,
  lists: ListsView,
  settings: SettingsView,
  logs: LogsView,
  storage: StorageView,
  updates: UpdatesView,
} as const;

const currentView = computed(() => viewMap[active.value]);
const homeProps = computed(() =>
  active.value === 'home'
    ? { overview: overview.value, loading: overviewLoading.value, error: overviewError.value }
    : {},
);

async function loadOverview() {
  overviewLoading.value = true;
  overviewError.value = '';
  try {
    overview.value = await api.get<HomeOverview>('/admin/home');
  } catch (caught) {
    overview.value = null;
    overviewError.value =
      caught instanceof Error ? caught.message : '无法读取服务端状态，请检查后端是否在运行';
  } finally {
    overviewLoading.value = false;
  }
}

const headerMeta = computed(() => {
  if (overviewLoading.value && !overview.value) return '正在读取服务端状态…';
  if (!overview.value) return overviewError.value || '无法读取服务端状态（请确认后端在 local 模式运行）';
  return `模式 ${overview.value.mode} · 保护等级 ${overview.value.protection_level}`;
});

const modeBadge = computed(() => (overview.value?.mode === 'public' ? 'warn' : 'ok'));

// -- 主题 -----------------------------------------------------------------

const theme = ref<ThemeMode>(preferredTheme());

const randomJumping = ref(false);
const particles = ref<BurstParticle[]>([]);
let jumpTimer: number | undefined;
let particleTimer: number | undefined;

function setTheme(next: ThemeMode) {
  // 每次点击「随机」都换一组配色；切到固定主题则清除随机变量。
  applyTheme(next, { regenerate: next === 'random' });
  theme.value = next;
  if (next === 'random') celebrateRandom();
}

/** 点击随机的反馈：轻轻小跳一下，同时散出少量彩色粒子。 */
async function celebrateRandom() {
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

// -- 侧栏宽度（可拖拽 / 可键盘调整 / 本地记忆） ---------------------------

const DEFAULT_SIDEBAR_WIDTH = 244;
const MIN_SIDEBAR_WIDTH = 200;
const MAX_SIDEBAR_WIDTH = 420;
const SIDEBAR_WIDTH_KEY = 'truesight.admin.sidebarWidth';

function clampSidebarWidth(value: number): number {
  return Math.min(MAX_SIDEBAR_WIDTH, Math.max(MIN_SIDEBAR_WIDTH, Math.round(value)));
}

function loadSidebarWidth(): number {
  try {
    const raw = globalThis.localStorage?.getItem(SIDEBAR_WIDTH_KEY);
    const value = Number(raw);
    if (Number.isFinite(value) && value > 0) return clampSidebarWidth(value);
  } catch {
    // 读不到就使用默认宽度，不影响使用。
  }
  return DEFAULT_SIDEBAR_WIDTH;
}

function persistSidebarWidth() {
  try {
    globalThis.localStorage?.setItem(SIDEBAR_WIDTH_KEY, String(sidebarWidth.value));
  } catch {
    // 存不住宽度不是错误。
  }
}

const sidebarWidth = ref(loadSidebarWidth());

/** 指针拖拽：只监听本次拖拽期间的事件，结束后立刻释放。 */
function startResize(event: PointerEvent) {
  if (globalThis.matchMedia?.('(max-width: 900px)').matches) return;
  const startX = event.clientX;
  const startWidth = sidebarWidth.value;
  document.body.classList.add('resizing');

  const onMove = (moveEvent: PointerEvent) => {
    sidebarWidth.value = clampSidebarWidth(startWidth + moveEvent.clientX - startX);
  };
  const onEnd = () => {
    document.body.classList.remove('resizing');
    window.removeEventListener('pointermove', onMove);
    window.removeEventListener('pointerup', onEnd);
    persistSidebarWidth();
  };

  window.addEventListener('pointermove', onMove);
  window.addEventListener('pointerup', onEnd);
}

function resetSidebarWidth() {
  sidebarWidth.value = DEFAULT_SIDEBAR_WIDTH;
  persistSidebarWidth();
}

function nudgeSidebarWidth(delta: number) {
  sidebarWidth.value = clampSidebarWidth(sidebarWidth.value + delta);
  persistSidebarWidth();
}

onMounted(() => {
  loadOverview();
});

onUnmounted(() => {
  globalThis.clearTimeout(jumpTimer);
  globalThis.clearTimeout(particleTimer);
});

/** 切换页面时刷新顶部状态，避免长期停在一个陈旧数字上。 */
function switchTo(key: PageKey) {
  navigate(key);
  loadOverview();
}

/** 点击 Logo：先抖一下作为反馈，再回到首页。 */
function goHome() {
  navigate('home');
  loadOverview();
  logoFlash.value = true;
  globalThis.setTimeout(() => {
    logoFlash.value = false;
  }, 380);
}
</script>

<template>
  <div class="admin-shell" :style="{ '--sidebar-width': `${sidebarWidth}px` }">
    <aside class="admin-sidebar">
      <button
        class="brand"
        :class="{ flash: logoFlash }"
        type="button"
        title="返回首页"
        @click="goHome"
      >
        <BrandLogo />
        <div>
          <h1>TrueSight</h1>
          <p>明鉴 · 本地管理后台</p>
        </div>
      </button>

      <nav class="side-nav">
        <button
          v-for="(tab, index) in tabs"
          :key="tab.key"
          class="nav-item"
          :class="{ active: active === tab.key }"
          type="button"
          @click="switchTo(tab.key)"
        >
          <span class="nav-index">{{ String(index + 1).padStart(2, '0') }}</span>
          <span>{{ tab.label }}</span>
        </button>
      </nav>

      <!-- 菜单与页脚之间的留白：淡雅气泡缓慢上浮，碰到一起会轻轻破裂。 -->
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
        <p class="meta">{{ headerMeta }}</p>
        <button class="ghost small" type="button" @click="loadOverview">刷新状态</button>
      </div>

      <div
        class="sidebar-resizer"
        role="separator"
        aria-orientation="vertical"
        aria-label="调整侧栏宽度"
        :aria-valuemin="MIN_SIDEBAR_WIDTH"
        :aria-valuemax="MAX_SIDEBAR_WIDTH"
        :aria-valuenow="sidebarWidth"
        tabindex="0"
        title="拖动调整侧栏宽度（双击复位）"
        @pointerdown.prevent="startResize"
        @dblclick="resetSidebarWidth"
        @keydown.left.prevent="nudgeSidebarWidth(-16)"
        @keydown.right.prevent="nudgeSidebarWidth(16)"
      />
    </aside>

    <main class="admin-main">
      <header class="topbar">
        <div>
          <p class="eyebrow">本地管理后台 · {{ currentTab.hint }}</p>
          <h2>{{ currentTab.label }}</h2>
        </div>
        <span v-if="overviewLoading" class="badge muted">
          <span class="loading-spinner" aria-hidden="true"></span>
          加载中
        </span>
        <span v-else class="badge" :class="modeBadge">
          {{ overview ? overview.mode : 'offline' }}
        </span>
      </header>

      <KeepAlive :exclude="['SettingsView']">
        <component :is="currentView" v-bind="homeProps" @refresh="loadOverview" />
      </KeepAlive>
    </main>
  </div>
</template>
