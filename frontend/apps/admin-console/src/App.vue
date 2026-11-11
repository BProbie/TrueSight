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
import { computed, nextTick, onMounted, onUnmounted, reactive, ref } from 'vue';

import {
  api,
  applyTheme,
  BrandLogo,
  preferredTheme,
  randomBurstParticles,
  setCsrfToken,
  SidebarBubbles,
  type BurstParticle,
  type HomeOverview,
  type ThemeMode,
  UserAvatar,
  useVerificationCodes,
  type VerificationChannel,
} from '@truesight/shared';

import { activePage, navigate, type PageKey } from './nav';
import AnnouncementView from './views/AnnouncementView.vue';
import HomeView from './views/HomeView.vue';
import ListsView from './views/ListsView.vue';
import LogsView from './views/LogsView.vue';
import ModelsView from './views/ModelsView.vue';
import ProfileView from './views/ProfileView.vue';
import ServicesView from './views/ServicesView.vue';
import SettingsView from './views/SettingsView.vue';
import StorageView from './views/StorageView.vue';
import SubscriptionView from './views/SubscriptionView.vue';
import UpdatesView from './views/UpdatesView.vue';

const allTabs: { key: PageKey; label: string; hint: string }[] = [
  { key: 'home', label: '总览', hint: '运行状态' },
  { key: 'announcements', label: '公告', hint: '平台通知' },
  { key: 'lists', label: '名单', hint: '资产与黑白名单' },
  { key: 'models', label: '模型', hint: 'AI 与分工' },
  { key: 'services', label: '服务', hint: '开关与任务' },
  { key: 'logs', label: '日志', hint: '命中与导出' },
  { key: 'settings', label: '设置', hint: '参数调优' },
  { key: 'subscription', label: '订阅', hint: '套餐与配额' },
  { key: 'profile', label: '我的', hint: '个人资料' },
  { key: 'storage', label: '存储', hint: '空间与清理' },
  { key: 'updates', label: '检查', hint: '版本与自检' },
];

//: 「我的」只通过左上角头像进入，不占用侧栏菜单。
const tabs = allTabs.filter((tab) => tab.key !== 'profile');

const active = activePage;
const currentTab = computed(
  () => allTabs.find((tab) => tab.key === active.value) ?? allTabs[0],
);

const overview = ref<HomeOverview | null>(null);
const overviewLoading = ref(false);
const overviewError = ref('');
const logoFlash = ref(false);

// -- 登录、注册、找回与公告（1.1.0） ---------------------------------------

interface AuthUser {
  username: string;
  display_name: string;
  avatar: string;
  email: string;
  role: string;
  tenant: { name: string; slug: string; plan_code: string };
  csrf_token: string;
  must_change_password: boolean;
}

interface AuthStatus {
  auth_enabled: boolean;
  require_login: boolean;
  edition: string;
  setup_allowed: boolean;
  setup_required: boolean;
  registration_enabled: boolean;
  registration_requires_invite: boolean;
  authenticated: boolean;
  user: AuthUser | null;
}

interface Announcement {
  id: number;
  title: string;
  body: string;
  kind: string;
  effective_from: string;
}

type AuthScreen = 'setup' | 'login' | 'register' | 'recover';

const TENANT_STORAGE_KEY = 'truesight.admin.lastTenant';

/**
 * 组织标识只做「当前标签页」的记忆，不再长期写入 localStorage。
 *
 * 旧版本把上次登录/注册的组织标识永久存在 localStorage，退出后既不清理输入框，
 * 也不会校验组织是否仍然存在；换账号或删掉测试组织后，登录页就会残留
 * 「testasdf」这类过期值。这里同时清掉旧键，避免历史残留继续出现。
 */
function clearLegacyTenant(): void {
  try {
    globalThis.localStorage?.removeItem(TENANT_STORAGE_KEY);
  } catch {
    // 浏览器禁用存储时忽略即可。
  }
}

function rememberedTenant(): string {
  try {
    return globalThis.sessionStorage?.getItem(TENANT_STORAGE_KEY) ?? '';
  } catch {
    return '';
  }
}

function rememberTenant(slug: string): void {
  try {
    if (slug) {
      globalThis.sessionStorage?.setItem(TENANT_STORAGE_KEY, slug);
    } else {
      globalThis.sessionStorage?.removeItem(TENANT_STORAGE_KEY);
    }
  } catch {
    // 存不住不影响登录。
  }
}

function forgetTenant(): void {
  try {
    globalThis.sessionStorage?.removeItem(TENANT_STORAGE_KEY);
  } catch {
    // 浏览器禁用存储时忽略即可。
  }
}

clearLegacyTenant();

const auth = ref<AuthStatus | null>(null);
const authLoading = ref(true);
const authError = ref('');
const authNotice = ref('');
const authSubmitting = ref(false);
const authScreen = ref<AuthScreen>('login');
const authForm = reactive({
  username: '',
  password: '',
  tenant: rememberedTenant(),
  tenantName: '',
});
const registerForm = reactive({
  username: '',
  password: '',
  email: '',
  emailCode: '',
  phone: '',
  phoneCode: '',
  slug: '',
  name: '',
  invite: '',
});
const recoverForm = reactive({
  username: '',
  tenant: '',
  channel: 'email' as VerificationChannel,
  target: '',
  code: '',
  newPassword: '',
});
const loginAdvanced = ref(false);
const registerAdvanced = ref(false);
const verification = useVerificationCodes((channel, target) =>
  api.post('/auth/verification', { channel, target }),
);
const registerEmailCode = verification.stateOf('registerEmail');
const registerPhoneCode = verification.stateOf('registerPhone');
const recoverCodeState = verification.stateOf('recover');
const avatarPop = ref(false);
const announcements = ref<Announcement[]>([]);

/** 页面状态：加载中 / 首次初始化 / 登录注册找回 / 已就绪。 */
const authMode = computed<'loading' | 'setup' | 'login' | 'ready'>(() => {
  if (authLoading.value) return 'loading';
  const status = auth.value;
  if (!status) return 'login';
  if (!status.auth_enabled) return 'ready';
  if (status.authenticated) return 'ready';
  return status.setup_required ? 'setup' : 'login';
});

/** 未登录时具体展示哪一屏（与 /root/ 一致：始终是一张卡片内的分段切换）。 */
const authPanel = computed<'loading' | 'setup' | 'login' | 'register' | 'recover' | 'ready'>(() => {
  const mode = authMode.value;
  if (mode === 'loading' || mode === 'ready') return mode;
  return authScreen.value;
});

async function loadAuth(): Promise<void> {
  authLoading.value = true;
  authError.value = '';
  try {
    const status = await api.get<AuthStatus>('/auth/status');
    auth.value = status;
    setCsrfToken(status.user?.csrf_token ?? null);
    // 首次部署默认停在「初始化」；初始化完成后回到常规登录。
    if (status.setup_required && authScreen.value === 'login') {
      authScreen.value = 'setup';
    }
    if (!status.setup_required && authScreen.value === 'setup') {
      authScreen.value = 'login';
    }
  } catch (caught) {
    auth.value = null;
    authError.value = caught instanceof Error ? caught.message : '无法连接后端服务';
  } finally {
    authLoading.value = false;
  }
}

async function refreshAuth(): Promise<void> {
  await loadAuth();
}

async function submitLogin(): Promise<void> {
  if (authSubmitting.value) return;
  authError.value = '';
  authNotice.value = '';
  if (!authForm.username.trim() || !authForm.password) {
    authError.value = '请填写用户名与密码';
    return;
  }
  authSubmitting.value = true;
  try {
    await api.post('/auth/login', {
      username: authForm.username.trim(),
      password: authForm.password,
      tenant: authForm.tenant.trim().toLowerCase(),
    });
    authForm.password = '';
    rememberTenant(authForm.tenant.trim().toLowerCase());
    await loadAuth();
    if (authMode.value === 'ready') {
      await Promise.all([loadOverview(), loadAnnouncements()]);
    }
  } catch (caught) {
    authError.value = caught instanceof Error ? caught.message : '登录失败，请稍后重试';
  } finally {
    authSubmitting.value = false;
  }
}

async function submitSetup(): Promise<void> {
  if (authSubmitting.value) return;
  authError.value = '';
  if (!authForm.username.trim() || !authForm.password) {
    authError.value = '请填写用户名与密码';
    return;
  }
  authSubmitting.value = true;
  try {
    await api.post('/auth/setup', {
      username: authForm.username.trim(),
      password: authForm.password,
      tenant_name: authForm.tenantName.trim(),
    });
    authForm.password = '';
    await loadAuth();
    if (authMode.value === 'ready') {
      await Promise.all([loadOverview(), loadAnnouncements()]);
    }
  } catch (caught) {
    authError.value = caught instanceof Error ? caught.message : '初始化失败，请稍后重试';
  } finally {
    authSubmitting.value = false;
  }
}

async function submitRegister(): Promise<void> {
  if (authSubmitting.value) return;
  authError.value = '';
  if (
    !registerForm.username.trim() ||
    !registerForm.password ||
    !registerForm.email.trim() ||
    !registerForm.emailCode.trim() ||
    !registerForm.phone.trim() ||
    !registerForm.phoneCode.trim()
  ) {
    authError.value = '请填写用户名、密码、邮箱与手机号，并分别填写验证码';
    return;
  }
  authSubmitting.value = true;
  try {
    await api.post('/auth/register', {
      username: registerForm.username.trim(),
      password: registerForm.password,
      email: registerForm.email.trim(),
      email_code: registerForm.emailCode.trim(),
      phone: registerForm.phone.trim(),
      phone_code: registerForm.phoneCode.trim(),
      slug: registerForm.slug.trim().toLowerCase(),
      name: registerForm.name.trim(),
      invite_code: registerForm.invite.trim(),
    });
    authForm.tenant = registerForm.slug.trim().toLowerCase();
    rememberTenant(authForm.tenant);
    registerForm.password = '';
    await loadAuth();
    if (authMode.value === 'ready') {
      await Promise.all([loadOverview(), loadAnnouncements()]);
    }
  } catch (caught) {
    authError.value = caught instanceof Error ? caught.message : '注册失败，请稍后重试';
  } finally {
    authSubmitting.value = false;
  }
}

/** 切换邮箱/手机时清空旧目标，避免把邮箱填进手机号字段。 */
function switchRecoverChannel(channel: VerificationChannel): void {
  if (recoverForm.channel === channel) return;
  recoverForm.channel = channel;
  recoverForm.target = '';
  recoverForm.code = '';
}

/** 注册页的两个验证码按钮共用同一套发送/冷却逻辑。 */
async function requestRegisterCode(channel: VerificationChannel): Promise<void> {
  authError.value = '';
  authNotice.value = '';
  try {
    const message = await verification.send(
      channel === 'email' ? 'registerEmail' : 'registerPhone',
      channel,
      channel === 'email' ? registerForm.email : registerForm.phone,
    );
    if (message) authNotice.value = message;
  } catch (caught) {
    authError.value = caught instanceof Error ? caught.message : '验证码发送失败';
  }
}

async function requestRecoverCode(): Promise<void> {
  authError.value = '';
  authNotice.value = '';
  try {
    const message = await verification.send(
      'recover',
      recoverForm.channel,
      recoverForm.target,
    );
    if (message) authNotice.value = message;
  } catch (caught) {
    authError.value = caught instanceof Error ? caught.message : '验证码发送失败';
  }
}

async function submitRecover(): Promise<void> {
  if (authSubmitting.value) return;
  authError.value = '';
  authNotice.value = '';
  if (
    !recoverForm.username.trim() ||
    !recoverForm.target.trim() ||
    !recoverForm.code.trim() ||
    !recoverForm.newPassword
  ) {
    authError.value = '请填写用户名、邮箱/手机号、验证码与新密码';
    return;
  }
  authSubmitting.value = true;
  try {
    await api.post('/auth/recover', {
      username: recoverForm.username.trim(),
      tenant: recoverForm.tenant.trim().toLowerCase(),
      channel: recoverForm.channel,
      target: recoverForm.target.trim(),
      code: recoverForm.code.trim(),
      new_password: recoverForm.newPassword,
    });
    authForm.username = recoverForm.username.trim();
    recoverForm.newPassword = '';
    recoverForm.code = '';
    authScreen.value = 'login';
    authNotice.value = '密码已重置，请用新密码登录';
  } catch (caught) {
    authError.value = caught instanceof Error ? caught.message : '重置失败，请稍后重试';
  } finally {
    authSubmitting.value = false;
  }
}

function switchAuth(screen: AuthScreen): void {
  authError.value = '';
  authNotice.value = '';
  authScreen.value = screen;
}

async function logout(): Promise<void> {
  try {
    await api.post('/auth/logout');
  } catch {
    // 会话可能已过期：本地状态照常清理。
  }
  setCsrfToken(null);
  announcements.value = [];
  // 退出后回到干净的登录页：不保留上一个账号的组织标识。
  forgetTenant();
  authForm.tenant = '';
  authScreen.value = 'login';
  await loadAuth();
}

async function loadAnnouncements(): Promise<void> {
  try {
    const data = await api.get<{ items: Announcement[] }>('/admin/announcements');
    announcements.value = data.items ?? [];
  } catch {
    // 公告是增强信息，取不到不应阻塞主界面。
    announcements.value = [];
  }
}

function handleUnauthorized(): void {
  setCsrfToken(null);
  void loadAuth();
}

function handleAccountDeleted(): void {
  setCsrfToken(null);
  announcements.value = [];
  void loadAuth();
}

function goProfile(): void {
  navigate('profile');
  avatarPop.value = false;
  globalThis.setTimeout(() => {
    avatarPop.value = true;
  }, 10);
  globalThis.setTimeout(() => {
    avatarPop.value = false;
  }, 520);
}

async function bootstrap(): Promise<void> {
  await loadAuth();
  if (authMode.value !== 'ready') return;
  await Promise.all([loadOverview(), loadAnnouncements()]);
}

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
  announcements: AnnouncementView,
  services: ServicesView,
  models: ModelsView,
  lists: ListsView,
  settings: SettingsView,
  logs: LogsView,
  subscription: SubscriptionView,
  profile: ProfileView,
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

let announcementTimer: number | undefined;

onMounted(() => {
  void bootstrap();
  globalThis.addEventListener?.('truesight:unauthorized', handleUnauthorized);
  // 公告由 A 端发布；企业端定时拉取，避免一直停留在登录时的旧公告。
  announcementTimer = globalThis.setInterval(() => {
    if (authMode.value === 'ready') void loadAnnouncements();
  }, 60_000);
});

onUnmounted(() => {
  globalThis.clearTimeout(jumpTimer);
  globalThis.clearTimeout(particleTimer);
  globalThis.clearInterval(announcementTimer);
  globalThis.removeEventListener?.('truesight:unauthorized', handleUnauthorized);
});

/** 切换页面时刷新顶部状态与公告，避免长期停在一个陈旧数字上。 */
function switchTo(key: PageKey) {
  navigate(key);
  loadOverview();
  loadAnnouncements();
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
  <div v-if="authMode === 'loading'" class="auth-screen">
    <div class="auth-card">
      <BrandLogo />
      <h1>TrueSight</h1>
      <p class="auth-hint">正在检查登录状态…</p>
    </div>
  </div>

  <section v-else-if="authPanel !== 'ready'" class="auth-screen">
    <div class="auth-card">
      <BrandLogo />
      <h1>
        {{
          authPanel === 'setup'
            ? '初始化管理员账号'
            : authPanel === 'register'
              ? '注册企业账号'
              : authPanel === 'recover'
                ? '找回密码'
                : '登录 TrueSight'
        }}
      </h1>
      <p class="auth-hint">
        {{
          authPanel === 'setup'
            ? '创建所有者账号；密码至少 10 位且不能包含用户名。'
            : authPanel === 'register'
              ? '邮箱与手机号需验证。'
              : authPanel === 'recover'
                ? '通过邮箱或手机验证码重置密码。'
                : '支持用户名 / 邮箱 / 手机号登录。'
        }}
      </p>

      <div class="auth-switch" role="tablist">
        <button
          v-if="auth?.setup_required"
          type="button"
          :class="{ active: authPanel === 'setup' }"
          @click="switchAuth('setup')"
        >
          初始化
        </button>
        <button type="button" :class="{ active: authPanel === 'login' }" @click="switchAuth('login')">
          登录
        </button>
        <button
          v-if="auth?.registration_enabled"
          type="button"
          :class="{ active: authPanel === 'register' }"
          @click="switchAuth('register')"
        >
          注册
        </button>
        <button
          type="button"
          :class="{ active: authPanel === 'recover' }"
          @click="switchAuth('recover')"
        >
          忘记密码
        </button>
      </div>

      <form v-if="authPanel === 'setup'" class="auth-form" @submit.prevent="submitSetup">
        <label class="auth-field">
          <span>用户名</span>
          <input
            v-model="authForm.username"
            type="text"
            autocomplete="username"
            maxlength="64"
            required
          />
        </label>
        <label class="auth-field">
          <span>组织名称（可选）</span>
          <input v-model="authForm.tenantName" type="text" maxlength="128" />
        </label>
        <label class="auth-field">
          <span>密码</span>
          <input
            v-model="authForm.password"
            type="password"
            autocomplete="new-password"
            maxlength="128"
            required
          />
        </label>
        <p v-if="authError" class="auth-error">{{ authError }}</p>
        <button class="primary auth-submit" type="submit" :disabled="authSubmitting">
          {{ authSubmitting ? '处理中…' : '创建并进入' }}
        </button>
      </form>

      <form v-else-if="authPanel === 'login'" class="auth-form" @submit.prevent="submitLogin">
        <label class="auth-field">
          <span>用户名 / 邮箱 / 手机号</span>
          <input
            v-model="authForm.username"
            type="text"
            autocomplete="username"
            maxlength="320"
            required
          />
        </label>
        <label class="auth-field">
          <span>密码</span>
          <input
            v-model="authForm.password"
            type="password"
            autocomplete="current-password"
            maxlength="128"
            required
          />
        </label>
        <button
          class="form-expand"
          :class="{ open: loginAdvanced }"
          type="button"
          :aria-expanded="loginAdvanced"
          aria-label="展开组织标识"
          @click="loginAdvanced = !loginAdvanced"
        />
        <div v-if="loginAdvanced" class="form-advanced">
          <label class="auth-field">
            <span>组织标识（可选）</span>
            <input
              v-model="authForm.tenant"
              type="text"
              autocomplete="off"
              maxlength="64"
              placeholder="同名账号分布在多个组织时填写"
            />
          </label>
        </div>
        <button class="primary auth-submit" type="submit" :disabled="authSubmitting">
          {{ authSubmitting ? '登录中…' : '登录' }}
        </button>
      </form>

      <form v-else-if="authPanel === 'register'" class="auth-form" @submit.prevent="submitRegister">
        <label class="auth-field">
          <span>用户名</span>
          <input
            v-model="registerForm.username"
            type="text"
            autocomplete="username"
            maxlength="64"
            required
          />
        </label>
        <label class="auth-field">
          <span>密码</span>
          <input
            v-model="registerForm.password"
            type="password"
            autocomplete="new-password"
            maxlength="128"
            required
          />
        </label>

        <p class="auth-section-label">联系方式</p>
        <label class="auth-field">
          <span>邮箱</span>
          <div class="auth-inline">
            <input
              v-model="registerForm.email"
              type="email"
              autocomplete="email"
              maxlength="255"
              placeholder="请输入邮箱"
              required
            />
            <button
              class="ghost small"
              type="button"
              :disabled="registerEmailCode.sending || registerEmailCode.cooldown > 0"
              @click="requestRegisterCode('email')"
            >
              {{
                registerEmailCode.sending
                  ? '发送中…'
                  : registerEmailCode.cooldown > 0
                    ? `${registerEmailCode.cooldown}s`
                    : '获取验证码'
              }}
            </button>
          </div>
        </label>
        <label class="auth-field">
          <span>邮箱验证码</span>
          <input
            v-model="registerForm.emailCode"
            type="text"
            inputmode="numeric"
            maxlength="8"
            placeholder="请输入验证码"
            required
          />
        </label>
        <label class="auth-field">
          <span>手机号</span>
          <div class="auth-inline">
            <input
              v-model="registerForm.phone"
              type="tel"
              autocomplete="tel"
              maxlength="32"
              placeholder="11 位手机号"
              required
            />
            <button
              class="ghost small"
              type="button"
              :disabled="registerPhoneCode.sending || registerPhoneCode.cooldown > 0"
              @click="requestRegisterCode('phone')"
            >
              {{
                registerPhoneCode.sending
                  ? '发送中…'
                  : registerPhoneCode.cooldown > 0
                    ? `${registerPhoneCode.cooldown}s`
                    : '获取验证码'
              }}
            </button>
          </div>
        </label>
        <label class="auth-field">
          <span>手机验证码</span>
          <input
            v-model="registerForm.phoneCode"
            type="text"
            inputmode="numeric"
            maxlength="8"
            placeholder="请输入验证码"
            required
          />
        </label>

        <button
          class="form-expand"
          :class="{ open: registerAdvanced }"
          type="button"
          :aria-expanded="registerAdvanced"
          aria-label="展开组织信息"
          @click="registerAdvanced = !registerAdvanced"
        />
        <div v-if="registerAdvanced" class="form-advanced">
          <label class="auth-field">
            <span>组织名称（可选）</span>
            <input
              v-model="registerForm.name"
              type="text"
              maxlength="128"
              placeholder="留空则自动生成"
            />
          </label>
          <label class="auth-field">
            <span>组织标识（可选）</span>
            <input
              v-model="registerForm.slug"
              type="text"
              autocomplete="off"
              maxlength="64"
              placeholder="小写字母、数字与连字符；留空则用用户名派生"
            />
          </label>
          <label v-if="auth?.registration_requires_invite" class="auth-field">
            <span>邀请码</span>
            <input v-model="registerForm.invite" type="text" maxlength="128" required />
          </label>
        </div>

        <button class="primary auth-submit" type="submit" :disabled="authSubmitting">
          {{ authSubmitting ? '注册中…' : '注册并登录' }}
        </button>
      </form>

      <form v-else class="auth-form" @submit.prevent="submitRecover">
        <label class="auth-field">
          <span>用户名 / 邮箱 / 手机号</span>
          <input
            v-model="recoverForm.username"
            type="text"
            autocomplete="username"
            maxlength="320"
            required
          />
        </label>
        <label class="auth-field">
          <span>组织标识（可选）</span>
          <input
            v-model="recoverForm.tenant"
            type="text"
            autocomplete="off"
            maxlength="64"
            placeholder="注册时填写的组织标识"
          />
        </label>
        <label class="auth-field">
          <span>验证方式</span>
          <div class="auth-switch compact" role="group" aria-label="验证方式">
            <button
              type="button"
              :class="{ active: recoverForm.channel === 'email' }"
              @click="switchRecoverChannel('email')"
            >
              邮箱
            </button>
            <button
              type="button"
              :class="{ active: recoverForm.channel === 'phone' }"
              @click="switchRecoverChannel('phone')"
            >
              手机号
            </button>
          </div>
        </label>
        <label class="auth-field">
          <span>{{ recoverForm.channel === 'email' ? '邮箱' : '手机号' }}</span>
          <div class="auth-inline">
            <input
              v-model="recoverForm.target"
              :type="recoverForm.channel === 'email' ? 'email' : 'tel'"
              :autocomplete="recoverForm.channel === 'email' ? 'email' : 'tel'"
              maxlength="320"
              :placeholder="recoverForm.channel === 'email' ? '请输入邮箱' : '请输入手机号'"
              required
            />
            <button
              class="ghost small"
              type="button"
              :disabled="recoverCodeState.sending || recoverCodeState.cooldown > 0"
              @click="requestRecoverCode"
            >
              {{
                recoverCodeState.sending
                  ? '发送中…'
                  : recoverCodeState.cooldown > 0
                    ? `${recoverCodeState.cooldown}s`
                    : '获取验证码'
              }}
            </button>
          </div>
        </label>
        <label class="auth-field">
          <span>验证码</span>
          <input
            v-model="recoverForm.code"
            type="text"
            inputmode="numeric"
            maxlength="8"
            placeholder="请输入验证码"
            required
          />
        </label>
        <label class="auth-field">
          <span>新密码</span>
          <input
            v-model="recoverForm.newPassword"
            type="password"
            autocomplete="new-password"
            maxlength="128"
            required
          />
        </label>
        <button class="primary auth-submit" type="submit" :disabled="authSubmitting">
          {{ authSubmitting ? '提交中…' : '重置密码' }}
        </button>
      </form>

      <p v-if="authError" class="auth-error">{{ authError }}</p>
      <p v-if="authNotice" class="auth-notice">{{ authNotice }}</p>

      <div class="auth-theme" role="group" aria-label="主题">
        <button type="button" :class="{ active: theme === 'light' }" @click="setTheme('light')">浅色</button>
        <button type="button" :class="{ active: theme === 'dark' }" @click="setTheme('dark')">深色</button>
        <button type="button" :class="{ active: theme === 'random' }" @click="setTheme('random')">随机</button>
      </div>
    </div>
  </section>

  <div v-else class="admin-shell" :style="{ '--sidebar-width': `${sidebarWidth}px` }">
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

      <div class="sidebar-divider" aria-hidden="true"></div>

      <button
        class="user-strip"
        :class="{ pop: avatarPop }"
        type="button"
        title="打开「我的」"
        @click="goProfile"
      >
        <UserAvatar
          :name="auth?.user?.display_name || auth?.user?.username || '我'"
          :avatar="auth?.user?.avatar"
          :size="42"
          ring
        />
        <span class="user-strip-name">
          {{ auth?.user?.display_name || auth?.user?.username || '未登录' }}
        </span>
      </button>

      <nav class="side-nav">
        <button
          v-for="tab in tabs"
          :key="tab.key"
          class="nav-item"
          :class="{ active: active === tab.key }"
          type="button"
          @click="switchTo(tab.key)"
        >
          <span>{{ tab.label }}</span>
        </button>
      </nav>

      <!-- 菜单与页脚之间的留白：淡雅气泡缓慢上浮，碰到一起会轻轻破裂。 -->
      <SidebarBubbles />

      <div class="sidebar-foot">
        <div v-if="auth?.user" class="account-line">
          <div>
            <strong>{{ auth.user.display_name || auth.user.username }}</strong>
            <span>{{ auth.user.tenant.name }} · {{ auth.user.role }}</span>
          </div>
          <button class="ghost small" type="button" @click="logout">退出登录</button>
        </div>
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
      <div v-if="announcements.length" class="announcement-stack">
        <article
          v-for="item in announcements.slice(0, 3)"
          :key="item.id"
          class="announcement"
          :class="`kind-${item.kind}`"
        >
          <strong>{{ item.title }}</strong>
          <p>{{ item.body }}</p>
          <time>{{ item.effective_from }}</time>
        </article>
      </div>

      <header class="topbar" :class="{ 'topbar-slim': active === 'profile' }">
        <div v-if="active !== 'profile'">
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

      <KeepAlive :exclude="['SettingsView', 'ProfileView']">
        <component
          :is="currentView"
          v-bind="homeProps"
          @refresh="loadOverview"
          @profile-updated="refreshAuth"
          @account-deleted="handleAccountDeleted"
        />
      </KeepAlive>
    </main>
  </div>
</template>

<style scoped>
.auth-screen {
  min-height: 100vh;
  display: flex;
  justify-content: center;
  align-items: flex-start;
  /* 顶部固定：登录/注册切换时卡片只改变高度，标签栏不会上下跳动。 */
  padding: max(32px, 9vh) 18px 40px;
  overflow-y: auto;
  background: var(--page-glow, transparent), var(--bg-gradient, var(--bg));
  color: var(--text);
}

.auth-card {
  width: min(440px, 100%);
  display: flex;
  flex-direction: column;
  gap: 14px;
  padding: 30px 28px;
  border-radius: 18px;
  background: var(--panel-bg, var(--panel));
  border: 1px solid var(--panel-border);
  color: var(--text);
  box-shadow: 0 18px 50px rgba(2, 8, 23, 0.28);
}

.auth-card h1 {
  margin: 0;
  font-size: 1.35rem;
}

.auth-hint {
  margin: 0;
  color: var(--muted);
  font-size: 0.86rem;
  line-height: 1.6;
}

.auth-field {
  display: flex;
  flex-direction: column;
  gap: 6px;
  font-size: 0.82rem;
  color: var(--muted);
}

.auth-field input {
  padding: 10px 12px;
  border-radius: 10px;
  border: 1px solid var(--panel-border);
  background: var(--panel-soft);
  color: var(--text);
  font-size: 0.95rem;
}

.auth-field input::placeholder {
  color: var(--muted);
  opacity: 0.8;
}

.auth-field input:focus {
  outline: 2px solid var(--accent);
  outline-offset: 1px;
}

.auth-switch,
.auth-theme {
  display: flex;
  gap: 6px;
  padding: 4px;
  border-radius: 10px;
  background: var(--panel-soft);
  border: 1px solid var(--panel-border);
}

.auth-switch button,
.auth-theme button {
  flex: 1;
  padding: 7px 8px;
  border-radius: 7px;
  border: 1px solid transparent;
  background: transparent;
  color: var(--muted);
  cursor: pointer;
  font-size: 0.82rem;
}

.auth-switch button.active,
.auth-theme button.active {
  background: var(--panel);
  border-color: var(--panel-border-strong);
  color: var(--text);
}

/* 验证方式选择嵌在字段里，内边距略小以免过于厚重。 */
.auth-switch.compact {
  padding: 3px;
}

.auth-inline {
  display: flex;
  align-items: center;
  gap: 8px;
}

.auth-inline input {
  flex: 1;
  min-width: 0;
}

.auth-inline .ghost {
  flex: 0 0 auto;
  white-space: nowrap;
}

/* 主次分明：联系方式是主字段；组织信息收在居中的灰色箭头后面。 */
.auth-section-label {
  margin: 2px 0 -2px;
  color: var(--muted);
  font-size: 0.74rem;
  letter-spacing: 0.08em;
}

.form-expand {
  align-self: center;
  width: 40px;
  height: 22px;
  display: grid;
  place-items: center;
  padding: 0;
  border: none;
  background: transparent;
  cursor: pointer;
}

.form-expand::before {
  content: '';
  width: 9px;
  height: 9px;
  border-right: 2px solid var(--muted);
  border-bottom: 2px solid var(--muted);
  opacity: 0.6;
  transform: rotate(45deg) translate(-1px, -1px);
  transition: transform 0.18s ease;
}

.form-expand:hover::before {
  opacity: 1;
}

.form-expand.open::before {
  transform: rotate(-135deg) translate(-1px, -1px);
}

.form-advanced {
  display: flex;
  flex-direction: column;
  gap: 12px;
  padding: 12px;
  border-radius: 12px;
  border: 1px dashed var(--panel-border);
  background: var(--panel-soft);
}

.auth-form {
  display: flex;
  flex-direction: column;
  gap: 12px;
}

.auth-theme {
  margin-top: 2px;
}

.auth-error {
  margin: 0;
  color: var(--risk-high);
  font-size: 0.82rem;
}

.auth-notice {
  margin: 0;
  color: var(--ok);
  font-size: 0.82rem;
}

.auth-submit {
  margin-top: 4px;
}

.auth-foot {
  margin: 0;
  text-align: center;
  font-size: 0.75rem;
  color: var(--muted);
}

.user-strip {
  display: grid;
  /* 右侧留出与头像等宽的空白列，昵称才能在整条用户栏里真正居中。 */
  grid-template-columns: 42px minmax(0, 1fr) 42px;
  align-items: center;
  gap: 8px;
  width: 100%;
  padding: 8px 10px;
  border-radius: 14px;
  border: 1px solid var(--panel-border);
  background: var(--panel);
  color: var(--text);
  cursor: pointer;
  transition:
    background-color 0.15s ease,
    border-color 0.15s ease,
    transform 0.12s ease;
}

.user-strip:hover {
  background: var(--panel-soft);
  border-color: var(--accent-border);
}

.user-strip:active {
  transform: scale(0.98);
}

.user-strip-name {
  grid-column: 2;
  min-width: 0;
  text-align: center;
  font-size: 0.88rem;
  font-weight: 600;
  letter-spacing: 0.01em;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.user-strip.pop :deep(.user-avatar) {
  animation: avatar-pop 0.52s ease;
}

.topbar-slim {
  justify-content: flex-end;
}

@keyframes avatar-pop {
  0% {
    transform: scale(1);
  }
  35% {
    transform: scale(1.16) rotate(-4deg);
  }
  65% {
    transform: scale(0.96) rotate(2deg);
  }
  100% {
    transform: scale(1);
  }
}

.account-line {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  padding: 10px 12px;
  margin-bottom: 10px;
  border-radius: 12px;
  background: var(--panel-soft);
}

.account-line div {
  display: flex;
  flex-direction: column;
  gap: 2px;
  min-width: 0;
}

.account-line strong {
  font-size: 0.85rem;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.account-line span {
  font-size: 0.72rem;
  color: var(--muted, #64748b);
}

.announcement-stack {
  display: flex;
  flex-direction: column;
  gap: 8px;
  margin-bottom: 14px;
}

.announcement {
  padding: 12px 14px;
  border-radius: 12px;
  border-left: 4px solid var(--accent, #2563eb);
  background: color-mix(in srgb, var(--accent) 10%, transparent);
}

.announcement.kind-maintenance {
  border-left-color: #f59e0b;
  background: rgba(245, 158, 11, 0.1);
}

.announcement.kind-security {
  border-left-color: #dc2626;
  background: rgba(220, 38, 38, 0.09);
}

.announcement.kind-benefit {
  border-left-color: #16a34a;
  background: rgba(22, 163, 74, 0.1);
}

.announcement strong {
  font-size: 0.9rem;
}

.announcement p {
  margin: 4px 0 0;
  font-size: 0.82rem;
  color: var(--muted, #475569);
  white-space: pre-wrap;
}

.announcement time {
  display: block;
  margin-top: 6px;
  font-size: 0.7rem;
  color: var(--muted, #94a3b8);
}
</style>
