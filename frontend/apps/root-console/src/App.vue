<script setup lang="ts">
/**
 * A 端平台控制台：总览、租户、套餐、公告与个人资料。
 *
 * 与 B 端的三条边界
 * -----------------
 * 1. 独立登录与 Cookie（`/root`），企业会话在这里无效；
 * 2. 接口前缀 `/root/api/v1`，只存在于 internal 构建；
 * 3. 平台注册默认开放（可配置部署令牌加固），新账号只读，写操作要求所有者 + CSRF。
 */
import { computed, nextTick, onMounted, onUnmounted, reactive, ref, watch } from 'vue';

import {
  applyTheme,
  BrandLogo,
  DonutChart,
  formatDateTimeShort,
  preferredTheme,
  randomBurstParticles,
  resizeImageToDataUrl,
  setCsrfToken,
  SidebarBubbles,
  type BurstParticle,
  type ThemeMode,
  UserAvatar,
  useVerificationCodes,
  type VerificationChannel,
} from '@truesight/shared';

import { platformApi } from './api';

interface PlatformUser {
  username: string;
  display_name: string;
  avatar: string;
  email: string;
  phone: string;
  role: string;
  csrf_token: string;
  tenant: { name: string; slug: string };
}

interface TenantRow {
  id: number;
  slug: string;
  name: string;
  status: string;
  plan_code: string;
  user_count: number;
  entitlements: {
    plan_code: string;
    plan_name: string;
    quota_assets: number;
    unlimited: boolean;
    expires_at: string | null;
  };
}

interface PlanRow {
  code: string;
  name: string;
  level: number;
  quota_assets: number;
  description: string;
  features: { price_monthly?: number; privileges?: string[] };
}

interface AnnouncementRow {
  id: number;
  title: string;
  body: string;
  kind: string;
  audience: string;
  tenant_id: number | null;
  effective_from: string;
  expires_at: string | null;
  published: boolean;
}

type TabKey = 'overview' | 'tenants' | 'plans' | 'announcements' | 'settings' | 'profile';
type AuthScreen = 'login' | 'register' | 'recover';

const TABS: { key: TabKey; label: string; hint: string }[] = [
  { key: 'overview', label: '总览', hint: '平台状态' },
  { key: 'tenants', label: '租户', hint: '企业与配额' },
  { key: 'plans', label: '套餐', hint: '权益版本' },
  { key: 'announcements', label: '公告', hint: '发布与草稿' },
  { key: 'settings', label: '设置', hint: '测试与正式' },
  { key: 'profile', label: '我的', hint: '个人资料' },
];

//: 「我的」只通过左上角头像进入。
const sidebarTabs = TABS.filter((item) => item.key !== 'profile');

const user = ref<PlatformUser | null>(null);
const loading = ref(true);
const error = ref('');
const notice = ref('');
const authNotice = ref('');
const tab = ref<TabKey>('overview');
const logoFlash = ref(false);
const authScreen = ref<AuthScreen>('login');

const loginForm = reactive({ username: '', password: '' });
const registerForm = reactive({
  username: '',
  password: '',
  email: '',
  emailCode: '',
  phone: '',
  phoneCode: '',
  token: '',
});
const recoverForm = reactive({
  username: '',
  channel: 'email' as VerificationChannel,
  target: '',
  code: '',
  newPassword: '',
});
const submitting = ref(false);
const verification = useVerificationCodes((channel, target) =>
  platformApi.post('/platform/auth/verification', { channel, target }),
);
const registerEmailCode = verification.stateOf('registerEmail');
const registerPhoneCode = verification.stateOf('registerPhone');
const recoverCodeState = verification.stateOf('recover');

const registrationEnabled = ref(false);
const registrationRequiresToken = ref(false);

const overview = ref<{
  tenants: { total: number; active: number };
  users: { total: number; active: number };
  subscriptions: { active: number };
  announcements: { active: number };
  plan_distribution: Record<string, number>;
} | null>(null);

const tenants = ref<TenantRow[]>([]);
const plans = ref<PlanRow[]>([]);
const announcements = ref<AnnouncementRow[]>([]);
const quotaDrafts = reactive<Record<number, number>>({});
const planDrafts = reactive<Record<string, number>>({});
const planPriceDrafts = reactive<Record<string, number>>({});
const planPrivilegeDrafts = reactive<Record<string, string>>({});

let noticeTimer: number | undefined;
watch(notice, (value) => {
  globalThis.clearTimeout(noticeTimer);
  if (value) {
    noticeTimer = globalThis.setTimeout(() => {
      notice.value = '';
    }, 4000);
  }
});
// 切换模块时清理上一页的提示，避免「头像已更新」等标语残留。
watch(tab, () => {
  notice.value = '';
  error.value = '';
});

const announcementForm = reactive({
  title: '',
  body: '',
  kind: 'notice',
  audience: 'all',
  tenantId: '',
  effectiveFrom: '',
  published: true,
});

const profileForm = reactive({
  displayName: '',
  organizationName: '',
  avatar: '',
});
const contactForm = reactive({
  email: '',
  phone: '',
  emailCode: '',
  phoneCode: '',
});
const profileEmailCode = verification.stateOf('profileEmail');
const profilePhoneCode = verification.stateOf('profilePhone');
const passwordForm = reactive({ current: '', next: '', confirm: '' });
const deleteForm = reactive({ password: '' });
const deleting = ref(false);

/** 服务形态：测试模式 / 正式服务（A 端设置页维护）。 */
interface TestModeState {
  enabled: boolean;
  default_enabled: boolean;
  source: string;
  verification_mode: string;
  verification_configured: string;
}

const testMode = ref<TestModeState | null>(null);
const testModeSaving = ref(false);
const testModeError = ref('');

const loggedIn = computed(() => user.value !== null);
const isOwner = computed(() => user.value?.role === 'owner');

/** 租户状态的中文展示；未知值原样回显，方便排查新版后端。 */
const TENANT_STATUS_LABELS: Record<string, string> = {
  active: '正常',
  suspended: '已停用',
};

function tenantStatusLabel(value: string): string {
  return TENANT_STATUS_LABELS[value] ?? value;
}

const profileSubtitle = computed(() => {
  const current = user.value;
  if (!current) return '';
  const nickname = (current.display_name || '').trim();
  const account =
    nickname && nickname !== current.username
      ? `${current.username}（${nickname}）`
      : current.username;
  return `${current.tenant.name} · ${account}`;
});
const currentTab = computed(
  () => TABS.find((item) => item.key === tab.value) ?? TABS[0],
);

/* 总览环形图：套餐顺序固定，避免刷新后图例顺序跳动。 */
const PLAN_ORDER = ['free', 'vip', 'svip', 'internal', 'trial'];
const PLAN_LABELS: Record<string, string> = {
  free: '免费版',
  vip: 'VIP',
  svip: 'SVIP',
  internal: '内部版',
  trial: '试用版',
};
const PLAN_COLORS: Record<string, string> = {
  free: 'var(--muted)',
  vip: 'var(--accent)',
  svip: 'var(--brand-accent-2)',
  internal: 'var(--ok)',
  trial: 'var(--warning)',
};

const planSegments = computed(() => {
  const distribution = overview.value?.plan_distribution ?? {};
  const keys = [
    ...PLAN_ORDER.filter((key) => key in distribution),
    ...Object.keys(distribution).filter((key) => !PLAN_ORDER.includes(key)),
  ];
  return keys.map((key) => ({
    label: PLAN_LABELS[key] ?? key,
    value: Number(distribution[key] ?? 0),
    color: PLAN_COLORS[key] ?? 'var(--muted)',
  }));
});

const tenantSegments = computed(() => {
  const data = overview.value?.tenants;
  if (!data) return [];
  return [
    { label: '活跃', value: data.active, color: 'var(--ok)' },
    { label: '停用', value: Math.max(0, data.total - data.active), color: 'var(--warning)' },
  ];
});

const userSegments = computed(() => {
  const data = overview.value?.users;
  if (!data) return [];
  return [
    { label: '活跃', value: data.active, color: 'var(--accent)' },
    { label: '停用', value: Math.max(0, data.total - data.active), color: 'var(--muted)' },
  ];
});

function messageOf(caught: unknown, fallback: string): string {
  return caught instanceof Error ? caught.message : fallback;
}

// -- 认证 -----------------------------------------------------------------

async function loadStatus(): Promise<void> {
  loading.value = true;
  error.value = '';
  try {
    const status = await platformApi.get<{
      enabled: boolean;
      authenticated: boolean;
      registration_enabled: boolean;
      registration_requires_token: boolean;
      verification_mode: string;
      user: PlatformUser | null;
    }>('/platform/auth/status');
    user.value = status.authenticated ? status.user : null;
    registrationEnabled.value = Boolean(status.registration_enabled);
    registrationRequiresToken.value = Boolean(status.registration_requires_token);
    setCsrfToken(user.value?.csrf_token ?? null);
    if (!status.enabled) error.value = '当前构建未启用平台控制台';
    if (user.value) {
      profileForm.displayName = user.value.display_name;
      profileForm.organizationName = user.value.tenant.name;
      profileForm.avatar = user.value.avatar;
      contactForm.email = user.value.email;
      contactForm.phone = user.value.phone ?? '';
    }
  } catch (caught) {
    error.value = messageOf(caught, '无法连接后端服务');
  } finally {
    loading.value = false;
  }
  if (loggedIn.value) await loadAll();
}

async function submitLogin(): Promise<void> {
  if (submitting.value) return;
  error.value = '';
  authNotice.value = '';
  submitting.value = true;
  try {
    await platformApi.post('/platform/auth/login', {
      username: loginForm.username.trim(),
      password: loginForm.password,
    });
    loginForm.password = '';
    await loadStatus();
  } catch (caught) {
    error.value = messageOf(caught, '登录失败');
  } finally {
    submitting.value = false;
  }
}

async function submitRegister(): Promise<void> {
  if (submitting.value) return;
  error.value = '';
  if (
    !registerForm.username.trim() ||
    !registerForm.password ||
    !registerForm.email.trim() ||
    !registerForm.emailCode.trim() ||
    !registerForm.phone.trim() ||
    !registerForm.phoneCode.trim() ||
    (registrationRequiresToken.value && !registerForm.token.trim())
  ) {
    error.value = registrationRequiresToken.value
      ? '请填写用户名、密码、邮箱与手机号验证码，以及注册令牌'
      : '请填写用户名、密码、邮箱与手机号，并分别填写验证码';
    return;
  }
  submitting.value = true;
  try {
    await platformApi.post('/platform/auth/register', {
      username: registerForm.username.trim(),
      password: registerForm.password,
      email: registerForm.email.trim(),
      email_code: registerForm.emailCode.trim(),
      phone: registerForm.phone.trim(),
      phone_code: registerForm.phoneCode.trim(),
      token: registerForm.token.trim(),
    });
    registerForm.password = '';
    loginForm.username = registerForm.username.trim();
    authScreen.value = 'login';
    authNotice.value = '平台账号已创建，请登录';
  } catch (caught) {
    error.value = messageOf(caught, '注册失败');
  } finally {
    submitting.value = false;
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
  error.value = '';
  authNotice.value = '';
  try {
    const message = await verification.send(
      channel === 'email' ? 'registerEmail' : 'registerPhone',
      channel,
      channel === 'email' ? registerForm.email : registerForm.phone,
    );
    if (message) authNotice.value = message;
  } catch (caught) {
    error.value = messageOf(caught, '验证码发送失败');
  }
}

async function requestRecoverCode(): Promise<void> {
  error.value = '';
  authNotice.value = '';
  try {
    const message = await verification.send(
      'recover',
      recoverForm.channel,
      recoverForm.target,
    );
    if (message) authNotice.value = message;
  } catch (caught) {
    error.value = messageOf(caught, '验证码发送失败');
  }
}

async function submitRecover(): Promise<void> {
  if (submitting.value) return;
  error.value = '';
  authNotice.value = '';
  if (
    !recoverForm.username.trim() ||
    !recoverForm.target.trim() ||
    !recoverForm.code.trim() ||
    !recoverForm.newPassword
  ) {
    error.value = '请填写用户名、邮箱/手机号、验证码与新密码';
    return;
  }
  submitting.value = true;
  try {
    await platformApi.post('/platform/auth/recover', {
      username: recoverForm.username.trim(),
      channel: recoverForm.channel,
      target: recoverForm.target.trim(),
      code: recoverForm.code.trim(),
      new_password: recoverForm.newPassword,
    });
    loginForm.username = recoverForm.username.trim();
    recoverForm.code = '';
    recoverForm.newPassword = '';
    authScreen.value = 'login';
    authNotice.value = '密码已重置，请用新密码登录';
  } catch (caught) {
    error.value = messageOf(caught, '重置失败，请稍后重试');
  } finally {
    submitting.value = false;
  }
}

async function logout(): Promise<void> {
  try {
    await platformApi.post('/platform/auth/logout');
  } catch {
    // 会话可能已过期，本地状态照常清理。
  }
  setCsrfToken(null);
  user.value = null;
}

// -- 数据 -----------------------------------------------------------------

async function loadAll(): Promise<void> {
  error.value = '';
  try {
    const [summary, tenantList, planList, announcementList] = await Promise.all([
      platformApi.get<NonNullable<typeof overview.value>>('/platform/overview'),
      platformApi.get<{ items: TenantRow[] }>('/platform/tenants'),
      platformApi.get<{ items: PlanRow[] }>('/platform/plans'),
      platformApi.get<{ items: AnnouncementRow[] }>('/platform/announcements'),
    ]);
    overview.value = summary;
    tenants.value = tenantList.items;
    plans.value = planList.items;
    announcements.value = announcementList.items;
    for (const tenant of tenants.value) {
      quotaDrafts[tenant.id] = tenant.entitlements.quota_assets;
    }
    for (const plan of plans.value) {
      planDrafts[plan.code] = plan.quota_assets;
      planPriceDrafts[plan.code] = Number(plan.features?.price_monthly ?? 0);
      planPrivilegeDrafts[plan.code] = (plan.features?.privileges ?? []).join('\n');
    }
  } catch (caught) {
    error.value = messageOf(caught, '读取平台数据失败');
  }
  // 服务形态是独立设置：读取失败只影响「设置」页，不该让总览/租户一起空白。
  await loadTestMode();
}

async function loadTestMode(): Promise<void> {
  testModeError.value = '';
  try {
    testMode.value = await platformApi.get<TestModeState>('/platform/settings/test-mode');
  } catch (caught) {
    testMode.value = null;
    testModeError.value = messageOf(caught, '无法读取服务形态，请刷新重试');
  }
}

async function patchTenant(tenant: TenantRow, body: Record<string, unknown>): Promise<void> {
  error.value = '';
  notice.value = '';
  try {
    await platformApi.patch(`/platform/tenants/${tenant.id}`, body);
    notice.value = '租户已更新';
    await loadAll();
  } catch (caught) {
    error.value = messageOf(caught, '更新租户失败');
  }
}

async function grantSubscription(tenant: TenantRow, planCode: string): Promise<void> {
  error.value = '';
  notice.value = '';
  try {
    await platformApi.post(`/platform/tenants/${tenant.id}/subscription`, {
      plan_code: planCode,
      duration_hours: 720,
    });
    notice.value = `已为 ${tenant.name} 开通 ${planCode.toUpperCase()}（30 天）`;
    await loadAll();
  } catch (caught) {
    error.value = messageOf(caught, '开通订阅失败');
  }
}

async function cancelSubscription(tenant: TenantRow): Promise<void> {
  if (!globalThis.confirm(`确定取消 ${tenant.name} 的当前订阅？`)) return;
  try {
    await platformApi.post(`/platform/tenants/${tenant.id}/subscription/cancel`);
    notice.value = '订阅已取消';
    await loadAll();
  } catch (caught) {
    error.value = messageOf(caught, '取消失败');
  }
}

/** 切换服务形态；两个开关分别对应「默认值」与「当前值」。 */
async function updateTestMode(patch: { enabled?: boolean; default_enabled?: boolean }): Promise<void> {
  if (testModeSaving.value) return;
  const before = testMode.value;
  // 当前模式若仍跟随默认值，关掉「默认开启」同样会立即切到正式服务，必须确认。
  const turnsOff =
    patch.enabled === false ||
    (patch.default_enabled === false && before?.source === 'default');
  if (turnsOff && before?.enabled) {
    const confirmed = globalThis.confirm(
      '关闭测试模式后，B 端将无法自助开通、续期或降级套餐，验证码也会强制真实校验。确定切换为正式服务？',
    );
    if (!confirmed) return;
  }
  testModeSaving.value = true;
  error.value = '';
  notice.value = '';
  try {
    testMode.value = await platformApi.patch<TestModeState>(
      '/platform/settings/test-mode',
      patch,
    );
    if (before?.enabled !== testMode.value.enabled) {
      notice.value = testMode.value.enabled ? '已切换为测试服务' : '已切换为正式服务';
    } else {
      notice.value = '默认服务形态已更新';
    }
  } catch (caught) {
    error.value = messageOf(caught, '保存服务形态失败');
  } finally {
    testModeSaving.value = false;
  }
}

async function saveQuota(tenant: TenantRow): Promise<void> {
  const value = Number(quotaDrafts[tenant.id]);
  if (!Number.isInteger(value) || (value !== -1 && value <= 0)) {
    error.value = '配额必须是正整数或 -1（不限）';
    return;
  }
  try {
    await platformApi.post(`/platform/tenants/${tenant.id}/overrides`, {
      key: 'quota.assets',
      value,
    });
    notice.value = '配额覆盖已生效';
    await loadAll();
  } catch (caught) {
    error.value = messageOf(caught, '保存配额失败');
  }
}

async function savePlan(plan: PlanRow): Promise<void> {
  const value = Number(planDrafts[plan.code]);
  if (!Number.isInteger(value) || (value !== -1 && value <= 0)) {
    error.value = '配额必须是正整数或 -1（不限）';
    return;
  }
  const price = Number(planPriceDrafts[plan.code]);
  if (!Number.isInteger(price) || price < 0) {
    error.value = '月价必须是非负整数';
    return;
  }
  const privileges = planPrivilegeDrafts[plan.code]
    .split('\n')
    .map((item) => item.trim())
    .filter(Boolean);
  try {
    await platformApi.patch(`/platform/plans/${plan.code}`, {
      quota_assets: value,
      features: { price_monthly: price, privileges },
    });
    notice.value = `${plan.name} 权益已更新（立即生效）`;
    await loadAll();
  } catch (caught) {
    error.value = messageOf(caught, '更新套餐失败');
  }
}

async function publishAnnouncement(): Promise<void> {
  error.value = '';
  notice.value = '';
  if (!announcementForm.title.trim()) {
    error.value = '公告标题不能为空';
    return;
  }
  try {
    await platformApi.post('/platform/announcements', {
      title: announcementForm.title.trim(),
      body: announcementForm.body,
      kind: announcementForm.kind,
      audience: announcementForm.audience,
      tenant_id:
        announcementForm.audience === 'tenant' && announcementForm.tenantId
          ? Number(announcementForm.tenantId)
          : null,
      effective_from: announcementForm.effectiveFrom
        ? new Date(announcementForm.effectiveFrom).toISOString()
        : null,
      published: announcementForm.published,
    });
    announcementForm.title = '';
    announcementForm.body = '';
    announcementForm.effectiveFrom = '';
    notice.value = '公告已保存';
    await loadAll();
  } catch (caught) {
    error.value = messageOf(caught, '发布公告失败');
  }
}

async function deleteAnnouncement(item: AnnouncementRow): Promise<void> {
  if (!globalThis.confirm(`确定删除公告「${item.title}」？`)) return;
  try {
    await platformApi.del(`/platform/announcements/${item.id}`);
    notice.value = '公告已删除';
    await loadAll();
  } catch (caught) {
    error.value = messageOf(caught, '删除公告失败');
  }
}

// -- 个人资料 -------------------------------------------------------------

function applyPlatformUser(next: PlatformUser): void {
  user.value = { ...next, csrf_token: user.value?.csrf_token ?? '' };
  profileForm.displayName = next.display_name;
  profileForm.organizationName = next.tenant.name;
  profileForm.avatar = next.avatar;
  contactForm.email = next.email;
  contactForm.phone = next.phone ?? '';
}

async function saveProfile(): Promise<void> {
  error.value = '';
  notice.value = '';
  try {
    const payload = await platformApi.patch<{ user: PlatformUser }>(
      '/platform/auth/profile',
      {
        display_name: profileForm.displayName,
        ...(isOwner.value ? { organization_name: profileForm.organizationName } : {}),
      },
    );
    applyPlatformUser(payload.user);
    notice.value = '资料已保存';
  } catch (caught) {
    error.value = messageOf(caught, '保存失败');
  }
}

async function saveAvatar(avatar: string): Promise<void> {
  error.value = '';
  notice.value = '';
  try {
    const payload = await platformApi.patch<{ user: PlatformUser }>(
      '/platform/auth/profile',
      { avatar },
    );
    applyPlatformUser(payload.user);
    notice.value = avatar ? '头像已更新' : '已恢复默认头像';
  } catch (caught) {
    error.value = messageOf(caught, '头像保存失败');
  }
}

async function onAvatarChange(event: Event): Promise<void> {
  const input = event.target as HTMLInputElement;
  const file = input.files?.[0];
  if (!file) return;
  if (!/^image\/(png|jpeg|webp)$/.test(file.type)) {
    error.value = '请选择 PNG/JPEG/WEBP 图片';
    return;
  }
  try {
    const dataUrl = await resizeImageToDataUrl(file);
    await saveAvatar(dataUrl);
  } catch (caught) {
    error.value = messageOf(caught, '头像处理失败');
  } finally {
    input.value = '';
  }
}

async function clearAvatar(): Promise<void> {
  await saveAvatar('');
}

function contactChanged(field: 'email' | 'phone'): boolean {
  const current = field === 'email' ? user.value?.email ?? '' : user.value?.phone ?? '';
  const next = contactForm[field].trim();
  return field === 'email'
    ? next.toLowerCase() !== current.trim().toLowerCase()
    : next !== current.trim();
}

async function requestProfileCode(channel: VerificationChannel): Promise<void> {
  error.value = '';
  notice.value = '';
  try {
    const message = await verification.send(
      channel === 'email' ? 'profileEmail' : 'profilePhone',
      channel,
      channel === 'email' ? contactForm.email : contactForm.phone,
    );
    if (message) notice.value = message;
  } catch (caught) {
    error.value = messageOf(caught, '验证码发送失败');
  }
}

async function saveContact(): Promise<void> {
  error.value = '';
  notice.value = '';
  if (contactChanged('email') && !contactForm.emailCode.trim()) {
    error.value = '修改邮箱需要填写邮箱验证码';
    return;
  }
  if (contactChanged('phone') && !contactForm.phoneCode.trim()) {
    error.value = '修改手机号需要填写手机验证码';
    return;
  }
  try {
    const payload = await platformApi.patch<{ user: PlatformUser }>(
      '/platform/auth/profile',
      {
        email: contactForm.email.trim(),
        email_code: contactForm.emailCode.trim(),
        phone: contactForm.phone.trim(),
        phone_code: contactForm.phoneCode.trim(),
      },
    );
    applyPlatformUser(payload.user);
    contactForm.emailCode = '';
    contactForm.phoneCode = '';
    notice.value = '联系方式已更新';
  } catch (caught) {
    error.value = messageOf(caught, '联系方式保存失败');
  }
}

async function deleteAccount(): Promise<void> {
  if (deleting.value) return;
  error.value = '';
  notice.value = '';
  if (!deleteForm.password) {
    error.value = '请输入当前密码以确认注销';
    return;
  }
  if (!globalThis.confirm('确定注销当前账号？该操作不可恢复。')) return;
  deleting.value = true;
  try {
    await platformApi.post('/platform/auth/account/delete', {
      password: deleteForm.password,
    });
    deleteForm.password = '';
    setCsrfToken(null);
    user.value = null;
    tab.value = 'overview';
    authScreen.value = 'login';
    authNotice.value = '账号已注销';
  } catch (caught) {
    error.value = messageOf(caught, '注销失败');
  } finally {
    deleting.value = false;
  }
}

async function changePassword(): Promise<void> {
  if (passwordForm.next !== passwordForm.confirm) {
    error.value = '两次输入的新密码不一致';
    return;
  }
  error.value = '';
  notice.value = '';
  try {
    await platformApi.post('/platform/auth/password', {
      current_password: passwordForm.current,
      new_password: passwordForm.next,
    });
    passwordForm.current = '';
    passwordForm.next = '';
    passwordForm.confirm = '';
    notice.value = '密码已修改，其他设备已下线';
  } catch (caught) {
    error.value = messageOf(caught, '修改密码失败');
  }
}

// -- 主题与侧栏 -----------------------------------------------------------

const theme = ref<ThemeMode>(preferredTheme());
const randomJumping = ref(false);
const particles = ref<BurstParticle[]>([]);
const avatarPop = ref(false);
let jumpTimer: number | undefined;
let particleTimer: number | undefined;

function setTheme(next: ThemeMode): void {
  applyTheme(next, { regenerate: next === 'random' });
  theme.value = next;
  if (next === 'random') celebrateRandom();
}

async function celebrateRandom(): Promise<void> {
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

const DEFAULT_SIDEBAR_WIDTH = 236;
const MIN_SIDEBAR_WIDTH = 196;
const MAX_SIDEBAR_WIDTH = 380;
const SIDEBAR_WIDTH_KEY = 'truesight.root.sidebarWidth';

function clampSidebarWidth(value: number): number {
  return Math.min(MAX_SIDEBAR_WIDTH, Math.max(MIN_SIDEBAR_WIDTH, Math.round(value)));
}

function loadSidebarWidth(): number {
  try {
    const raw = globalThis.localStorage?.getItem(SIDEBAR_WIDTH_KEY);
    const value = Number(raw);
    if (Number.isFinite(value) && value > 0) return clampSidebarWidth(value);
  } catch {
    // 读不到就用默认宽度。
  }
  return DEFAULT_SIDEBAR_WIDTH;
}

const sidebarWidth = ref(loadSidebarWidth());

function persistSidebarWidth(): void {
  try {
    globalThis.localStorage?.setItem(SIDEBAR_WIDTH_KEY, String(sidebarWidth.value));
  } catch {
    // 存不住宽度不是错误。
  }
}

function startResize(event: PointerEvent): void {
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

function nudgeSidebarWidth(delta: number): void {
  sidebarWidth.value = clampSidebarWidth(sidebarWidth.value + delta);
  persistSidebarWidth();
}

function resetSidebarWidth(): void {
  sidebarWidth.value = DEFAULT_SIDEBAR_WIDTH;
  persistSidebarWidth();
}

function switchAuth(screen: AuthScreen): void {
  error.value = '';
  authNotice.value = '';
  authScreen.value = screen;
}

function goHome(): void {
  tab.value = 'overview';
  void loadAll();
  logoFlash.value = true;
  globalThis.setTimeout(() => {
    logoFlash.value = false;
  }, 380);
}

function goProfile(): void {
  tab.value = 'profile';
  avatarPop.value = false;
  globalThis.setTimeout(() => {
    avatarPop.value = true;
  }, 10);
  globalThis.setTimeout(() => {
    avatarPop.value = false;
  }, 520);
}

onMounted(() => {
  void loadStatus();
});

onUnmounted(() => {
  globalThis.clearTimeout(jumpTimer);
  globalThis.clearTimeout(particleTimer);
  globalThis.clearTimeout(noticeTimer);
});
</script>

<template>
  <div v-if="loading" class="auth-screen">
    <div class="auth-card">
      <BrandLogo />
      <h1>TrueSight 平台控制台</h1>
      <p class="auth-hint">正在检查登录状态…</p>
    </div>
  </div>

  <section v-else-if="!loggedIn" class="auth-screen">
    <div class="auth-card">
      <BrandLogo />
      <h1>
        {{ authScreen === 'register' ? '注册平台账号' : authScreen === 'recover' ? '找回密码' : '平台控制台' }}
      </h1>
      <p class="auth-hint">
        {{
          authScreen === 'register'
            ? registrationRequiresToken
              ? '邮箱与手机号需验证；注册需要部署令牌。'
              : '邮箱与手机号需验证；新账号拥有完整权限。'
            : authScreen === 'recover'
              ? '通过邮箱或手机验证码重置密码。'
              : '仅限平台运营账号。'
        }}
      </p>

      <div class="auth-switch" role="tablist">
        <button
          type="button"
          :class="{ active: authScreen === 'login' }"
          @click="switchAuth('login')"
        >
          登录
        </button>
        <button
          v-if="registrationEnabled"
          type="button"
          :class="{ active: authScreen === 'register' }"
          @click="switchAuth('register')"
        >
          注册
        </button>
        <button
          type="button"
          :class="{ active: authScreen === 'recover' }"
          @click="switchAuth('recover')"
        >
          忘记密码
        </button>
      </div>

      <form v-if="authScreen === 'login'" class="auth-form" @submit.prevent="submitLogin">
        <label class="auth-field">
          <span>用户名 / 邮箱 / 手机号</span>
          <input
            v-model="loginForm.username"
            type="text"
            autocomplete="username"
            maxlength="320"
            required
          />
        </label>
        <label class="auth-field">
          <span>密码</span>
          <input
            v-model="loginForm.password"
            type="password"
            autocomplete="current-password"
            required
          />
        </label>
        <button class="primary auth-submit" type="submit" :disabled="submitting">
          {{ submitting ? '登录中…' : '登录' }}
        </button>
      </form>

      <form v-else-if="authScreen === 'register'" class="auth-form" @submit.prevent="submitRegister">
        <label class="auth-field">
          <span>用户名</span>
          <input v-model="registerForm.username" type="text" autocomplete="username" required />
        </label>
        <label class="auth-field">
          <span>密码</span>
          <input v-model="registerForm.password" type="password" autocomplete="new-password" required />
        </label>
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
        <label v-if="registrationRequiresToken" class="auth-field">
          <span>注册令牌</span>
          <input v-model="registerForm.token" type="password" autocomplete="off" required />
        </label>
        <button class="primary auth-submit" type="submit" :disabled="submitting">
          {{ submitting ? '注册中…' : '注册' }}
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
          <input v-model="recoverForm.newPassword" type="password" autocomplete="new-password" required />
        </label>
        <button class="primary auth-submit" type="submit" :disabled="submitting">
          {{ submitting ? '提交中…' : '重置密码' }}
        </button>
      </form>

      <p v-if="error" class="auth-error">{{ error }}</p>
      <p v-if="authNotice" class="auth-notice">{{ authNotice }}</p>

      <div class="auth-theme" role="group" aria-label="主题">
        <button type="button" :class="{ active: theme === 'light' }" @click="setTheme('light')">浅色</button>
        <button type="button" :class="{ active: theme === 'dark' }" @click="setTheme('dark')">深色</button>
        <button type="button" :class="{ active: theme === 'random' }" @click="setTheme('random')">随机</button>
      </div>
    </div>
  </section>

  <div v-else class="platform-shell" :style="{ '--sidebar-width': `${sidebarWidth}px` }">
    <aside class="platform-side">
      <button
        class="brand"
        :class="{ flash: logoFlash }"
        type="button"
        title="返回总览"
        @click="goHome"
      >
        <BrandLogo />
        <div>
          <h1>TrueSight</h1>
          <p>明鉴 · 平台控制台</p>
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
          :name="user?.display_name || user?.username || '我'"
          :avatar="user?.avatar"
          :size="42"
          ring
        />
        <span class="user-strip-name">
          {{ user?.display_name || user?.username || '未登录' }}
        </span>
      </button>

      <nav class="side-nav">
        <button
          v-for="item in sidebarTabs"
          :key="item.key"
          type="button"
          class="nav-item"
          :class="{ active: tab === item.key }"
          @click="tab = item.key"
        >
          {{ item.label }}
        </button>
      </nav>

      <SidebarBubbles />

      <div class="side-foot">
        <div class="theme-line">
          <span>主题</span>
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
        </div>
        <div class="account-line">
          <div>
            <strong>{{ user?.display_name || user?.username }}</strong>
            <span>{{ user?.tenant.name }} · {{ user?.role }}</span>
          </div>
          <button class="ghost small" type="button" @click="logout">退出登录</button>
        </div>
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

    <main class="platform-main">
      <header class="platform-head" :class="{ 'head-slim': tab === 'profile' }">
        <div v-if="tab !== 'profile'">
          <p class="eyebrow">平台运营 · {{ currentTab.hint }}</p>
          <h2>{{ currentTab.label }}</h2>
        </div>
        <button class="ghost small" type="button" @click="loadAll">刷新</button>
      </header>

      <p v-if="error" class="banner risk">{{ error }}</p>
      <p v-if="notice" class="banner ok">{{ notice }}</p>

      <section v-if="tab === 'overview' && overview" class="metric-grid">
        <article class="metric">
          <span>租户</span>
          <strong>{{ overview.tenants.active }} / {{ overview.tenants.total }}</strong>
          <small>活跃 / 总数</small>
        </article>
        <article class="metric">
          <span>成员</span>
          <strong>{{ overview.users.active }} / {{ overview.users.total }}</strong>
          <small>活跃 / 总数</small>
        </article>
        <article class="metric">
          <span>生效订阅</span>
          <strong>{{ overview.subscriptions.active }}</strong>
          <small>当前有效</small>
        </article>
        <article class="metric">
          <span>生效公告</span>
          <strong>{{ overview.announcements.active }}</strong>
          <small>已发布且未过期</small>
        </article>
      </section>

      <section v-if="tab === 'overview' && overview" class="panel">
        <div class="page-head">
          <div>
            <h2>结构分布</h2>
            <p class="subtle">悬停扇区可查看数量与占比，颜色随主题变化。</p>
          </div>
        </div>
        <div class="chart-row">
          <div class="chart-card">
            <h3>套餐分布</h3>
            <DonutChart :segments="planSegments" center-label="租户" :size="148" :thickness="16" />
          </div>
          <div class="chart-card">
            <h3>租户状态</h3>
            <DonutChart
              :segments="tenantSegments"
              center-label="租户"
              :size="148"
              :thickness="16"
            />
          </div>
          <div class="chart-card">
            <h3>成员状态</h3>
            <DonutChart :segments="userSegments" center-label="成员" :size="148" :thickness="16" />
          </div>
        </div>
      </section>

      <section v-if="tab === 'tenants'" class="panel">
        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>租户</th>
                <th>状态</th>
                <th>套餐 / 配额</th>
                <th>成员</th>
                <th v-if="isOwner">操作</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="tenant in tenants" :key="tenant.id">
                <td>
                  <strong>{{ tenant.name }}</strong>
                  <small class="block muted">{{ tenant.slug }}</small>
                </td>
                <td>
                  <span class="badge" :class="tenant.status === 'active' ? 'ok' : 'warn'">
                    {{ tenantStatusLabel(tenant.status) }}
                  </span>
                </td>
                <td>
                  {{ tenant.entitlements.plan_name }} ·
                  {{ tenant.entitlements.unlimited ? '不限' : tenant.entitlements.quota_assets }}
                  <small class="block muted">
                    到期：{{
                      tenant.entitlements.expires_at
                        ? formatDateTimeShort(tenant.entitlements.expires_at)
                        : '长期'
                    }}
                  </small>
                </td>
                <td>{{ tenant.user_count }}</td>
                <td v-if="isOwner" class="actions">
                  <input
                    v-model.number="quotaDrafts[tenant.id]"
                    type="number"
                    min="-1"
                    class="quota-input"
                    aria-label="资产配额"
                  />
                  <button class="ghost small" type="button" @click="saveQuota(tenant)">保存配额</button>
                  <button class="ghost small" type="button" @click="grantSubscription(tenant, 'vip')">
                    VIP 30 天
                  </button>
                  <button class="ghost small" type="button" @click="grantSubscription(tenant, 'svip')">
                    SVIP 30 天
                  </button>
                  <button class="ghost small" type="button" @click="cancelSubscription(tenant)">
                    取消订阅
                  </button>
                  <button
                    class="ghost small"
                    type="button"
                    @click="patchTenant(tenant, { status: tenant.status === 'active' ? 'suspended' : 'active' })"
                  >
                    {{ tenant.status === 'active' ? '停用' : '启用' }}
                  </button>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </section>

      <section v-if="tab === 'plans'" class="panel">
        <div class="plan-list">
          <article v-for="plan in plans" :key="plan.code" class="plan-row plan-row-editable">
            <div class="plan-info">
              <strong>{{ plan.name }}</strong>
              <small class="block muted">{{ plan.code }} · 等级 {{ plan.level }}</small>
              <p class="muted">{{ plan.description }}</p>
              <ul v-if="plan.features?.privileges?.length" class="plan-privileges-view">
                <li v-for="item in plan.features.privileges" :key="item">{{ item }}</li>
              </ul>
            </div>
            <div class="plan-edit">
              <label>
                <span>资产配额（-1 不限）</span>
                <input
                  v-model.number="planDrafts[plan.code]"
                  type="number"
                  min="-1"
                  class="quota-input"
                  :disabled="!isOwner"
                />
              </label>
              <label>
                <span>月价（元）</span>
                <input
                  v-model.number="planPriceDrafts[plan.code]"
                  type="number"
                  min="0"
                  class="quota-input"
                  :disabled="!isOwner"
                />
              </label>
              <label class="plan-privileges-edit">
                <span>特权（每行一条）</span>
                <textarea
                  v-model="planPrivilegeDrafts[plan.code]"
                  rows="3"
                  :disabled="!isOwner"
                />
              </label>
              <button v-if="isOwner" class="ghost small" type="button" @click="savePlan(plan)">
                保存
              </button>
              <p v-else class="muted small">只读账号无法修改套餐，请联系所有者。</p>
            </div>
          </article>
        </div>
      </section>

      <section v-if="tab === 'announcements'" class="panel">
        <p class="muted small announcement-hint">
          面向全部企业的公告会显示在 /admin/ 顶部与「公告」页；分析师可发布，修改/删除需要所有者。
        </p>
        <form class="announcement-form" @submit.prevent="publishAnnouncement">
          <label class="auth-field">
            <span>标题</span>
            <input v-model="announcementForm.title" type="text" maxlength="200" required />
          </label>
          <label class="auth-field">
            <span>正文</span>
            <textarea v-model="announcementForm.body" rows="3" maxlength="20000" />
          </label>
          <div class="form-row">
            <label class="auth-field">
              <span>类型</span>
              <select v-model="announcementForm.kind">
                <option value="notice">通知</option>
                <option value="maintenance">维护</option>
                <option value="benefit">权益</option>
                <option value="security">安全</option>
              </select>
            </label>
            <label class="auth-field">
              <span>受众</span>
              <select v-model="announcementForm.audience">
                <option value="all">全部租户</option>
                <option value="tenant">指定租户</option>
              </select>
            </label>
            <label v-if="announcementForm.audience === 'tenant'" class="auth-field">
              <span>租户</span>
              <select v-model="announcementForm.tenantId">
                <option value="">请选择</option>
                <option v-for="tenant in tenants" :key="tenant.id" :value="String(tenant.id)">
                  {{ tenant.name }}
                </option>
              </select>
            </label>
            <label class="auth-field">
              <span>生效时间（留空立即）</span>
              <input v-model="announcementForm.effectiveFrom" type="datetime-local" />
            </label>
          </div>
          <label class="checkbox-line">
            <input v-model="announcementForm.published" type="checkbox" />
            <span>立即发布（取消勾选则保存草稿）</span>
          </label>
          <button class="primary" type="submit">保存公告</button>
        </form>

        <div class="announcement-list">
          <article v-for="item in announcements" :key="item.id" class="announcement-row">
            <div>
              <strong>{{ item.title }}</strong>
              <span class="badge muted">{{ item.kind }}</span>
              <span v-if="!item.published" class="badge warn">草稿</span>
              <p class="muted">{{ item.body }}</p>
              <small class="muted">
                生效 {{ formatDateTimeShort(item.effective_from) }} ·
                {{ item.audience === 'all' ? '全部租户' : '指定租户' }}
              </small>
            </div>
            <button v-if="isOwner" class="ghost small" type="button" @click="deleteAnnouncement(item)">
              删除
            </button>
          </article>
        </div>
      </section>

      <section v-if="tab === 'settings'" class="panel">
        <div class="toolbar toolbar-spread">
          <div>
            <p class="eyebrow">服务形态</p>
            <h3>测试服务与正式服务</h3>
          </div>
          <span v-if="testMode" class="badge" :class="testMode.enabled ? 'warn' : 'ok'">
            {{ testMode.enabled ? '测试服务' : '正式服务' }}
          </span>
        </div>

        <div v-if="testModeError" class="mode-alert">
          <span>{{ testModeError }}</span>
          <button class="ghost small" type="button" @click="loadTestMode">重试</button>
        </div>
        <p v-else-if="!testMode" class="empty">正在读取服务形态…</p>
        <template v-else>
          <p class="muted small mode-summary">
            当前模式来源：{{ testMode.source === 'explicit' ? '手动设置' : '部署默认值' }}；
            验证码实际模式：
            <strong>{{ testMode.verification_mode === 'stub' ? 'stub（任意验证码通过）' : 'strict（真实验证码）' }}</strong>。
          </p>

          <div class="mode-grid">
            <article class="mode-card">
              <div>
                <h4>默认开启测试模式</h4>
                <p class="muted small">
                  只影响「尚未手动选择」时的初始形态；不会覆盖已经显式设置的当前模式。
                  首次启动且未手动设置时采用这个值。
                </p>
              </div>
              <button
                class="mode-switch"
                :class="{ on: testMode.default_enabled }"
                role="switch"
                :aria-checked="testMode.default_enabled"
                :disabled="testModeSaving"
                @click="updateTestMode({ default_enabled: !testMode.default_enabled })"
              >
                {{ testMode.default_enabled ? '已开启' : '已关闭' }}
              </button>
            </article>

            <article class="mode-card">
              <div>
                <h4>开启测试模式</h4>
                <p class="muted small">
                  当前实际形态。开启时允许免费开通/升降级、任意验证码通过、注册赠送测试权益；
                  关闭后按正式服务收紧（见下方说明）。
                </p>
              </div>
              <button
                class="mode-switch"
                :class="{ on: testMode.enabled }"
                role="switch"
                :aria-checked="testMode.enabled"
                :disabled="testModeSaving"
                @click="updateTestMode({ enabled: !testMode.enabled })"
              >
                {{ testMode.enabled ? '已开启' : '已关闭' }}
              </button>
            </article>
          </div>

          <div class="mode-note">
            <div>
              <h4>测试模式开启时</h4>
              <ul>
                <li>B 端可自助开通、续期、升降级套餐（不接在线支付，直接生效）。</li>
                <li>注册/找回密码的验证码在 stub 模式下任意内容均可通过。</li>
                <li>新注册租户自动获得 365 天 SVIP 测试权益。</li>
              </ul>
            </div>
            <div>
              <h4>正式服务（测试模式关闭）</h4>
              <ul>
                <li>B 端自助开通、续期、降级与取消全部拒绝，提示联系平台运营。</li>
                <li>验证码强制按 strict 校验；部署仍需配置真实发送渠道，否则用户收不到验证码。</li>
                <li>新注册租户停在免费版，由 A 端按合同手工开通套餐。</li>
              </ul>
            </div>
          </div>

          <p
            v-if="!testMode.enabled && testMode.verification_configured === 'stub'"
            class="mode-alert"
          >
            注意：部署仍配置为 stub 验证码。正式服务下会强制校验，但当前没有真实发送渠道，
            注册与找回将无法完成；请配置 TRUESIGHT_AUTH__VERIFICATION_MODE=strict 并接入邮件/短信发送。
          </p>
        </template>
      </section>

      <section v-if="tab === 'profile'" class="panel profile-panel">
        <div class="profile-head">
          <label class="avatar-button" title="点击更换头像">
            <UserAvatar
              :name="profileForm.displayName || user?.username || '我'"
              :avatar="profileForm.avatar"
              :size="72"
              ring
            />
            <input
              type="file"
              accept="image/png,image/jpeg,image/webp"
              hidden
              @change="onAvatarChange"
            />
          </label>
          <div class="profile-identity">
            <h3>{{ user?.username || '个人资料' }}</h3>
            <p class="muted">{{ profileSubtitle }}</p>
          </div>
          <button class="ghost small avatar-reset" type="button" @click="clearAvatar">
            恢复默认头像
          </button>
        </div>

        <form class="profile-form" @submit.prevent="saveProfile">
          <h4>基本资料</h4>
          <label class="auth-field">
            <span>昵称</span>
            <input v-model="profileForm.displayName" maxlength="64" />
          </label>
          <label v-if="isOwner" class="auth-field">
            <span>组织名称</span>
            <input v-model="profileForm.organizationName" maxlength="128" />
          </label>
          <button class="primary" type="submit">保存资料</button>
        </form>

        <form class="profile-form contact-form" @submit.prevent="saveContact">
          <h4>联系方式</h4>
          <label class="auth-field">
            <span>邮箱</span>
            <div class="contact-line">
              <input
                v-model="contactForm.email"
                type="email"
                maxlength="255"
                placeholder="用于登录与找回密码"
              />
              <button
                class="ghost small"
                type="button"
                :disabled="profileEmailCode.sending || profileEmailCode.cooldown > 0"
                @click="requestProfileCode('email')"
              >
                {{
                  profileEmailCode.sending
                    ? '发送中…'
                    : profileEmailCode.cooldown > 0
                      ? `${profileEmailCode.cooldown}s`
                      : '获取验证码'
                }}
              </button>
            </div>
          </label>
          <label class="auth-field">
            <span>邮箱验证码</span>
            <input
              v-model="contactForm.emailCode"
              type="text"
              inputmode="numeric"
              maxlength="8"
              placeholder="请输入邮箱验证码"
            />
          </label>
          <label class="auth-field">
            <span>手机号</span>
            <div class="contact-line">
              <input
                v-model="contactForm.phone"
                type="tel"
                maxlength="32"
                placeholder="用于登录与找回密码"
              />
              <button
                class="ghost small"
                type="button"
                :disabled="profilePhoneCode.sending || profilePhoneCode.cooldown > 0"
                @click="requestProfileCode('phone')"
              >
                {{
                  profilePhoneCode.sending
                    ? '发送中…'
                    : profilePhoneCode.cooldown > 0
                      ? `${profilePhoneCode.cooldown}s`
                      : '获取验证码'
                }}
              </button>
            </div>
          </label>
          <label class="auth-field">
            <span>手机验证码</span>
            <input
              v-model="contactForm.phoneCode"
              type="text"
              inputmode="numeric"
              maxlength="8"
              placeholder="请输入手机验证码"
            />
          </label>
          <p class="muted small">修改邮箱或手机号需要对应验证码；两者都可用于登录。</p>
          <button class="primary" type="submit">保存联系方式</button>
        </form>

        <form class="profile-form password-form" @submit.prevent="changePassword">
          <h4>修改密码</h4>
          <label class="auth-field">
            <span>当前密码</span>
            <input v-model="passwordForm.current" type="password" autocomplete="current-password" required />
          </label>
          <label class="auth-field">
            <span>新密码</span>
            <input v-model="passwordForm.next" type="password" autocomplete="new-password" required />
          </label>
          <label class="auth-field">
            <span>确认新密码</span>
            <input v-model="passwordForm.confirm" type="password" autocomplete="new-password" required />
          </label>
          <button class="ghost" type="submit">修改密码</button>
        </form>

        <form class="profile-form danger-form" @submit.prevent="deleteAccount">
          <h4>注销账号</h4>
          <p class="muted small">注销后无法恢复；平台最后一个所有者需先转让所有权。</p>
          <label class="auth-field">
            <span>当前密码</span>
            <input
              v-model="deleteForm.password"
              type="password"
              autocomplete="current-password"
              placeholder="输入当前密码确认"
              required
            />
          </label>
          <button class="ghost danger" type="submit" :disabled="deleting">
            {{ deleting ? '注销中…' : '注销账号' }}
          </button>
        </form>
      </section>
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
  box-shadow: 0 18px 50px rgba(2, 8, 23, 0.3);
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

.auth-field input,
.auth-field select,
.auth-field textarea {
  padding: 10px 12px;
  border-radius: 10px;
  border: 1px solid var(--panel-border);
  background: var(--panel-soft);
  color: var(--text);
  font-size: 0.95rem;
  font-family: inherit;
}

.auth-field input:focus,
.auth-field select:focus,
.auth-field textarea:focus {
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

.auth-form {
  display: flex;
  flex-direction: column;
  gap: 12px;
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

.platform-shell {
  min-height: 100vh;
  display: grid;
  grid-template-columns: var(--sidebar-width) minmax(0, 1fr);
}

.platform-side {
  position: relative;
  display: flex;
  flex-direction: column;
  gap: 16px;
  padding: 20px 16px;
  border-right: 1px solid var(--panel-border);
  background: var(--panel-soft);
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
  border-color: var(--accent-border);
  background: var(--panel-soft);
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

.side-nav {
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.side-nav .nav-item {
  padding: 10px 12px;
  border-radius: 10px;
  border: 1px solid transparent;
  background: transparent;
  color: var(--text);
  text-align: left;
  cursor: pointer;
  font-size: 0.9rem;
}

.side-nav .nav-item.active {
  border-color: var(--accent);
  color: var(--accent);
  background: var(--panel);
}

.side-foot {
  margin-top: auto;
  display: flex;
  flex-direction: column;
  gap: 10px;
  font-size: 0.78rem;
  color: var(--muted);
}

.account-line {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  padding: 10px;
  border-radius: 10px;
  background: var(--panel);
  border: 1px solid var(--panel-border);
}

.account-line div {
  display: flex;
  flex-direction: column;
  gap: 2px;
  min-width: 0;
}

.account-line strong {
  color: var(--text);
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  font-size: 0.82rem;
}

.account-line span {
  font-size: 0.7rem;
}

.sidebar-resizer {
  position: absolute;
  top: 0;
  right: -3px;
  width: 7px;
  height: 100%;
  /* 与本端主题一致的深/浅描边光标；原生 col-resize 在浅色下会与背景融为一体。 */
  cursor: var(--resize-cursor);
  touch-action: none;
  z-index: 5;
}

.sidebar-resizer::after {
  content: '';
  position: absolute;
  top: 50%;
  left: 2px;
  width: 2px;
  height: 44px;
  transform: translateY(-50%);
  border-radius: 2px;
  background: var(--panel-border-strong);
  opacity: 0.55;
  transition:
    opacity 0.15s ease,
    background-color 0.15s ease;
}

.platform-side:hover .sidebar-resizer::after,
.sidebar-resizer:focus-visible::after {
  opacity: 1;
  background: var(--accent);
}

.sidebar-resizer:focus-visible {
  outline: none;
}

.platform-main {
  padding: 26px 30px 48px;
  min-width: 0;
}

.platform-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  min-height: 44px;
  margin-bottom: 18px;
}

.platform-head h2 {
  margin: 4px 0 0;
  font-size: 1.45rem;
}

/* 「我的」页不显示页面标题，刷新按钮单独靠右。 */
.head-slim {
  justify-content: flex-end;
}

.eyebrow {
  margin: 0;
  color: var(--muted);
  font-size: 0.75rem;
  letter-spacing: 0.08em;
}

.banner {
  padding: 10px 12px;
  border-radius: 10px;
  font-size: 0.84rem;
  margin: 0 0 12px;
}

.banner.risk {
  background: color-mix(in srgb, var(--risk-high) 14%, transparent);
  color: var(--risk-high);
}

.banner.ok {
  background: color-mix(in srgb, var(--ok) 14%, transparent);
  color: var(--ok);
}

.metric-grid {
  display: grid;
  gap: 14px;
  grid-template-columns: repeat(auto-fit, minmax(190px, 1fr));
  max-width: 1100px;
  margin: 0 auto;
}

.metric {
  display: flex;
  flex-direction: column;
  align-items: center;
  gap: 6px;
  padding: 22px 16px;
  border-radius: 16px;
  border: 1px solid var(--panel-border);
  background: var(--panel);
  text-align: center;
}

.metric span {
  color: var(--muted);
  font-size: 0.8rem;
}

.metric strong {
  font-size: 1.8rem;
  line-height: 1.1;
}

.metric small {
  color: var(--muted);
  font-size: 0.72rem;
}

.panel {
  max-width: 1180px;
  margin: 0 auto;
}

.table-wrap {
  overflow-x: auto;
}

.block {
  display: block;
}

.actions {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
  align-items: center;
}

.quota-input {
  width: 88px;
  padding: 6px 8px;
  border-radius: 8px;
  border: 1px solid var(--panel-border);
  background: var(--panel-soft);
  color: var(--text);
}

.plan-list,
.announcement-list {
  display: flex;
  flex-direction: column;
  gap: 10px;
}

.plan-row,
.announcement-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 14px;
  padding: 16px 18px;
  border-radius: 14px;
  border: 1px solid var(--panel-border);
  background: var(--panel);
}

.plan-actions {
  display: flex;
  align-items: center;
  gap: 8px;
}

.plan-row-editable {
  align-items: flex-start;
}

.plan-info {
  flex: 1;
  min-width: 0;
}

.plan-info p {
  margin: 6px 0;
}

.plan-privileges-view {
  margin: 6px 0 0;
  padding-left: 16px;
  color: var(--muted);
  font-size: 0.78rem;
}

.plan-edit {
  display: grid;
  grid-template-columns: 120px 120px minmax(180px, 1fr) auto;
  gap: 8px;
  align-items: end;
  flex: 0 0 auto;
  max-width: 560px;
}

.plan-edit label {
  display: flex;
  flex-direction: column;
  gap: 4px;
  color: var(--muted);
  font-size: 0.72rem;
}

.plan-privileges-edit {
  grid-column: 1 / -1;
}

.plan-edit textarea {
  width: 100%;
  padding: 8px 10px;
  border-radius: 8px;
  border: 1px solid var(--panel-border);
  background: var(--panel-soft);
  color: var(--text);
  font-family: inherit;
  font-size: 0.8rem;
}

.announcement-hint {
  margin: 0 0 12px;
}

.announcement-form {
  display: flex;
  flex-direction: column;
  gap: 12px;
  padding: 18px;
  margin-bottom: 18px;
  border-radius: 14px;
  border: 1px solid var(--panel-border);
  background: var(--panel);
}

.form-row {
  display: grid;
  gap: 10px;
  grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
}

.checkbox-line {
  display: flex;
  align-items: center;
  gap: 8px;
  font-size: 0.82rem;
  color: var(--muted);
}

.profile-panel {
  max-width: 720px;
  margin-right: auto;
  margin-left: auto;
}

.profile-head {
  display: flex;
  align-items: flex-start;
  gap: 14px;
  margin-bottom: 18px;
}

.avatar-button {
  position: relative;
  display: inline-flex;
  flex: 0 0 auto;
  border-radius: 50%;
  cursor: pointer;
}

.avatar-button:hover :deep(.user-avatar) {
  transform: scale(1.04);
  transition: transform 0.16s ease;
}

.profile-identity {
  min-width: 0;
  padding-top: 8px;
}

.profile-head h3 {
  margin: 0 0 4px;
}

.avatar-reset {
  margin-left: auto;
  flex: 0 0 auto;
}

.profile-form {
  display: flex;
  flex-direction: column;
  gap: 12px;
  margin-bottom: 22px;
}

.contact-line {
  display: flex;
  align-items: center;
  gap: 8px;
}

.contact-line input {
  flex: 1;
  min-width: 0;
}

.contact-line .ghost {
  flex: 0 0 auto;
  white-space: nowrap;
}

.contact-form,
.password-form {
  padding-top: 18px;
  border-top: 1px solid var(--panel-border);
}

.danger-form {
  padding-top: 18px;
  border-top: 1px solid color-mix(in srgb, var(--risk-high) 35%, var(--panel-border));
}

.danger-form h4 {
  margin: 0;
  color: var(--risk-high);
}

.danger {
  align-self: flex-start;
  border-color: color-mix(in srgb, var(--risk-high) 45%, var(--panel-border));
  color: var(--risk-high);
}

.mode-summary {
  margin: 0 0 14px;
}

.mode-grid {
  display: grid;
  gap: 12px;
  grid-template-columns: repeat(auto-fit, minmax(280px, 1fr));
}

.mode-card {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 16px;
  padding: 18px;
  border: 1px solid var(--panel-border);
  border-radius: 14px;
  background: var(--panel-soft);
}

.mode-card h4 {
  margin: 0 0 6px;
}

.mode-card p {
  margin: 0;
  line-height: 1.6;
}

.mode-switch {
  flex: none;
  min-width: 76px;
  padding: 7px 14px;
  border-radius: 999px;
  border: 1px solid var(--panel-border);
  background: var(--panel);
  color: var(--muted);
  font-size: 0.78rem;
  cursor: pointer;
  transition:
    background 0.15s ease,
    color 0.15s ease,
    border-color 0.15s ease,
    transform 0.12s ease,
    box-shadow 0.15s ease;
}

.mode-switch:hover:not(:disabled) {
  border-color: var(--accent-border);
  background: var(--panel-soft);
  color: var(--accent);
  transform: translateY(-1px);
  box-shadow: 0 4px 12px color-mix(in srgb, var(--accent) 14%, transparent);
}

.mode-switch:active:not(:disabled) {
  transform: translateY(0) scale(0.97);
  box-shadow: none;
}

.mode-switch:focus-visible {
  outline: 2px solid var(--accent);
  outline-offset: 2px;
}

.mode-switch.on {
  border-color: var(--accent-border);
  background: var(--accent-soft);
  color: var(--accent);
}

.mode-switch.on:hover:not(:disabled) {
  background: color-mix(in srgb, var(--accent) 18%, var(--panel));
}

.mode-switch:disabled {
  opacity: 0.6;
  cursor: not-allowed;
}

.mode-note {
  display: grid;
  gap: 16px;
  grid-template-columns: repeat(auto-fit, minmax(280px, 1fr));
  margin-top: 14px;
  padding: 18px;
  border: 1px solid var(--panel-border);
  border-radius: 14px;
  background: var(--panel);
}

.mode-note h4 {
  margin: 0 0 8px;
}

.mode-note ul {
  margin: 0;
  padding-left: 18px;
  color: var(--muted);
  font-size: 0.84rem;
  line-height: 1.8;
}

.mode-alert {
  margin: 14px 0 0;
  padding: 12px 16px;
  border: 1px solid color-mix(in srgb, var(--warning) 45%, var(--panel-border));
  border-radius: 12px;
  background: color-mix(in srgb, var(--warning) 12%, transparent);
  color: var(--text);
  font-size: 0.84rem;
  line-height: 1.7;
}

.mode-alert .ghost {
  margin-left: 8px;
}

.muted {
  color: var(--muted);
}

.small {
  font-size: 0.78rem;
}

@media (max-width: 900px) {
  .platform-shell {
    grid-template-columns: 1fr;
  }

  .platform-side {
    border-right: none;
    border-bottom: 1px solid var(--panel-border);
  }

  .side-nav {
    flex-direction: row;
    flex-wrap: wrap;
  }

  .side-foot {
    margin-top: 0;
  }

  .sidebar-resizer {
    display: none;
  }

  .platform-main {
    padding: 20px 16px 40px;
  }
}
</style>
