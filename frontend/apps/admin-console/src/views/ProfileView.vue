<script setup lang="ts">
/**
 * 管理后台「我的」：资料卡、基本资料、联系方式、头像与密码。
 *
 * 头像入口是资料卡上的头像本身；邮箱/手机号变更必须经过验证码，
 * 与注册、找回密码共用同一套发送通道。
 */
import { computed, onActivated, onDeactivated, onUnmounted, reactive, ref, watch } from 'vue';

import {
  api,
  resizeImageToDataUrl,
  useVerificationCodes,
  type VerificationChannel,
  UserAvatar,
} from '@truesight/shared';

const emit = defineEmits<{
  (event: 'profile-updated'): void;
  (event: 'account-deleted'): void;
}>();

interface ProfileUser {
  username: string;
  display_name: string;
  avatar: string;
  email: string;
  phone: string;
  role: string;
  tenant: { name: string; slug: string; plan_code: string };
}

const profile = ref<ProfileUser | null>(null);
const loading = ref(false);
const saving = ref(false);
const contactSaving = ref(false);
const passwordSaving = ref(false);
const error = ref('');
const notice = ref('');

const form = reactive({
  displayName: '',
  organizationName: '',
});

const contactForm = reactive({
  email: '',
  phone: '',
  emailCode: '',
  phoneCode: '',
});

const verification = useVerificationCodes((channel, target) =>
  api.post('/auth/verification', { channel, target }),
);
const emailCodeState = verification.stateOf('email');
const phoneCodeState = verification.stateOf('phone');

const passwordForm = reactive({ current: '', next: '', confirm: '' });
const deleteForm = reactive({ password: '' });
const deleting = ref(false);
let noticeTimer: number | undefined;

// 成功提示自动消失，避免切换模块后仍停留在页面上。
watch(notice, (value) => {
  globalThis.clearTimeout(noticeTimer);
  if (value) {
    noticeTimer = globalThis.setTimeout(() => {
      notice.value = '';
    }, 4000);
  }
});

const isOwner = computed(() => profile.value?.role === 'owner');

/** 资料卡副标题：组织名称 · 用户名（昵称）。 */
const profileSubtitle = computed(() => {
  const current = profile.value;
  if (!current) return '';
  const nickname = (current.display_name || '').trim();
  const account =
    nickname && nickname !== current.username
      ? `${current.username}（${nickname}）`
      : current.username;
  return `${current.tenant.name} · ${account}`;
});

async function load(): Promise<void> {
  loading.value = true;
  error.value = '';
  try {
    const data = await api.get<{ user: ProfileUser }>('/auth/me');
    applyProfile(data.user);
  } catch (caught) {
    error.value = caught instanceof Error ? caught.message : '无法读取个人资料';
  } finally {
    loading.value = false;
  }
}

function applyProfile(user: ProfileUser): void {
  profile.value = user;
  form.displayName = user.display_name;
  form.organizationName = user.tenant.name;
  contactForm.email = user.email;
  contactForm.phone = user.phone ?? '';
}

/** 把选择的图片压成 160×160 的 data URL（保持比例裁切居中）。 */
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
    error.value = caught instanceof Error ? caught.message : '头像处理失败';
  } finally {
    input.value = '';
  }
}

async function saveAvatar(avatar: string): Promise<void> {
  if (saving.value) return;
  saving.value = true;
  error.value = '';
  notice.value = '';
  try {
    const data = await api.patch<{ user: ProfileUser }>('/auth/profile', { avatar });
    applyProfile(data.user);
    notice.value = avatar ? '头像已更新' : '已恢复默认头像';
    emit('profile-updated');
  } catch (caught) {
    error.value = caught instanceof Error ? caught.message : '头像保存失败';
  } finally {
    saving.value = false;
  }
}

async function clearAvatar(): Promise<void> {
  await saveAvatar('');
}

/** 基本资料只提交昵称与组织名称，不会误触联系方式验证码。 */
async function saveProfile(): Promise<void> {
  if (saving.value) return;
  saving.value = true;
  error.value = '';
  notice.value = '';
  try {
    const payload: Record<string, unknown> = { display_name: form.displayName };
    if (isOwner.value) payload.organization_name = form.organizationName;
    const data = await api.patch<{ user: ProfileUser }>('/auth/profile', payload);
    applyProfile(data.user);
    notice.value = '资料已保存';
    emit('profile-updated');
  } catch (caught) {
    error.value = caught instanceof Error ? caught.message : '保存失败';
  } finally {
    saving.value = false;
  }
}

function contactChanged(field: 'email' | 'phone'): boolean {
  const current = field === 'email' ? profile.value?.email ?? '' : profile.value?.phone ?? '';
  const next = contactForm[field].trim();
  return field === 'email'
    ? next.toLowerCase() !== current.trim().toLowerCase()
    : next !== current.trim();
}

async function requestContactCode(channel: VerificationChannel): Promise<void> {
  error.value = '';
  notice.value = '';
  try {
    const message = await verification.send(
      channel,
      channel,
      channel === 'email' ? contactForm.email : contactForm.phone,
    );
    if (message) notice.value = message;
  } catch (caught) {
    error.value = caught instanceof Error ? caught.message : '验证码发送失败';
  }
}

async function saveContact(): Promise<void> {
  if (contactSaving.value) return;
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
  contactSaving.value = true;
  try {
    const data = await api.patch<{ user: ProfileUser }>('/auth/profile', {
      email: contactForm.email.trim(),
      email_code: contactForm.emailCode.trim(),
      phone: contactForm.phone.trim(),
      phone_code: contactForm.phoneCode.trim(),
    });
    applyProfile(data.user);
    contactForm.emailCode = '';
    contactForm.phoneCode = '';
    notice.value = '联系方式已更新';
    emit('profile-updated');
  } catch (caught) {
    error.value = caught instanceof Error ? caught.message : '联系方式保存失败';
  } finally {
    contactSaving.value = false;
  }
}

async function changePassword(): Promise<void> {
  if (passwordSaving.value) return;
  error.value = '';
  notice.value = '';
  if (passwordForm.next !== passwordForm.confirm) {
    error.value = '两次输入的新密码不一致';
    return;
  }
  passwordSaving.value = true;
  try {
    await api.post('/auth/password', {
      current_password: passwordForm.current,
      new_password: passwordForm.next,
    });
    passwordForm.current = '';
    passwordForm.next = '';
    passwordForm.confirm = '';
    notice.value = '密码已修改，其他设备已下线';
  } catch (caught) {
    error.value = caught instanceof Error ? caught.message : '修改密码失败';
  } finally {
    passwordSaving.value = false;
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
    await api.post('/auth/account/delete', { password: deleteForm.password });
    deleteForm.password = '';
    emit('account-deleted');
  } catch (caught) {
    error.value = caught instanceof Error ? caught.message : '注销失败';
  } finally {
    deleting.value = false;
  }
}

onActivated(load);
onDeactivated(() => {
  notice.value = '';
  error.value = '';
});
onUnmounted(() => globalThis.clearTimeout(noticeTimer));
void load();
</script>

<template>
  <section class="panel profile-panel">
    <div class="profile-head">
      <label class="avatar-button" title="点击更换头像">
        <UserAvatar
          :name="profile?.display_name || profile?.username || '我'"
          :avatar="profile?.avatar"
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
        <h3>{{ profile?.username || '个人资料' }}</h3>
        <p class="muted">{{ profileSubtitle }}</p>
      </div>
      <button class="ghost small avatar-reset" type="button" @click="clearAvatar">
        恢复默认头像
      </button>
    </div>

    <p v-if="error" class="error">{{ error }}</p>
    <p v-if="notice" class="notice">{{ notice }}</p>
    <p v-if="loading && !profile" class="empty">正在读取个人资料…</p>

    <template v-if="profile">
      <form class="profile-form" @submit.prevent="saveProfile()">
        <h4>基本资料</h4>
        <label>
          <span>昵称</span>
          <input v-model="form.displayName" maxlength="64" placeholder="显示在左侧栏的名字" />
        </label>
        <label v-if="isOwner">
          <span>组织名称</span>
          <input v-model="form.organizationName" maxlength="128" />
        </label>
        <p v-else class="muted small">组织名称只有所有者可以修改。</p>
        <button class="primary" type="submit" :disabled="saving">
          {{ saving ? '保存中…' : '保存资料' }}
        </button>
      </form>

      <form class="profile-form contact-form" @submit.prevent="saveContact">
        <h4>联系方式</h4>
        <label>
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
              :disabled="emailCodeState.sending || emailCodeState.cooldown > 0"
              @click="requestContactCode('email')"
            >
              {{
                emailCodeState.sending
                  ? '发送中…'
                  : emailCodeState.cooldown > 0
                    ? `${emailCodeState.cooldown}s`
                    : '获取验证码'
              }}
            </button>
          </div>
        </label>
        <label>
          <span>邮箱验证码</span>
          <input
            v-model="contactForm.emailCode"
            type="text"
            inputmode="numeric"
            maxlength="8"
            placeholder="请输入邮箱验证码"
          />
        </label>
        <label>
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
              :disabled="phoneCodeState.sending || phoneCodeState.cooldown > 0"
              @click="requestContactCode('phone')"
            >
              {{
                phoneCodeState.sending
                  ? '发送中…'
                  : phoneCodeState.cooldown > 0
                    ? `${phoneCodeState.cooldown}s`
                    : '获取验证码'
              }}
            </button>
          </div>
        </label>
        <label>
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
        <button class="primary" type="submit" :disabled="contactSaving">
          {{ contactSaving ? '保存中…' : '保存联系方式' }}
        </button>
      </form>

      <form class="profile-form password-form" @submit.prevent="changePassword">
        <h4>修改密码</h4>
        <label>
          <span>当前密码</span>
          <input v-model="passwordForm.current" type="password" autocomplete="current-password" required />
        </label>
        <label>
          <span>新密码</span>
          <input v-model="passwordForm.next" type="password" autocomplete="new-password" required />
        </label>
        <label>
          <span>确认新密码</span>
          <input v-model="passwordForm.confirm" type="password" autocomplete="new-password" required />
        </label>
        <button class="ghost" type="submit" :disabled="passwordSaving">
          {{ passwordSaving ? '提交中…' : '修改密码' }}
        </button>
      </form>

      <form class="profile-form danger-form" @submit.prevent="deleteAccount">
        <h4>注销账号</h4>
        <p class="muted small">注销后无法恢复；组织最后一个所有者需先转让所有权。</p>
        <label>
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
    </template>
  </section>
</template>

<style scoped>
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

.profile-identity h3 {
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

.profile-form label {
  display: flex;
  flex-direction: column;
  gap: 6px;
  font-size: 0.82rem;
  color: var(--muted);
}

.profile-form input {
  padding: 10px 12px;
  border-radius: 10px;
  border: 1px solid var(--panel-border);
  background: var(--panel-soft);
  color: var(--text);
  font-size: 0.95rem;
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

.contact-form {
  padding-top: 18px;
  border-top: 1px solid var(--panel-border);
}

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

.small {
  font-size: 0.78rem;
}

.error {
  color: var(--risk-high);
}

.notice {
  color: var(--ok);
}
</style>
