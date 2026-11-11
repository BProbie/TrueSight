/**
 * 验证码发送的共享状态机。
 *
 * 注册、找回密码、修改邮箱/手机号都要「发送 → 冷却 → 可重发」；把倒计时与
 * sending 状态收在一处，避免每个页面各写一套定时器（也避免组件销毁后仍在跑）。
 */
import { onUnmounted, reactive } from 'vue';

export type VerificationChannel = 'email' | 'phone';

export interface VerificationSendResult {
  target_masked: string;
  mode: string;
  delivered: boolean;
  expires_in: number;
}

export interface VerificationSlotState {
  sending: boolean;
  cooldown: number;
}

const RESEND_SECONDS = 60;

export function useVerificationCodes(
  request: (channel: VerificationChannel, target: string) => Promise<VerificationSendResult>,
) {
  const slots = reactive<Record<string, VerificationSlotState>>({});
  const timers: Record<string, number | undefined> = {};

  function stateOf(name: string): VerificationSlotState {
    if (!slots[name]) slots[name] = { sending: false, cooldown: 0 };
    return slots[name];
  }

  /**
   * 发送验证码；成功返回给用户看的提示，失败抛错由调用方展示。
   * 冷却期内或正在发送时直接返回空字符串（按钮本身也会置灰）。
   */
  async function send(
    name: string,
    channel: VerificationChannel,
    target: string,
  ): Promise<string> {
    const state = stateOf(name);
    if (state.sending || state.cooldown > 0) return '';
    const trimmed = target.trim();
    if (!trimmed) {
      throw new Error(channel === 'email' ? '请先填写邮箱' : '请先填写手机号');
    }

    state.sending = true;
    try {
      const payload = await request(channel, trimmed);
      state.cooldown = RESEND_SECONDS;
      globalThis.clearInterval(timers[name]);
      timers[name] = globalThis.setInterval(() => {
        state.cooldown = Math.max(0, state.cooldown - 1);
        if (state.cooldown === 0) globalThis.clearInterval(timers[name]);
      }, 1000);
      // 不能把「演示模式」或「没有发送渠道」说成「已发送」：用户会一直等一条
      // 永远不会到的验证码。stub 明确告知任意验证码可用；strict 但未送达时
      // 引导联系管理员，避免在正式服务里误以为是网络延迟。
      if (payload.mode === 'stub') {
        return `演示模式：不会真正发送，任意验证码可通过（${payload.target_masked}）`;
      }
      return payload.delivered
        ? `验证码已发送至 ${payload.target_masked}`
        : `验证码未能发送到 ${payload.target_masked}，请联系管理员检查发送渠道`;
    } finally {
      state.sending = false;
    }
  }

  function dispose(): void {
    for (const timer of Object.values(timers)) {
      globalThis.clearInterval(timer);
    }
  }

  onUnmounted(dispose);
  return { stateOf, send, dispose };
}
