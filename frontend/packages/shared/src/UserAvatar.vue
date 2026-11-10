<script setup lang="ts">
/**
 * 用户头像：有自定义图片时显示图片，否则用昵称首字生成稳定的渐变占位。
 *
 * 为什么占位色由名字派生：同一个用户在任何页面颜色一致，避免「每次刷新
 * 头像颜色都变」造成识别困难；同时不依赖任何外部图片服务。
 */
import { computed } from 'vue';

const props = withDefaults(
  defineProps<{
    name: string;
    avatar?: string;
    size?: number;
    ring?: boolean;
  }>(),
  { avatar: '', size: 36, ring: false },
);

const initial = computed(() => {
  const value = (props.name || '?').trim();
  return value ? value.slice(0, 1).toUpperCase() : '?';
});

const hue = computed(() => {
  let hash = 0;
  for (const char of props.name || 'truesight') {
    hash = (hash * 31 + char.codePointAt(0)!) % 360;
  }
  return hash;
});

const style = computed(() => ({
  width: `${props.size}px`,
  height: `${props.size}px`,
  fontSize: `${Math.max(12, Math.round(props.size * 0.42))}px`,
  backgroundImage: `linear-gradient(135deg, hsl(${hue.value} 68% 52%), hsl(${(hue.value + 42) % 360} 72% 42%))`,
}));
</script>

<template>
  <span class="user-avatar" :class="{ ring }" :style="style" :title="name">
    <img v-if="avatar" :src="avatar" :alt="name" draggable="false" />
    <span v-else aria-hidden="true">{{ initial }}</span>
  </span>
</template>

<style scoped>
.user-avatar {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  flex: 0 0 auto;
  border-radius: 50%;
  overflow: hidden;
  color: #fff;
  font-weight: 700;
  user-select: none;
  box-shadow: inset 0 0 0 1px rgba(255, 255, 255, 0.18);
}

.user-avatar.ring {
  box-shadow:
    inset 0 0 0 1px rgba(255, 255, 255, 0.18),
    0 0 0 3px color-mix(in srgb, var(--accent) 35%, transparent);
}

.user-avatar img {
  width: 100%;
  height: 100%;
  object-fit: cover;
}
</style>
