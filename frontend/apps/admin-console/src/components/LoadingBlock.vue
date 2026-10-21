<script setup lang="ts">
/**
 * 统一的加载提示。
 *
 * 为什么需要它：数据还没回来时，如果界面什么都不显示，用户会误以为
 * 「没有数据」或「刚写入的数据丢了」。所有需要等待的区块都应有可见反馈。
 */
withDefaults(defineProps<{ text?: string; compact?: boolean }>(), {
  text: '正在加载…',
  compact: false,
});
</script>

<template>
  <div class="loading-block" :class="{ compact }" role="status" aria-live="polite">
    <span class="loading-spinner" aria-hidden="true"></span>
    <span>{{ text }}</span>
  </div>
</template>
