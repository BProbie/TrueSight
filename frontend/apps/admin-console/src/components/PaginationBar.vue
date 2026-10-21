<script setup lang="ts">
/**
 * 通用分页条。
 *
 * 只做展示与事件：页码状态由页面持有，避免组件偷偷改状态后与 URL / 过滤条件脱节。
 */
import { computed } from 'vue';

const props = defineProps<{
  page: number;
  total: number;
  size: number;
  disabled?: boolean;
}>();

const emit = defineEmits<{ change: [page: number] }>();

const pages = computed(() => Math.max(1, Math.ceil(props.total / Math.max(1, props.size))));

function go(next: number) {
  const target = Math.min(pages.value, Math.max(1, next));
  if (target !== props.page) emit('change', target);
}
</script>

<template>
  <div class="pagination">
    <span class="pagination-info">
      共 <strong>{{ total }}</strong> 条 · 第 {{ page }} / {{ pages }} 页
    </span>
    <div class="pagination-actions">
      <button class="ghost small" type="button" :disabled="disabled || page <= 1" @click="go(1)">
        首页
      </button>
      <button
        class="ghost small"
        type="button"
        :disabled="disabled || page <= 1"
        @click="go(page - 1)"
      >
        上一页
      </button>
      <button
        class="ghost small"
        type="button"
        :disabled="disabled || page >= pages"
        @click="go(page + 1)"
      >
        下一页
      </button>
      <button
        class="ghost small"
        type="button"
        :disabled="disabled || page >= pages"
        @click="go(pages)"
      >
        末页
      </button>
    </div>
  </div>
</template>
