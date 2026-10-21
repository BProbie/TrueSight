<script setup lang="ts">
/** 行内 Markdown token 渲染：全部走文本插值，不产生任何来自报告的 HTML。 */
import type { InlineToken } from './markdown';

defineProps<{ tokens: InlineToken[] }>();
</script>

<template>
  <template v-for="(token, index) in tokens" :key="index">
    <strong v-if="token.type === 'strong'">{{ token.text }}</strong>
    <em v-else-if="token.type === 'em'">{{ token.text }}</em>
    <code v-else-if="token.type === 'code'" class="md-inline-code">{{ token.text }}</code>
    <a
      v-else-if="token.type === 'link'"
      class="md-link"
      :href="token.href"
      target="_blank"
      rel="noopener noreferrer"
      referrerpolicy="no-referrer"
      >{{ token.text }}</a
    >
    <span v-else>{{ token.text }}</span>
  </template>
</template>
