<script setup lang="ts">
/**
 * 研判报告的安全 Markdown 渲染。
 *
 * 安全边界见 `./markdown.ts`：解析只产出 token，渲染只用 Vue 文本插值，
 * 不使用 `v-html`；链接在解析阶段已限制为 http/https。
 */
import { computed } from 'vue';

import MarkdownInline from './MarkdownInline.vue';
import { parseMarkdown, type Block, type InlineToken } from './markdown';

const props = defineProps<{ source: string }>();

const blocks = computed<Block[]>(() => {
  try {
    return parseMarkdown(props.source ?? '');
  } catch {
    // 解析器不应抛错；万一遇到异常输入，退回纯文本，报告仍然可读。
    const fallback: InlineToken[] = [{ type: 'text', text: props.source ?? '' }];
    return [{ type: 'paragraph', tokens: fallback }];
  }
});
</script>

<template>
  <div class="markdown-body">
    <template v-for="(block, index) in blocks" :key="index">
      <component :is="`h${block.level}`" v-if="block.type === 'heading'" class="md-heading">
        <MarkdownInline :tokens="block.tokens" />
      </component>
      <p v-else-if="block.type === 'paragraph'">
        <MarkdownInline :tokens="block.tokens" />
      </p>
      <blockquote v-else-if="block.type === 'quote'" class="md-quote">
        <MarkdownInline :tokens="block.tokens" />
      </blockquote>
      <pre v-else-if="block.type === 'code'" class="md-code"><code>{{ block.content }}</code></pre>
      <hr v-else-if="block.type === 'hr'" class="md-hr" />
      <div v-else-if="block.type === 'list'" class="md-list">
        <div
          v-for="(item, itemIndex) in block.items"
          :key="itemIndex"
          class="md-list-item"
          :style="{ paddingLeft: `${8 + item.level * 16}px` }"
        >
          <span class="md-marker" aria-hidden="true">{{ item.marker }}</span>
          <span class="md-list-text"><MarkdownInline :tokens="item.tokens" /></span>
        </div>
      </div>
      <table v-else-if="block.type === 'table'" class="md-table">
        <thead>
          <tr>
            <th v-for="(cell, cellIndex) in block.headers" :key="cellIndex">
              <MarkdownInline :tokens="cell" />
            </th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="(row, rowIndex) in block.rows" :key="rowIndex">
            <td v-for="(cell, cellIndex) in row" :key="cellIndex">
              <MarkdownInline :tokens="cell" />
            </td>
          </tr>
        </tbody>
      </table>
    </template>
  </div>
</template>
