<script setup lang="ts">
/**
 * 品牌 Logo：优先显示根配置指定的图片，其次字形，最后字母。
 *
 * 三层回退的原因：
 * * 图片可能被删除、地址失效或格式不被浏览器支持；
 * * 某些精简字体会把 emoji 画成「豆腐块」；
 * * 字母「T」在任何环境都能显示，保证品牌标识不会变成空白。
 *
 * 用 canvas 探测字形支持：把候选字形与一个不可渲染码点分别画到画布上，
 * 两者像素完全一致说明系统没有该字形，直接退回字母。
 */
import { computed, onMounted, ref } from 'vue';

import {
  DEFAULT_SITE_CONFIG,
  fetchSiteConfig,
  type SiteConfig,
} from './site';

const config = ref<SiteConfig>(DEFAULT_SITE_CONFIG);
const glyph = ref(resolveGlyph(DEFAULT_SITE_CONFIG));
const imageFailed = ref(false);

const logoSrc = computed(() => (imageFailed.value ? '' : config.value.logo_url));

function drawFingerprint(text: string): string {
  const canvas = document.createElement('canvas');
  canvas.width = 32;
  canvas.height = 32;
  const context = canvas.getContext('2d');
  if (!context) return '';
  context.clearRect(0, 0, canvas.width, canvas.height);
  context.font = '24px "Segoe UI Emoji", "Apple Color Emoji", sans-serif';
  context.textBaseline = 'top';
  context.fillText(text, 0, 0);
  return canvas.toDataURL();
}

function resolveGlyph(site: SiteConfig): string {
  try {
    const rendered = drawFingerprint(site.logo_fallback_glyph);
    // U+10FFFF 是 Unicode 非字符码点，正常字体会画成 tofu；
    // 若 Logo 与它完全一致，说明当前字体没有该字形。
    const tofu = drawFingerprint('\u{10FFFF}');
    return rendered && rendered !== tofu ? site.logo_fallback_glyph : site.logo_fallback_letter;
  } catch {
    // 画布不可用（极端环境）时按不支持处理，直接回退字母。
    return site.logo_fallback_letter;
  }
}

onMounted(async () => {
  config.value = await fetchSiteConfig();
  glyph.value = resolveGlyph(config.value);
});
</script>

<template>
  <span class="brand-mark" aria-hidden="true">
    <img v-if="logoSrc" :src="logoSrc" alt="" @error="imageFailed = true" />
    <template v-else>{{ glyph }}</template>
  </span>
</template>
