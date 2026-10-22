<script setup lang="ts">
/**
 * 品牌 Logo：优先显示配置的 Logo 字形，无法渲染时退回字母「T」。
 *
 * 为什么用 canvas 探测：Logo 目前是 emoji 字形而非图片文件，某些精简字体
 * 或旧系统会把它画成「豆腐块」。这里把候选字形与一个不可能被渲染的码点
 * 分别画到画布上比对像素：两者一致说明字体不支持，退回「T」保证品牌标识
 * 始终可读，而不是留下一个方框。
 */
import { onMounted, ref } from 'vue';

/** 当前使用的 Logo；暂时用 emoji，后续可替换为正式图标。 */
const LOGO_GLYPH = '👀';
const FALLBACK_GLYPH = 'T';

const glyph = ref(FALLBACK_GLYPH);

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

function canRenderLogo(): boolean {
  try {
    const logo = drawFingerprint(LOGO_GLYPH);
    // U+10FFFF 是 Unicode 非字符码点，正常字体会画成 tofu；
    // 若 Logo 与它完全一致，说明当前字体没有该字形。
    const tofu = drawFingerprint('\u{10FFFF}');
    return Boolean(logo) && logo !== tofu;
  } catch {
    // 画布不可用（极端环境）时按不支持处理，直接回退。
    return false;
  }
}

onMounted(() => {
  glyph.value = canRenderLogo() ? LOGO_GLYPH : FALLBACK_GLYPH;
});
</script>

<template>
  <span class="brand-mark" aria-hidden="true">{{ glyph }}</span>
</template>
