<script setup lang="ts">
/**
 * 侧栏留白的淡雅气泡（管理后台与公网侧共用）。
 *
 * 气泡缓慢上浮，两个气泡撞到一起时轻轻胀开、淡出，再从底部换一处升起。
 * 纯装饰：不拦截鼠标事件；`prefers-reduced-motion` 下由 CSS 关闭动画，
 * 这里也停止碰撞检测，避免无意义的后台轮询。
 */
import { onMounted, onUnmounted, ref } from 'vue';

interface SidebarBubble {
  id: number;
  style: Record<string, string>;
  popping: boolean;
}

const bubbles = ref<SidebarBubble[]>([]);
const bubbleLayer = ref<HTMLElement | null>(null);
let bubbleSequence = 0;
let bubbleTimer: number | undefined;

/** 气泡尺寸约为最初版本的一半：只在留白里当背景点缀。 */
function randomBubbleStyle(): Record<string, string> {
  const size = 5 + Math.random() * 12;
  return {
    left: `${(4 + Math.random() * 92).toFixed(1)}%`,
    width: `${size.toFixed(1)}px`,
    height: `${size.toFixed(1)}px`,
    animationDuration: `${(9 + Math.random() * 11).toFixed(1)}s`,
    animationDelay: `${(-Math.random() * 18).toFixed(1)}s`,
    '--bubble-drift': `${((Math.random() * 2 - 1) * 14).toFixed(1)}px`,
    '--bubble-opacity': `${(0.14 + Math.random() * 0.14).toFixed(2)}`,
  };
}

function buildBubbles() {
  const count = 9 + Math.floor(Math.random() * 4); // 9–12 个，避免喧宾夺主
  bubbles.value = Array.from({ length: count }, () => ({
    id: ++bubbleSequence,
    style: randomBubbleStyle(),
    popping: false,
  }));
}

/** 两个气泡碰到一起：轻轻破裂，再从底部换一处重新升起。 */
function popBubble(bubble: SidebarBubble) {
  if (bubble.popping) return;
  bubble.popping = true;
  globalThis.setTimeout(() => {
    bubble.popping = false;
    bubble.style = randomBubbleStyle();
    bubble.id = ++bubbleSequence; // key 变化会重建元素，上升动画从头开始
  }, 360);
}

/**
 * 碰撞检测：直接读动画元素的实时位置（每 140ms 一次，十来个元素开销可忽略）。
 * 半径和打九折，只有真正叠在一起才破裂，边缘擦过不误判。
 */
function detectBubbleCollisions() {
  const layer = bubbleLayer.value;
  if (!layer || layer.clientWidth === 0) return;
  const layerRect = layer.getBoundingClientRect();
  const nodes: HTMLElement[] = [];
  const rects: DOMRect[] = [];
  // 只比较已经进入留白区的气泡：还在底部外面（不可见）的不算碰撞。
  for (const node of layer.querySelectorAll<HTMLElement>('.sidebar-bubble:not(.popping)')) {
    const rect = node.getBoundingClientRect();
    const centerY = rect.top + rect.height / 2;
    if (centerY < layerRect.top || centerY > layerRect.bottom) continue;
    nodes.push(node);
    rects.push(rect);
  }
  if (nodes.length < 2) return;
  const hits = new Set<number>();
  for (let i = 0; i < nodes.length; i += 1) {
    for (let j = i + 1; j < nodes.length; j += 1) {
      const first = rects[i];
      const second = rects[j];
      const dx = first.left + first.width / 2 - (second.left + second.width / 2);
      const dy = first.top + first.height / 2 - (second.top + second.height / 2);
      const reach = ((first.width + second.width) / 2) * 0.9;
      if (Math.hypot(dx, dy) < reach) {
        hits.add(Number(nodes[i].dataset.bubbleId));
        hits.add(Number(nodes[j].dataset.bubbleId));
      }
    }
  }
  if (hits.size === 0) return;
  for (const bubble of bubbles.value) {
    if (hits.has(bubble.id)) popBubble(bubble);
  }
}

onMounted(() => {
  buildBubbles();
  if (!globalThis.matchMedia?.('(prefers-reduced-motion: reduce)').matches) {
    bubbleTimer = globalThis.setInterval(detectBubbleCollisions, 140);
  }
});

onUnmounted(() => {
  globalThis.clearInterval(bubbleTimer);
});
</script>

<template>
  <div ref="bubbleLayer" class="sidebar-bubbles" aria-hidden="true">
    <span
      v-for="bubble in bubbles"
      :key="bubble.id"
      class="sidebar-bubble"
      :class="{ popping: bubble.popping }"
      :data-bubble-id="bubble.id"
      :style="bubble.style"
    >
      <i class="sidebar-bubble-core" />
    </span>
  </div>
</template>
