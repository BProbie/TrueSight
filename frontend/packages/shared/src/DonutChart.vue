<script setup lang="ts">
/**
 * 轻量环形图（饼图的同心版本），只用 SVG，不引入图表库。
 *
 * 为什么不用 echarts/chart.js：本项目只有两处分布图，引入一个几百 KB 的
 * 运行时和额外的主题适配不划算；SVG 圆弧本身就能准确表达占比，
 * 颜色直接使用主题变量，随机主题下也能跟着变。
 */
import { computed, ref } from 'vue';

interface DonutSegment {
  label: string;
  value: number;
  /** 直接传 CSS 颜色（例如 `var(--danger)`），这样能跟随主题。 */
  color: string;
}

const props = withDefaults(
  defineProps<{
    segments: DonutSegment[];
    centerLabel?: string;
    /** 中心大数字的自定义文本（例如把字节数格式化成 MB）。 */
    centerValue?: string;
    /** 图例数值的格式化函数；缺省直接显示数字。 */
    formatValue?: (value: number) => string;
    size?: number;
    thickness?: number;
  }>(),
  { centerLabel: '合计', size: 168, thickness: 18 },
);

const positive = computed(() => props.segments.filter((item) => item.value > 0));
const total = computed(() => positive.value.reduce((sum, item) => sum + item.value, 0));
const radius = computed(() => (props.size - props.thickness) / 2);
const center = computed(() => props.size / 2);

/** 每段用 pathLength=100 归一化，避免自己算弧长与角度。 */
const arcs = computed(() => {
  if (total.value === 0) return [];
  let consumed = 0;
  return positive.value.map((item) => {
    const share = (item.value / total.value) * 100;
    const arc = {
      ...item,
      share,
      dash: `${share} ${100 - share}`,
      offset: -consumed,
    };
    consumed += share;
    return arc;
  });
});

const displayTotal = computed(() => props.centerValue ?? String(total.value));

function displayValue(value: number): string {
  return props.formatValue ? props.formatValue(value) : String(value);
}

interface DonutTip {
  label: string;
  value: number;
  share: number;
  x: number;
  y: number;
}

const root = ref<HTMLElement | null>(null);
const tip = ref<DonutTip | null>(null);

function percentOf(value: number): number {
  return total.value > 0 ? Math.round((value / total.value) * 100) : 0;
}

function showTip(item: { label: string; value: number }, x: number, y: number) {
  tip.value = {
    label: item.label,
    value: item.value,
    share: percentOf(item.value),
    x,
    y,
  };
}

/** 鼠标在扇区上移动时把提示框放在光标右下方，不遮挡扇区本身。 */
function onArcMove(item: { label: string; value: number }, event: MouseEvent) {
  const rect = root.value?.getBoundingClientRect();
  if (!rect) return;
  // 靠近右/下边缘时向内收，避免提示框把卡片撑出横向滚动。
  const x = Math.max(4, Math.min(event.clientX - rect.left + 12, rect.width - 140));
  const y = Math.max(4, Math.min(event.clientY - rect.top + 10, rect.height - 46));
  showTip(item, x, y);
}

/** 键盘聚焦（无鼠标）时固定在图表左上角显示，保证可访问性。 */
function onArcFocus(item: { label: string; value: number }) {
  showTip(item, 6, 6);
}

function hideTip() {
  tip.value = null;
}

const ariaLabel = computed(() => {
  if (total.value === 0) return `${props.centerLabel}：暂无数据`;
  const parts = positive.value.map(
    (item) => `${item.label} ${item.value}（${Math.round((item.value / total.value) * 100)}%）`,
  );
  return `${props.centerLabel}分布：${parts.join('，')}；合计 ${total.value}`;
});
</script>

<template>
  <div ref="root" class="donut" :class="{ 'donut--active': tip }">
    <svg
      class="donut-canvas"
      :width="size"
      :height="size"
      :viewBox="`0 0 ${size} ${size}`"
      role="img"
      :aria-label="ariaLabel"
    >
      <circle
        :cx="center"
        :cy="center"
        :r="radius"
        fill="none"
        stroke="var(--track-bg)"
        :stroke-width="thickness"
      />
      <circle
        v-for="(arc, index) in arcs"
        :key="`${arc.label}-${index}`"
        class="donut-arc"
        :cx="center"
        :cy="center"
        :r="radius"
        fill="none"
        :stroke="arc.color"
        :stroke-width="thickness"
        pathLength="100"
        :stroke-dasharray="arc.dash"
        :stroke-dashoffset="arc.offset"
        :transform="`rotate(-90 ${center} ${center})`"
        tabindex="0"
        role="listitem"
        @mousemove="onArcMove(arc, $event)"
        @mouseleave="hideTip"
        @focus="onArcFocus(arc)"
        @blur="hideTip"
      >
        <title>{{ arc.label }}：{{ displayValue(arc.value) }}（{{ percentOf(arc.value) }}%）</title>
      </circle>
      <text
        :x="center"
        :y="center - 4"
        text-anchor="middle"
        dominant-baseline="middle"
        class="donut-total"
      >
        {{ displayTotal }}
      </text>
      <text
        :x="center"
        :y="center + 18"
        text-anchor="middle"
        dominant-baseline="middle"
        class="donut-caption"
      >
        {{ centerLabel }}
      </text>
    </svg>

    <ul class="donut-legend">
      <li
        v-for="item in positive"
        :key="item.label"
        class="donut-legend-row"
        :title="`${item.label}：${displayValue(item.value)}（${percentOf(item.value)}%）`"
      >
        <span class="donut-swatch" :style="{ background: item.color }" aria-hidden="true" />
        <span class="donut-legend-label">{{ item.label }}</span>
        <span class="donut-legend-value">{{ displayValue(item.value) }}</span>
        <span class="donut-percent">{{ percentOf(item.value) }}%</span>
      </li>
      <li v-if="positive.length === 0" class="muted">暂无数据。</li>
    </ul>

    <div
      v-if="tip"
      class="donut-tip"
      :style="{ left: `${tip.x}px`, top: `${tip.y}px` }"
      role="status"
    >
      <strong>{{ tip.label }}</strong>
      <span>{{ displayValue(tip.value) }} · {{ tip.share }}%</span>
    </div>
  </div>
</template>
