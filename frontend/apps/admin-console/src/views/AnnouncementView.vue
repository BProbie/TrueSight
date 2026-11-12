<script setup lang="ts">
/**
 * 管理后台「公告」：接收并查看 A 端发布的公告。
 *
 * 主次分明：标题、类型与生效时间始终可见；正文默认收起，点击条目展开。
 * 公告是通知而不是待办，因此不提供「已读」状态，避免制造额外负担。
 */
import { onActivated, ref } from 'vue';

import { api, formatDateTimeShort } from '@truesight/shared';

interface Announcement {
  id: number;
  title: string;
  body: string;
  kind: string;
  audience: string;
  effective_from: string;
  expires_at: string | null;
  created_by: string;
}

const items = ref<Announcement[]>([]);
const loading = ref(false);
const error = ref('');
const expanded = ref<Set<number>>(new Set());

const KIND_LABELS: Record<string, string> = {
  notice: '通知',
  maintenance: '维护',
  benefit: '权益',
  security: '安全',
};

async function load(): Promise<void> {
  loading.value = true;
  error.value = '';
  try {
    const data = await api.get<{ items: Announcement[] }>('/admin/announcements');
    items.value = data.items ?? [];
  } catch (caught) {
    error.value = caught instanceof Error ? caught.message : '无法读取公告';
  } finally {
    loading.value = false;
  }
}

function toggle(id: number): void {
  const next = new Set(expanded.value);
  if (next.has(id)) next.delete(id);
  else next.add(id);
  expanded.value = next;
}

onActivated(load);
void load();
</script>


<template>
  <section class="panel announcement-panel">
    <div class="toolbar toolbar-spread">
      <div>
        <p class="eyebrow">平台运营发布</p>
        <h3>公告</h3>
      </div>
      <button class="ghost small" type="button" :disabled="loading" @click="load">刷新</button>
    </div>

    <p v-if="error" class="error">{{ error }}</p>
    <p v-if="loading && !items.length" class="empty">正在读取公告…</p>
    <p v-else-if="!items.length" class="empty">暂无生效中的公告。</p>

    <div v-else class="announcement-list">
      <article
        v-for="item in items"
        :key="item.id"
        class="announcement-card"
        :class="`kind-${item.kind}`"
      >
        <button
          class="announcement-head"
          type="button"
          :aria-expanded="expanded.has(item.id)"
          @click="toggle(item.id)"
        >
          <div class="announcement-title">
            <strong>{{ item.title }}</strong>
            <span class="badge muted">{{ KIND_LABELS[item.kind] ?? item.kind }}</span>
          </div>
          <span class="announcement-meta">{{ formatDateTimeShort(item.effective_from) }}</span>
          <span class="chevron" :class="{ open: expanded.has(item.id) }" aria-hidden="true" />
        </button>
        <div v-if="expanded.has(item.id)" class="announcement-body">
          <p>{{ item.body || '（无正文）' }}</p>
          <small class="muted">
            {{ item.audience === 'all' ? '全部组织' : '指定组织' }}
            · 发布人 {{ item.created_by }}
          </small>
        </div>
      </article>
    </div>
  </section>
</template>

<style scoped>
.announcement-panel {
  max-width: 980px;
  margin: 0 auto;
}

/* 标题在左、刷新在右。 */
.toolbar-spread {
  justify-content: space-between;
}

.announcement-list {
  display: flex;
  flex-direction: column;
  gap: 10px;
  margin-top: 14px;
}

.announcement-card {
  border: 1px solid var(--panel-border);
  border-left: 3px solid var(--accent);
  border-radius: 12px;
  background: var(--panel-soft);
  overflow: hidden;
}

.announcement-card.kind-maintenance {
  border-left-color: #f59e0b;
}

.announcement-card.kind-security {
  border-left-color: #dc2626;
}

.announcement-card.kind-benefit {
  border-left-color: #16a34a;
}

.announcement-head {
  display: flex;
  align-items: center;
  gap: 10px;
  width: 100%;
  padding: 14px 16px;
  border: none;
  background: transparent;
  color: var(--text);
  cursor: pointer;
  text-align: left;
}

.announcement-head:hover {
  background: var(--ghost-hover-bg);
}

.announcement-title {
  display: flex;
  align-items: center;
  gap: 8px;
  flex: 1;
  min-width: 0;
}

.announcement-title strong {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.announcement-meta {
  flex: 0 0 auto;
  color: var(--muted);
  font-size: 0.76rem;
}

.chevron {
  flex: 0 0 auto;
  width: 8px;
  height: 8px;
  border-right: 2px solid var(--muted);
  border-bottom: 2px solid var(--muted);
  transform: rotate(45deg) translateY(-2px);
  transition: transform 0.16s ease;
}

.chevron.open {
  transform: rotate(-135deg) translateY(-2px);
}

.announcement-body {
  padding: 0 16px 14px;
  border-top: 1px dashed var(--panel-border);
}

.announcement-body p {
  margin: 12px 0 8px;
  color: var(--text);
  font-size: 0.86rem;
  line-height: 1.7;
  white-space: pre-wrap;
  /* 公告正文上限 2 万字符：展开时限制高度并允许滚动，避免一条公告占满整页。 */
  max-height: 40vh;
  overflow-y: auto;
  padding-right: 6px;
}

.error {
  color: var(--risk-high);
}
</style>
