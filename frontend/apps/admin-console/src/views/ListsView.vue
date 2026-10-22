<script setup lang="ts">
/**
 * 管理后台「名单」页：受保护资产 + 黑白名单 / 词典集。
 *
 * 与后端语义一致的三条约束在此明示：
 * * 资产、名单条目都支持**编辑与删除**；删除资产必须二次确认（破坏性动作）；
 * * 资产也可以只「停用」，保留在册以便随时恢复；
 * * 任何改动立即生效（后端会主动失效名单快照缓存），无需重启。
 */
import { onActivated, ref } from 'vue';

import {
  ApiError,
  api,
  formatTime,
  type AssetView,
  type ListEntryView,
  type Page,
} from '@truesight/shared';

import LoadingBlock from '../components/LoadingBlock.vue';

const assets = ref<AssetView[]>([]);
const entries = ref<ListEntryView[]>([]);
const error = ref('');
const notice = ref('');
const loading = ref(false);
const busy = ref(false);

const assetForm = ref({ value: '', label: '', keywords: '' });
const entryForm = ref({ list_type: 'blacklist', value: '', reason: '' });
const filter = ref('');

/** 正在编辑的对象；为 null 时表示没有打开编辑区。 */
const editingAsset = ref<{
  id: number;
  value: string;
  label: string;
  keywords: string;
  notes: string;
} | null>(null);
const editingEntry = ref<{
  id: number;
  value: string;
  reason: string;
  enabled: boolean;
} | null>(null);

const listTypeLabels: Record<string, string> = {
  whitelist: '白名单',
  blacklist: '黑名单',
  dictionary: '词典集',
};

function keywords(raw: string): string[] {
  return raw
    .split(/[,，\s]+/)
    .map((item) => item.trim())
    .filter(Boolean);
}

async function load() {
  error.value = '';
  loading.value = true;
  try {
    const [assetPage, entryPage] = await Promise.all([
      api.get<Page<AssetView>>('/admin/assets'),
      api.get<Page<ListEntryView>>('/admin/lists', { list_type: filter.value || undefined }),
    ]);
    assets.value = assetPage.items;
    entries.value = entryPage.items;
  } catch (caught) {
    error.value = caught instanceof ApiError ? caught.message : '加载失败';
  } finally {
    loading.value = false;
  }
}

async function addAsset() {
  busy.value = true;
  notice.value = '';
  try {
    await api.post('/admin/assets', {
      value: assetForm.value.value.trim(),
      label: assetForm.value.label.trim(),
      brand_keywords: keywords(assetForm.value.keywords),
    });
    notice.value = '资产已加入（同时成为白名单成员，立即生效）';
    assetForm.value = { value: '', label: '', keywords: '' };
  } catch (caught) {
    error.value = caught instanceof ApiError ? caught.message : '新增失败';
  } finally {
    busy.value = false;
    await load();
  }
}

function startEditAsset(asset: AssetView) {
  notice.value = '';
  error.value = '';
  editingAsset.value = {
    id: asset.id,
    value: asset.value,
    label: asset.label,
    keywords: asset.brand_keywords.join(', '),
    notes: asset.notes,
  };
}

async function saveAsset() {
  const draft = editingAsset.value;
  if (!draft) return;
  busy.value = true;
  error.value = '';
  notice.value = '';
  try {
    await api.put(`/admin/assets/${draft.id}`, {
      value: draft.value.trim(),
      label: draft.label.trim(),
      brand_keywords: keywords(draft.keywords),
      notes: draft.notes.trim(),
    });
    notice.value = '资产信息已更新（立即生效）';
    editingAsset.value = null;
  } catch (caught) {
    error.value = caught instanceof ApiError ? caught.message : '更新失败';
  } finally {
    busy.value = false;
    await load();
  }
}

async function disableAsset(asset: AssetView) {
  busy.value = true;
  try {
    await api.post(`/admin/assets/${asset.id}/disable`);
    notice.value = `已停用：${asset.value}`;
  } catch (caught) {
    error.value = caught instanceof ApiError ? caught.message : '停用失败';
  } finally {
    busy.value = false;
    await load();
  }
}

async function enableAsset(asset: AssetView) {
  busy.value = true;
  try {
    await api.put(`/admin/assets/${asset.id}`, { enabled: true });
    notice.value = `已启用：${asset.value}`;
  } catch (caught) {
    error.value = caught instanceof ApiError ? caught.message : '启用失败';
  } finally {
    busy.value = false;
    await load();
  }
}

async function removeAsset(asset: AssetView) {
  if (
    !globalThis.confirm(
      `确认删除受保护资产「${asset.value}」？\n删除后它不再被视为自家域名，后续访问会走完整检测。`,
    )
  ) {
    return;
  }
  busy.value = true;
  try {
    await api.del(`/admin/assets/${asset.id}`, { confirm: 'true' });
    notice.value = `已删除资产：${asset.value}`;
    if (editingAsset.value?.id === asset.id) editingAsset.value = null;
  } catch (caught) {
    error.value = caught instanceof ApiError ? caught.message : '删除失败';
  } finally {
    busy.value = false;
    await load();
  }
}

async function addEntry() {
  busy.value = true;
  notice.value = '';
  try {
    await api.post('/admin/lists', {
      list_type: entryForm.value.list_type,
      kind: 'domain',
      value: entryForm.value.value.trim(),
      reason: entryForm.value.reason.trim(),
    });
    notice.value = '名单条目已加入（立即生效）';
    entryForm.value = { list_type: entryForm.value.list_type, value: '', reason: '' };
  } catch (caught) {
    error.value = caught instanceof ApiError ? caught.message : '新增失败';
  } finally {
    busy.value = false;
    await load();
  }
}

function startEditEntry(entry: ListEntryView) {
  notice.value = '';
  error.value = '';
  editingEntry.value = {
    id: entry.id,
    value: entry.value,
    reason: entry.reason,
    enabled: entry.enabled,
  };
}

async function saveEntry() {
  const draft = editingEntry.value;
  if (!draft) return;
  busy.value = true;
  error.value = '';
  notice.value = '';
  try {
    await api.put(`/admin/lists/${draft.id}`, {
      value: draft.value.trim(),
      reason: draft.reason.trim(),
      enabled: draft.enabled,
    });
    notice.value = '名单条目已更新（立即生效）';
    editingEntry.value = null;
  } catch (caught) {
    error.value = caught instanceof ApiError ? caught.message : '更新失败';
  } finally {
    busy.value = false;
    await load();
  }
}

async function removeEntry(entry: ListEntryView) {
  if (!globalThis.confirm(`确认删除名单条目「${entry.value}」？`)) return;
  busy.value = true;
  try {
    await api.del(`/admin/lists/${entry.id}`);
    notice.value = `已删除：${entry.value}`;
    if (editingEntry.value?.id === entry.id) editingEntry.value = null;
  } catch (caught) {
    error.value = caught instanceof ApiError ? caught.message : '删除失败';
  } finally {
    busy.value = false;
    await load();
  }
}

// KeepAlive 每次回到本页刷新名单；表单草稿与行内编辑状态保持不变。
onActivated(load);
</script>

<template>
  <section class="panel">
    <div class="page-head">
      <div>
        <h2>名单维护</h2>
        <p class="subtle">受保护资产自动进入白名单；黑白名单改动立即生效。</p>
      </div>
      <div class="toolbar">
        <span v-if="loading" class="badge muted">正在加载…</span>
        <button
          class="ghost"
          :class="{ loading }"
          type="button"
          :disabled="loading || busy"
          @click="load"
        >
          刷新
        </button>
      </div>
    </div>
    <p v-if="error" class="bad">{{ error }}</p>
    <p v-if="notice" class="ok">{{ notice }}</p>
    <p class="notice">
      受保护资产同时是白名单成员与品牌基准：可以停用（保留在册、随时恢复），
      也可以删除（需二次确认）。删除后该域名不再被视为自家资产，审计里会保留删除前快照。
      所有改动都会立即失效名单缓存，goto 下一个请求即读到新名单。
    </p>
  </section>

  <section class="panel">
    <h3>受保护资产</h3>
    <table>
      <thead>
        <tr>
          <th>域名</th>
          <th>品牌名</th>
          <th>关键词</th>
          <th>状态</th>
          <th>加入时间</th>
          <th>操作</th>
        </tr>
      </thead>
      <tbody>
        <tr v-for="asset in assets" :key="asset.id">
          <td>{{ asset.value }}</td>
          <td>{{ asset.label || '—' }}</td>
          <td class="muted">{{ asset.brand_keywords.join('、') || '—' }}</td>
          <td>
            <span class="badge" :class="asset.enabled ? 'ok' : 'muted'">
              {{ asset.enabled ? '生效中' : '已停用' }}
            </span>
          </td>
          <td class="muted">{{ formatTime(asset.created_at) }}</td>
          <td>
            <button class="ghost small" type="button" :disabled="busy" @click="startEditAsset(asset)">
              编辑
            </button>
            <button
              v-if="asset.enabled"
              class="ghost small"
              type="button"
              :disabled="busy"
              @click="disableAsset(asset)"
            >
              停用
            </button>
            <button
              v-else
              class="ghost small"
              type="button"
              :disabled="busy"
              @click="enableAsset(asset)"
            >
              启用
            </button>
            <button
              class="ghost small danger"
              type="button"
              :disabled="busy"
              @click="removeAsset(asset)"
            >
              删除
            </button>
          </td>
        </tr>
        <tr v-if="assets.length === 0">
          <td colspan="6">
            <LoadingBlock v-if="loading" compact text="正在加载受保护资产…" />
            <span v-else class="muted">尚未登记受保护资产。</span>
          </td>
        </tr>
      </tbody>
    </table>

    <div v-if="editingAsset" class="panel" style="margin-top: 16px">
      <h3>编辑资产</h3>
      <div class="form-grid">
        <label>
          <span>域名或 URL</span>
          <input v-model="editingAsset.value" type="text" placeholder="example.com" />
        </label>
        <label>
          <span>品牌名</span>
          <input v-model="editingAsset.label" type="text" />
        </label>
        <label>
          <span>品牌关键词（逗号分隔）</span>
          <input v-model="editingAsset.keywords" type="text" />
        </label>
        <label>
          <span>备注</span>
          <input v-model="editingAsset.notes" type="text" />
        </label>
        <div class="form-actions">
            <button class="ghost" type="button" :disabled="busy" @click="editingAsset = null">
              取消
            </button>
            <button
              class="primary"
              :class="{ loading: busy }"
              type="button"
              :disabled="busy"
              @click="saveAsset"
            >
              保存
            </button>
          </div>
      </div>
    </div>

    <details class="disclosure">
      <summary>新增资产</summary>
      <div class="disclosure-body">
        <div class="form-grid">
          <label>
            <span>域名或 URL</span>
            <input v-model="assetForm.value" type="text" placeholder="example.com" />
          </label>
          <label>
            <span>品牌名</span>
            <input v-model="assetForm.label" type="text" placeholder="示例银行" />
          </label>
          <label>
            <span>品牌关键词（逗号分隔）</span>
            <input v-model="assetForm.keywords" type="text" placeholder="示例, 示例银行, 投资" />
          </label>
          <div class="form-actions">
            <button
              class="primary"
              :class="{ loading: busy }"
              type="button"
              :disabled="busy"
              @click="addAsset"
            >
              加入名单
            </button>
          </div>
        </div>
      </div>
    </details>
  </section>

  <section class="panel">
    <h3>黑白名单 / 词典集</h3>
    <div class="toolbar" style="margin-bottom: 12px">
      <label style="margin: 0; min-width: 180px">
        <span>按类别过滤</span>
        <select v-model="filter" @change="load">
          <option value="">全部</option>
          <option value="whitelist">白名单</option>
          <option value="blacklist">黑名单</option>
          <option value="dictionary">词典集</option>
        </select>
      </label>
    </div>
    <table>
      <thead>
        <tr>
          <th>类别</th>
          <th>来源</th>
          <th>值</th>
          <th>理由</th>
          <th>过期时间</th>
          <th>状态</th>
          <th>操作</th>
        </tr>
      </thead>
      <tbody>
        <tr v-for="entry in entries" :key="entry.id">
          <td>{{ listTypeLabels[entry.list_type] ?? entry.list_type }}</td>
          <td>
            <span class="badge" :class="entry.source === 'protected_asset' ? 'ok' : 'muted'">
              {{ entry.source === 'protected_asset' ? '受保护资产' : '手动维护' }}
            </span>
          </td>
          <td>{{ entry.value }}</td>
          <td class="muted">{{ entry.reason || '—' }}</td>
          <td class="muted">{{ entry.expires_at ? formatTime(entry.expires_at) : '长期' }}</td>
          <td>
            <span class="badge" :class="entry.enabled ? 'ok' : 'muted'">
              {{ entry.enabled ? '生效中' : '已停用' }}
            </span>
          </td>
          <td>
            <template v-if="entry.editable !== false">
              <button
                class="ghost small"
                type="button"
                :disabled="busy"
                @click="startEditEntry(entry)"
              >
                编辑
              </button>
              <button
                class="ghost small danger"
                type="button"
                :disabled="busy"
                @click="removeEntry(entry)"
              >
                删除
              </button>
            </template>
            <span v-else class="muted">在「受保护资产」中维护</span>
          </td>
        </tr>
        <tr v-if="entries.length === 0">
          <td colspan="7">
            <LoadingBlock v-if="loading" compact text="正在加载名单条目…" />
            <span v-else class="muted">当前类别下没有条目。</span>
          </td>
        </tr>
      </tbody>
    </table>

    <div v-if="editingEntry" class="panel" style="margin-top: 16px">
      <h3>编辑名单条目</h3>
      <div class="form-grid">
        <label>
          <span>值（域名）</span>
          <input v-model="editingEntry.value" type="text" />
        </label>
        <label>
          <span>理由</span>
          <input v-model="editingEntry.reason" type="text" />
        </label>
        <label>
          <span>状态</span>
          <select v-model="editingEntry.enabled">
            <option :value="true">生效中</option>
            <option :value="false">已停用</option>
          </select>
        </label>
        <div class="form-actions">
            <button class="ghost" type="button" :disabled="busy" @click="editingEntry = null">
              取消
            </button>
            <button
              class="primary"
              :class="{ loading: busy }"
              type="button"
              :disabled="busy"
              @click="saveEntry"
            >
              保存
            </button>
          </div>
      </div>
    </div>

    <details class="disclosure">
      <summary>新增条目</summary>
      <div class="disclosure-body">
        <div class="form-grid">
          <label>
            <span>类别</span>
            <select v-model="entryForm.list_type">
              <option value="whitelist">白名单</option>
              <option value="blacklist">黑名单</option>
              <option value="dictionary">词典集</option>
            </select>
          </label>
          <label>
            <span>值（域名）</span>
            <input v-model="entryForm.value" type="text" placeholder="evil.test" />
          </label>
          <label>
            <span>理由</span>
            <input v-model="entryForm.reason" type="text" placeholder="已确认仿冒" />
          </label>
          <div class="form-actions">
            <button
              class="primary"
              :class="{ loading: busy }"
              type="button"
              :disabled="busy"
              @click="addEntry"
            >
              加入名单
            </button>
          </div>
        </div>
      </div>
    </details>
  </section>
</template>
