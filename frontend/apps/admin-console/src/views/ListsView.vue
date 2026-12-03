<script setup lang="ts">
/**
 * 管理后台「名单」页：受保护资产 + 黑白名单 + 字典集。
 *
 * 与后端语义一致的三条约束在此明示：
 * * 资产、名单条目都支持**编辑与删除**；删除资产必须二次确认（破坏性动作）；
 * * 资产也可以只「停用」，保留在册以便随时恢复；
 * * 任何改动立即生效（后端会主动失效名单快照缓存），无需重启。
 */
import { computed, onActivated, ref } from 'vue';

import {
  ApiError,
  api,
  apiUrl,
  formatTime,
  getCsrfToken,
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
const listFilter = ref<'all' | 'whitelist' | 'blacklist'>('all');
const dictionaryForm = ref({ values: '', reason: '' });
const selectedDictionaryIds = ref<number[]>([]);
const dictionaryFile = ref<File | null>(null);
const importNotice = ref('');

interface BrandProfileView {
  domain: string;
  source_url: string;
  captured_at: string;
  aliases: string[];
  template_tokens: number;
  resource_paths: number;
  asset_tokens: number;
  favicon_hashes: number;
  logo_hashes: number;
  has_features: boolean;
}

const brandProfiles = ref<BrandProfileView[]>([]);
const brandLoading = ref(false);
const brandBusy = ref('');
const brandError = ref('');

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
  dictionary: '字典集',
};

/** 黑白名单条目（含受保护资产合成行）。 */
const listEntries = computed(() =>
  entries.value.filter(
    (entry) =>
      entry.list_type !== 'dictionary' &&
      (listFilter.value === 'all' || entry.list_type === listFilter.value),
  ),
);

/** 字典集条目：独立卡片维护，支持批量增删与文件导入。 */
const dictionaryEntries = computed(() =>
  entries.value.filter((entry) => entry.list_type === 'dictionary'),
);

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
      api.get<Page<ListEntryView>>('/admin/lists'),
    ]);
    assets.value = assetPage.items;
    entries.value = entryPage.items;
  } catch (caught) {
    error.value = caught instanceof ApiError ? caught.message : '加载失败';
  } finally {
    loading.value = false;
  }
}

/** 资产值可能是 URL；基线只按域名匹配。 */
function assetDomain(value: string): string {
  return value
    .trim()
    .toLowerCase()
    .replace(/^https?:\/\//, '')
    .split('/')[0]
    .replace(/\.$/, '');
}

function brandProfileFor(value: string): BrandProfileView | null {
  const domain = assetDomain(value);
  return (
    brandProfiles.value.find(
      (item) => item.domain === domain || item.domain.endsWith(`.${domain}`),
    ) ?? null
  );
}

function brandDomainFor(value: string): string {
  return brandProfileFor(value)?.domain ?? assetDomain(value);
}

async function loadBrandProfiles(): Promise<void> {
  brandLoading.value = true;
  brandError.value = '';
  try {
    const data = await api.get<{ items: BrandProfileView[] }>('/admin/brand-profiles');
    brandProfiles.value = data.items ?? [];
  } catch (caught) {
    brandError.value = caught instanceof ApiError ? caught.message : '品牌基线加载失败';
  } finally {
    brandLoading.value = false;
  }
}

async function captureBrand(domain: string): Promise<void> {
  brandBusy.value = domain;
  brandError.value = '';
  notice.value = '';
  try {
    const result = await api.post<BrandProfileView>('/admin/brand-profiles', { domain });
    notice.value = result.has_features
      ? `品牌基线已采集：模板 ${result.template_tokens} 项、资源 ${result.asset_tokens} 项`
      : '采集完成，但未提取到可用特征；请改用登录页或静态首页重试';
    await loadBrandProfiles();
  } catch (caught) {
    brandError.value = caught instanceof ApiError ? caught.message : '品牌基线采集失败';
  } finally {
    brandBusy.value = '';
  }
}

async function removeBrand(domain: string): Promise<void> {
  if (!globalThis.confirm(`确认删除「${domain}」的品牌基线？删除后该资产将退回仅关键词判定。`)) {
    return;
  }
  brandBusy.value = domain;
  brandError.value = '';
  try {
    await api.del(`/admin/brand-profiles/${encodeURIComponent(domain)}`, { confirm: 'true' });
    notice.value = `品牌基线已删除：${domain}`;
    await loadBrandProfiles();
  } catch (caught) {
    brandError.value = caught instanceof ApiError ? caught.message : '品牌基线删除失败';
  } finally {
    brandBusy.value = '';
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

function toggleDictionary(id: number) {
  selectedDictionaryIds.value = selectedDictionaryIds.value.includes(id)
    ? selectedDictionaryIds.value.filter((item) => item !== id)
    : [...selectedDictionaryIds.value, id];
}

function toggleAllDictionary() {
  const ids = dictionaryEntries.value.filter((item) => item.editable !== false).map((item) => item.id);
  selectedDictionaryIds.value =
    selectedDictionaryIds.value.length === ids.length ? [] : ids;
}

async function addDictionaryBatch() {
  const values = dictionaryForm.value.values
    .split(/\r?\n/)
    .map((item) => item.trim())
    .filter(Boolean);
  if (values.length === 0) {
    error.value = '请先输入至少一条字典内容';
    return;
  }
  busy.value = true;
  notice.value = '';
  try {
    const result = await api.post<{ added: number; skipped: number; invalid: number }>(
      '/admin/lists/batch',
      { list_type: 'dictionary', values, reason: dictionaryForm.value.reason.trim() },
    );
    notice.value = `字典集已新增 ${result.added} 条，跳过重复 ${result.skipped} 条，非法 ${result.invalid} 条`;
    dictionaryForm.value = { values: '', reason: '' };
  } catch (caught) {
    error.value = caught instanceof ApiError ? caught.message : '批量新增失败';
  } finally {
    busy.value = false;
    await load();
  }
}

async function removeDictionaryBatch() {
  const ids = selectedDictionaryIds.value;
  if (ids.length === 0) {
    error.value = '请先勾选要删除的字典条目';
    return;
  }
  if (!globalThis.confirm(`确认删除选中的 ${ids.length} 条字典条目？`)) return;
  busy.value = true;
  try {
    const result = await api.post<{ deleted: number; missing: number }>(
      `/admin/lists/batch-delete?confirm=true`,
      { ids },
    );
    notice.value = `已删除 ${result.deleted} 条字典条目`;
    selectedDictionaryIds.value = [];
  } catch (caught) {
    error.value = caught instanceof ApiError ? caught.message : '批量删除失败';
  } finally {
    busy.value = false;
    await load();
  }
}

function pickDictionaryFile(event: Event) {
  const input = event.target as HTMLInputElement;
  dictionaryFile.value = input.files?.[0] ?? null;
  importNotice.value = '';
}

async function uploadDictionary(dryRun: boolean) {
  const file = dictionaryFile.value;
  if (!file) {
    error.value = '请先选择要上传的 .txt / .csv / .json 文件';
    return;
  }
  busy.value = true;
  importNotice.value = '';
  error.value = '';
  try {
    const form = new FormData();
    form.append('file', file);
    form.append('list_type', 'dictionary');
    form.append('dry_run', String(dryRun));
    form.append('reason', dictionaryForm.value.reason.trim());
    // 直接走 fetch 是为了让浏览器自动带 multipart 边界；但凭据与 CSRF 仍必须
    // 与共享 ApiClient 保持一致，否则企业构建（强制登录）下上传会被 401/403 拒绝。
    const csrf = getCsrfToken();
    const response = await fetch(apiUrl('/admin/lists/import'), {
      method: 'POST',
      body: form,
      credentials: 'same-origin',
      headers: csrf ? { 'X-CSRF-Token': csrf } : undefined,
    });
    const text = await response.text();
    let payload: {
      error?: { message?: string };
      dry_run?: boolean;
      total?: number;
      added?: number;
      skipped?: number;
    } = {};
    try {
      payload = text ? (JSON.parse(text) as typeof payload) : {};
    } catch {
      payload = {};
    }
    if (response.status === 401) {
      globalThis.dispatchEvent?.(new CustomEvent('truesight:unauthorized'));
    }
    if (!response.ok) throw new Error(payload.error?.message || `上传失败（HTTP ${response.status}）`);
    importNotice.value = payload.dry_run
      ? `预览：共 ${payload.total} 条，可新增 ${payload.added} 条，已存在 ${payload.skipped} 条（未写入）`
      : `已导入：新增 ${payload.added} 条，跳过 ${payload.skipped} 条`;
    if (!payload.dry_run) {
      dictionaryFile.value = null;
      await load();
    }
  } catch (caught) {
    error.value = caught instanceof Error ? caught.message : '上传失败';
  } finally {
    busy.value = false;
  }
}

// KeepAlive 每次回到本页刷新名单与品牌基线；表单草稿与行内编辑状态保持不变。
onActivated(() => {
  void load();
  void loadBrandProfiles();
});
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
    <p v-if="brandError" class="bad">{{ brandError }}</p>
    <p class="notice">
      受保护资产同时是白名单成员与品牌基准：可以停用（保留在册、随时恢复），
      也可以删除（需二次确认）。删除后该域名不再被视为自家资产，审计里会保留删除前快照。
      所有改动都会立即失效名单缓存，goto 下一个请求即读到新名单。
      「品牌基线」会抓取官方登录页的模板、资源与图标哈希，用于识别复制品牌身份的仿冒站；
      未采集基线时，检测退回仅关键词判定。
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
          <th>品牌基线</th>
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
          <td>
            <template v-if="brandProfileFor(asset.value)">
              <span class="badge ok">已采集</span>
              <button
                class="ghost small"
                type="button"
                :disabled="busy || brandBusy !== ''"
                @click="captureBrand(brandDomainFor(asset.value))"
              >
                {{ brandBusy === brandDomainFor(asset.value) ? '采集中…' : '更新' }}
              </button>
              <button
                class="ghost small danger"
                type="button"
                :disabled="busy || brandBusy !== ''"
                @click="removeBrand(brandDomainFor(asset.value))"
              >
                删除
              </button>
            </template>
            <template v-else>
              <span class="badge muted">未采集</span>
              <button
                class="ghost small"
                type="button"
                :disabled="busy || brandBusy !== '' || !asset.enabled"
                @click="captureBrand(assetDomain(asset.value))"
              >
                {{ brandBusy === assetDomain(asset.value) ? '采集中…' : '采集' }}
              </button>
            </template>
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
          <td colspan="7">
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
            <input v-model="assetForm.label" type="text" placeholder="示例品牌" />
          </label>
          <label>
            <span>品牌关键词（逗号分隔）</span>
            <input v-model="assetForm.keywords" type="text" placeholder="示例, 示例品牌, 会员" />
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
    <h3>黑白名单</h3>
    <div class="toolbar" style="margin-bottom: 12px">
      <label style="margin: 0; min-width: 180px">
        <span>按类别过滤</span>
        <select v-model="listFilter">
          <option value="all">全部</option>
          <option value="whitelist">白名单</option>
          <option value="blacklist">黑名单</option>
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
        <tr v-for="entry in listEntries" :key="entry.id">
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
        <tr v-if="listEntries.length === 0">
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

  <section class="panel">
    <h3>字典集</h3>
    <p class="subtle">
      字典集用于形近生成与语义匹配，与黑白名单分开维护；支持逐行批量添加、勾选批量删除，
      以及上传 .txt / .csv / .json 文件（先预览、再导入）。
    </p>
    <p v-if="importNotice" class="ok">{{ importNotice }}</p>

    <div class="form-grid" style="margin-bottom: 12px">
      <label style="grid-column: 1 / -1">
        <span>批量内容（每行一条）</span>
        <textarea
          v-model="dictionaryForm.values"
          rows="5"
          placeholder="示例品牌&#10;示例品牌登录&#10;会员中心"
        />
      </label>
      <label>
        <span>理由（可选）</span>
        <input v-model="dictionaryForm.reason" type="text" placeholder="业务补充" />
      </label>
      <div class="form-actions">
        <button
          class="primary"
          :class="{ loading: busy }"
          type="button"
          :disabled="busy"
          @click="addDictionaryBatch"
        >
          批量添加
        </button>
      </div>
    </div>

    <div class="toolbar" style="margin-bottom: 12px">
      <input type="file" accept=".txt,.csv,.json" @change="pickDictionaryFile" />
      <span class="muted">{{ dictionaryFile?.name || '未选择文件' }}</span>
      <button class="ghost small" type="button" :disabled="busy" @click="uploadDictionary(true)">
        预览
      </button>
      <button
        class="primary small"
        :class="{ loading: busy }"
        type="button"
        :disabled="busy"
        @click="uploadDictionary(false)"
      >
        导入
      </button>
      <button
        class="ghost small danger"
        type="button"
        :disabled="busy || selectedDictionaryIds.length === 0"
        @click="removeDictionaryBatch"
      >
        删除选中（{{ selectedDictionaryIds.length }}）
      </button>
    </div>

    <table>
      <thead>
        <tr>
          <th style="width: 44px">
            <input
              type="checkbox"
              :checked="
                dictionaryEntries.length > 0 &&
                selectedDictionaryIds.length === dictionaryEntries.length
              "
              @change="toggleAllDictionary"
            />
          </th>
          <th>值</th>
          <th>理由</th>
          <th>状态</th>
          <th>操作</th>
        </tr>
      </thead>
      <tbody>
        <tr v-for="entry in dictionaryEntries" :key="entry.id">
          <td>
            <input
              type="checkbox"
              :checked="selectedDictionaryIds.includes(entry.id)"
              @change="toggleDictionary(entry.id)"
            />
          </td>
          <td>{{ entry.value }}</td>
          <td class="muted">{{ entry.reason || '—' }}</td>
          <td>
            <span class="badge" :class="entry.enabled ? 'ok' : 'muted'">
              {{ entry.enabled ? '生效中' : '已停用' }}
            </span>
          </td>
          <td>
            <button
              class="ghost small danger"
              type="button"
              :disabled="busy"
              @click="removeEntry(entry)"
            >
              删除
            </button>
          </td>
        </tr>
        <tr v-if="dictionaryEntries.length === 0">
          <td colspan="5">
            <LoadingBlock v-if="loading" compact text="正在加载字典集…" />
            <span v-else class="muted">字典集为空，可在上方批量添加或上传文件。</span>
          </td>
        </tr>
      </tbody>
    </table>
  </section>
</template>
