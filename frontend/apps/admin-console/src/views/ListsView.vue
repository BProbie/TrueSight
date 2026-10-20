<script setup lang="ts">
/**
 * 管理后台「名单」页：受保护资产 + 黑白名单 / 词典集。
 *
 * 与后端语义一致的两条约束在此明示：
 * * 受保护资产**只能停用、不能删除**（它同时是白名单成员与品牌基准）；
 * * 任何改动立即生效（后端会主动失效名单快照缓存），无需重启。
 */
import { onMounted, ref } from 'vue';

import { ApiError, api, formatTime, type AssetView, type ListEntryView, type Page } from '@truesight/shared';

const assets = ref<AssetView[]>([]);
const entries = ref<ListEntryView[]>([]);
const error = ref('');
const notice = ref('');
const busy = ref(false);

const assetForm = ref({ value: '', label: '', keywords: '' });
const entryForm = ref({ list_type: 'blacklist', value: '', reason: '' });
const filter = ref('');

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
  try {
    const [assetPage, entryPage] = await Promise.all([
      api.get<Page<AssetView>>('/admin/assets'),
      api.get<Page<ListEntryView>>('/admin/lists', { list_type: filter.value || undefined }),
    ]);
    assets.value = assetPage.items;
    entries.value = entryPage.items;
  } catch (caught) {
    error.value = caught instanceof ApiError ? caught.message : '加载失败';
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

async function removeEntry(entry: ListEntryView) {
  busy.value = true;
  try {
    await api.del(`/admin/lists/${entry.id}`);
    notice.value = `已删除：${entry.value}`;
  } catch (caught) {
    error.value = caught instanceof ApiError ? caught.message : '删除失败';
  } finally {
    busy.value = false;
    await load();
  }
}

onMounted(load);
</script>

<template>
  <section class="panel">
    <div class="row">
      <h2 style="flex: 1 1 300px; margin: 0">名单维护</h2>
      <div style="flex: 0 0 auto">
        <button class="ghost" type="button" @click="load">刷新</button>
      </div>
    </div>
    <p v-if="error" class="bad">{{ error }}</p>
    <p v-if="notice" class="ok">{{ notice }}</p>
    <p class="notice">
      受保护资产同时是白名单成员与品牌基准，因此**只能停用、不能删除**；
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
            <button
              v-if="asset.enabled"
              class="ghost"
              type="button"
              :disabled="busy"
              @click="disableAsset(asset)"
            >
              停用
            </button>
            <button v-else class="ghost" type="button" :disabled="busy" @click="enableAsset(asset)">
              启用
            </button>
          </td>
        </tr>
        <tr v-if="assets.length === 0">
          <td colspan="6" class="muted">尚未登记受保护资产。</td>
        </tr>
      </tbody>
    </table>

    <h3>新增资产</h3>
    <div class="row">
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
      <div style="flex: 0 0 auto">
        <button class="primary" type="button" :disabled="busy" @click="addAsset">加入名单</button>
      </div>
    </div>
  </section>

  <section class="panel">
    <h3>黑白名单 / 词典集</h3>
    <div class="row">
      <label>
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
          <td>{{ entry.value }}</td>
          <td class="muted">{{ entry.reason || '—' }}</td>
          <td class="muted">{{ entry.expires_at ? formatTime(entry.expires_at) : '长期' }}</td>
          <td>
            <span class="badge" :class="entry.enabled ? 'ok' : 'muted'">
              {{ entry.enabled ? '生效中' : '已停用' }}
            </span>
          </td>
          <td>
            <button class="ghost" type="button" :disabled="busy" @click="removeEntry(entry)">
              删除
            </button>
          </td>
        </tr>
        <tr v-if="entries.length === 0">
          <td colspan="6" class="muted">当前类别下没有条目。</td>
        </tr>
      </tbody>
    </table>

    <h3>新增条目</h3>
    <div class="row">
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
      <div style="flex: 0 0 auto">
        <button class="primary" type="button" :disabled="busy" @click="addEntry">加入名单</button>
      </div>
    </div>
  </section>
</template>
