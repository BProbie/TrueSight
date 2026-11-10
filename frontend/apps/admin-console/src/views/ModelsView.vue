<script setup lang="ts">
/**
 * 管理后台「模型」页：供应商 CRUD 与当前路由视图。
 *
 * 密钥规则（页面内明示）：
 * * 只能写入，不能读回：接口永远只返回遮蔽值（`sk-***xxxx`）；
 * * 密钥在本机加密后入库（Fernet），不上传任何第三方；
 * * 更新时留空表示不轮换密钥。
 */
import { computed, onActivated, ref } from 'vue';

import { ApiError, api, type AssemblyView, type ModelsPage } from '@truesight/shared';

import LoadingBlock from '../components/LoadingBlock.vue';

/** 合法分工与中文标签（与后端 ``LlmPurpose`` 一致）。 */
const PURPOSES = ['VISION', 'SOURCE', 'TEXT', 'REPORT', 'GENERAL'] as const;
const PURPOSE_LABELS: Record<string, string> = {
  VISION: '图像识别',
  SOURCE: '源码分析',
  TEXT: '文本研判',
  REPORT: '报告生成',
  GENERAL: '兜底分工',
};

const page = ref<ModelsPage | null>(null);
const error = ref('');
const notice = ref('');
const loading = ref(false);
const busy = ref(false);

const form = ref<{
  name: string;
  base_url: string;
  api_key: string;
  priority: number;
  models: Record<string, string>;
}>({
  name: '',
  base_url: '',
  api_key: '',
  priority: 0,
  models: {},
});

// 供应商编辑：行内展开，名称不可改（它是后端路由与审计里的稳定标识）。
const editingName = ref('');
const editForm = ref<{
  base_url: string;
  api_key: string;
  priority: number;
  notes: string;
  enabled: boolean;
  models: Record<string, string>;
}>({
  base_url: '',
  api_key: '',
  priority: 0,
  notes: '',
  enabled: true,
  models: {},
});

/** 已出现过的模型名，作为输入框的下拉建议；仍允许手输新模型。 */
const modelOptions = computed(() => {
  const names = new Set<string>();
  for (const provider of page.value?.providers ?? []) {
    for (const name of Object.values(provider.purpose_models ?? {})) {
      if (name) names.add(name);
    }
  }
  for (const source of [form.value.models, editForm.value.models]) {
    for (const name of Object.values(source)) {
      if (name) names.add(name);
    }
  }
  return [...names].sort((a, b) => a.localeCompare(b));
});

/** 只提交非空分工；空值代表「不配置该分工」。 */
function cleanPurposeModels(models: Record<string, string>): Record<string, string> {
  return Object.fromEntries(
    Object.entries(models)
      .map(([key, value]) => [key, String(value ?? '').trim()] as const)
      .filter(([, value]) => Boolean(value)),
  );
}

function startEdit(provider: ModelsPage['providers'][number]) {
  editingName.value = provider.name;
  editForm.value = {
    base_url: provider.base_url,
    api_key: '',
    priority: provider.priority,
    notes: provider.notes,
    enabled: provider.enabled,
    models: { ...provider.purpose_models },
  };
}

function cancelEdit() {
  editingName.value = '';
}

async function saveProvider() {
  if (!editingName.value) return;
  busy.value = true;
  error.value = '';
  notice.value = '';
  try {
    const payload: Record<string, unknown> = {
      base_url: editForm.value.base_url.trim(),
      priority: Number(editForm.value.priority) || 0,
      notes: editForm.value.notes,
      enabled: editForm.value.enabled,
      purpose_models: cleanPurposeModels(editForm.value.models),
    };
    // 留空表示不轮换密钥：显式不传字段，避免把遮蔽值当新密钥写回。
    if (editForm.value.api_key) payload.api_key = editForm.value.api_key;
    await api.put(`/admin/models/${encodeURIComponent(editingName.value)}`, payload);
    notice.value = `已更新供应商：${editingName.value}`;
    cancelEdit();
  } catch (caught) {
    error.value = caught instanceof ApiError ? caught.message : '更新失败';
  } finally {
    busy.value = false;
    await load();
  }
}

function parseModels(raw: string): Record<string, string> {
  const result: Record<string, string> = {};
  for (const line of raw.split('\n')) {
    const [key, ...rest] = line.split('=');
    const value = rest.join('=').trim();
    if (key && value) result[key.trim().toUpperCase()] = value;
  }
  return result;
}

async function load() {
  error.value = '';
  loading.value = true;
  try {
    page.value = await api.get<ModelsPage>('/admin/models');
  } catch (caught) {
    error.value = caught instanceof ApiError ? caught.message : '加载失败';
  } finally {
    loading.value = false;
  }
}

async function createProvider() {
  busy.value = true;
  notice.value = '';
  try {
    await api.post('/admin/models', {
      name: form.value.name.trim(),
      base_url: form.value.base_url.trim(),
      api_key: form.value.api_key,
      purpose_models: cleanPurposeModels(form.value.models),
      priority: Number(form.value.priority) || 0,
    });
    notice.value = '供应商已保存（密钥已本地加密）';
    form.value = { name: '', base_url: '', api_key: '', priority: 0, models: {} };
  } catch (caught) {
    error.value = caught instanceof ApiError ? caught.message : '保存失败';
  } finally {
    busy.value = false;
    await load();
  }
}

async function toggleProvider(name: string, enabled: boolean) {
  busy.value = true;
  try {
    await api.put(`/admin/models/${encodeURIComponent(name)}`, { enabled });
    notice.value = `已${enabled ? '启用' : '停用'}：${name}`;
  } catch (caught) {
    error.value = caught instanceof ApiError ? caught.message : '更新失败';
  } finally {
    busy.value = false;
    await load();
  }
}

async function removeProvider(name: string) {
  busy.value = true;
  try {
    await api.del(`/admin/models/${encodeURIComponent(name)}`);
    notice.value = `已删除：${name}`;
  } catch (caught) {
    error.value = caught instanceof ApiError ? caught.message : '删除失败';
  } finally {
    busy.value = false;
    await load();
  }
}

async function reload() {
  busy.value = true;
  try {
    const assembly = await api.post<AssemblyView>('/admin/models/reload');
    notice.value = assembly.available
      ? `已重新装配：${assembly.loaded.join('、')}`
      : '数据库暂无可用供应商，保留现有注册表（报告将走规则模板兜底）';
  } catch (caught) {
    error.value = caught instanceof ApiError ? caught.message : '重新装配失败';
  } finally {
    busy.value = false;
    await load();
  }
}

// KeepAlive 每次回到本页刷新供应商列表；未提交的输入草稿保持不变。
onActivated(load);
</script>

<template>
  <section class="panel">
    <div class="page-head">
      <div>
        <h2>模型供应商</h2>
        <p class="subtle">密钥只可写入、不可读回；重新装配会把数据库配置热切换到报告生成链。</p>
      </div>
      <div class="toolbar">
        <span v-if="loading && page" class="badge muted">刷新中…</span>
        <button
          class="ghost"
          :class="{ loading }"
          type="button"
          :disabled="loading || busy"
          @click="load"
        >
          刷新
        </button>
        <button
          class="primary"
          :class="{ loading: busy }"
          type="button"
          :disabled="busy || loading"
          @click="reload"
        >
          重新装配
        </button>
      </div>
    </div>
    <p v-if="error" class="bad">{{ error }}</p>
    <p v-if="notice" class="ok">{{ notice }}</p>
    <p class="notice">
      响应中密钥永远是遮蔽值（<code>sk-***xxxx</code>）；数据库里存的是本地加密密文，
      不会上传任何第三方。
    </p>
    <LoadingBlock v-if="!page && loading" text="正在加载模型供应商…" />
  </section>

  <template v-if="page">
    <section v-if="!page.guidance.available" class="panel">
      <h3 class="warn">需要先配置 AI</h3>
      <p>{{ page.guidance.message }}</p>
      <ol>
        <li v-for="step in page.guidance.steps" :key="step">{{ step }}</li>
      </ol>
      <table>
        <thead>
          <tr>
            <th>依赖 AI 的功能</th>
            <th>分工</th>
            <th>未配置时的行为（明确降级）</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="feature in page.guidance.features" :key="feature.key">
            <td>{{ feature.label }}</td>
            <td class="muted">{{ feature.purpose }}</td>
            <td class="muted">{{ feature.without_ai }}</td>
          </tr>
        </tbody>
      </table>
    </section>

    <section v-else-if="page.guidance.missing_purposes.length" class="panel">
      <h3>AI 已可用，仍有分工缺失</h3>
      <p class="notice">{{ page.guidance.message }}</p>
      <ul>
        <li v-for="message in page.guidance.fallbacks" :key="message" class="muted">
          {{ message }}
        </li>
      </ul>
    </section>

    <section class="panel">
      <h3>分工说明</h3>
      <p class="muted">
        分工名是后端路由用的固定键；下表说明每个分工「做什么」以及是否建议配置。
      </p>
      <table>
        <thead>
          <tr>
            <th style="width: 26%">分工</th>
            <th>作用</th>
            <th style="width: 14%">建议</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="item in page.purpose_guide" :key="item.key">
            <td>
              {{ item.label }}
              <div class="muted">{{ item.key }}</div>
            </td>
            <td>{{ item.description }}</td>
            <td>
              <span v-if="item.recommended" class="badge ok">建议配置</span>
              <span v-else class="muted">可选</span>
            </td>
          </tr>
        </tbody>
      </table>
    </section>

    <section class="panel">
      <h3>当前路由（装配结果）</h3>
      <p class="muted">
        已装载：{{ page.assembly.loaded.join('、') || '（无）' }} · 超时 {{
          page.assembly.timeout_seconds
        }}
        秒 · 合法分工：{{ page.purposes.join(' / ') }}
      </p>
      <table>
        <thead>
          <tr>
            <th>供应商</th>
            <th>已配置分工 → 模型</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="(routes, provider) in page.assembly.routes" :key="provider">
            <td>{{ provider }}</td>
            <td class="muted">
              <span v-for="(model, purpose) in routes" :key="purpose">
                {{ purpose }} → {{ model }}<br />
              </span>
            </td>
          </tr>
          <tr v-if="Object.keys(page.assembly.routes).length === 0">
            <td colspan="2" class="muted">暂无已装载供应商。</td>
          </tr>
        </tbody>
      </table>
      <table v-if="page.assembly.skipped.length">
        <thead>
          <tr>
            <th>已跳过</th>
            <th>原因</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="item in page.assembly.skipped" :key="item.name">
            <td>{{ item.name }}</td>
            <td class="warn">{{ item.reason }}</td>
          </tr>
        </tbody>
      </table>
    </section>

    <section class="panel">
      <h3>供应商清单</h3>
      <table>
        <thead>
          <tr>
            <th>名称</th>
            <th>接口地址</th>
            <th>密钥</th>
            <th>优先级</th>
            <th>状态</th>
            <th>操作</th>
          </tr>
        </thead>
        <tbody>
          <template v-for="provider in page.providers" :key="provider.name">
            <tr :class="{ 'row-expanded': editingName === provider.name }">
              <td>
                {{ provider.name }}
                <div v-if="provider.notes" class="muted">{{ provider.notes }}</div>
              </td>
              <td class="muted">{{ provider.base_url }}</td>
              <td class="muted">{{ provider.api_key || '—' }}</td>
              <td>{{ provider.priority }}</td>
              <td>
                <span class="badge" :class="provider.enabled ? 'ok' : 'muted'">
                  {{ provider.enabled ? '启用' : '停用' }}
                </span>
              </td>
              <td>
                <div class="toolbar">
                  <button class="ghost small" type="button" :disabled="busy" @click="startEdit(provider)">
                    {{ editingName === provider.name ? '编辑中' : '编辑' }}
                  </button>
                  <button
                    class="ghost small"
                    type="button"
                    :disabled="busy"
                    @click="toggleProvider(provider.name, !provider.enabled)"
                  >
                    {{ provider.enabled ? '停用' : '启用' }}
                  </button>
                  <button
                    class="ghost small danger"
                    type="button"
                    :disabled="busy"
                    @click="removeProvider(provider.name)"
                  >
                    删除
                  </button>
                </div>
              </td>
            </tr>
            <tr v-if="editingName === provider.name" class="detail-row">
              <td colspan="6">
                <div class="inline-detail">
                  <div class="form-grid">
                    <label>
                      <span>接口地址</span>
                      <input v-model="editForm.base_url" type="url" />
                    </label>
                    <label>
                      <span>API 密钥（留空表示不轮换）</span>
                      <input
                        v-model="editForm.api_key"
                        type="password"
                        placeholder="留空保持现有密钥"
                        autocomplete="off"
                      />
                    </label>
                    <label>
                      <span>优先级（越大越优先）</span>
                      <input v-model.number="editForm.priority" type="number" min="-100" max="100" />
                    </label>
                    <label>
                      <span>状态</span>
                      <select v-model="editForm.enabled">
                        <option :value="true">启用</option>
                        <option :value="false">停用</option>
                      </select>
                    </label>
                    <label style="grid-column: 1 / -1">
                      <span>备注</span>
                      <input v-model="editForm.notes" type="text" />
                    </label>
                    <div style="grid-column: 1 / -1">
                      <span>分工 → 模型（同一个模型可填到多个分工）</span>
                      <div v-for="purpose in PURPOSES" :key="purpose" class="purpose-row">
                        <span class="badge muted">{{ PURPOSE_LABELS[purpose] }}</span>
                        <input
                          v-model="editForm.models[purpose]"
                          list="model-name-options"
                          type="text"
                          :placeholder="`选择或输入 ${PURPOSE_LABELS[purpose]} 模型名`"
                        />
                      </div>
                    </div>
                  </div>
                  <div class="detail-actions">
                    <button
                      class="primary small"
                      :class="{ loading: busy }"
                      type="button"
                      :disabled="busy"
                      @click="saveProvider"
                    >
                      保存修改
                    </button>
                    <button class="ghost small" type="button" :disabled="busy" @click="cancelEdit">
                      取消
                    </button>
                  </div>
                  <p class="notice">保存后需点击右上角「重新装配」才会让路由立即切换。</p>
                </div>
              </td>
            </tr>
          </template>
          <tr v-if="page.providers.length === 0">
            <td colspan="6" class="muted">尚未配置供应商。</td>
          </tr>
        </tbody>
      </table>
    </section>

    <section class="panel">
      <h3>新增供应商</h3>
      <div class="form-grid">
        <label>
          <span>名称（唯一标识）</span>
          <input v-model="form.name" type="text" placeholder="siliconflow" />
        </label>
        <label>
          <span>OpenAI 兼容接口地址</span>
          <input v-model="form.base_url" type="url" placeholder="https://api.siliconflow.cn/v1" />
        </label>
        <label>
          <span>API 密钥（本地加密存储，不会回显）</span>
          <input v-model="form.api_key" type="password" placeholder="sk-..." autocomplete="off" />
        </label>
        <label>
          <span>优先级（越大越优先）</span>
          <input v-model.number="form.priority" type="number" min="-100" max="100" />
        </label>
        <div style="grid-column: 1 / -1">
          <span>分工 → 模型（同一个模型可填到多个分工）</span>
          <div v-for="purpose in PURPOSES" :key="purpose" class="purpose-row">
            <span class="badge muted">{{ PURPOSE_LABELS[purpose] }}</span>
            <input
              v-model="form.models[purpose]"
              list="model-name-options"
              type="text"
              :placeholder="`选择或输入 ${PURPOSE_LABELS[purpose]} 模型名`"
            />
          </div>
        </div>
        <datalist id="model-name-options">
          <option v-for="name in modelOptions" :key="name" :value="name" />
        </datalist>
        <p class="notice" style="grid-column: 1 / -1">
          各分工的作用见上方「分工说明」。只打算接一个模型时，填 GENERAL 即可覆盖全部分工；
          报告生成建议至少单独配置 REPORT。留空表示该分工不配置。
        </p>
        <div class="form-actions">
          <button
            class="primary"
            :class="{ loading: busy }"
            type="button"
            :disabled="busy"
            @click="createProvider"
          >
            保存供应商
          </button>
        </div>
      </div>
    </section>
  </template>
</template>
