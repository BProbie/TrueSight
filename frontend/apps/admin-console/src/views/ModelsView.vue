<script setup lang="ts">
/**
 * 管理后台「模型」页：供应商 CRUD 与当前路由视图。
 *
 * 密钥规则（页面内明示）：
 * * 只能写入，不能读回：接口永远只返回遮蔽值（`sk-***xxxx`）；
 * * 密钥在本机加密后入库（Fernet），不上传任何第三方；
 * * 更新时留空表示不轮换密钥。
 */
import { onMounted, ref } from 'vue';

import { ApiError, api, type AssemblyView, type ModelsPage } from '@truesight/shared';

const page = ref<ModelsPage | null>(null);
const error = ref('');
const notice = ref('');
const busy = ref(false);

const form = ref({
  name: '',
  base_url: '',
  api_key: '',
  priority: 0,
  models: '',
});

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
  try {
    page.value = await api.get<ModelsPage>('/admin/models');
  } catch (caught) {
    error.value = caught instanceof ApiError ? caught.message : '加载失败';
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
      purpose_models: parseModels(form.value.models),
      priority: Number(form.value.priority) || 0,
    });
    notice.value = '供应商已保存（密钥已本地加密）';
    form.value = { name: '', base_url: '', api_key: '', priority: 0, models: '' };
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

onMounted(load);
</script>

<template>
  <section class="panel">
    <div class="row">
      <h2 style="flex: 1 1 300px; margin: 0">模型供应商</h2>
      <div style="flex: 0 0 auto">
        <button class="ghost" type="button" @click="load">刷新</button>
        <button class="primary" type="button" :disabled="busy" @click="reload">
          重新装配
        </button>
      </div>
    </div>
    <p v-if="error" class="bad">{{ error }}</p>
    <p v-if="notice" class="ok">{{ notice }}</p>
    <p class="notice">
      密钥只可写入、不可读回；响应中永远是遮蔽值。重新装配会把数据库里的供应商
      热切换到报告生成链，无需重启服务。
    </p>
  </section>

  <template v-if="page">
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
          <tr v-for="provider in page.providers" :key="provider.name">
            <td>{{ provider.name }}</td>
            <td class="muted">{{ provider.base_url }}</td>
            <td class="muted">{{ provider.api_key || '—' }}</td>
            <td>{{ provider.priority }}</td>
            <td>
              <span class="badge" :class="provider.enabled ? 'ok' : 'muted'">
                {{ provider.enabled ? '启用' : '停用' }}
              </span>
            </td>
            <td>
              <button
                class="ghost"
                type="button"
                :disabled="busy"
                @click="toggleProvider(provider.name, !provider.enabled)"
              >
                {{ provider.enabled ? '停用' : '启用' }}
              </button>
              <button
                class="ghost"
                type="button"
                :disabled="busy"
                @click="removeProvider(provider.name)"
              >
                删除
              </button>
            </td>
          </tr>
          <tr v-if="page.providers.length === 0">
            <td colspan="6" class="muted">尚未配置供应商。</td>
          </tr>
        </tbody>
      </table>
    </section>

    <section class="panel">
      <h3>新增供应商</h3>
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
      <label>
        <span>分工 → 模型（每行一条，例如 REPORT=Qwen/Qwen2.5-7B-Instruct）</span>
        <textarea v-model="form.models" rows="4" placeholder="REPORT=Qwen/Qwen2.5-7B-Instruct" />
      </label>
      <button class="primary" type="button" :disabled="busy" @click="createProvider">
        保存供应商
      </button>
    </section>
  </template>
</template>
