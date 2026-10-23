# 部署说明

三种部署形态，按投入从小到大：

| 形态 | 适用场景 | 入口 |
| --- | --- | --- |
| 单进程 | 演示、答辩、单机试用 | `uvicorn` 同时提供接口与页面（见下） |
| 容器编排 | 一台机器上分「公网端 / 本地端」 | `docker compose -f deploy/docker-compose.yml up -d --build` |
| 反向代理 | 已有站点要接入中转 | [nginx/truesight.conf](nginx/truesight.conf) |

## 1. 单进程（最快跑起来）

```powershell
# 服务端
cd server
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
Copy-Item .env.example .env      # 填好 TRUESIGHT_SECRET_KEY

# 前端（可选：不构建也能用，只是没有页面）
cd ..\frontend
npm install
npm run build

# 启动
cd ..\server
.\.venv\Scripts\python.exe -m uvicorn app.main:create_app --factory --host 127.0.0.1 --port 8000
```

访问：

* 公网侧页面 `http://127.0.0.1:8000/`（仿冒态势 / 提交举报 / 拦截提示）
* 本地管理后台 `http://127.0.0.1:8000/admin/`（八页；仅在 `local` 模式存在）
* 接口文档仅在 `TRUESIGHT_DEBUG=true` 时开放（`/docs`）

## 2. 容器编排（公网端 / 本地端分离）

```powershell
Copy-Item deploy\.env.example deploy\.env    # 填写主密钥
docker compose -f deploy/docker-compose.yml up -d --build
```

编排后的三个容器：

| 容器 | 模式 | 说明 |
| --- | --- | --- |
| `truesight-local` | `local` | 检测引擎 + 管理后台 + 证据链，只发布到 `127.0.0.1:8000` |
| `truesight-public` | `public` | 只读脱敏：中转 / 看板 / 举报受理，独立数据卷 |
| `gateway` | — | nginx，对外唯一入口（默认 `127.0.0.1:8080`） |

**为什么公网端与本地端要分开**：这是方案「旁路式」的核心结构 —— 公网侧只拿到
脱敏投影，即使被拖库也无法还原原始证据、注册人与精确 IP；管理后台在任何情况下
都不出现在公网端。

## 3. 接入已有站点（出站链接改写）

把站点模板里的出站外链改写成中转链接：

```
https://<中转站>/api/v1/goto?from=<来源页>&to=<目的地址>
```

* 放行：`302` 直接跳到目标（用户无感）；
* 中等及以上风险：保护等级 2–4 会 `302` 到 `/gate?ticket=...`，展示明细并完成
  1 / 2 / 3 次确认后继续；5 级直接拦截，不提供继续；1 级只对高危 / 极高提示；
* 需要机器可读结论：加 `?format=json`。

详见 [nginx/truesight.conf](nginx/truesight.conf) 里的两种做法与合规提示。

## 数据与备份

| 路径 | 内容 | 是否敏感 |
| --- | --- | --- |
| `data/db/truesight.db` | 命中、任务、审计、设置、加密后的供应商密钥 | 敏感（含密文，需与主密钥一起保管） |
| `data/evidence/` | 证据链原文（HTML / 文本 / 证书 / 清单） | 敏感（含被检测站点原文） |
| `data/logs/` | 运行日志 | 一般（已脱敏，不含密钥明文） |

备份建议：停止写入后打包 `data/` 整个目录，并**单独保管主密钥**（丢失即无法解密
已入库的供应商密钥）。恢复时保持主密钥一致，否则模型配置会显示「已配置（无法解密）」。

## 上线前检查清单

1. `TRUESIGHT_SECRET_KEY` 已替换（不再是占位值）；
2. 管理后台只经内网 / 反代访问，公网侧 `TRUESIGHT_MODE=public`；
3. 周期任务与对外举报通道**默认关闭**，确认合规依据后再打开；
4. 抓取遵循 `robots.txt`（`TRUESIGHT_CRAWLER__RESPECT_ROBOTS=true`），勿因「要数据」而关掉；
5. 对外举报默认只演练（`TRUESIGHT_ABUSE__CHANNEL_MODE=dry_run`），先看几条演练留痕确认内容无误。
