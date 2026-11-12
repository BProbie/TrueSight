# TrueSight Server

TrueSight / 明鉴 的本地服务端（FastAPI）。单代码库双模式运行：

检测引擎同时服务于外链拦截、周期扫描与人工举报，三者共用同一评估器、
命中记录、证据链与处置流程。

| 模式 | 说明 |
| --- | --- |
| `local` | 完整能力：检测引擎、管理后台、本地库、证据链 |
| `public` | 仅暴露中转与只读脱敏接口，不落原始敏感数据 |

## 快速开始

```powershell
# 1. 创建虚拟环境（Python 3.12）
py -3.12 -m venv .venv

# 2. 安装依赖（含开发依赖）
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"

# 3. 准备配置
Copy-Item .env.example .env

# 4. 运行测试
.\.venv\Scripts\python.exe -m pytest

# 5. 启动服务（工厂模式，避免导入期副作用）
.\.venv\Scripts\python.exe -m uvicorn app.main:create_app --factory --reload
```

## 目录约定

```
app/
├── core/          # 配置、日志、错误、安全、分级降级
├── api/           # HTTP 路由（public 公网 / local 管理后台两组）
├── db/            # ORM 模型与会话、Alembic 迁移
├── schemas/       # Pydantic DTO（请求校验）
├── engine/        # 检测引擎（纯 Python，不依赖 FastAPI）
│   ├── dga/       # L0：形近域名生成 / 筛查 / 新域监控
│   ├── crawler/   # L1：合规抓取（robots、逐跳 SSRF、体积上限）
│   ├── analyzers/ # L1/L2：文本语义、TLS / ICP
│   ├── scoring/   # 加权评分与意图分类
│   ├── reporting/ # 研判报告（大模型优先、规则模板兜底）
│   ├── forensics/ # 证据链固定（原始性 + 完整性 + 时间戳）
│   └── pipeline.py# 评估流水线（唯一出口）
├── llm/           # 多厂商适配层与注册表装配
├── scheduler/     # 周期任务编排与 APScheduler 接线
├── services/      # 业务服务（名单、判定、举报、处置、取证、后台）
├── web.py         # 前端静态产物挂载（单进程部署用）
└── utils/         # 无状态工具（URL 规范化、SSRF 判定、熵计算）
tests/             # 与 app 结构镜像的测试（1350 项）
```

## 前端（可选）

前端在仓库的 `frontend/` 下，Vite 构建后由服务端直接挂载（缺产物也不影响接口）：

```powershell
cd frontend
npm install
npm run build          # 产出 apps/*/dist

# 由服务端挂载：公网侧 http://127.0.0.1:8000/ ，管理后台 http://127.0.0.1:8000/admin/
```

开发时可用 `npm run dev:web`（5173）/ `npm run dev:admin`（5174），两者都会把 `/api` 代理到本机 8000。

## 打包为独立可执行文件（可选）

在仓库根执行 `powershell -File scripts/build-exe.ps1`，产物为 `dist/TrueSight.exe`：
内置 Python 运行时、全部依赖与前端产物，目标机无需安装任何环境。

打包入口是 [run_server.py](run_server.py)（命令行参数 + 启动 Uvicorn）；
路径解析见 [app/core/runtime.py](app/core/runtime.py) —— 它把「可写数据目录」
（exe 旁的 `data/`）与「只读资源目录」（`_MEIPASS` 里的前端产物）分开，
因此打包后数据不会写进临时目录。详见 [docs/DEPLOYMENT.md](../docs/DEPLOYMENT.md#三独立可执行文件便携分发)。

## 接口速览

| 路径 | 模式 | 说明 |
| --- | --- | --- |
| `GET /api/v1/goto` | 全部 | 出站跳转安全中转（默认 302，`?format=json` 返回判定） |
| `GET/POST /api/v1/report` | 全部 | 人工举报受理 |
| `GET /api/v1/dashboard` | 全部 | 脱敏态势数据（只读投影表） |
| `GET/POST /api/v1/admin/*` | 仅 local | 管理后台十页（总览/公告/名单/模型/服务/日志/设置/订阅/存储/检查） |
| `GET /healthz` | 全部 | 健康检查 |

管理后台接口在 `public` 模式下**连路由都不挂载**（404），而不是靠开关遮挡。

## 铁律

1. **每个模块必须先有全部通过的测试**，才允许进入下一个模块。
2. 任何外部依赖（网络、LLM、DNS、情报源）都必须可降级，且默认在测试中被打桩。
3. 公网模式绝不落原始证据、WHOIS 注册人与精确 IP。
4. 对外举报默认只演练留痕，未经人工确认绝不发送。
