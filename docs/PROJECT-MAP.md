# 项目结构与依赖地图

> 目的：**先看树，再看依赖方向，最后知道改哪里**。
> 能力边界看 [STATUS](STATUS.md)，实现取舍看 [IMPLEMENTATION](IMPLEMENTATION.md)，
> 计划与进度看 [ROADMAP](ROADMAP.md)。

## 一、根目录（L0）

| 目录 / 文件 | 职责 | 关键入口 | 不该放什么 |
| --- | --- | --- | --- |
| `server/` | FastAPI 服务、检测引擎、数据库、调度与测试 | `app/main.py`、`run_server.py` | 前端源码、部署编排 |
| `frontend/` | Vue 3 三前端与共享包 | `apps/*/src/`、`packages/shared/src/` | 后端业务规则 |
| `deploy/` | Dockerfile、Compose、Nginx 示例 | `Dockerfile`、`docker-compose.yml` | 运行期数据、真实密钥 |
| `scripts/` | 环境、启动、构建、门禁脚本 | `bootstrap.ps1`、`verify.ps1` | 一次性调试脚本 |
| `docs/` | 使用、架构、检测、部署与计划文档 | [文档索引](README.md) | 与代码不一致的「愿景」 |
| `truesight.config.json` | Logo / 端口 / 公网 / Host / 默认窗口 | `app/core/site_config.py` | 密钥、账号口令 |
| `launch.bat` / `launch.sh` | 一键启动入口 | `scripts/launch.ps1`、`scripts/run.ps1` | 业务逻辑 |

## 二、后端（L1）

| 目录 / 文件 | 职责 | 典型内容 | 依赖方向 |
| --- | --- | --- | --- |
| `app/main.py` | 应用工厂、错误信封、生命周期 | `create_app` | → api / context / core |
| `app/context.py` | 进程级依赖容器 | 数据库、评估器、服务、调度器 | → services / engine / db |
| `app/api/` | HTTP 边界 | `public/`、`local/`、`platform/`、`open/`、`deps.py` | → services / schemas |
| `app/services/` | 业务规则、事务边界、权限 | 判定、举报、取证、处置、名单、品牌基线、账号、订阅 | → engine / db / core |
| `app/engine/` | 纯检测能力 | 域名、抓取、文本、证书、品牌身份、评分、报告、证据 | → core / utils（不碰 API） |
| `app/core/` | 配置、错误、日志、降级、安全 | `config.py`、`errors.py`、`degradation.py`、`auth_guard.py` | 不依赖具体业务 |
| `app/db/` | ORM、会话、枚举 | `models.py`、`session.py`、`enums.py` | 不含业务分支 |
| `app/scheduler/` | 周期任务与执行器 | `runner.py`、`service.py` | → services / engine |
| `app/llm/` | 模型供应商注册与路由 | `registry.py`、`providers/` | → core |
| `app/schemas/` | 请求/响应模型 | `admin.py`、`common.py` | → db 枚举 |
| `app/utils/` | 无状态工具 | URL、域名、SSRF、文本 | 不依赖上层 |
| `app/web.py` | 前端静态资源挂载 | `mount_frontends` | → core / runtime |

### 2.1 检测引擎内部（L2）

| 模块 | 职责 | 关键文件 |
| --- | --- | --- |
| 编排 | 唯一评估出口；能力计划与 executed/skipped 结算 | `engine/pipeline.py`、`engine/contracts.py` |
| 域名层 | 形近生成、筛查、新域监控 | `engine/dga/` |
| 抓取层 | robots、逐跳 SSRF、跳转/体积上限、图片字节抓取 | `engine/crawler/` |
| 分析层 | 文本语义、TLS/ICP、品牌身份证据、RDAP 注册信息 | `engine/analyzers/` |
| 评分 | 分层加权、身份闸门/下限、意图分类 | `engine/scoring/` |
| AI 复核 | 灰区研判、只升不降 | `engine/judgement.py` |
| 报告 | 大模型优先、模板兜底 | `engine/reporting/` |
| 证据 | 快照、哈希、清单 | `engine/forensics/` |

### 2.2 服务层分组（L2）

| 分组 | 服务 | 说明 |
| --- | --- | --- |
| 入口编排 | `goto.py`、`report.py`、`findings.py`、`disposition.py` | 三条入口 → 命中 → 处置 |
| 检测支撑 | `lists.py`、`brand_profiles.py`、`intel.py`、`evidence.py`、`abuse.py`、`dashboard.py` | 名单快照、品牌基线、情报、证据、举报通道、态势投影 |
| 账号与商业 | `accounts.py`、`tenancy.py`、`plans.py`、`platform.py`、`announcements.py`、`test_mode.py`、`verification.py`、`settings_store.py` | B 端账号、租户、订阅、A 端、公告、服务形态 |
| 管理与工具 | `admin.py`、`list_import.py`、`log_export.py` | 后台聚合、文件导入、日志导出 |

## 三、前端（L1）

| 目录 | 职责 | 主要页面 |
| --- | --- | --- |
| `frontend/apps/web-client` | 公网入口 | 仿冒态势、提交举报、拦截提示 |
| `frontend/apps/admin-console` | B 端管理后台 | 总览、公告、名单、模型、服务、日志、设置、订阅、存储、检查、我的 |
| `frontend/apps/root-console` | A 端平台控制台（仅 internal） | 总览、租户、套餐、公告、设置、我的 |
| `frontend/packages/shared` | 三端共享契约 | API 客户端、类型、主题、头像、验证码、格式化 |

## 四、部署与脚本（L1）

| 文件 | 作用 |
| --- | --- |
| `deploy/Dockerfile`、`docker-compose.yml` | 容器化部署 |
| `deploy/nginx/truesight.conf` | 反向代理示例 |
| `deploy/.env.example`、`deploy/README.md` | 部署配置与说明 |
| `scripts/bootstrap.ps1` | 幂等准备环境（venv、依赖、`.env`） |
| `scripts/run.ps1`、`scripts/launch.ps1`、`launch.bat`、`launch.sh` | 启动与按需构建 |
| `scripts/verify.ps1` | 与 CI 一致的质量门禁 |
| `scripts/build-exe.ps1`、`scripts/build-elf.sh` | Windows / Linux 独立可执行文件 |
| `scripts/uv-sync.ps1`、`scripts/frontend-deps.*`、`scripts/venv.ps1` | 依赖同步与环境自检 |

## 五、依赖关系图

```mermaid
graph TD
    FE["三前端<br/>web / admin / root"] --> API["app/api<br/>HTTP 边界"]
    API --> CTX["app/context.py<br/>依赖容器"]
    CTX --> SVC["app/services<br/>业务规则"]
    CTX --> ENG["app/engine/pipeline.py<br/>评估编排"]
    CTX --> SCH["app/scheduler<br/>周期任务"]
    SVC --> ENG
    SVC --> DB[("SQLite / PostgreSQL")]
    SCH --> SVC
    SCH --> ENG
    ENG --> ANA["engine/analyzers<br/>文本 / 证书 / 品牌身份"]
    ENG --> DGA["engine/dga<br/>域名层"]
    ENG --> CRW["engine/crawler<br/>合规抓取"]
    ENG --> SCO["engine/scoring<br/>评分与闸门"]
    SVC --> LLM["app/llm<br/>模型路由"]
    API --> DB
    ENG --> CORE["app/core<br/>配置 / 错误 / 降级 / 日志"]
    SVC --> CORE
    API --> CORE
```

### 允许与禁止的依赖方向

| 层 | 允许依赖 | 禁止 |
| --- | --- | --- |
| `app/core` | 标准库、项目 `utils` | 依赖具体 `services` / `engine` |
| `app/engine` | `core`、`utils`、自身分析器 | 直接处理 HTTP、读请求上下文、写响应 |
| `app/services` | `engine`、`db`、`core`、`utils` | 解析 FastAPI 请求、拼 HTTP 响应 |
| `app/api` | `services`、`schemas`、`core` | 写业务规则、直接拼 ORM 查询 |
| `frontend` | HTTP 契约、共享包 | 依赖后端内部模块 |
| `deploy` / `scripts` | 命令行与配置文件 | 承载业务逻辑 |

> 已知例外：`engine/pipeline.py` 通过 `ListSnapshot` 协议读取名单快照，
> 这是「引擎不直接查库」的折中；新增类似耦合必须在代码注释与本图说明原因。

## 六、改哪里（主次索引）

1. **改检测结论**：`engine/pipeline.py` → `engine/scoring/` → 对应分析器；
2. **加一种证据**：`engine/analyzers/` + `core/degradation.py` + 评分 + 测试；
3. **改入口行为**：`services/goto.py` / `report.py` / `scheduler/runner.py`；
4. **改管理后台**：`api/local/*` + `services/admin.py` + `frontend/apps/admin-console/views/*`；
5. **改账号/订阅/A 端**：`services/accounts.py`、`plans.py`、`platform.py`；
6. **改部署/打包**：`deploy/`、`scripts/`、`run_server.py`、`core/runtime.py`。

## 七、维护约定

- 新增或删除模块时，**同时更新本图与 [ROADMAP](ROADMAP.md)**；
- 依赖方向不能反向；确需例外时在代码注释与本图写明原因；
- 本图只列「主模块」，测试结构镜像见 `server/tests/`（与 `app/` 同构）。
