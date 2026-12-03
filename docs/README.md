# TrueSight / 明鉴 · 文档索引

这份文档集的目标是：**不用读源码，也能把项目讲清楚、跑起来、改得动**。
按「你想干什么」选入口；读完还想知道「现在到哪一步了」，直接看 [STATUS](STATUS.md)。

| 我想… | 去看 | 大概需要 |
| --- | --- | --- |
| 双击就跑起来 | [launch.bat](../launch.bat)（Windows）/ [launch.sh](../launch.sh)（Linux·macOS） | 1 分钟 |
| 5 分钟把它跑起来 | [README 快速开始](../README.md) | 5 分钟 |
| **按界面逐页学会日常使用** | [USAGE.md](USAGE.md) | 20 分钟 |
| **账号登录、套餐订阅、A 端平台与构建隔离** | [PLATFORM.md](PLATFORM.md) | 20 分钟 |
| 看懂它整体怎么运作 | [ARCHITECTURE.md](ARCHITECTURE.md) | 15 分钟 |
| **看清模块层级、依赖方向与改哪里** | [PROJECT-MAP.md](PROJECT-MAP.md) | 10 分钟 |
| **知道已完成、待做与明确不做** | [ROADMAP.md](ROADMAP.md) | 10 分钟 |
| **深入代码：关键设计、实现细节与踩坑** | [IMPLEMENTATION.md](IMPLEMENTATION.md) | 30 分钟 |
| 搞清检测能力与评分怎么定 | [DETECTION.md](DETECTION.md) | 20 分钟 |
| **知道现在有什么、哪些没做、边界在哪** | [STATUS.md](STATUS.md) | 10 分钟 |
| **看懂算法公式与标定逻辑** | [ALGORITHMS.md](ALGORITHMS.md) | 20 分钟 |
| **看清看得见与看不见的全流程** | [FLOWS.md](FLOWS.md) | 15 分钟 |
| **了解背景、创新点与不足** | [INNOVATIONS.md](INNOVATIONS.md) | 10 分钟 |
| **搞清信任边界、威胁模型与安全控制** | [SECURITY-ARCHITECTURE.md](SECURITY-ARCHITECTURE.md) | 20 分钟 |
| **看攻击者怎么绕、我们怎么防** | [ANTI-BYPASS.md](ANTI-BYPASS.md) | 20 分钟 |
| **把服务安全地放到真实网络** | [HARDENING.md](HARDENING.md) | 15 分钟 |
| **为二期加能力 / 数据源 / 接口** | [EXTENSIBILITY.md](EXTENSIBILITY.md) | 20 分钟 |
| 调用接口 / 联调前端 | [API.md](API.md) | 15 分钟 |
| 了解数据怎么存、隐私怎么保 | [DATA-AND-PRIVACY.md](DATA-AND-PRIVACY.md) | 15 分钟 |
| 上手改代码 / 加一个能力 | [DEVELOPMENT.md](DEVELOPMENT.md) | 20 分钟 |
| 部署到服务器 / 制作 Windows/Linux 可执行文件 | [DEPLOYMENT.md](DEPLOYMENT.md) | 15 分钟 |
| 准备答辩 / 回应追问 | [FAQ.md](FAQ.md) | 10 分钟 |
| 让 AI 编码代理接手这个仓库 | [AGENTS.md](../AGENTS.md) | 5 分钟 |

## 这个项目是什么

一句话：**一套面向品牌与机构的仿冒检测防护系统**，覆盖仿冒站点发现、判定、取证与处置。
三条入口（外链拦截 / 周期扫描 / 人工举报）把线索送进同一套检测引擎，
经域名、内容、证书、备案与可选的 AI 灰区复核给出可解释的风险结论，
再由取证、研判报告、举报留痕与脱敏态势完成闭环。

三个关键词决定了它的所有设计：

* **多入口、一套引擎** —— 外链拦截是最低延迟的旁路入口（不改站点源码、可随时摘除）；
  周期扫描负责主动发现，人工举报承接外部线索。三者共用同一评估器、评分与处置链；
* **分级降级** —— 任何一项能力不可用（网络失败、模型没配、情报源缺失）都不阻断判定，
  只记一条人可读的降级说明，结论照给；
* **隐私最小化** —— 公网侧只拿脱敏投影，举报人 IP 只存带盐哈希，密钥只可写入不可读回。

项目不绑定单一行业：受保护资产、品牌词与行业词都由部署方配置；默认检测策略与
新域监控词表覆盖多个常见高价值行业，同时保留按客户场景收窄的空间。

## 文档写作约定

* 所有文档与代码注释使用中文；术语首次出现时给出英文原词（便于检索官方资料）；
* 每个「设计决定」都写清**为什么**，不只写「是什么」——因为答辩与交接时被问的都是为什么；
* 明确区分「**已实现**」与「**明确降级/未实现**」：后者不是缺陷隐瞒，而是方案里的分级策略
  （见 [FAQ](FAQ.md#六哪些是明确降级而不是没做)）；
* 模块增删同步 [PROJECT-MAP](PROJECT-MAP.md)，方案进度与边界同步 [ROADMAP](ROADMAP.md)。
