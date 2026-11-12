"""TrueSight / 明鉴 —— 本地服务端。

单代码库双运行模式（``TRUESIGHT_MODE=local | public``）：

* ``local``  —— 完整能力：检测引擎、管理后台、本地库、证据链。
* ``public`` —— 仅暴露中转与只读脱敏接口，不落原始敏感数据。
"""

__version__ = "1.1.2"

#: 发布阶段。当前为正式版（接口与数据结构遵循语义化版本）。
RELEASE_STAGE = "stable"
