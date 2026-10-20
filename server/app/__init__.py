"""TrueSight / 明鉴 —— 本地服务端。

单代码库双运行模式（``TRUESIGHT_MODE=local | public``）：

* ``local``  —— 完整能力：检测引擎、管理后台、本地库、证据链。
* ``public`` —— 仅暴露中转与只读脱敏接口，不落原始敏感数据。
"""

__version__ = "1.0.0-MVP"

#: 发布阶段。当前为 MVP（功能可用、接口仍可能调整）；后续正式版沿用 ``1.0.x`` 起。
RELEASE_STAGE = "MVP"
