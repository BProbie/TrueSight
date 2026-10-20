"""接口出入参模型（Pydantic DTO）。

约定
----
* 所有对外响应都不包含原始 URL 路径/查询串以外的敏感信息；
  完整的 ``to`` 地址只在 ``gate`` 流程中使用。
* 错误统一走 :mod:`app.core.errors` 的 ``to_dict`` 结构
  （``{"error": {"code": ..., "message": ...}}``）。
"""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field


class ErrorBody(BaseModel):
    """错误主体。"""

    code: str = Field(description="稳定的机器可读错误码")
    message: str = Field(description="面向调用方的说明")
    detail: dict[str, Any] | None = Field(default=None, description="仅调试模式返回")


class ErrorResponse(BaseModel):
    """错误响应包装。"""

    error: ErrorBody


class HealthResponse(BaseModel):
    """健康检查。"""

    status: str = "ok"
    mode: str
    protection_level: int
    version: str
