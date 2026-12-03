"""本地管理后台的页面路由。

八个页面各占一个模块，前缀统一为 ``/api/v1/admin``：

* :mod:`app.api.local.home` —— 首页（态势总览）
* :mod:`app.api.local.services` —— 服务（开关、能力健康、立即执行任务）
* :mod:`app.api.local.models` —— 模型（供应商 CRUD 与路由视图）
* :mod:`app.api.local.lists` —— 名单（受保护资产与黑白名单）
* :mod:`app.api.local.brands` —— 品牌身份基线（模板、资源与图标哈希）
* :mod:`app.api.local.settings` —— 设置（白名单参数）
* :mod:`app.api.local.logs` —— 日志（命中、任务、审计、举报留痕）
* :mod:`app.api.local.storage` —— 存储（占用统计、打开目录、清理）
* :mod:`app.api.local.updates` —— 检查与自检

**只在 ``local`` 模式下挂载**（见 :func:`app.api.router.build_api_router`）：
这些都是能改配置、能触发对外请求的管理接口，绝不能出现在公网模式里。
"""

from __future__ import annotations

from fastapi import APIRouter

from app.api.local import (
    announcements,
    brands,
    home,
    intel,
    lists,
    logs,
    models,
    services,
    settings,
    storage,
    subscription,
    updates,
)

#: 管理后台全部页面路由（装配顺序即文档中的展示顺序）。
PAGE_ROUTERS: tuple[APIRouter, ...] = (
    home.router,
    services.router,
    models.router,
    lists.router,
    brands.router,
    settings.router,
    logs.router,
    intel.router,
    subscription.router,
    announcements.router,
    storage.router,
    updates.router,
)

__all__ = ["PAGE_ROUTERS"]
