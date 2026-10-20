"""后台任务调度：任务编排（``runner``）与调度接线（``service``）。

设计要点见各子模块文档：

* :mod:`app.scheduler.runner` —— 「做什么」：形近域名扫描、新域监控、历史命中重扫、
  取证补齐、举报留痕；每个任务都必须有明确行为（执行或明确跳过）。
* :mod:`app.scheduler.service` —— 「何时做」：APScheduler 接线，默认关闭，
  由管理员在管理后台开启。
"""

from __future__ import annotations

from app.scheduler.runner import NOTES, TaskOutcome, TaskReport, TaskRunner
from app.scheduler.service import JOB_INTERVALS, SchedulerService

__all__ = [
    "JOB_INTERVALS",
    "NOTES",
    "SchedulerService",
    "TaskOutcome",
    "TaskReport",
    "TaskRunner",
]
