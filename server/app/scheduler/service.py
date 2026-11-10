"""周期任务的调度器接线（APScheduler）。

职责边界
--------
本模块只回答「**何时**跑」，不回答「**做什么**」—— 后者全部在
:mod:`app.scheduler.runner`。这样换调度实现（APScheduler / 外部 cron / 系统计划任务）
时，任务代码一行都不用改。

默认关闭
--------
周期扫描会产生真实的对外请求与存储写入。默认 ``schedule.enabled = False``，
必须由管理员在管理后台显式开启 —— 「装好就在别人站点上跑扫描」是不可接受的默认行为。

并发与补偿策略
--------------
* ``max_instances=1``：同一任务不允许并发，避免两轮扫描互相踩数据；
* ``coalesce=True``：错过多次触发只补跑一次（长时间停机后不会连环刷任务）；
* ``misfire_grace_time``：允许迟到的任务在宽限期内仍被执行，超期则跳过并留痕。
"""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from typing import Any

from apscheduler.schedulers.asyncio import AsyncIOScheduler
from apscheduler.triggers.interval import IntervalTrigger

from app.core.config import Settings
from app.core.logging import get_logger, log_event
from app.db.enums import TaskKind
from app.scheduler.runner import TaskOutcome, TaskRunner

logger = get_logger(__name__)

#: 任务类型 → 配置里的间隔字段名。这里显式列出，避免「新增任务忘记排期」。
JOB_INTERVALS: tuple[tuple[TaskKind, str], ...] = (
    (TaskKind.TYPOSQUAT_SCAN, "typosquat_scan_seconds"),
    (TaskKind.NEW_DOMAIN_WATCH, "new_domain_watch_seconds"),
    (TaskKind.CONTENT_CHECK, "content_check_seconds"),
    (TaskKind.FORENSICS, "forensics_seconds"),
    (TaskKind.ABUSE_REPORT, "abuse_report_seconds"),
)

#: 迟到任务允许执行的最大宽限（秒）。
MISFIRE_GRACE_SECONDS = 300


class SchedulerService:
    """按配置注册并运行周期任务。"""

    def __init__(
        self,
        *,
        settings: Settings,
        runner: TaskRunner,
        scheduler: Any = None,
        scheduler_factory: Callable[[], Any] | None = None,
    ) -> None:
        self._settings = settings
        self._runner = runner
        # 注入点：测试用假调度器（只记录 add_job/start 调用），生产用 AsyncIOScheduler。
        self._scheduler = scheduler or (scheduler_factory or AsyncIOScheduler)()
        self._started = False

    @property
    def enabled(self) -> bool:
        """开关（配置 + 是否已启动）。"""
        return bool(self._settings.schedule.enabled)

    @property
    def running(self) -> bool:
        """调度器当前是否在跑。"""
        return self._started

    # -- 生命周期 ---------------------------------------------------------

    def start(self) -> bool:
        """按配置注册任务并启动调度器。

        :return: 本次是否真正启动了调度器（未启用或已启动时为 ``False``）。
        """
        if not self.enabled:
            log_event(logger, 20, "周期任务未启用，调度器不启动")
            return False
        if self._started:
            return False

        for kind, field in JOB_INTERVALS:
            seconds = int(getattr(self._settings.schedule, field))
            self._add_job(kind, seconds)

        self._scheduler.start()
        self._started = True
        log_event(
            logger,
            20,
            "周期任务调度器已启动",
            jobs=len(JOB_INTERVALS),
            task_timeout_seconds=self._settings.schedule.task_timeout_seconds,
        )
        return True

    def shutdown(self) -> None:
        """停止调度器（幂等）。"""
        if not self._started:
            return
        try:
            self._scheduler.shutdown(wait=False)
        finally:
            self._started = False
            log_event(logger, 20, "周期任务调度器已停止")

    def reschedule(self) -> list[dict[str, Any]]:
        """按当前配置重建所有任务的间隔（设置页改完立即生效）。

        只在调度器**运行中**才有意义：未启动时返回计划清单，等 ``start()`` 时一次性注册。
        任务 id 固定，``replace_existing=True`` 会让 APScheduler 就地替换触发器，
        因此不会出现「旧任务还在跑、新任务又加一份」的重复执行。
        """
        if not self._started:
            return self.jobs()

        for kind, field in JOB_INTERVALS:
            self._add_job(kind, int(getattr(self._settings.schedule, field)))

        intervals = {
            kind.value: int(getattr(self._settings.schedule, field))
            for kind, field in JOB_INTERVALS
        }
        log_event(logger, 20, "周期任务已按新间隔重建", intervals=intervals)
        return self.jobs()

    async def ashutdown(self) -> None:
        """异步关闭：让出一拍，确保调度器真正停下来。

        ``AsyncIOScheduler`` 的关闭动作是**投递到事件循环**的（``@run_in_event_loop``），
        ``shutdown()`` 返回时它可能还没执行。在 lifespan 里必须用这个版本，
        否则进程退出时定时器仍挂在循环上。
        """
        if not self._started:
            return
        self.shutdown()
        await asyncio.sleep(0)

    async def run_now(
        self, kind: TaskKind, *, payload: dict[str, Any] | None = None, target_value: str = ""
    ) -> TaskOutcome:
        """立即执行一次任务（管理后台「立即执行」按钮）。

        与定时触发共用 :class:`~app.scheduler.runner.TaskRunner`，因此同样会落
        ``TaskRecord``，也同样是「失败不抛错」。
        """
        return await self._runner.run(
            kind, payload=payload, target_value=target_value, triggered_by="manual"
        )

    # -- 查询 -------------------------------------------------------------

    def describe(self) -> dict[str, Any]:
        """调度状态摘要（管理后台「服务」页展示）。"""
        return {
            "enabled": self.enabled,
            "running": self.running,
            "jobs": self.jobs(),
        }

    def jobs(self) -> list[dict[str, Any]]:
        """已注册任务及其间隔（未启动时返回配置里会注册的任务清单）。"""
        registered = self._registered_jobs()
        if registered:
            return registered
        return [
            {
                "id": kind.value,
                "kind": kind.value,
                "interval_seconds": int(getattr(self._settings.schedule, field)),
                "next_run_at": None,
                "scheduled": False,
            }
            for kind, field in JOB_INTERVALS
        ]

    # -- 内部 -------------------------------------------------------------

    def misfire_grace_seconds(self, interval_seconds: int) -> int:
        """迟到宽限：长间隔用固定上限，短间隔按间隔的一半收缩。

        为什么不能对 10 秒任务沿用 300 秒：一次短暂停机后，宽限期内的补跑
        可能落在几分钟后，既失去「秒级」意义，也会和后续轮次挤在一起。
        下限 5 秒，避免宽限过小导致正常抖动都被判为错过。
        """
        return max(5, min(MISFIRE_GRACE_SECONDS, max(1, interval_seconds // 2)))

    def _add_job(self, kind: TaskKind, seconds: int) -> None:
        async def job() -> None:
            await self._runner.run(kind, triggered_by="scheduler")

        self._scheduler.add_job(
            job,
            trigger=IntervalTrigger(seconds=seconds),
            id=kind.value,
            name=kind.value,
            replace_existing=True,
            max_instances=1,
            coalesce=True,
            misfire_grace_time=self.misfire_grace_seconds(seconds),
            # 秒级任务最容易出现「所有租户同一秒开跑」；小抖动打散出口流量。
            jitter=max(1, min(10, seconds // 10)),
        )

    def _registered_jobs(self) -> list[dict[str, Any]]:
        getter = getattr(self._scheduler, "get_jobs", None)
        if getter is None:
            return []
        jobs: list[dict[str, Any]] = []
        for job in getter():
            interval = getattr(getattr(job, "trigger", None), "interval", None)
            seconds = round(interval.total_seconds()) if interval is not None else None
            next_run = getattr(job, "next_run_time", None)
            jobs.append(
                {
                    "id": getattr(job, "id", ""),
                    "kind": getattr(job, "id", ""),
                    "interval_seconds": seconds,
                    "next_run_at": next_run.isoformat() if next_run is not None else None,
                    "scheduled": True,
                }
            )
        return jobs


__all__ = [
    "JOB_INTERVALS",
    "MISFIRE_GRACE_SECONDS",
    "SchedulerService",
]
