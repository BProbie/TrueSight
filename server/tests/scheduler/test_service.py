"""``app.scheduler.service`` 的单元测试。

核心契约
--------
1. **默认不启动**：未开启开关时，调度器不注册任务、不启动线程。
2. **启动幂等**：重复调用 ``start()`` 不会重复注册任务。
3. **任务清单来自配置**：每个可调度任务的间隔都取自 ``ScheduleSettings``。
4. ``run_now`` 与定时触发共用同一条执行路径（同样落 ``TaskRecord``、同样不抛错）。
"""

from __future__ import annotations

from typing import Any

from app.core.config import Settings
from app.db.enums import TaskKind, TaskStatus
from app.db.models import TaskRecord
from app.db.session import Database
from app.scheduler.runner import TaskRunner
from app.scheduler.service import JOB_INTERVALS, MISFIRE_GRACE_SECONDS, SchedulerService
from app.services.findings import FindingRecorder
from app.services.lists import StaticListRepository
from apscheduler.schedulers.asyncio import AsyncIOScheduler
from sqlalchemy import select

SCHEDULED_KINDS = (
    TaskKind.TYPOSQUAT_SCAN,
    TaskKind.NEW_DOMAIN_WATCH,
    TaskKind.CONTENT_CHECK,
    TaskKind.FORENSICS,
    TaskKind.ABUSE_REPORT,
)


def make_settings(**overrides: object) -> Settings:
    base: dict[str, object] = {"secret_key": "unit-test-key"}
    base.update(overrides)
    return Settings(_env_file=None, **base)  # type: ignore[arg-type]


class FakeJob:
    """假任务对象（供 ``get_jobs`` 使用）。"""

    def __init__(self, job_id: str, seconds: int, next_run: Any = None) -> None:
        from apscheduler.triggers.interval import IntervalTrigger

        self.id = job_id
        self.next_run_time = next_run
        self.trigger = IntervalTrigger(seconds=seconds)


class FakeScheduler:
    """假调度器：记录注册与生命周期调用。"""

    def __init__(self, *, report_jobs: bool = True) -> None:
        self.registered: list[dict[str, Any]] = []
        self.started = 0
        self.shutdown_calls = 0
        self._report_jobs = report_jobs

    def add_job(self, func: Any, **kwargs: Any) -> None:
        # 与 APScheduler 的 replace_existing=True 语义一致：同 id 就地替换，
        # 这样「改间隔后重建」不会把任务注册成两份。
        if kwargs.get("replace_existing"):
            self.registered = [item for item in self.registered if item["id"] != kwargs.get("id")]
        self.registered.append({"func": func, **kwargs})

    def start(self) -> None:
        self.started += 1

    def shutdown(self, wait: bool = True) -> None:
        self.shutdown_calls += 1

    def get_jobs(self) -> list[FakeJob]:
        if not self._report_jobs:
            return []
        return [
            FakeJob(
                job_id=item["id"],
                seconds=int(item["trigger"].interval.total_seconds()),
            )
            for item in self.registered
        ]


def make_runner(database: Database, settings: Settings | None = None) -> TaskRunner:
    return TaskRunner(
        settings=settings or make_settings(),
        database=database,
        lists=StaticListRepository(),
        assessor=object(),  # type: ignore[arg-type] - run_now 用的都是无需评估器的任务
        recorder=FindingRecorder(database),
    )


def make_service(
    database: Database, *, enabled: bool = True, scheduler: Any = None, **overrides: object
) -> tuple[SchedulerService, TaskRunner, Any]:
    overrides.setdefault("schedule", {"enabled": enabled})
    settings = make_settings(**overrides)
    runner = make_runner(database, settings)
    fake = scheduler if scheduler is not None else FakeScheduler()
    return SchedulerService(settings=settings, runner=runner, scheduler=fake), runner, fake


# ---------------------------------------------------------------------------
# 生命周期
# ---------------------------------------------------------------------------


def test_disabled_scheduler_does_not_start(database: Database) -> None:
    service, _, fake = make_service(database, enabled=False)

    assert service.enabled is False
    assert service.start() is False
    assert service.running is False
    assert fake.started == 0
    assert fake.registered == []


def test_enabled_scheduler_registers_every_job(database: Database) -> None:
    service, _, fake = make_service(
        database,
        schedule={
            "enabled": True,
            "typosquat_scan_seconds": 11,
            "new_domain_watch_seconds": 22,
            "content_check_seconds": 33,
            "forensics_seconds": 44,
            "abuse_report_seconds": 55,
        },
    )

    assert service.start() is True
    assert service.running is True
    assert fake.started == 1
    assert [item["id"] for item in fake.registered] == [kind.value for kind, _ in JOB_INTERVALS]
    assert [item["trigger"].interval.total_seconds() for item in fake.registered] == [
        11,
        22,
        33,
        44,
        55,
    ]
    # 并发与补偿参数必须显式钉住，避免同一任务并发重入
    assert all(item["max_instances"] == 1 for item in fake.registered)
    assert all(item["coalesce"] is True for item in fake.registered)
    # 短间隔的宽限必须跟着缩短，否则 10 秒任务可能在几分钟后才补跑。
    assert all(
        item["misfire_grace_time"]
        == service.misfire_grace_seconds(item["trigger"].interval.seconds)
        for item in fake.registered
    )
    assert all(item["misfire_grace_time"] <= MISFIRE_GRACE_SECONDS for item in fake.registered)


def test_start_is_idempotent(database: Database) -> None:
    service, _, fake = make_service(database)

    assert service.start() is True
    assert service.start() is False
    assert fake.started == 1
    assert len(fake.registered) == len(JOB_INTERVALS)


def test_shutdown_is_idempotent(database: Database) -> None:
    service, _, fake = make_service(database)
    service.start()

    service.shutdown()
    service.shutdown()

    assert fake.shutdown_calls == 1
    assert service.running is False


def test_shutdown_without_start_is_a_noop(database: Database) -> None:
    service, _, fake = make_service(database, enabled=False)

    service.shutdown()

    assert fake.shutdown_calls == 0


def test_restart_after_shutdown_works(database: Database) -> None:
    service, _, fake = make_service(database)

    assert service.start() is True
    service.shutdown()
    assert service.start() is True
    assert fake.started == 2


# ---------------------------------------------------------------------------
# 查询
# ---------------------------------------------------------------------------


def test_jobs_before_start_lists_the_planned_schedule(database: Database) -> None:
    service, _, _ = make_service(database, schedule={"enabled": True, "forensics_seconds": 10})

    jobs = service.jobs()

    assert [item["kind"] for item in jobs] == [kind.value for kind, _ in JOB_INTERVALS]
    assert all(item["scheduled"] is False for item in jobs)
    assert all(item["next_run_at"] is None for item in jobs)
    assert any(item["interval_seconds"] == 10 for item in jobs)


def test_jobs_after_start_reports_registered_intervals(database: Database) -> None:
    service, _, _ = make_service(database, schedule={"enabled": True, "forensics_seconds": 10})
    service.start()

    jobs = service.jobs()

    assert all(item["scheduled"] is True for item in jobs)
    assert any(item["interval_seconds"] == 10 for item in jobs)


def test_jobs_falls_back_when_scheduler_cannot_list(database: Database) -> None:
    service, _, _ = make_service(database, scheduler=FakeScheduler(report_jobs=False))
    service.start()

    assert all(item["scheduled"] is False for item in service.jobs())


def test_describe_reports_state(database: Database) -> None:
    service, _, _ = make_service(database)

    before = service.describe()
    assert before["enabled"] is True
    assert before["running"] is False
    assert len(before["jobs"]) == len(JOB_INTERVALS)

    service.start()
    assert service.describe()["running"] is True


# ---------------------------------------------------------------------------
# 改间隔后热重建
# ---------------------------------------------------------------------------


def test_reschedule_before_start_only_reports_the_plan(database: Database) -> None:
    service, _, fake = make_service(database, schedule={"enabled": True, "forensics_seconds": 10})

    jobs = service.reschedule()

    assert fake.registered == []
    assert all(item["scheduled"] is False for item in jobs)
    assert any(item["interval_seconds"] == 10 for item in jobs)


def test_reschedule_rebuilds_intervals_in_place(database: Database) -> None:
    service, _, fake = make_service(database)
    service.start()
    assert len(fake.registered) == len(JOB_INTERVALS)

    service._settings.schedule.forensics_seconds = 20
    jobs = service.reschedule()

    # 同 id 就地替换：注册数量不变，不会重复执行
    assert len(fake.registered) == len(JOB_INTERVALS)
    assert {item["id"] for item in fake.registered} == {kind.value for kind, _ in JOB_INTERVALS}
    assert all(item["replace_existing"] is True for item in fake.registered)
    assert all(item["max_instances"] == 1 for item in fake.registered)
    assert any(item["interval_seconds"] == 20 for item in jobs)


def test_job_intervals_cover_the_schedulable_kinds() -> None:
    assert {kind for kind, _ in JOB_INTERVALS} == set(SCHEDULED_KINDS)


def test_short_intervals_cap_misfire_grace(database: Database) -> None:
    """10 秒任务不能沿用 300 秒宽限，否则错过一次会在几分钟后才补跑。"""
    service, _, fake = make_service(database, schedule={"enabled": True, "forensics_seconds": 10})
    service.start()

    job = next(item for item in fake.registered if item["id"] == TaskKind.FORENSICS.value)
    assert 5 <= job["misfire_grace_time"] <= 10
    assert job["jitter"] == 1


def test_long_intervals_keep_standard_grace(database: Database) -> None:
    service, _, fake = make_service(database, schedule={"enabled": True, "forensics_seconds": 3600})
    service.start()

    job = next(item for item in fake.registered if item["id"] == TaskKind.FORENSICS.value)
    assert job["misfire_grace_time"] == MISFIRE_GRACE_SECONDS
    assert 1 <= job["jitter"] <= 10


def test_job_interval_fields_exist_in_settings() -> None:
    """配置字段名写错会让 ``start()`` 直接抛错，这里提前钉住。"""
    settings = make_settings()
    for _, field in JOB_INTERVALS:
        assert hasattr(settings.schedule, field), field
        assert field.endswith("_seconds"), field


# ---------------------------------------------------------------------------
# 手动执行
# ---------------------------------------------------------------------------


async def test_run_now_goes_through_the_runner(database: Database) -> None:
    service, _, _ = make_service(database)

    outcome = await service.run_now(TaskKind.GOTO_CHECK, target_value="evil.test")

    assert outcome.status is TaskStatus.SKIPPED  # 该任务由请求路径触发
    with database.session_scope() as session:
        record = session.execute(select(TaskRecord)).scalar_one()
        session.expunge(record)
    assert record.target_value == "evil.test"
    assert record.payload["triggered_by"] == "manual"


async def test_run_now_accepts_a_payload(database: Database) -> None:
    service, _, _ = make_service(database)

    await service.run_now(TaskKind.INTEL_REFRESH, payload={"force": True})

    with database.session_scope() as session:
        record = session.execute(select(TaskRecord)).scalar_one()
        session.expunge(record)
    assert record.payload["input"] == {"force": True}


# ---------------------------------------------------------------------------
# 与真实 APScheduler 的接线
# ---------------------------------------------------------------------------


async def test_real_apscheduler_registers_jobs(database: Database) -> None:
    """真实 AsyncIOScheduler 也必须能注册并干净关闭（此处不真的等触发）。"""
    scheduler = AsyncIOScheduler(timezone="UTC")
    settings = make_settings(schedule={"enabled": True})
    service = SchedulerService(
        settings=settings, runner=make_runner(database, settings), scheduler=scheduler
    )

    assert service.start() is True
    jobs = scheduler.get_jobs()
    assert len(jobs) == len(JOB_INTERVALS)
    assert all(job.next_run_time is not None for job in jobs)

    # AsyncIOScheduler 的关闭是投递到事件循环的，因此必须用异步版
    await service.ashutdown()
    assert service.running is False
    assert scheduler.running is False


async def test_ashutdown_without_start_is_a_noop(database: Database) -> None:
    service, _, fake = make_service(database, enabled=False)

    await service.ashutdown()

    assert fake.shutdown_calls == 0
