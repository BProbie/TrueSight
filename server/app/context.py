"""应用上下文：把配置、数据库、安全组件与各业务服务装配成一个可注入的对象。

之所以单独抽出这一层，是为了让 API 路由只依赖「上下文」而不是自己去 new
各种依赖，从而：

* 测试可以传入自定义上下文（替换评估器、注入假解析器），无需真实网络；
* ``local`` / ``public`` 两种模式共享同一套装配逻辑，只是路由不同。

关于大模型注册表的生命周期
--------------------------
注册表有两条来源：环境变量引导（``llm.bootstrap``，开发期用）与数据库里的
供应商记录（管理后台「模型」页维护，正式使用）。后者必须在建表之后才能读，
而上下文是在建表之前构造的，因此这里的顺序是：

1. :func:`build_context` 只装配环境变量引导的那一个；
2. lifespan 建表后调用 :meth:`AppContext.reload_models` 换成数据库版本；
3. 管理后台保存供应商配置后再调一次 :meth:`AppContext.reload_models` 热生效。

被替换掉的注册表由本类负责关闭（``aclose``），因此不会残留 HTTP 客户端。
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from app.core.config import Settings
from app.core.degradation import CapabilityRegistry
from app.core.logging import get_logger, log_event
from app.core.security import SecurityServices
from app.db.session import Database
from app.engine.analyzers.rdap import HttpRdapProvider
from app.engine.analyzers.ssl_icp import DefaultTlsInspector, NullIcpProvider
from app.engine.contracts import SiteAssessor
from app.engine.crawler.fetcher import SafeFetcher
from app.engine.forensics import EvidenceStore
from app.engine.judgement import LlmJudge
from app.engine.pipeline import EngineAssessor
from app.engine.reporting import ReportingPipeline
from app.llm.assembly import LlmAssembly, assemble_registry
from app.llm.registry import LlmRegistry
from app.scheduler.runner import TaskRunner
from app.scheduler.service import SchedulerService
from app.services.abuse import AbuseService, build_abuse_service
from app.services.accounts import AccountService
from app.services.admin import AdminService
from app.services.brand_profiles import BrandProfileRepository, BrandProfileService
from app.services.dashboard import DashboardService
from app.services.disposition import DispositionService
from app.services.evidence import EvidenceCollector
from app.services.findings import FindingRecorder
from app.services.goto import GotoService
from app.services.intel import IntelService
from app.services.lists import ListRepository
from app.services.plans import EntitlementService
from app.services.report import ReportService
from app.services.settings_store import SettingsStore
from app.services.tenancy import TenantRegistry
from app.services.test_mode import ServiceModeService
from app.utils.ssrf import SsrfGuard

if TYPE_CHECKING:
    from app.services.platform import PlatformService

logger = get_logger(__name__)


@dataclass
class AppContext:
    """进程级依赖容器。"""

    settings: Settings
    database: Database
    security: SecurityServices
    registry: CapabilityRegistry
    ssrf_guard: SsrfGuard
    #: 名单读取与缓存（受保护资产、黑白名单）。
    lists: ListRepository
    #: 品牌身份基线（官方模板/资源/图标哈希）的读取与采集。
    brands: BrandProfileService
    assessor: SiteAssessor
    findings: FindingRecorder
    goto: GotoService
    report: ReportService
    dashboard: DashboardService
    #: 命中后的自动化取证（在 ``goto`` 热路径之外调用，见该服务模块说明）。
    evidence: EvidenceCollector
    #: 命中处置链（取证 → 报告 → 举报留痕）。
    disposition: DispositionService
    #: 举报通道服务（默认演练模式，需人工确认才真正发送）。
    abuse: AbuseService
    #: 设置白名单存储（管理后台「设置」页）。
    settings_store: SettingsStore
    #: 后台任务执行器（周期扫描、立即执行）。
    tasks: TaskRunner
    #: 周期任务调度器（默认不启动）。
    scheduler: SchedulerService
    #: 本地管理后台服务（公网模式下也装配，但路由不挂载）。
    admin: AdminService
    #: 对外开放情报 feed 与 API 客户端管理。
    intel: IntelService
    #: 账号、登录、会话与成员管理（二期 B 端）。
    accounts: AccountService
    #: 租户读模型（套餐、状态、会话上限）；A 端与配额层共用。
    tenants: TenantRegistry
    #: 套餐、订阅与配额裁决（B 端 VIP/SVIP）。
    entitlements: EntitlementService
    #: 测试模式 / 正式服务开关（A 端维护；验证码与自助开通据此收紧）。
    test_mode: ServiceModeService
    #: A 端平台管理（仅 ``internal`` 构建装配；business 构建为 ``None``）。
    platform: PlatformService | None = None
    #: 报告生成链（大模型优先、规则模板兜底）。
    reporting: ReportingPipeline = field(default_factory=ReportingPipeline)
    #: 引擎自建的抓取器（仅当未注入评估器时才存在），关闭时需要释放其 HTTP 客户端。
    engine_fetcher: SafeFetcher | None = None
    #: 由数据库记录装配出的注册表（由本类负责关闭）。
    llm_assembly: LlmAssembly | None = None

    # -- 生命周期 ---------------------------------------------------------

    def close(self) -> None:
        """释放同步资源。"""
        self.database.dispose()

    async def aclose(self) -> None:
        """释放全部资源（含异步 HTTP 客户端），由 lifespan 调用。"""
        await self.scheduler.ashutdown()
        await self.abuse.aclose()
        if self.llm_assembly is not None:
            await self.llm_assembly.registry.aclose()
        if self.engine_fetcher is not None:
            await self.engine_fetcher.aclose()
        self.close()

    async def reload_models(self) -> LlmAssembly:
        """按数据库中的供应商记录重新装配模型注册表。

        没有任何可用供应商时**保持现有注册表不变**（而不是把环境变量引导的
        供应商也一起丢掉）—— 「一条配置写错」不该升级成「大模型整体不可用」。
        """
        assembly = assemble_registry(
            database=self.database,
            secret_box=self.security.secret_box,
        )
        if not assembly.available:
            log_event(
                logger,
                30,
                "数据库中没有可用的模型供应商，保留现有注册表",
                skipped=len(assembly.skipped),
            )
            return assembly

        previous = self.llm_assembly
        self.llm_assembly = assembly
        self.reporting.set_registry(assembly.registry)
        # 检测内的 AI 研判与报告生成共用同一份路由：保存供应商后两处同时生效。
        if isinstance(self.assessor, EngineAssessor):
            self.assessor.set_llm_registry(assembly.registry)
        if previous is not None:
            # 旧注册表已无人使用，立即释放其 HTTP 客户端，避免连接堆积。
            await previous.registry.aclose()
        return assembly


def build_context(
    settings: Settings,
    *,
    assessor: SiteAssessor | None = None,
    ssrf_guard: SsrfGuard | None = None,
) -> AppContext:
    """按配置装配上下文。

    :param assessor: 覆盖默认评估器（测试注入脚本化评估器时使用）。
        缺省装配完整检测引擎；注入评估器时不再创建任何抓取资源，
        避免测试里出现「建了客户端却没用过」的资源泄漏。
    :param ssrf_guard: 覆盖 SSRF 裁决器（测试注入假解析器，避免真实 DNS）。
    """
    database = Database.from_settings(settings)
    security = SecurityServices.from_settings(settings)
    registry = CapabilityRegistry()
    effective_ssrf = ssrf_guard or SsrfGuard.from_settings(settings)
    lists = ListRepository(database)
    findings = FindingRecorder(database)
    brand_repository = BrandProfileRepository(database)

    # 引导期注册表：报告生成与检测内 AI 研判共用同一份，避免重复建 HTTP 客户端。
    # 数据库版本在建表后由 lifespan 通过 ``reload_models`` 热替换。
    bootstrap_registry = LlmRegistry.from_settings(settings)

    engine_fetcher: SafeFetcher | None = None
    if assessor is not None:
        effective_assessor: SiteAssessor = assessor
    else:
        # 引擎的外部依赖全部在这里装配：抓取器共用同一个 SSRF 裁决器，
        # 保证「首跳校验」与「逐跳校验」用的是同一套规则。
        engine_fetcher = SafeFetcher(settings=settings, ssrf_guard=effective_ssrf)
        # RDAP 与页面抓取共用同一个出站安全边界；只在深检路径真正查询。
        rdap_provider = HttpRdapProvider(fetcher=engine_fetcher)
        effective_assessor = EngineAssessor(
            lists=lists,
            registry=registry,
            fetcher=engine_fetcher,
            tls=DefaultTlsInspector(timeout=settings.crawler.timeout_seconds),
            # 备案查询默认「明确不可用」：宁可不给结论，也不假装查过（见 ssl_icp 模块说明）。
            icp=NullIcpProvider(),
            rdap=rdap_provider,
            # 品牌身份基线：未采集任何基线时不改变既有判定，只按计划显式跳过。
            brands=brand_repository,
            # AI 研判：只对可疑灰区调用，开关与超时可在设置页热更新。
            judge=LlmJudge(registry=bootstrap_registry, settings=settings),
            settings=settings,
        )

    # 报告链：环境变量引导的注册表（数据库版本在建表后由 lifespan 换上）。
    reporting = ReportingPipeline(registry=bootstrap_registry)
    evidence = EvidenceCollector(
        store=EvidenceStore(settings.data_path("evidence")),
        database=database,
        # 复用引擎的抓取器（同一个 HTTP 客户端，不多占资源）；
        # 注入评估器的部署没有抓取器，取证会自动降级为「只登记、不抓页」。
        fetcher=engine_fetcher,
        tls=DefaultTlsInspector(timeout=settings.crawler.timeout_seconds),
        ssrf_guard=effective_ssrf,
    )
    abuse = build_abuse_service(settings, database=database, ssrf_guard=effective_ssrf)
    disposition = DispositionService(
        database=database,
        reporting=reporting,
        evidence=evidence,
        abuse=abuse,
    )
    settings_store = SettingsStore(settings=settings, database=database)
    brand_profiles = BrandProfileService(
        database=database,
        repository=brand_repository,
        fetcher=engine_fetcher,
    )
    # 测试模式先于账号服务构造：验证码校验需要读取该开关。
    test_mode = ServiceModeService(database=database)
    accounts = AccountService(settings=settings, database=database, test_mode=test_mode)
    tenants = TenantRegistry(database=database)
    entitlements = EntitlementService(database=database)
    intel = IntelService(database=database, settings=settings)
    # A 端只在 internal 构建装配；条件导入让 business 打包可以把平台模块
    # 直接排除在产物之外（``--exclude-module app.services.platform``）。
    platform_service = None
    if settings.is_internal:
        from app.services.platform import PlatformService

        platform_service = PlatformService(
            database=database,
            accounts=accounts,
            entitlements=entitlements,
            tenants=tenants,
        )
    tasks = TaskRunner(
        settings=settings,
        database=database,
        lists=lists,
        assessor=effective_assessor,
        recorder=findings,
        disposition=disposition,
        evidence=evidence,
    )
    scheduler = SchedulerService(settings=settings, runner=tasks)

    context = AppContext(
        settings=settings,
        database=database,
        security=security,
        registry=registry,
        ssrf_guard=effective_ssrf,
        lists=lists,
        brands=brand_profiles,
        assessor=effective_assessor,
        findings=findings,
        goto=GotoService(
            settings=settings,
            security=security,
            lists=lists,
            assessor=effective_assessor,
            ssrf_guard=effective_ssrf,
        ),
        report=ReportService(
            settings=settings,
            security=security,
            database=database,
            lists=lists,
            assessor=effective_assessor,
            recorder=findings,
            ssrf_guard=effective_ssrf,
        ),
        dashboard=DashboardService(database),
        evidence=evidence,
        disposition=disposition,
        abuse=abuse,
        settings_store=settings_store,
        intel=intel,
        accounts=accounts,
        tenants=tenants,
        entitlements=entitlements,
        test_mode=test_mode,
        platform=platform_service,
        tasks=tasks,
        scheduler=scheduler,
        admin=AdminService(
            settings=settings,
            database=database,
            security=security,
            lists=lists,
            recorder=findings,
            capability_registry=registry,
            settings_store=settings_store,
            scheduler=scheduler,
            abuse=abuse,
            disposition=disposition,
            entitlements=entitlements,
        ),
        reporting=reporting,
        engine_fetcher=engine_fetcher,
    )

    for warning in settings.security_warnings():
        logger.warning("配置安全告警: %s", warning)
    for warning in settings.compatibility_warnings():
        logger.warning("配置兼容性告警: %s", warning)

    return context
