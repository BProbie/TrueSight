"""评估流水线：把 L0/L1/L2 各项能力编排成一次完整的站点评估。

这一层是整个引擎的**唯一出口**：``goto`` / ``report`` / 后台扫描都只通过
:class:`~app.engine.contracts.SiteAssessor` 协议调用它，因而引擎内部换能力、
加能力（视觉比对、大模型研判）都不会波及调用方。

编排顺序
--------
1. 名单短路：受保护资产 / 白名单 → ``SAFE``；黑名单 → ``DANGEROUS``。
2. L0 域名筛查（纯本地计算）。
3. 威胁情报比对（需注入情报源）。
4. L1 安全抓取 → 文本语义分析（后者依赖前者）。
5. TLS 证书 + ICP 备案核验。
6. 加权评分 → 结论、风险等级、意图分类。

降级原则
--------
* **任何一步失败都不得中断整体判定**：失败的能力记入
  ``skipped_capabilities`` 并附一条人可读说明，其余步骤继续。
* 能力可用性由 :class:`~app.core.degradation.CapabilityRegistry` 统一裁决
  （保护等级 → 计划 → 熔断状态），本模块不自行判断。
* 只有「名单数据本身不可用」才会返回 ``INDETERMINATE`` —— 那是唯一无法
  继续的情形；调用方（``goto``）另行处理超时。

为什么不用「全能力都跑一遍」的朴素写法
--------------------------------------
朴素写法会让「某能力被管理员关闭」变成静默的假阴性。这里改为
「先算计划、再逐项结算」：**计划里出现过的能力，最终必然落在 executed
或 skipped 之一**（见 :meth:`EngineAssessor._settle_plan`），
因此降级一定是显式可见的，而不是悄悄少做了一步。
"""

from __future__ import annotations

import logging
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any, Protocol, runtime_checkable

from app.core.config import Settings
from app.core.degradation import (
    Capability,
    CapabilityRegistry,
    ExecutionPlan,
    build_plan,
    run_with_fallback,
)
from app.core.errors import CapabilityUnavailableError, ErrorCode, TrueSightError
from app.core.logging import get_logger, log_event
from app.db.enums import Intent, RiskLevel
from app.engine.analyzers.brand_identity import (
    BrandBaseline,
    IdentitySignals,
    PageIdentity,
    analyze_identity,
    extract_page_identity,
    hash_bytes,
)
from app.engine.analyzers.rdap import RdapProvider, RdapSignals, analyze_rdap
from app.engine.analyzers.ssl_icp import (
    IcpProvider,
    IcpSignals,
    TlsInspector,
    TlsSignals,
    analyze_icp,
    analyze_tls,
)
from app.engine.analyzers.text_semantic import (
    ExtractedText,
    TextSignals,
    analyze_text,
    extract_text,
)
from app.engine.contracts import SiteAssessment, Verdict
from app.engine.crawler.fetcher import FetchResult
from app.engine.dga.screening import DomainSignals, screen_domain
from app.engine.judgement import JudgementResult, LlmJudge, score_boost
from app.engine.scoring import (
    DANGEROUS_THRESHOLD,
    SUSPICIOUS_THRESHOLD,
    RiskFactor,
    ScoreInput,
    ScoreResult,
    risk_level_for,
    score,
    verdict_for,
)
from app.llm.registry import LlmRegistry
from app.services.lists import ListSnapshot
from app.utils.urls import UrlInfo

logger = get_logger(__name__)

#: 黑名单命中的固定评分（与 ``goto`` 的黑名单快路径保持一致）。
BLACKLIST_SCORE = 90

#: AI 结论 → 中文标签（写入人可读依据）。
_AI_VERDICT_LABELS = {
    "safe": "未发现额外风险",
    "suspicious": "可疑",
    "dangerous": "高危",
}

#: 尚未接入的能力 → 面向用户的降级说明。
#:
#: 说明：这些能力在 :data:`~app.core.degradation.PROTECTION_PLAN` 里已经占位，
#: 但当前部署没有对应实现。与其静默跳过，不如如实告知「本次没做这件事」。
PENDING_NOTES: dict[Capability, str] = {
    Capability.RDAP_WHOIS: "未配置 RDAP/WHOIS 查询服务，本次未核查域名注册信息。",
    Capability.DNS_RESOLVE: "未配置 DNS 解析能力，本次未核查解析记录。",
    Capability.BRAND_IDENTITY: "未配置品牌基线，本次未做品牌身份比对。",
    Capability.VISUAL_SIMILARITY: "未配置视觉相似度比对能力，本次未比对页面外观。",
    Capability.LLM_JUDGEMENT: "未配置大模型研判能力，本次未做智能研判。",
    Capability.REPORT_GENERATION: "未配置研判报告生成能力，本次未生成研判报告。",
    Capability.ABUSE_CHANNEL: "未配置自动举报通道，本次未发起处置。",
}


# ---------------------------------------------------------------------------
# 可注入的外部依赖（测试全部替换为假实现，绝不访问真实网络）
# ---------------------------------------------------------------------------


@runtime_checkable
class SnapshotProvider(Protocol):
    """名单快照提供者。"""

    def snapshot(self, *, force_refresh: bool = False) -> ListSnapshot: ...


@runtime_checkable
class PageFetcher(Protocol):
    """合规抓取器（见 :class:`~app.engine.crawler.fetcher.SafeFetcher`）。"""

    async def fetch(self, url: str, *, respect_robots: bool | None = None) -> FetchResult: ...


@runtime_checkable
class ThreatIntelProvider(Protocol):
    """威胁情报源；命中返回 ``True``，查不到返回 ``False``，失败请抛异常。"""

    name: str

    async def check(self, host: str) -> bool: ...


@runtime_checkable
class LlmJudgeProvider(Protocol):
    """AI 研判层（见 :mod:`app.engine.judgement`）；失败请抛项目错误类型。"""

    async def judge(self, *, domain: str, url: str, text: str) -> JudgementResult: ...


@runtime_checkable
class BrandBaselineProvider(Protocol):
    """品牌基线提供者（实现可来自数据库缓存，测试可注入静态列表）。"""

    def baselines(self) -> tuple[BrandBaseline, ...]: ...


@dataclass(frozen=True, slots=True)
class AttemptOutcome[T]:
    """一次能力尝试的结果。"""

    ok: bool
    value: T | None = None
    #: 失败时面向用户的降级说明（绝不含内部堆栈或主机名）。
    note: str = ""


def _names(capabilities: Any) -> list[str]:
    """把能力集合转成稳定的字符串列表（便于比较与展示）。"""
    return sorted(capability.value for capability in capabilities)


# ---------------------------------------------------------------------------
# 评估器
# ---------------------------------------------------------------------------


class EngineAssessor:
    """多能力编排的站点评估器。"""

    name = "engine"

    def __init__(
        self,
        *,
        lists: SnapshotProvider,
        registry: CapabilityRegistry | None = None,
        fetcher: PageFetcher | None = None,
        tls: TlsInspector | None = None,
        icp: IcpProvider | None = None,
        intel: ThreatIntelProvider | None = None,
        rdap: RdapProvider | None = None,
        judge: LlmJudgeProvider | None = None,
        brands: BrandBaselineProvider | None = None,
        settings: Settings | None = None,
    ) -> None:
        self._lists = lists
        self._registry = registry
        self._fetcher = fetcher
        self._tls = tls
        self._icp = icp
        self._intel = intel
        self._rdap = rdap
        self._judge = judge
        #: 品牌身份基线；未注入时不做身份比对，也不改变既有判定行为。
        self._brands = brands
        #: 读取 ``ai.*`` 开关（运行中可热更新）；测试可省略，视为默认开启。
        self._settings = settings

    # -- 对外 -------------------------------------------------------------

    async def assess(
        self, url: UrlInfo, *, protection_level: int, allow_llm: bool = False
    ) -> SiteAssessment:
        """评估目标站点；任何单点失败都降级为「少做一步」，而不是抛错。

        :param allow_llm: 是否允许调用大模型做「可疑灰区复核」。默认关闭：
            ``goto`` 的判定有秒级预算，不能把一次模型调用塞进关键路径；
            后台扫描与人工复核路径显式传 ``True``。
        """
        plan = build_plan(protection_level, self._registry)
        if self._brands is not None and protection_level >= 2:
            # 只有在确实注入了品牌基线时才把身份比对纳入计划：
            # 未配置该能力的部署不应因此多出一条“跳过”说明，也不改变既有分值。
            plan = _with_capability(plan, Capability.BRAND_IDENTITY)

        try:
            snapshot = self._lists.snapshot()
        except TrueSightError as error:
            # 名单是判定的最低限度依据；它都读不到，就无从判定。
            log_event(
                logger,
                logging.ERROR,
                "名单快照不可用，评估降级",
                error_code=error.code.value,
            )
            return SiteAssessment(
                domain=url.host,
                verdict=Verdict.INDETERMINATE,
                reasons=("名单数据不可用，本次无法完成判定。",),
                factors={"error_code": error.code.value},
            )

        executed: set[Capability] = set()
        skipped: set[Capability] = set(plan.skipped)
        notes: list[str] = []

        # 1) 名单短路。
        #    与 ``goto`` 的快路径同源；此处再判一次是为了让「直接调用评估器」
        #    的入口（后台扫描、举报初筛）也具备同样的短路与防误伤能力。
        if snapshot.is_protected(url.host):
            return self._short_circuit(
                url, plan, Verdict.SAFE, reasons=("目标属于受保护资产，直接放行。",)
            )
        if snapshot.is_whitelisted(url.host):
            return self._short_circuit(
                url, plan, Verdict.SAFE, reasons=("目标命中本地白名单，直接放行。",)
            )
        if snapshot.is_blacklisted(url.host):
            return self._short_circuit(
                url,
                plan,
                Verdict.DANGEROUS,
                score_value=BLACKLIST_SCORE,
                risk_level=RiskLevel.CRITICAL,
                reasons=("目标命中本地黑名单。",),
                extra_factors={"blacklist_hit": True},
            )

        # 2) L0 域名筛查（纯本地计算）。
        domain_signals: DomainSignals | None = None
        if Capability.DGA_TYPOSQUAT in plan.executable:
            outcome = await self._attempt(
                Capability.DGA_TYPOSQUAT,
                lambda: self._screen(url, snapshot),
                failure_note="域名特征筛查失败，本次未分析域名特征。",
            )
            self._mark(
                Capability.DGA_TYPOSQUAT,
                outcome.ok,
                executed=executed,
                skipped=skipped,
                notes=notes,
                note=outcome.note,
            )
            domain_signals = outcome.value

        # 3) RDAP 注册信息：只走深检，避免把外部查询塞进 goto 的秒级预算。
        rdap_signals: RdapSignals | None = None
        if Capability.RDAP_WHOIS in plan.executable:
            rdap_signals = await self._rdap_signals(
                url,
                allow_llm=allow_llm,
                executed=executed,
                skipped=skipped,
                notes=notes,
            )

        # 4) 威胁情报比对。
        threat_intel_hit = False
        if Capability.THREAT_INTEL in plan.executable:
            intel = self._intel
            if intel is None:
                self._mark(
                    Capability.THREAT_INTEL,
                    False,
                    executed=executed,
                    skipped=skipped,
                    notes=notes,
                    note="未配置威胁情报源，本次未做情报比对。",
                )
            else:
                outcome = await self._attempt(
                    Capability.THREAT_INTEL,
                    lambda: intel.check(url.host),
                    failure_note="威胁情报查询失败，本次未做情报比对。",
                    provider_level=True,
                )
                self._mark(
                    Capability.THREAT_INTEL,
                    outcome.ok,
                    executed=executed,
                    skipped=skipped,
                    notes=notes,
                    note=outcome.note,
                )
                threat_intel_hit = bool(outcome.value) if outcome.ok else False

        # 5) 抓取 → 文本语义。
        fetch_result: FetchResult | None = None
        if Capability.CRAWLER in plan.executable:
            fetcher = self._fetcher
            if fetcher is None:
                self._mark(
                    Capability.CRAWLER,
                    False,
                    executed=executed,
                    skipped=skipped,
                    notes=notes,
                    note="未启用抓取能力，本次未做内容分析。",
                )
            else:
                outcome = await self._attempt(
                    Capability.CRAWLER,
                    lambda: fetcher.fetch(url.full_url),
                    failure_note="页面抓取失败，本次未做内容分析。",
                )
                self._mark(
                    Capability.CRAWLER,
                    outcome.ok,
                    executed=executed,
                    skipped=skipped,
                    notes=notes,
                    note=outcome.note,
                )
                fetch_result = outcome.value

        text_signals: TextSignals | None = None
        extracted_doc: ExtractedText | None = None
        if Capability.TEXT_SEMANTIC in plan.executable:
            if fetch_result is None:
                self._mark(
                    Capability.TEXT_SEMANTIC,
                    False,
                    executed=executed,
                    skipped=skipped,
                    notes=notes,
                    note="未取得页面内容，本次未做文本语义分析。",
                )
            else:
                outcome = await self._attempt(
                    Capability.TEXT_SEMANTIC,
                    lambda: self._analyze(fetch_result, snapshot),
                    failure_note="文本语义分析失败，本次未分析页面文案。",
                )
                self._mark(
                    Capability.TEXT_SEMANTIC,
                    outcome.ok,
                    executed=executed,
                    skipped=skipped,
                    notes=notes,
                    note=outcome.note,
                )
                if outcome.ok and outcome.value is not None:
                    extracted_doc, text_signals = outcome.value

        # 5.5) 品牌身份比对：只有注入了基线且计划包含该能力时才执行。
        #      它回答的是“它是否在复制品牌的登录页/资源”，而不是“有没有提到品牌”。
        identity_signals: IdentitySignals | None = None
        if Capability.BRAND_IDENTITY in plan.executable:
            identity_signals = await self._brand_identity(
                fetch_result,
                allow_llm=allow_llm,
                executed=executed,
                skipped=skipped,
                notes=notes,
            )

        # 6) TLS 证书 + ICP 备案。
        tls_signals: TlsSignals | None = None
        icp_signals: IcpSignals | None = None
        if Capability.SSL_ICP in plan.executable:
            tls = self._tls
            icp = self._icp
            ssl_ran = False

            if url.scheme != "https":
                notes.append("目标使用非 HTTPS 协议，未做证书检查。")
            elif tls is None:
                notes.append("未启用证书检查能力，本次未评估证书特征。")
            else:
                outcome = await self._attempt(
                    Capability.SSL_ICP,
                    lambda: self._tls_signals(url, snapshot),
                    failure_note="证书检查失败，本次未评估证书特征。",
                )
                if outcome.ok and outcome.value is not None:
                    ssl_ran = True
                    tls_signals = outcome.value
                else:
                    notes.append(outcome.note)

            if icp is None:
                notes.append("未配置 ICP 备案查询服务，本次未核查备案。")
            else:
                outcome = await self._attempt(
                    Capability.SSL_ICP,
                    lambda: icp.lookup(url.host),
                    failure_note="备案查询失败，本次未核查 ICP 备案。",
                )
                if outcome.ok:
                    ssl_ran = True
                    # 注意：``value`` 为 ``None`` 表示「查过，确实没有备案」，
                    # 与「没查」是两回事，因此这里固定传 ``checked=True``。
                    icp_signals = analyze_icp(outcome.value, checked=True)
                else:
                    notes.append(outcome.note)

            self._settle(Capability.SSL_ICP, ssl_ran, executed=executed, skipped=skipped)

        result = score(
            ScoreInput(
                domain_signals=domain_signals,
                rdap_signals=rdap_signals,
                identity_signals=identity_signals,
                text_signals=text_signals,
                tls_signals=tls_signals,
                icp_signals=icp_signals,
                threat_intel_hit=threat_intel_hit,
            )
        )

        # 7) AI 复核（仅可疑灰区；详见 app/engine/judgement.py）。
        if allow_llm or Capability.LLM_JUDGEMENT in plan.executable:
            result = await self._apply_ai_judgement(
                result=result,
                url=url,
                plan=plan,
                fetch_result=fetch_result,
                allow_llm=allow_llm,
                executed=executed,
                skipped=skipped,
                notes=notes,
            )

        # 8) 计划内但本部署未接入的能力，逐项如实标记为「已跳过」。
        #    必须放在 AI 复核之后：否则 LLM_JUDGEMENT 会先被记成「未配置」，
        #    即使随后真的执行了，也会在依据里留下一条错误的降级说明。
        self._settle_plan(plan.executable, executed=executed, skipped=skipped, notes=notes)

        reasons = list(result.reasons)
        reasons.extend(dict.fromkeys(notes))
        if not reasons:
            reasons.append("未发现仿冒风险特征。")

        log_event(
            logger,
            logging.INFO,
            "站点评估完成",
            target_host=url.host,
            level=plan.protection_level,
            verdict=result.verdict.value,
            score=result.score,
            executed=len(executed),
            skipped=len(skipped),
        )

        return SiteAssessment(
            domain=url.host,
            verdict=result.verdict,
            score=result.score,
            risk_level=result.risk_level,
            intent=result.intent,
            reasons=tuple(reasons),
            factors={
                "level": plan.protection_level,
                "requested": _names(plan.requested),
                "executed": _names(executed),
                "skipped": _names(skipped),
                "skip_reasons": list(plan.reasons),
                "score": result.as_dict(),
                "domain": domain_signals.as_dict() if domain_signals else None,
                "rdap": rdap_signals.summary() if rdap_signals else None,
                "identity": identity_signals.as_dict() if identity_signals else None,
                "text": text_signals.summary() if text_signals else None,
                "tls": tls_signals.summary() if tls_signals else None,
                "icp": icp_signals.summary() if icp_signals else None,
                "content": _content_summary(fetch_result),
                "text_extracted": extracted_doc.summary() if extracted_doc else None,
            },
            executed_capabilities=tuple(_names(executed)),
            skipped_capabilities=tuple(_names(skipped)),
            content_accessible=(fetch_result is not None and fetch_result.ok),
        )

    def set_llm_registry(self, registry: LlmRegistry) -> None:
        """热替换 AI 研判所用的注册表（管理后台保存供应商后生效）。"""
        if isinstance(self._judge, LlmJudge):
            self._judge.set_registry(registry)

    # -- 内部：能力步骤 ---------------------------------------------------

    async def _attempt[T](
        self,
        capability: Capability,
        step: Callable[[], Awaitable[T]],
        *,
        failure_note: str,
        provider_level: bool = False,
    ) -> AttemptOutcome[T]:
        """执行单个能力步骤，统一走兜底链与错误归一。

        ``provider_level`` 决定「失败是否计入熔断」，这条区分很关键：

        * ``True``  —— 成败反映**服务商/部署自身**的健康（威胁情报源、大模型 API）。
          连续失败意味着这项能力整体不可用，应当熔断。
        * ``False`` —— 失败来自**目标站点**（robots 拒绝、站点 5xx、握手超时）。
          若也计入熔断，几个「打不开的网站」就能把抓取能力整体关掉，
          属于典型的误伤；因此只记降级，不记熔断。
        """
        outcome = await run_with_fallback(
            [step],
            capabilities=[capability],
            registry=self._registry if provider_level else None,
        )
        if outcome.succeeded:
            if self._registry is not None and not provider_level:
                # 成功即恢复：把上一次可能残留的 DEGRADED 状态清掉。
                self._registry.mark_success(capability)
            return AttemptOutcome(ok=True, value=outcome.value)

        error = (
            outcome.errors[-1]
            if outcome.errors
            else CapabilityUnavailableError("能力不可用", detail={"capability": capability.value})
        )
        log_event(
            logger,
            logging.INFO,
            "能力未产出结果，已降级",
            capability=capability.value,
            error_code=error.code.value,
        )
        note = (
            "该检测能力当前不可用，已跳过。"
            if error.code is ErrorCode.CAPABILITY_UNAVAILABLE
            else failure_note
        )
        if capability is Capability.CRAWLER:
            # 抓取失败的原因差异很大：robots 拒绝、4xx、超时、SSRF 拦截
            # 不能让用户都看到同一句「页面抓取失败」。
            note = _crawler_failure_note(error) or note
        if capability is Capability.LLM_JUDGEMENT:
            note = _llm_failure_note(error) or note
        return AttemptOutcome(ok=False, note=note)

    @staticmethod
    def _mark(
        capability: Capability,
        ok: bool,
        *,
        executed: set[Capability],
        skipped: set[Capability],
        notes: list[str],
        note: str = "",
    ) -> None:
        """结算一项能力：成功即「已执行」，失败即「已跳过」并记录说明。"""
        if ok:
            executed.add(capability)
            skipped.discard(capability)
        else:
            skipped.add(capability)
            executed.discard(capability)
            if note:
                notes.append(note)

    @staticmethod
    def _settle(
        capability: Capability,
        ok: bool,
        *,
        executed: set[Capability],
        skipped: set[Capability],
    ) -> None:
        """结算一项由多个子步骤组成的能力（无附加说明）。"""
        if ok:
            executed.add(capability)
            skipped.discard(capability)
        else:
            skipped.add(capability)
            executed.discard(capability)

    @staticmethod
    def _settle_plan(
        requested: tuple[Capability, ...],
        *,
        executed: set[Capability],
        skipped: set[Capability],
        notes: list[str],
    ) -> None:
        """兜住计划里所有尚未结算的能力。

        有了这一步，「计划里出现过的能力」必然落在 ``executed`` 或 ``skipped``
        里，降级因此不可能被静默吞掉。
        """
        for capability in requested:
            if capability in executed or capability in skipped:
                continue
            skipped.add(capability)
            notes.append(
                PENDING_NOTES.get(capability, f"能力 {capability.value} 尚未接入，本次跳过。")
            )

    # -- AI 研判 -----------------------------------------------------------

    async def _apply_ai_judgement(
        self,
        *,
        result: ScoreResult,
        url: UrlInfo,
        plan: ExecutionPlan,
        fetch_result: FetchResult | None,
        allow_llm: bool,
        executed: set[Capability],
        skipped: set[Capability],
        notes: list[str],
    ) -> ScoreResult:
        """在规则评分之后做一次受控的 AI 复核。

        成本控制（为什么不是每条都调）：只处理可疑灰区（35–59 分）、
        已有页面文本、且没被判为高危的样本；任何一项不满足都只记录「为什么没调」，
        绝不静默跳过。AI 只能加分，不能降分。
        """
        if self._judge is None:
            if Capability.LLM_JUDGEMENT in plan.executable:
                self._mark(
                    Capability.LLM_JUDGEMENT,
                    False,
                    executed=executed,
                    skipped=skipped,
                    notes=notes,
                    note=PENDING_NOTES[Capability.LLM_JUDGEMENT],
                )
            return result

        if not allow_llm:
            # 该能力只出现在 3 级及以上的计划里；快速路径必须如实说明没调用的原因。
            if Capability.LLM_JUDGEMENT in plan.executable:
                self._mark(
                    Capability.LLM_JUDGEMENT,
                    False,
                    executed=executed,
                    skipped=skipped,
                    notes=notes,
                    note="本次为快速判定路径，未调用大模型复核（避免超出响应预算）。",
                )
            return result

        if self._settings is not None and not self._settings.ai.detection_enabled:
            self._mark(
                Capability.LLM_JUDGEMENT,
                False,
                executed=executed,
                skipped=skipped,
                notes=notes,
                note="AI 研判已在设置中关闭，本次未做 AI 复核。",
            )
            return result

        if fetch_result is None:
            self._mark(
                Capability.LLM_JUDGEMENT,
                False,
                executed=executed,
                skipped=skipped,
                notes=notes,
                note="未取得页面内容，本次未做 AI 复核。",
            )
            return result

        if result.score >= DANGEROUS_THRESHOLD:
            self._mark(
                Capability.LLM_JUDGEMENT,
                False,
                executed=executed,
                skipped=skipped,
                notes=notes,
                note="规则评分已达高危，本次未调用大模型复核（节省额度）。",
            )
            return result

        if result.score < SUSPICIOUS_THRESHOLD:
            self._mark(
                Capability.LLM_JUDGEMENT,
                False,
                executed=executed,
                skipped=skipped,
                notes=notes,
                note="规则评分未达可疑档，本次未调用大模型复核（节省额度）。",
            )
            return result

        judge = self._judge
        outcome = await self._attempt(
            Capability.LLM_JUDGEMENT,
            lambda: judge.judge(domain=url.host, url=url.full_url, text=fetch_result.text),
            failure_note="大模型研判失败，本次未做 AI 复核。",
            provider_level=True,
        )
        self._mark(
            Capability.LLM_JUDGEMENT,
            outcome.ok,
            executed=executed,
            skipped=skipped,
            notes=notes,
            note=outcome.note,
        )
        if not outcome.ok or outcome.value is None:
            return result

        judgement = outcome.value
        boost = score_boost(judgement.verdict, judgement.confidence)
        label = _AI_VERDICT_LABELS.get(judgement.verdict, judgement.verdict)
        headline = f"AI 研判：{label}（置信度 {judgement.confidence:.0%}）"
        details = judgement.evidence or (headline,)

        new_score = min(100, result.score + boost)
        intent = result.intent
        # 只补「规则没判出来」的意图；不覆盖已有分类，也不降低风险。
        if intent is Intent.UNKNOWN and judgement.intent is not Intent.UNKNOWN:
            intent = judgement.intent

        adjusted = ScoreResult(
            score=new_score,
            risk_level=risk_level_for(new_score),
            intent=intent,
            verdict=verdict_for(new_score),
            factors=(
                *result.factors,
                RiskFactor(name="ai", weight=boost, source="llm", details=details),
            ),
            reasons=(*result.reasons, headline),
            covered_layers=result.covered_layers,
        )
        log_event(
            logger,
            logging.INFO,
            "AI 研判已应用",
            target_host=url.host,
            ai_verdict=judgement.verdict,
            confidence=round(judgement.confidence, 3),
            boost=boost,
            score=new_score,
            provider=judgement.provider,
            model=judgement.model,
        )
        return adjusted

    # -- 内部：具体步骤 ---------------------------------------------------

    async def _screen(self, url: UrlInfo, snapshot: ListSnapshot) -> DomainSignals:
        """L0 域名可疑度筛查（把受保护资产作为品牌基准）。"""
        return screen_domain(
            url.host,
            brand_domains=sorted(snapshot.protected_domains),
            keywords=sorted(snapshot.brand_keywords),
        )

    async def _analyze(
        self, fetch_result: FetchResult, snapshot: ListSnapshot
    ) -> tuple[ExtractedText, TextSignals]:
        """从抓取结果抽取文本并分析语义信号。"""
        extracted = extract_text(fetch_result.text)
        signals = analyze_text(
            extracted,
            brand_names=sorted(snapshot.brand_labels),
            brand_keywords=sorted(snapshot.brand_keywords),
            official_domains=sorted(snapshot.protected_domains),
        )
        return extracted, signals

    async def _brand_identity(
        self,
        fetch_result: FetchResult | None,
        *,
        allow_llm: bool,
        executed: set[Capability],
        skipped: set[Capability],
        notes: list[str],
    ) -> IdentitySignals | None:
        """比对候选页面与品牌基线；任何缺失都显式记为跳过，而不是默认安全。"""
        provider = self._brands
        if provider is None:
            self._mark(
                Capability.BRAND_IDENTITY,
                False,
                executed=executed,
                skipped=skipped,
                notes=notes,
                note="未配置品牌基线，本次未做身份比对。",
            )
            return None

        try:
            baselines = provider.baselines()
        except TrueSightError as error:
            log_event(
                logger,
                logging.WARNING,
                "品牌基线读取失败，本次未做身份比对",
                error_code=error.code.value,
            )
            self._mark(
                Capability.BRAND_IDENTITY,
                False,
                executed=executed,
                skipped=skipped,
                notes=notes,
                note="品牌基线读取失败，本次未做身份比对。",
            )
            return None

        if not baselines:
            self._mark(
                Capability.BRAND_IDENTITY,
                False,
                executed=executed,
                skipped=skipped,
                notes=notes,
                note="尚未采集任何品牌基线，本次未做身份比对。",
            )
            return None
        if fetch_result is None:
            self._mark(
                Capability.BRAND_IDENTITY,
                False,
                executed=executed,
                skipped=skipped,
                notes=notes,
                note="未取得页面内容，本次未做品牌身份比对。",
            )
            return None

        page = extract_page_identity(fetch_result.text, fetch_result.final_url)
        asset_hashes = await self._candidate_asset_hashes(page, allow_llm=allow_llm)
        signals = analyze_identity(page, baselines, candidate_asset_hashes=asset_hashes)

        self._mark(
            Capability.BRAND_IDENTITY,
            True,
            executed=executed,
            skipped=skipped,
            notes=notes,
            note="",
        )
        if not signals.applicable:
            notes.append(signals.reasons[0] if signals.reasons else "品牌基线缺少可比对特征。")
        elif not asset_hashes and any(
            baseline.favicon_hashes or baseline.logo_hashes for baseline in baselines
        ):
            notes.append("未取得候选站点图标字节，视觉比对降级为资源路径比对。")
        return signals

    async def _candidate_asset_hashes(
        self, page: PageIdentity, *, allow_llm: bool
    ) -> tuple[str, ...]:
        """深检路径下抓取候选页面的 favicon/Logo 字节，用于图片哈希比对。

        为什么只在深检（``allow_llm=True``）做：``goto`` 有秒级预算，
        多抓两张图片会把一次正常跳转拖成超时；模板与资源证据在快路径仍然有效。
        """
        if not allow_llm or self._fetcher is None:
            return ()
        fetch_asset = getattr(self._fetcher, "fetch_asset", None)
        if not callable(fetch_asset):
            return ()
        hashes: list[str] = []
        for url in tuple(page.favicon_urls) + tuple(page.logo_urls):
            if len(hashes) >= 2:
                break
            if not url.startswith(("http://", "https://")):
                continue
            try:
                payload, _content_type = await fetch_asset(url, max_bytes=262_144)
            except (TrueSightError, TimeoutError):
                continue
            if payload:
                hashes.append(hash_bytes(payload))
        return tuple(hashes)

    async def _rdap_signals(
        self,
        url: UrlInfo,
        *,
        allow_llm: bool,
        executed: set[Capability],
        skipped: set[Capability],
        notes: list[str],
    ) -> RdapSignals | None:
        """查询 RDAP 注册信息；只有深检路径执行，实时判定明确跳过。"""
        provider = self._rdap
        if provider is None:
            self._mark(
                Capability.RDAP_WHOIS,
                False,
                executed=executed,
                skipped=skipped,
                notes=notes,
                note="未配置 RDAP 查询服务，本次未核查注册信息。",
            )
            return None
        if not allow_llm:
            self._mark(
                Capability.RDAP_WHOIS,
                False,
                executed=executed,
                skipped=skipped,
                notes=notes,
                note="实时判定预算内未查询 RDAP，本次未核查注册信息。",
            )
            return None

        outcome = await self._attempt(
            Capability.RDAP_WHOIS,
            lambda: provider.lookup(url.host),
            failure_note="RDAP 查询失败，本次未核查注册信息。",
            provider_level=True,
        )
        if not outcome.ok or outcome.value is None:
            self._mark(
                Capability.RDAP_WHOIS,
                False,
                executed=executed,
                skipped=skipped,
                notes=notes,
                note=outcome.note or "RDAP 未返回注册记录，本次未核查注册信息。",
            )
            return None

        self._mark(
            Capability.RDAP_WHOIS,
            True,
            executed=executed,
            skipped=skipped,
            notes=notes,
            note="",
        )
        return analyze_rdap(outcome.value)

    async def _tls_signals(self, url: UrlInfo, snapshot: ListSnapshot) -> TlsSignals:
        """执行 TLS 握手并翻译为风险信号。"""
        inspector = self._tls
        if inspector is None:  # pragma: no cover - 调用方已判空
            raise CapabilityUnavailableError("未配置证书检查能力")
        info = await inspector.inspect(url.host, url.effective_port)
        return analyze_tls(info, expected_domains=sorted(snapshot.protected_domains))

    # -- 内部：组装 -------------------------------------------------------

    def _short_circuit(
        self,
        url: UrlInfo,
        plan: ExecutionPlan,
        verdict: Verdict,
        *,
        score_value: int = 0,
        risk_level: RiskLevel = RiskLevel.UNKNOWN,
        reasons: tuple[str, ...],
        extra_factors: dict[str, Any] | None = None,
    ) -> SiteAssessment:
        """名单命中时的短路结论：不再投入任何检测能力。"""
        factors: dict[str, Any] = {
            "level": plan.protection_level,
            "requested": _names(plan.requested),
            "executed": [],
            "skipped": _names(plan.skipped),
            "skip_reasons": list(plan.reasons),
            "short_circuit": True,
        }
        if extra_factors:
            factors.update(extra_factors)
        return SiteAssessment(
            domain=url.host,
            verdict=verdict,
            score=score_value,
            risk_level=risk_level,
            intent=Intent.UNKNOWN,
            reasons=reasons,
            factors=factors,
            executed_capabilities=(),
            skipped_capabilities=tuple(_names(plan.skipped)),
        )


def _with_capability(plan: ExecutionPlan, capability: Capability) -> ExecutionPlan:
    """把一项“按需启用”的能力追加进执行计划（已存在时原样返回）。"""
    if capability in plan.requested:
        return plan
    return ExecutionPlan(
        protection_level=plan.protection_level,
        requested=(*plan.requested, capability),
        executable=(*plan.executable, capability),
        skipped=plan.skipped,
        reasons=plan.reasons,
    )


def _crawler_failure_note(error: TrueSightError) -> str:
    """把抓取失败翻译成可诊断的中文原因（不含内部堆栈）。"""
    if error.code is ErrorCode.CRAWL_DENIED:
        return "目标站点的 robots.txt 不允许抓取，本次未做内容分析。"
    if error.code is ErrorCode.UPSTREAM_REJECTED:
        status = error.detail.get("status_code")
        suffix = f"（HTTP {status}）" if status else ""
        return f"目标站点拒绝自动抓取{suffix}，本次未做内容分析。"
    if error.code is ErrorCode.BLOCKED_SSRF:
        if error.detail.get("reason") == "dns_resolve_failed":
            # 域名没解析出来（未注册 / DNS 暂时故障）与「命中内网黑名单」是两回事；
            # 它不代表站点危险，更不代表站点一定打不开。
            return "目标域名无法解析，本次未取得页面内容（可能是域名未注册或 DNS 暂时不可用）。"
        return "目标地址被安全策略拦截，本次未取得页面内容。"
    if error.code is ErrorCode.UPSTREAM_UNAVAILABLE:
        return "目标站点连接失败或超时，本次未做内容分析。"
    return ""


def _llm_failure_note(error: TrueSightError) -> str:
    """AI 研判失败的面向用户说明（缺模型 / 超时 / 上游拒绝必须能区分开）。"""
    if error.code is ErrorCode.CAPABILITY_UNAVAILABLE:
        return "未配置可用于 AI 研判的文本模型，本次未做 AI 复核。"
    if error.code is ErrorCode.UPSTREAM_UNAVAILABLE:
        return "大模型研判超时或不可用，本次未做 AI 复核。"
    if error.code is ErrorCode.UPSTREAM_REJECTED:
        return "大模型拒绝了本次研判请求（可能触发内容安全策略或额度限制），本次未做 AI 复核。"
    return ""


def _content_summary(fetch_result: FetchResult | None) -> dict[str, Any] | None:
    """抓取结果的脱敏摘要（不含正文）。"""
    return fetch_result.summary() if fetch_result is not None else None


__all__ = [
    "BLACKLIST_SCORE",
    "PENDING_NOTES",
    "AttemptOutcome",
    "EngineAssessor",
    "LlmJudgeProvider",
    "PageFetcher",
    "SnapshotProvider",
    "ThreatIntelProvider",
]
