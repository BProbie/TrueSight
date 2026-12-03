"""引擎对外契约：评估结论与评估器接口。

设计意图
--------
``goto`` / ``report`` / 后台扫描都只依赖 :class:`SiteAssessor` 这一层抽象，
因此：

* 单元测试可注入「脚本化评估器」，无需真实抓取或大模型；
* 引擎可以从「仅名单」逐步长成「多模态」，而调用方代码不变；
* 评估失败（超时 / 全部能力被熔断）统一表现为 ``INDETERMINATE``，
  由调用方按保护等级走降级策略。

关于枚举来源
------------
:class:`~app.db.enums.RiskLevel` 与 :class:`~app.db.enums.Intent` 定义在
``app.db.enums``，该模块是纯枚举、不导入 SQLAlchemy，因此不会把引擎层
耦合到数据库实现上。
"""

from __future__ import annotations

import enum
from dataclasses import dataclass, field
from typing import Any, Protocol, runtime_checkable

from app.db.enums import Intent, RiskLevel
from app.utils.urls import UrlInfo


class Verdict(enum.StrEnum):
    """评估结论。"""

    #: 未发现仿冒证据（正常放行）。
    SAFE = "safe"
    #: 存在可疑特征，按风险等级与保护等级决定提示或确认。
    SUSPICIOUS = "suspicious"
    #: 高危仿冒，按风险等级与保护等级处理（2–4 级确认，5 级拦截）。
    DANGEROUS = "dangerous"
    #: 评估未能完成（超时 / 能力全部降级），交由调用方兜底。
    INDETERMINATE = "indeterminate"


@dataclass(frozen=True, slots=True)
class SiteAssessment:
    """一次站点评估的完整结论。"""

    domain: str
    verdict: Verdict
    score: int = 0
    risk_level: RiskLevel = RiskLevel.UNKNOWN
    intent: Intent = Intent.UNKNOWN
    #: 人可读的判定依据（对应「检测结果可解释」要求）。
    reasons: tuple[str, ...] = ()
    #: 评分因子明细，便于前端展开与审计。
    factors: dict[str, Any] = field(default_factory=dict)
    #: 本次实际执行的能力。
    executed_capabilities: tuple[str, ...] = ()
    #: 因不可用被跳过的能力（降级证据）。
    skipped_capabilities: tuple[str, ...] = ()
    #: 页面内容是否可访问（取得 2xx 响应）。``None`` 表示本次未尝试抓取。
    content_accessible: bool | None = None

    @property
    def degraded(self) -> bool:
        """是否处于降级运行（有能力被跳过）。"""
        return bool(self.skipped_capabilities)

    @property
    def passed(self) -> bool:
        """是否判定为「未发现仿冒」。"""
        return self.verdict is Verdict.SAFE

    @property
    def confidence(self) -> int:
        """本次结论的证据覆盖度（0-100）。

        分母是「计划内能力」，分子是「真正执行的能力」。它不是概率，而是
        “这次到底查了多少”的透明指标：低置信度时调用方不应把 SAFE 当成绝对安全。
        """
        total = len(self.executed_capabilities) + len(self.skipped_capabilities)
        if total <= 0:
            return 100
        return round(len(self.executed_capabilities) * 100 / total)

    def summary(self) -> dict[str, Any]:
        """脱敏后的摘要（不含原始证据），可直接对外返回。"""
        return {
            "domain": self.domain,
            "verdict": self.verdict.value,
            "score": self.score,
            "risk_level": self.risk_level.value,
            "intent": self.intent.value,
            "reasons": list(self.reasons),
            "degraded": self.degraded,
            "confidence": self.confidence,
            "skipped_capabilities": list(self.skipped_capabilities),
        }


@runtime_checkable
class SiteAssessor(Protocol):
    """站点评估器接口。"""

    name: str

    async def assess(
        self, url: UrlInfo, *, protection_level: int, allow_llm: bool = False
    ) -> SiteAssessment:
        """评估目标站点。

        :param protection_level: 保护等级 0-5，决定投入多少能力。
        :param allow_llm: 是否允许在可疑灰区调用大模型复核。``goto`` 的判定有
            秒级预算，默认关闭；后台扫描等可承受更长耗时的路径显式开启。
        :raises TrueSightError: 评估基础设施不可用时；调用方应转换为降级策略。
        """
        ...
