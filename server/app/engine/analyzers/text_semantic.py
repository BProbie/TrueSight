"""页面文本特征提取与语义信号分析（方案 §4②-II）。

为什么不用 BeautifulSoup
------------------------
本项目坚持「零额外重依赖」：标准库的 :class:`html.parser.HTMLParser` 足以
抽取标题、元描述、可见文本、表单与联系方式，且没有解析器版本漂移风险。
需要更复杂的选择器能力时，再以「可选依赖 + 降级」的方式接入。

安全提示
--------
页面文本最终会喂给大模型。本模块只负责 **抽取与结构化**，不做任何指令
解释；调用方（:mod:`app.engine.reporting`）必须把结果当作不可信数据隔离。
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass, field
from html.parser import HTMLParser

from app.core.logging import get_logger
from app.utils.text import count_occurrences, count_zero_width, normalize_for_matching

logger = get_logger(__name__)

#: 提取文本的默认上限（字符），防止超长页面拖垮下游。
DEFAULT_MAX_CHARS = 20_000

#: 与「窃取凭证」强相关的关键词。
CREDENTIAL_KEYWORDS: tuple[str, ...] = (
    "login",
    "log in",
    "sign in",
    "signin",
    "password",
    "passwd",
    "verify",
    "verify account",
    "2fa",
    "otp",
    "seed phrase",
    "mnemonic",
    "登录",
    "登陆",
    "密码",
    "验证",
    "验证码",
    "账号",
    "身份证",
    "银行卡",
    "短信验证",
)

#: 与「投资诈骗」强相关的关键词。
INVESTMENT_KEYWORDS: tuple[str, ...] = (
    "invest",
    "investment",
    "profit",
    "return",
    "yield",
    "apy",
    "usdt",
    "stablecoin",
    "crypto",
    "mining",
    "guaranteed",
    "no risk",
    "稳赚",
    "收益",
    "回报",
    "充值",
    "提现",
    "导师",
    "带单",
    "理财",
    "投资",
    "稳定币",
    "数字货币",
)

#: 需要从可见文本里剔除的脚本/样式标签内容。
_SKIP_TAGS = frozenset({"script", "style", "noscript", "template", "svg"})

#: HTML 的空元素：它们没有结束标签，隐藏状态不能为它们累加深度。
_VOID_TAGS = frozenset(
    {
        "area",
        "base",
        "br",
        "col",
        "embed",
        "hr",
        "img",
        "input",
        "link",
        "meta",
        "param",
        "source",
        "track",
        "wbr",
    }
)

#: 常见的「视觉隐藏但文本仍在 DOM 中」写法。
_HIDDEN_STYLE_RE = re.compile(
    r"(display\s*:\s*none"
    r"|visibility\s*:\s*hidden"
    r"|font-size\s*:\s*0(?:\.0+)?(?:px|em|rem)?"
    r"|color\s*:\s*transparent"
    r"|left\s*:\s*-\d{3,}px"
    r"|text-indent\s*:\s*-\d{3,}px)",
    re.I,
)

#: 联系方式提取用的正则。
_EMAIL_RE = re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+")
_PHONE_RE = re.compile(
    r"(?:"
    r"400[- ]?\d{3}[- ]?\d{4}"  # 400 服务热线
    r"|95\d{3,6}"  # 95 短号（银行/证券客服）
    r"|1[3-9]\d{9}"  # 手机号
    r"|0\d{2,3}[- ]?\d{6,8}"  # 固定电话
    r")"
)

#: 空白归一化。
_WHITESPACE_RE = re.compile(r"\s+")


@dataclass(frozen=True, slots=True)
class ExtractedText:
    """从 HTML 中抽取出的结构化文本。"""

    title: str = ""
    description: str = ""
    visible_text: str = ""
    links: tuple[str, ...] = ()
    emails: tuple[str, ...] = ()
    phones: tuple[str, ...] = ()
    form_count: int = 0
    password_fields: int = 0
    lang: str = ""
    #: 视觉隐藏但存在于 DOM 中的文本（用于识别“躲避人工检查”的隐藏文案）。
    hidden_text: str = ""

    @property
    def text_length(self) -> int:
        return len(self.visible_text)

    def summary(self) -> dict[str, object]:
        return {
            "title": self.title,
            "description": self.description,
            "text_length": self.text_length,
            "hidden_text_length": len(self.hidden_text),
            "link_count": len(self.links),
            "email_count": len(self.emails),
            "phone_count": len(self.phones),
            "form_count": self.form_count,
            "password_fields": self.password_fields,
            "lang": self.lang,
        }


class _Extractor(HTMLParser):
    """把 HTML 拆解成标题 / 描述 / 可见文本 / 表单 / 联系方式。"""

    def __init__(self, *, max_chars: int) -> None:
        super().__init__(convert_charrefs=True)
        self.max_chars = max_chars
        self._skip_depth = 0
        self._in_title = False
        self._text_parts: list[str] = []
        self._hidden_parts: list[str] = []
        self._hidden_depth = 0
        self._links: list[str] = []
        self._forms = 0
        self._password_fields = 0
        self.title = ""
        self.description = ""
        self.lang = ""

    # -- HTMLParser 回调 ---------------------------------------------------

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attributes = {key.lower(): (value or "") for key, value in attrs}
        if self._hidden_depth:
            if tag not in _VOID_TAGS:
                self._hidden_depth += 1
            return
        if tag in _SKIP_TAGS:
            self._skip_depth += 1
            return
        if _is_hidden(attributes):
            if tag not in _VOID_TAGS:
                self._hidden_depth = 1
            return
        if tag == "html":
            self.lang = attributes.get("lang", "").split(",")[0].strip().lower()
        elif tag == "title":
            self._in_title = True
        elif tag == "meta":
            name = attributes.get("name", "").lower()
            if name in {"description", "og:description"}:
                self.description = self.description or attributes.get("content", "").strip()
        elif tag == "a":
            href = attributes.get("href", "").strip()
            if href:
                self._links.append(href)
        elif tag == "form":
            self._forms += 1
        elif tag == "input":
            input_type = attributes.get("type", "text").lower()
            if input_type == "password":
                self._password_fields += 1

    def handle_endtag(self, tag: str) -> None:
        if self._hidden_depth:
            if tag not in _VOID_TAGS:
                self._hidden_depth = max(0, self._hidden_depth - 1)
            return
        if tag in _SKIP_TAGS:
            self._skip_depth = max(0, self._skip_depth - 1)
            return
        if tag == "title":
            self._in_title = False

    def handle_data(self, data: str) -> None:
        if self._hidden_depth:
            if sum(len(part) for part in self._hidden_parts) < self.max_chars:
                self._hidden_parts.append(data)
            return
        if self._skip_depth:
            return
        chunk = data.strip()
        if not chunk:
            return
        if self._in_title:
            self.title = f"{self.title} {chunk}".strip()
            return
        if sum(len(part) for part in self._text_parts) >= self.max_chars:
            return
        self._text_parts.append(chunk)

    # -- 结果 -------------------------------------------------------------

    def result(self) -> ExtractedText:
        visible = _WHITESPACE_RE.sub(" ", " ".join(self._text_parts)).strip()
        visible = visible[: self.max_chars]
        hidden = _WHITESPACE_RE.sub(" ", " ".join(self._hidden_parts)).strip()
        return ExtractedText(
            title=_WHITESPACE_RE.sub(" ", self.title).strip(),
            description=_WHITESPACE_RE.sub(" ", self.description).strip(),
            visible_text=visible,
            hidden_text=hidden[: self.max_chars],
            links=tuple(dict.fromkeys(self._links)),
            emails=tuple(dict.fromkeys(_EMAIL_RE.findall(visible))),
            phones=tuple(dict.fromkeys(_PHONE_RE.findall(visible))),
            form_count=self._forms,
            password_fields=self._password_fields,
            lang=self.lang,
        )


def extract_text(html: str, *, max_chars: int = DEFAULT_MAX_CHARS) -> ExtractedText:
    """抽取结构化文本。HTML 非法时也能优雅降级（解析器是容错的）。"""
    if not html:
        return ExtractedText()
    if max_chars < 1:
        raise ValueError("max_chars 必须 >= 1")
    parser = _Extractor(max_chars=max_chars)
    parser.feed(html)
    parser.close()
    return parser.result()


# ---------------------------------------------------------------------------
# 语义信号
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class TextSignals:
    """文本层面的仿冒信号。"""

    title_has_brand: bool = False
    brand_mentions: int = 0
    credential_hits: tuple[str, ...] = ()
    investment_hits: tuple[str, ...] = ()
    credential_form: bool = False
    contact_domain_mismatch: bool = False
    #: 页面是否包含隐藏的品牌/凭证/投资文案（常见于「对用户与审核展示不同内容」）。
    hidden_text: bool = False
    #: 是否使用零宽字符或同形字混淆文本。
    obfuscated_text: bool = False
    score: int = 0
    reasons: tuple[str, ...] = field(default_factory=tuple)

    @property
    def has_lure_language(self) -> bool:
        return bool(self.investment_hits)

    def summary(self) -> dict[str, object]:
        return {
            "title_has_brand": self.title_has_brand,
            "brand_mentions": self.brand_mentions,
            "credential_hits": list(self.credential_hits),
            "investment_hits": list(self.investment_hits),
            "credential_form": self.credential_form,
            "contact_domain_mismatch": self.contact_domain_mismatch,
            "hidden_text": self.hidden_text,
            "obfuscated_text": self.obfuscated_text,
            "score": self.score,
            "reasons": list(self.reasons),
        }


def analyze_text(
    extracted: ExtractedText,
    *,
    brand_names: Sequence[str] = (),
    brand_keywords: Sequence[str] = (),
    official_domains: Sequence[str] = (),
    credential_keywords: Sequence[str] = CREDENTIAL_KEYWORDS,
    investment_keywords: Sequence[str] = INVESTMENT_KEYWORDS,
) -> TextSignals:
    """分析页面文本，产出一组可解释的语义信号与 0-100 分值。

    :param brand_names: 品牌名（用于标题命中判定），例如 ``("Example",)``。
    :param brand_keywords: 品牌关键词（用于正文提及计数）。
    :param official_domains: 官方域名，用于识别「联系方式域名不匹配」。
    """
    haystack = normalize_for_matching(
        f"{extracted.title} {extracted.description} {extracted.visible_text}"
    )
    raw_haystack = f"{extracted.title} {extracted.description} {extracted.visible_text}"

    title_lower = normalize_for_matching(extracted.title)
    normalized_names = tuple(normalize_for_matching(name) for name in brand_names if name.strip())
    title_has_brand = any(name in title_lower for name in normalized_names)
    # 统计「出现次数」而非「命中关键词个数」，否则大小写变体会重复计数。
    brand_mentions = count_occurrences(haystack, [*brand_names, *brand_keywords])
    credential_hits = _collect_hits(haystack, credential_keywords)
    investment_hits = _collect_hits(haystack, investment_keywords)
    credential_form = extracted.password_fields > 0

    contact_domain_mismatch = _has_contact_mismatch(extracted, official_domains)

    hidden_haystack = normalize_for_matching(extracted.hidden_text)
    hidden_signal = bool(hidden_haystack.strip()) and (
        any(name in hidden_haystack for name in normalized_names)
        or bool(_collect_hits(hidden_haystack, credential_keywords))
        or bool(_collect_hits(hidden_haystack, investment_keywords))
    )
    obfuscated = count_zero_width(raw_haystack) >= 3
    if not obfuscated and normalized_names:
        raw_lower = raw_haystack.casefold()
        obfuscated = any(name in haystack for name in normalized_names) and not any(
            name in raw_lower for name in normalized_names
        )

    reasons: list[str] = []
    score = 0

    if title_has_brand:
        reasons.append("页面标题直接使用了品牌名称")
        score += 20
    if brand_mentions >= 3:
        reasons.append(f"正文多次提及品牌（{brand_mentions} 处）")
        score += min(15, brand_mentions * 3)
    if credential_hits:
        reasons.append("包含诱导输入凭证的文案：" + "、".join(credential_hits[:5]))
        score += 25
    if credential_form:
        reasons.append("页面存在密码输入框（典型钓鱼落地页特征）")
        score += 20
    if investment_hits:
        reasons.append("包含投资诱导话术：" + "、".join(investment_hits[:5]))
        score += 25
    if contact_domain_mismatch:
        reasons.append("页面联系方式的域名与官方域名不一致")
        score += 15
    if hidden_signal:
        reasons.append("页面包含隐藏的品牌/凭证文案（可能用于规避人工检查）")
        score += 20
    if obfuscated:
        reasons.append("页面使用零宽字符或同形字符混淆文本")
        score += 10

    return TextSignals(
        title_has_brand=title_has_brand,
        brand_mentions=brand_mentions,
        credential_hits=credential_hits,
        investment_hits=investment_hits,
        credential_form=credential_form,
        contact_domain_mismatch=contact_domain_mismatch,
        hidden_text=hidden_signal,
        obfuscated_text=obfuscated,
        score=min(100, score),
        reasons=tuple(reasons),
    )


# ---------------------------------------------------------------------------
# 内部
# ---------------------------------------------------------------------------


def _is_hidden(attributes: dict[str, str]) -> bool:
    """判断元素是否用常见 CSS/HTML 手法隐藏文本。

    ``aria-hidden`` 不算：它只影响辅助技术，文本通常仍然可见；
    这里只关心「用户看不见、但 DOM 里存在」的文案。
    """
    if "hidden" in attributes:
        return True
    style = attributes.get("style", "")
    return bool(style and _HIDDEN_STYLE_RE.search(style))


def _collect_hits(text: str, keywords: Sequence[str], *, limit: int = 8) -> tuple[str, ...]:
    """收集命中的关键词（去重、保序、限量）。"""
    hits: list[str] = []
    lowered = text.lower()
    for keyword in keywords:
        candidate = keyword.strip().lower()
        if candidate and candidate in lowered and candidate not in hits:
            hits.append(candidate)
            if len(hits) >= limit:
                break
    return tuple(hits)


def _has_contact_mismatch(extracted: ExtractedText, official_domains: Sequence[str]) -> bool:
    """页面上的邮箱/电话是否指向非官方域名。

    只在「官方域名已知」且「页面确实给出了邮箱」时才判定，避免臆测。
    """
    if not official_domains or not extracted.emails:
        return False
    official = [domain.strip().lower().lstrip(".") for domain in official_domains if domain.strip()]
    if not official:
        return False
    for email in extracted.emails:
        domain = email.rsplit("@", 1)[-1].lower()
        if not any(domain == item or domain.endswith(f".{item}") for item in official):
            return True
    return False
