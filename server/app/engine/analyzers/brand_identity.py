"""品牌身份证据：从页面中抽取可比较的“身份特征”，并与官方基线比对。

为什么需要“身份证据”
--------------------
域名与文本规则只能回答“页面里有没有品牌词”，不能回答“它是否在复制品牌的
身份”。仿冒站点最典型的做法是复制官方登录页的：

* 图标（favicon / Logo 图片哈希）；
* 表单结构（字段名、字段类型、按钮文案）；
* 独有资源（统计 ID、客服账号、版权 footer、资源路径）。

本模块只做**纯计算**：输入 HTML 与基线，输出结构化信号；不抓网络、不查库，
因此可以在测试中完整复现。图片的像素级比对通过调用方传入的图片字节哈希实现；
没有图片字节时退化为“资源路径一致”的弱证据，避免把“看起来像”直接当成“就是”。

设计取舍
--------
* **身份族内不重复计满**：视觉、模板、资源往往来自同一个被复制的页面，强相关；
  本模块给出分项分数，由评分层按族聚合，避免一个克隆页拿三份满分。
* **品牌提及不算冒用**：单独提及品牌只加少量分，不满足 ``matched``。
* **基线缺失必须可见**：``applicable=False`` 表示“没得比”，而不是“比对通过”。
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit

#: 可见文本上限，防止超长页面拖垮下游。
MAX_VISIBLE_TEXT = 20_000

#: 单页最多保留的资源路径 / 资源特征数量。
MAX_TOKENS = 80

#: 模板相似度达到该值视为“身份复制”。
TEMPLATE_MATCH_THRESHOLD = 60

#: 官方独有资源覆盖率（候选命中基线资源的比例）达到该值视为“身份复制”。
ASSET_MATCH_THRESHOLD = 0.5

#: 常见公共资源域：它们几乎出现在所有站点上，不能作为“复制证据”。
_COMMON_RESOURCE_HOSTS = frozenset(
    {
        "cdn.jsdelivr.net",
        "cdnjs.cloudflare.com",
        "unpkg.com",
        "fonts.googleapis.com",
        "fonts.gstatic.com",
        "ajax.googleapis.com",
        "code.jquery.com",
        "www.googletagmanager.com",
        "www.google-analytics.com",
        "hm.baidu.com",
        "res.wx.qq.com",
    }
)

#: 过于通用的图标路径，不能作为“同路径资源”的证据。
_GENERIC_ASSET_PATHS = frozenset(
    {
        "/favicon.ico",
        "/favicon.png",
        "/favicon.svg",
        "/logo.png",
        "/logo.svg",
        "/logo.jpg",
        "/apple-touch-icon.png",
    }
)

#: 需要跳过的标签内容（脚本会单独收集，用于提取统计 ID）。
_SKIP_TAGS = frozenset({"script", "style", "noscript", "template", "svg"})

_EMAIL_RE = re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+")
_PHONE_RE = re.compile(r"(?:400[- ]?\d{3}[- ]?\d{4}|95\d{3,6}|1[3-9]\d{9}|0\d{2,3}[- ]?\d{6,8})")
_QQ_RE = re.compile(r"\bQQ[:：]?\s*(\d{5,12})\b", re.I)
_WECHAT_RE = re.compile(r"(?:微信|wechat)[:：]?\s*([A-Za-z][A-Za-z0-9_-]{4,30})", re.I)
_TELEGRAM_RE = re.compile(r"t\.me/([A-Za-z0-9_]{4,32})", re.I)
_COPYRIGHT_RE = re.compile(r"(?:©|\(c\)|copyright)\s*[^\n<>]{0,80}", re.I)
_ANALYTICS_RES = (
    re.compile(r"\bUA-\d{4,}-\d+\b", re.I),
    re.compile(r"\bG-[A-Z0-9]{6,}\b"),
    re.compile(r"\bGTM-[A-Z0-9]{4,}\b"),
    re.compile(r"\bAW-\d{6,}\b"),
    re.compile(r"fbq\(\s*['\"]init['\"]\s*,\s*['\"](\d{6,})['\"]", re.I),
    re.compile(r"hm\.baidu\.com/hm\.js\?([a-f0-9]{8,})", re.I),
)
_WHITESPACE_RE = re.compile(r"\s+")


def hash_bytes(payload: bytes) -> str:
    """计算图片字节的 SHA-256（与基线里的哈希同格式）。"""
    return hashlib.sha256(payload).hexdigest()


def url_paths(urls: tuple[str, ...]) -> tuple[str, ...]:
    """从 URL 列表中提取规范化路径，用于“同路径资源”的弱证据比对。"""
    paths: list[str] = []
    for raw in urls:
        try:
            path = urlsplit(raw).path.strip().lower()
        except ValueError:
            continue
        if not path or path == "/" or path in _GENERIC_ASSET_PATHS:
            continue
        paths.append(path)
    return tuple(dict.fromkeys(paths))


@dataclass(frozen=True, slots=True)
class PageIdentity:
    """从单个页面抽取出的身份特征。"""

    title: str = ""
    visible_text: str = ""
    form_signature: tuple[str, ...] = ()
    resource_paths: tuple[str, ...] = ()
    asset_tokens: tuple[str, ...] = ()
    favicon_urls: tuple[str, ...] = ()
    logo_urls: tuple[str, ...] = ()
    html_length: int = 0
    script_count: int = 0
    js_heavy: bool = False

    def summary(self) -> dict[str, object]:
        """脱敏摘要：只保留计数与判定，不回传正文。"""
        return {
            "title": self.title,
            "text_length": len(self.visible_text),
            "form_tokens": len(self.form_signature),
            "resource_paths": len(self.resource_paths),
            "asset_tokens": len(self.asset_tokens),
            "favicon_urls": len(self.favicon_urls),
            "logo_urls": len(self.logo_urls),
            "script_count": self.script_count,
            "js_heavy": self.js_heavy,
        }


@dataclass(frozen=True, slots=True)
class BrandBaseline:
    """一个受保护品牌的官方身份基线（由采集服务生成，可持久化）。"""

    domain: str
    official_domains: tuple[str, ...] = ()
    aliases: tuple[str, ...] = ()
    favicon_hashes: tuple[str, ...] = ()
    logo_hashes: tuple[str, ...] = ()
    favicon_paths: tuple[str, ...] = ()
    logo_paths: tuple[str, ...] = ()
    template_signature: tuple[str, ...] = ()
    resource_paths: tuple[str, ...] = ()
    asset_tokens: tuple[str, ...] = ()
    source_url: str = ""
    captured_at: str = ""
    version: int = 1

    def as_payload(self) -> dict[str, object]:
        """序列化为可写入 JSON 列的字典。"""
        return {
            "domain": self.domain,
            "official_domains": list(self.official_domains),
            "aliases": list(self.aliases),
            "favicon_hashes": list(self.favicon_hashes),
            "logo_hashes": list(self.logo_hashes),
            "favicon_paths": list(self.favicon_paths),
            "logo_paths": list(self.logo_paths),
            "template_signature": list(self.template_signature),
            "resource_paths": list(self.resource_paths),
            "asset_tokens": list(self.asset_tokens),
            "source_url": self.source_url,
            "captured_at": self.captured_at,
            "version": self.version,
        }

    @classmethod
    def from_payload(cls, payload: dict[str, object], *, domain: str = "") -> BrandBaseline:
        """从 JSON 载荷还原；缺字段按空处理，坏值不抛错（避免一条坏数据拖垮引擎）。"""

        def _tuple(key: str) -> tuple[str, ...]:
            value = payload.get(key)
            if not isinstance(value, list):
                return ()
            return tuple(item for item in value if isinstance(item, str) and item)

        def _text(key: str) -> str:
            value = payload.get(key)
            return value if isinstance(value, str) else ""

        try:
            version = int(payload.get("version") or 1)
        except (TypeError, ValueError):
            version = 1

        return cls(
            domain=str(payload.get("domain") or domain),
            official_domains=_tuple("official_domains"),
            aliases=_tuple("aliases"),
            favicon_hashes=_tuple("favicon_hashes"),
            logo_hashes=_tuple("logo_hashes"),
            favicon_paths=_tuple("favicon_paths"),
            logo_paths=_tuple("logo_paths"),
            template_signature=_tuple("template_signature"),
            resource_paths=_tuple("resource_paths"),
            asset_tokens=_tuple("asset_tokens"),
            source_url=_text("source_url"),
            captured_at=_text("captured_at"),
            version=version,
        )

    @property
    def has_features(self) -> bool:
        """是否含有至少一类可比对特征。"""
        return bool(
            self.template_signature
            or self.resource_paths
            or self.asset_tokens
            or self.favicon_hashes
            or self.logo_hashes
            or self.favicon_paths
            or self.logo_paths
        )


@dataclass(frozen=True, slots=True)
class IdentitySignals:
    """候选页面与某个品牌基线比对后的身份证据。"""

    applicable: bool
    matched: bool
    score: int
    template_similarity: int
    asset_overlap: int
    visual_match: str
    brand_mention: bool
    baseline_domain: str = ""
    reasons: tuple[str, ...] = ()

    def as_dict(self) -> dict[str, object]:
        """供评分因子与界面展示的结构化结果。"""
        return {
            "applicable": self.applicable,
            "matched": self.matched,
            "score": self.score,
            "template_similarity": self.template_similarity,
            "asset_overlap": self.asset_overlap,
            "visual_match": self.visual_match,
            "brand_mention": self.brand_mention,
            "baseline_domain": self.baseline_domain,
            "reasons": list(self.reasons),
        }


def extract_page_identity(html: str, final_url: str = "") -> PageIdentity:
    """从 HTML 中抽取身份特征（纯本地解析，不发请求）。"""
    parser = _IdentityParser(final_url=final_url)
    try:
        parser.feed(html or "")
        parser.close()
    except Exception:  # pragma: no cover - HTMLParser 对畸形输入通常不抛错
        # 解析失败时返回空特征，让调用方按“身份证据不可用”降级，而不是中断判定。
        return PageIdentity(html_length=len(html or ""))
    return parser.to_identity()


def analyze_identity(
    candidate: PageIdentity,
    baselines: tuple[BrandBaseline, ...] | list[BrandBaseline],
    *,
    candidate_asset_hashes: tuple[str, ...] = (),
) -> IdentitySignals:
    """把候选页面与全部品牌基线比对，返回最可信的一组身份信号。

    :param candidate_asset_hashes: 调用方抓取到的 favicon/Logo 图片字节哈希；
        缺省时只用资源路径做弱比对。
    """
    if not baselines:
        return IdentitySignals(
            applicable=False,
            matched=False,
            score=0,
            template_similarity=0,
            asset_overlap=0,
            visual_match="",
            brand_mention=False,
            reasons=("尚未采集任何品牌基线，本次未做身份比对。",),
        )

    usable = [baseline for baseline in baselines if baseline.has_features]
    if not usable:
        return IdentitySignals(
            applicable=False,
            matched=False,
            score=0,
            template_similarity=0,
            asset_overlap=0,
            visual_match="",
            brand_mention=False,
            reasons=("品牌基线缺少可比对特征，请重新采集。",),
        )
    if not _candidate_has_features(candidate):
        return IdentitySignals(
            applicable=False,
            matched=False,
            score=0,
            template_similarity=0,
            asset_overlap=0,
            visual_match="",
            brand_mention=False,
            reasons=("候选页面没有可提取的身份特征（可能由 JavaScript 渲染或页面为空）。",),
        )

    best: IdentitySignals | None = None
    for baseline in usable:
        signals = _compare_one(candidate, baseline, candidate_asset_hashes)
        if best is None or _rank(signals) > _rank(best):
            best = signals

    assert best is not None  # usable 非空，循环至少执行一次
    return best


def _compare_one(
    candidate: PageIdentity,
    baseline: BrandBaseline,
    candidate_asset_hashes: tuple[str, ...],
) -> IdentitySignals:
    template_similarity, _form_similarity, resource_similarity = _template_components(
        candidate, baseline
    )
    asset_overlap, matched_assets = _asset_overlap(candidate, baseline)
    visual_match = _visual_match(candidate, baseline, candidate_asset_hashes)
    mention = _brand_mention(candidate, baseline.aliases)

    score = 0
    if visual_match == "hash":
        score += 45
    elif visual_match == "path":
        score += 25
    if template_similarity >= 80:
        score += 40
    elif template_similarity >= 60:
        score += 30
    elif template_similarity >= 40:
        score += 10
    if asset_overlap >= 0.5:
        score += 30
    elif asset_overlap >= 0.3:
        score += 15
    elif asset_overlap > 0:
        score += 5
    if mention:
        score += 5
    score = min(100, score)

    matched = (
        visual_match == "hash"
        or asset_overlap >= ASSET_MATCH_THRESHOLD
        or (template_similarity >= 80 and (resource_similarity >= 30 or mention))
        or (template_similarity >= TEMPLATE_MATCH_THRESHOLD and resource_similarity >= 50)
        or (visual_match == "path" and mention)
    )

    reasons: list[str] = []
    if visual_match == "hash":
        reasons.append("favicon/Logo 与官方图片完全一致")
    elif visual_match == "path":
        reasons.append("图标资源路径与官方一致（未取得图片字节，按弱证据计）")
    if template_similarity >= 40:
        reasons.append(f"与官方页面模板相似度 {template_similarity}%")
    if matched_assets:
        reasons.append(
            f"与官方共用 {len(matched_assets)} 个独有资源特征"
            f"（官方特征覆盖率 {round(asset_overlap * 100)}%）"
        )
    if mention:
        reasons.append("页面提及品牌名称")
    if not matched:
        if mention:
            reasons.append("仅有品牌提及，未发现模板或资源复制证据，按“提及”而非“冒用”处理")
        else:
            reasons.append("未发现身份复制证据")

    return IdentitySignals(
        applicable=True,
        matched=matched,
        score=score,
        template_similarity=template_similarity,
        asset_overlap=round(asset_overlap * 100),
        visual_match=visual_match,
        brand_mention=mention,
        baseline_domain=baseline.domain,
        reasons=tuple(reasons),
    )


def _rank(signals: IdentitySignals) -> tuple[int, int, int, int]:
    """挑选“最可信”的基线：先看是否命中，再看总分、模板与资源覆盖率。"""
    return (
        1 if signals.matched else 0,
        signals.score,
        signals.template_similarity,
        signals.asset_overlap,
    )


def _template_components(candidate: PageIdentity, baseline: BrandBaseline) -> tuple[int, int, int]:
    """模板相似度及两个分项（表单、独有资源）。

    只看表单会把所有“用户名 + 密码 + 登录”的页面判成同一个品牌；
    因此“命中”还要求资源路径或品牌提及至少有一项佐证。
    """
    form_ratio = _jaccard(candidate.form_signature, baseline.template_signature)
    resource_ratio = _jaccard(candidate.resource_paths, baseline.resource_paths)
    if baseline.template_signature and baseline.resource_paths:
        value = form_ratio * 0.7 + resource_ratio * 0.3
    elif baseline.template_signature:
        value = form_ratio
    elif baseline.resource_paths:
        value = resource_ratio
    else:
        value = 0.0
    return round(value * 100), round(form_ratio * 100), round(resource_ratio * 100)


def _template_similarity(candidate: PageIdentity, baseline: BrandBaseline) -> int:
    """模板相似度（兼容旧调用点）。"""
    return _template_components(candidate, baseline)[0]


def _asset_overlap(
    candidate: PageIdentity, baseline: BrandBaseline
) -> tuple[float, tuple[str, ...]]:
    """官方独有资源被候选页面复制的比例（只算基线覆盖率，避免候选额外资源扣分）。"""
    baseline_tokens = set(baseline.asset_tokens)
    if not baseline_tokens:
        return 0.0, ()
    matched = baseline_tokens & set(candidate.asset_tokens)
    return len(matched) / len(baseline_tokens), tuple(sorted(matched))


def _visual_match(
    candidate: PageIdentity,
    baseline: BrandBaseline,
    candidate_asset_hashes: tuple[str, ...],
) -> str:
    """视觉证据强度：``hash``（图片字节一致）> ``path``（资源路径一致）> 空。"""
    known_hashes = set(baseline.favicon_hashes) | set(baseline.logo_hashes)
    if known_hashes and set(candidate_asset_hashes) & known_hashes:
        return "hash"
    known_paths = set(baseline.favicon_paths) | set(baseline.logo_paths)
    candidate_paths = set(url_paths(candidate.favicon_urls + candidate.logo_urls))
    if known_paths and candidate_paths & known_paths:
        return "path"
    return ""


def _brand_mention(candidate: PageIdentity, aliases: tuple[str, ...]) -> bool:
    """标题或正文是否出现品牌别名（忽略大小写，单字符别名不参与）。"""
    haystack = f"{candidate.title}\n{candidate.visible_text}".casefold()
    return any(alias.casefold() in haystack for alias in aliases if len(alias.strip()) >= 2)


def _candidate_has_features(candidate: PageIdentity) -> bool:
    """候选页面是否有任何可用于身份比对的特征。

    空页面 / 纯 JS 壳子必须记为“没得比”，否则会走进“比对未命中”的封顶逻辑，
    把一次渲染限制误判成“已确认不是仿冒”。
    """
    return bool(
        candidate.form_signature
        or candidate.resource_paths
        or candidate.asset_tokens
        or candidate.favicon_urls
        or candidate.logo_urls
        or candidate.visible_text.strip()
    )


def _jaccard(left: tuple[str, ...], right: tuple[str, ...]) -> float:
    """集合 Jaccard 相似度；任一侧为空返回 0。"""
    left_set, right_set = set(left), set(right)
    if not left_set or not right_set:
        return 0.0
    return len(left_set & right_set) / len(left_set | right_set)


class _IdentityParser(HTMLParser):
    """把 HTML 拆成标题、可见文本、表单、资源与品牌特征。"""

    def __init__(self, *, final_url: str) -> None:
        super().__init__(convert_charrefs=True)
        self._final_url = final_url
        self._skip_depth = 0
        self._script_depth = 0
        self._script_parts: list[str] = []
        self._in_title = False
        self._title_parts: list[str] = []
        self._text_parts: list[str] = []
        self._text_length = 0
        self._forms: list[set[str]] = []
        self._current_form: set[str] | None = None
        self._in_button = False
        self._button_parts: list[str] = []
        self._resource_urls: list[str] = []
        self._favicon_urls: list[str] = []
        self._logo_urls: list[str] = []
        self._template_tokens: set[str] = set()
        self._asset_tokens: set[str] = set()
        self._script_count = 0
        self._html_length = 0

    # -- HTMLParser 回调 ---------------------------------------------------

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attributes = {key.lower(): (value or "") for key, value in attrs}
        if tag in _SKIP_TAGS:
            if tag == "script":
                self._script_count += 1
                self._script_depth += 1
                self._script_parts = []
                src = attributes.get("src", "").strip()
                if src:
                    self._append_url(self._resource_urls, _absolute_url(src, self._final_url))
            self._skip_depth += 1
            return
        if tag == "title":
            self._in_title = True
        elif tag == "meta":
            self._handle_meta(attributes)
        elif tag == "form":
            self._current_form = set()
            method = (attributes.get("method") or "get").strip().lower()
            action = _safe_path(attributes.get("action", ""), self._final_url)
            self._current_form.add(f"form:{method}:{action}")
        elif tag in {"input", "select", "textarea"} and self._current_form is not None:
            field_type = (attributes.get("type") or tag).strip().lower()
            name = (attributes.get("name") or attributes.get("id") or "").strip().lower()
            placeholder = (attributes.get("placeholder") or "").strip().casefold()
            token = f"field:{name}:{field_type}"
            if placeholder:
                token += f":{placeholder[:32]}"
            self._current_form.add(token)
        elif tag == "button":
            self._in_button = True
            self._button_parts = []
        elif tag == "link":
            href = attributes.get("href", "").strip()
            rel = attributes.get("rel", "").lower()
            if href:
                absolute = _absolute_url(href, self._final_url)
                if "icon" in rel:
                    self._append_url(self._favicon_urls, absolute)
                else:
                    self._append_url(self._resource_urls, absolute)
        elif tag == "img":
            self._handle_image(attributes)

    def handle_data(self, data: str) -> None:
        self._html_length += len(data)
        if self._script_depth:
            if sum(len(part) for part in self._script_parts) < MAX_VISIBLE_TEXT:
                self._script_parts.append(data)
            return
        if self._skip_depth:
            return
        text = data if len(data) < 5000 else data[:5000]
        if self._in_title:
            self._title_parts.append(text)
        elif self._in_button:
            self._button_parts.append(text)
        else:
            if self._text_length < MAX_VISIBLE_TEXT:
                self._text_parts.append(text)
                self._text_length += len(text)

    def handle_endtag(self, tag: str) -> None:
        if tag in _SKIP_TAGS:
            if tag == "script":
                self._script_depth = max(0, self._script_depth - 1)
                self._collect_script_tokens()
            self._skip_depth = max(0, self._skip_depth - 1)
            return
        if tag == "title":
            self._in_title = False
        elif tag == "form" and self._current_form is not None:
            if self._button_parts:
                self._current_form.add(f"button:{self._normalize(self._button_parts)}")
            self._forms.append(self._current_form)
            self._current_form = None
        elif tag == "button":
            self._in_button = False
            if self._button_parts:
                self._template_tokens.add(f"button:{self._normalize(self._button_parts)}")
            self._button_parts = []

    # -- 内部 -------------------------------------------------------------

    def _handle_meta(self, attributes: dict[str, str]) -> None:
        prop = (attributes.get("property") or attributes.get("name") or "").lower()
        content = attributes.get("content", "").strip()
        if not content:
            return
        if prop in {"og:image", "twitter:image"}:
            self._append_url(self._logo_urls, _absolute_url(content, self._final_url))
        elif prop in {"copyright", "author"}:
            self._asset_tokens.add(f"meta:{prop}:{content.casefold()[:80]}")

    def _handle_image(self, attributes: dict[str, str]) -> None:
        src = (attributes.get("src") or attributes.get("data-src") or "").strip()
        if not src:
            return
        absolute = _absolute_url(src, self._final_url)
        marker = " ".join(
            [
                attributes.get("alt", ""),
                attributes.get("class", ""),
                attributes.get("id", ""),
                attributes.get("src", ""),
            ]
        ).casefold()
        if any(word in marker for word in ("logo", "brand", "icon")):
            self._append_url(self._logo_urls, absolute)
        else:
            self._append_url(self._resource_urls, absolute)

    def _collect_script_tokens(self) -> None:
        script = "\n".join(self._script_parts)
        self._script_parts = []
        if not script:
            return
        for pattern in _ANALYTICS_RES:
            for match in pattern.findall(script):
                token = match if isinstance(match, str) else str(match)
                if token:
                    self._asset_tokens.add(f"analytics:{token.lower()}")

    def _append_url(self, target: list[str], url: str) -> None:
        if url and url not in target and len(target) < MAX_TOKENS:
            target.append(url)

    def _normalize(self, parts: list[str]) -> str:
        return _WHITESPACE_RE.sub(" ", "".join(parts)).strip().casefold()[:64]

    def to_identity(self) -> PageIdentity:
        """收口解析结果。"""
        if self._current_form is not None:
            if self._button_parts:
                self._current_form.add(f"button:{self._normalize(self._button_parts)}")
            self._forms.append(self._current_form)
            self._current_form = None

        visible_text = _WHITESPACE_RE.sub(" ", "".join(self._text_parts)).strip()
        title = _WHITESPACE_RE.sub(" ", "".join(self._title_parts)).strip()
        form_tokens: set[str] = set()
        for form in self._forms:
            form_tokens.update(form)
        form_tokens.update(self._template_tokens)

        tokens = _contact_tokens(visible_text)
        tokens.update(_copyright_tokens(visible_text))
        tokens.update(self._asset_tokens)
        resource_paths = _resource_paths(self._resource_urls)

        return PageIdentity(
            title=title,
            visible_text=visible_text,
            form_signature=tuple(sorted(form_tokens))[:MAX_TOKENS],
            resource_paths=resource_paths,
            asset_tokens=tuple(sorted(tokens))[:MAX_TOKENS],
            favicon_urls=tuple(self._favicon_urls[:5]),
            logo_urls=tuple(self._logo_urls[:5]),
            html_length=self._html_length,
            script_count=self._script_count,
            js_heavy=len(visible_text) < 200 and self._script_count >= 3,
        )


def _contact_tokens(text: str) -> set[str]:
    """从可见文本中提取联系方式与社交账号特征。"""
    tokens: set[str] = set()
    for match in _EMAIL_RE.findall(text):
        tokens.add(f"email:{match.lower()}")
    for match in _PHONE_RE.findall(text):
        digits = re.sub(r"[\s-]", "", match)
        tokens.add(f"phone:{digits}")
    for match in _QQ_RE.findall(text):
        tokens.add(f"qq:{match}")
    for match in _WECHAT_RE.findall(text):
        tokens.add(f"wechat:{match.lower()}")
    for match in _TELEGRAM_RE.findall(text):
        tokens.add(f"telegram:{match.lower()}")
    return tokens


def _copyright_tokens(text: str) -> set[str]:
    """版权 footer 常被整段复制，是低成本的身份特征。"""
    return {f"copyright:{match.strip()[:100]}" for match in _COPYRIGHT_RE.findall(text)}


def _resource_paths(urls: list[str]) -> tuple[str, ...]:
    """把资源 URL 归一化成“主机 + 路径”，并剔除公共库域。"""
    paths: list[str] = []
    for raw in urls:
        try:
            parts = urlsplit(raw)
        except ValueError:
            continue
        host = parts.hostname or ""
        if not host or host in _COMMON_RESOURCE_HOSTS:
            continue
        path = parts.path.strip() or "/"
        paths.append(f"{host}{path}".lower())
    return tuple(dict.fromkeys(paths))[:MAX_TOKENS]


def _absolute_url(raw: str, base: str) -> str:
    """把相对地址补全；base 为空时保持原样。"""
    if not raw:
        return ""
    if raw.startswith(("http://", "https://", "data:")):
        return raw
    if not base:
        return raw
    try:
        return urljoin(base, raw)
    except ValueError:
        return raw


def _safe_path(raw: str, base: str) -> str:
    """表单 action 只保留路径，避免把不同主机的域名当成模板差异。"""
    if not raw:
        return ""
    try:
        return urlsplit(_absolute_url(raw, base)).path or "/"
    except ValueError:
        return raw[:80]


__all__ = [
    "ASSET_MATCH_THRESHOLD",
    "TEMPLATE_MATCH_THRESHOLD",
    "BrandBaseline",
    "IdentitySignals",
    "PageIdentity",
    "analyze_identity",
    "extract_page_identity",
    "hash_bytes",
    "url_paths",
]
