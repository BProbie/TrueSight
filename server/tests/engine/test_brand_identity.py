"""品牌身份证据的单元测试。

覆盖四类真实场景：
1. 克隆登录页：模板、资源、图标都复制 → 必须命中；
2. 新闻/教程提及：只有品牌词 → 不得命中；
3. 授权经销商：自有模板、不同资源 → 不得命中；
4. 纯图片克隆：没有表单文本，但图标哈希一致 → 仍应命中。

全部为纯本地 HTML 字符串，不访问网络。
"""

from __future__ import annotations

from app.engine.analyzers.brand_identity import (
    BrandBaseline,
    analyze_identity,
    extract_page_identity,
    hash_bytes,
    url_paths,
)

OFFICIAL_HTML = """
<html><head>
  <title>示例银行 - 安全登录</title>
  <link rel="icon" href="/static/brand/favicon-32.png">
  <meta property="og:image" content="/static/brand/logo-main.png">
  <script src="https://static.example.com/assets/portal.js"></script>
  <script>
    var _hmt = _hmt || [];
    hm.baidu.com/hm.js?abcdef1234567890
    fbq('init', '123456789012345');
  </script>
</head><body>
  <form method="post" action="/login">
    <input name="username" type="text" placeholder="用户名">
    <input name="password" type="password" placeholder="密码">
    <button>登录</button>
  </form>
  <footer>© 2026 示例银行 客服 400-123-4567 邮箱 service@example-bank.com</footer>
</body></html>
"""

CLONE_HTML = """
<html><head>
  <title>示例银行 - 登录</title>
  <link rel="icon" href="https://evil-login.top/static/brand/favicon-32.png">
  <meta property="og:image" content="https://evil-login.top/static/brand/logo-main.png">
  <script src="https://static.example.com/assets/portal.js"></script>
  <script>
    var _hmt = _hmt || [];
    hm.baidu.com/hm.js?abcdef1234567890
    fbq('init', '123456789012345');
  </script>
</head><body>
  <form method="post" action="/login">
    <input name="username" type="text" placeholder="用户名">
    <input name="password" type="password" placeholder="密码">
    <button>登录</button>
  </form>
  <footer>© 2026 示例银行 客服 400-123-4567 邮箱 service@example-bank.com</footer>
</body></html>
"""

NEWS_HTML = """
<html><head><title>示例银行发布年度报告</title></head>
<body>
  <article>
    示例银行今日发布年度报告，正文只讨论经营情况，没有任何登录表单或品牌资源。
  </article>
</body></html>
"""

RESELLER_HTML = """
<html><head>
  <title>示例银行授权服务商</title>
  <link rel="icon" href="/favicon.ico">
  <script src="https://cdn.jsdelivr.net/npm/vue@3/dist/vue.global.js"></script>
</head><body>
  <form method="post" action="/dealer/apply">
    <input name="company" type="text">
    <input name="contact" type="text">
    <button>提交合作申请</button>
  </form>
  <p>我们提供示例银行相关产品的咨询与售后。</p>
  <footer>© 2026 某授权服务商 电话 010-88886666</footer>
</body></html>
"""

IMAGE_ONLY_CLONE_HTML = """
<html><head>
  <title>安全验证</title>
  <link rel="icon" href="https://evil-login.top/assets/brand-icon.png">
</head><body>
  <img src="https://evil-login.top/assets/brand-logo.png" alt="logo">
  <div id="app"></div>
  <script src="/static/app.js"></script>
</body></html>
"""

GENERIC_LOGIN_HTML = """
<html><head><title>会员登录</title></head><body>
  <form method="post" action="/login">
    <input name="username" type="text" placeholder="用户名">
    <input name="password" type="password" placeholder="密码">
    <button>登录</button>
  </form>
</body></html>
"""


def official_baseline(*, favicon_hash: str = "favicon-hash") -> BrandBaseline:
    """用官方页面生成基线；图标哈希由调用方模拟。"""
    page = extract_page_identity(OFFICIAL_HTML, "https://www.example-bank.com/login")
    assert page.form_signature
    return BrandBaseline(
        domain="example-bank.com",
        official_domains=("example-bank.com", "www.example-bank.com"),
        aliases=("示例银行", "example bank", "example-bank"),
        favicon_hashes=(favicon_hash,),
        logo_hashes=("logo-hash",),
        favicon_paths=url_paths(page.favicon_urls),
        logo_paths=url_paths(page.logo_urls),
        template_signature=page.form_signature,
        resource_paths=page.resource_paths,
        asset_tokens=page.asset_tokens,
        source_url="https://www.example-bank.com/login",
        captured_at="2026-12-03T00:00:00",
    )


def test_clone_login_page_is_matched_with_strong_identity() -> None:
    """模板、资源、图标都复制时，身份证据必须命中。"""
    baseline = official_baseline()
    page = extract_page_identity(CLONE_HTML, "https://evil-login.top/login")

    signals = analyze_identity(page, [baseline], candidate_asset_hashes=("favicon-hash",))

    assert signals.applicable is True
    assert signals.matched is True
    assert signals.visual_match == "hash"
    assert signals.template_similarity >= 60
    assert signals.asset_overlap >= 50
    assert signals.score >= 80
    assert any("完全一致" in reason for reason in signals.reasons)


def test_news_mention_is_not_identity_copy() -> None:
    """只有品牌词、没有复制身份 → 不得命中。"""
    baseline = official_baseline()
    page = extract_page_identity(NEWS_HTML, "https://news.example.org/article")

    signals = analyze_identity(page, [baseline])

    assert signals.applicable is True
    assert signals.matched is False
    assert signals.template_similarity < 40
    assert signals.score <= 10
    assert signals.brand_mention is True
    assert any("仅有品牌提及" in reason for reason in signals.reasons)


def test_authorized_reseller_is_not_identity_copy() -> None:
    """正规经销商有自己的模板与资源，不能被判成冒用。"""
    baseline = official_baseline()
    page = extract_page_identity(RESELLER_HTML, "https://dealer.example.net/apply")

    signals = analyze_identity(page, [baseline])

    assert signals.matched is False
    assert signals.template_similarity < 40
    assert signals.visual_match == ""


def test_image_only_clone_is_matched_by_icon_hash() -> None:
    """页面没有品牌文字、表单也由 JS 渲染，但图标字节一致仍应命中。"""
    baseline = official_baseline()
    page = extract_page_identity(IMAGE_ONLY_CLONE_HTML, "https://evil-login.top/verify")

    signals = analyze_identity(page, [baseline], candidate_asset_hashes=("favicon-hash",))

    assert signals.matched is True
    assert signals.visual_match == "hash"
    assert signals.brand_mention is False
    assert signals.score >= 45


def test_generic_login_form_alone_does_not_match() -> None:
    """通用“用户名+密码+登录”表单不能单独证明身份复制。"""
    baseline = official_baseline()
    page = extract_page_identity(GENERIC_LOGIN_HTML, "https://another-brand.com/login")

    signals = analyze_identity(page, [baseline])

    assert signals.template_similarity >= 60
    assert signals.matched is False


def test_empty_or_js_only_candidate_is_not_applicable() -> None:
    """空页面 / 纯 JS 壳子不能进入“比对未命中”的封顶逻辑。"""
    baseline = official_baseline()
    page = extract_page_identity("<html><body><div id='app'></div></body></html>", "https://x.top/")

    signals = analyze_identity(page, [baseline])

    assert signals.applicable is False
    assert signals.matched is False
    assert any("JavaScript" in reason for reason in signals.reasons)


def test_baseline_without_features_is_not_applicable() -> None:
    """空基线是“没得比”，不能当成“比对通过”。"""
    page = extract_page_identity(CLONE_HTML, "https://evil-login.top/login")
    empty = BrandBaseline(domain="example-bank.com")

    signals = analyze_identity(page, [empty])

    assert signals.applicable is False
    assert signals.matched is False
    assert any("缺少可比对特征" in reason for reason in signals.reasons)


def test_no_baselines_is_not_applicable() -> None:
    page = extract_page_identity(CLONE_HTML, "https://evil-login.top/login")

    signals = analyze_identity(page, [])

    assert signals.applicable is False
    assert any("尚未采集" in reason for reason in signals.reasons)


def test_payload_roundtrip_keeps_baseline_features() -> None:
    """基线要能落库再读回，字段不能丢。"""
    baseline = official_baseline()
    restored = BrandBaseline.from_payload(baseline.as_payload(), domain=baseline.domain)

    assert restored == baseline
    assert restored.has_features is True


def test_generic_asset_paths_do_not_count_as_visual_evidence() -> None:
    """``/favicon.ico`` 这类通用路径不能当成“图标一致”。"""
    page = extract_page_identity(RESELLER_HTML, "https://dealer.example.net/")
    baseline = BrandBaseline(
        domain="example-bank.com",
        favicon_paths=("/favicon.ico",),
        aliases=("示例银行",),
    )

    signals = analyze_identity(page, [baseline])

    assert signals.visual_match == ""


def test_hash_bytes_is_stable() -> None:
    assert hash_bytes(b"logo") == hash_bytes(b"logo")
    assert hash_bytes(b"logo") != hash_bytes(b"logo2")
