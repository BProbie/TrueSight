"""``app.engine.analyzers.text_semantic`` 的单元测试。"""

from __future__ import annotations

import pytest
from app.engine.analyzers.text_semantic import (
    CREDENTIAL_KEYWORDS,
    DEFAULT_MAX_CHARS,
    INVESTMENT_KEYWORDS,
    ExtractedText,
    analyze_text,
    extract_text,
)

PHISHING_HTML = """
<!doctype html>
<html lang="zh-CN">
<head>
  <title>Example 官方登录 - 安全验证</title>
  <meta name="description" content="请登录以验证您的账户" />
  <style>.hidden { display: none }</style>
  <script>var tracking = "should-not-appear";</script>
</head>
<body>
  <h1>欢迎回到 Example</h1>
  <p>请登录以继续。Example 账户需要验证，输入密码后即可访问。</p>
  <form action="/login">
    <input type="text" name="user" />
    <input type="password" name="pass" />
    <button>登录</button>
  </form>
  <p>客服邮箱 support@example-secure.xyz，电话 400-123-4567</p>
  <a href="/a">A</a><a href="/a">A</a><a href="https://other.test/b">B</a>
</body>
</html>
"""


# ---------------------------------------------------------------------------
# 提取
# ---------------------------------------------------------------------------


def test_extract_title_and_description() -> None:
    extracted = extract_text(PHISHING_HTML)
    assert "Example 官方登录" in extracted.title
    assert extracted.description == "请登录以验证您的账户"
    assert extracted.lang == "zh-cn"


def test_extract_skips_script_and_style_content() -> None:
    extracted = extract_text(PHISHING_HTML)
    assert "should-not-appear" not in extracted.visible_text
    assert "display: none" not in extracted.visible_text


def test_extract_visible_text_is_whitespace_normalised() -> None:
    extracted = extract_text(PHISHING_HTML)
    assert "\n" not in extracted.visible_text
    assert "欢迎回到 Example" in extracted.visible_text


def test_extract_counts_forms_and_password_fields() -> None:
    extracted = extract_text(PHISHING_HTML)
    assert extracted.form_count == 1
    assert extracted.password_fields == 1


def test_extract_links_are_deduplicated() -> None:
    extracted = extract_text(PHISHING_HTML)
    assert extracted.links.count("/a") == 1
    assert "https://other.test/b" in extracted.links


def test_extract_contacts() -> None:
    extracted = extract_text(PHISHING_HTML)
    assert "support@example-secure.xyz" in extracted.emails
    assert "400-123-4567" in extracted.phones


def test_extract_handles_empty_input() -> None:
    extracted = extract_text("")
    assert extracted.title == ""
    assert extracted.visible_text == ""
    assert extracted.summary()["text_length"] == 0


def test_extract_is_resilient_to_malformed_html() -> None:
    extracted = extract_text("<div><p>未闭合 <b>bold</div></p>")
    assert "未闭合" in extracted.visible_text


def test_extract_respects_max_chars() -> None:
    html = f"<p>{'x' * 500}</p>"
    extracted = extract_text(html, max_chars=100)
    assert len(extracted.visible_text) <= 100


def test_extract_rejects_bad_max_chars() -> None:
    with pytest.raises(ValueError):
        extract_text("<p>x</p>", max_chars=0)


def test_default_max_chars_is_reasonable() -> None:
    assert DEFAULT_MAX_CHARS >= 5000


# ---------------------------------------------------------------------------
# 语义信号
# ---------------------------------------------------------------------------


def test_phishing_page_triggers_core_signals() -> None:
    extracted = extract_text(PHISHING_HTML)
    signals = analyze_text(
        extracted,
        brand_names=["Example"],
        brand_keywords=["example"],
        official_domains=["example.com"],
        credential_keywords=CREDENTIAL_KEYWORDS,
        investment_keywords=INVESTMENT_KEYWORDS,
    )

    assert signals.title_has_brand is True
    assert signals.brand_mentions >= 3
    assert signals.credential_form is True
    assert signals.credential_hits
    assert signals.contact_domain_mismatch is True
    assert signals.score >= 60
    assert len(signals.reasons) >= 4


def test_benign_page_scores_zero() -> None:
    extracted = extract_text(
        "<html><head><title>Blog</title></head><body><p>Just text.</p></body></html>"
    )
    signals = analyze_text(extracted, brand_names=["Example"])
    assert signals.score == 0
    assert signals.reasons == ()


def test_matching_official_contact_is_not_a_mismatch() -> None:
    extracted = extract_text("<p>contact us at support@example.com</p>")
    signals = analyze_text(extracted, official_domains=["example.com"])
    assert signals.contact_domain_mismatch is False


def test_no_official_domains_means_no_mismatch_claim() -> None:
    """官方域名未知时不得臆测「联系方式不一致」。"""
    extracted = extract_text("<p>mail: a@whatever.test</p>")
    signals = analyze_text(extracted, official_domains=[])
    assert signals.contact_domain_mismatch is False


def test_investment_language_is_flagged() -> None:
    extracted = extract_text("<p>投资 USDT 稳赚不赔，收益日结</p>")
    signals = analyze_text(extracted)
    assert signals.investment_hits
    assert signals.has_lure_language is True
    assert signals.score > 0


def test_credential_form_without_keywords_still_scores() -> None:
    extracted = extract_text('<form><input type="password"></form>')
    signals = analyze_text(extracted)
    assert signals.credential_form is True
    assert signals.score >= 20


def test_score_is_capped_at_one_hundred() -> None:
    extracted = ExtractedText(
        title="Example 官方登录",
        visible_text="登录 密码 验证 投资 收益 充值 提现 " * 5,
        emails=("a@evil.test",),
        password_fields=2,
    )
    signals = analyze_text(
        extracted,
        brand_names=["Example"],
        brand_keywords=["example"],
        official_domains=["example.com"],
    )
    assert signals.score == 100


def test_hits_are_deduplicated_and_limited() -> None:
    extracted = ExtractedText(visible_text="login login password password verify")
    signals = analyze_text(extracted)
    assert len(signals.credential_hits) == len(set(signals.credential_hits))
    assert len(signals.credential_hits) <= 8


def test_signals_are_serialisable() -> None:
    signals = analyze_text(extract_text(PHISHING_HTML), brand_names=["Example"])
    payload = signals.summary()
    assert isinstance(payload["reasons"], list)
    assert payload["score"] == signals.score


# ---------------------------------------------------------------------------
# 伪装文本与隐藏文案（1.2.0+）
# ---------------------------------------------------------------------------


def test_hidden_text_is_not_counted_as_visible() -> None:
    html = """
    <html><body>
      <p>欢迎访问</p>
      <div style="display:none">示例银行 登录 密码</div>
    </body></html>
    """
    extracted = extract_text(html)

    assert "示例银行" not in extracted.visible_text
    assert "示例银行" in extracted.hidden_text
    assert extracted.summary()["hidden_text_length"] > 0


def test_hidden_brand_and_credential_text_is_flagged() -> None:
    extracted = extract_text("<div hidden>示例银行 登录 密码</div><p>普通页面</p>")
    signals = analyze_text(extracted, brand_names=["示例银行"])

    assert signals.hidden_text is True
    assert any("隐藏" in reason for reason in signals.reasons)
    assert signals.score >= 20


def test_zero_width_brand_is_detected_as_obfuscation() -> None:
    extracted = extract_text("<p>示\u200b例\u200b银\u200b行 登录</p>")
    signals = analyze_text(extracted, brand_names=["示例银行"])

    assert signals.brand_mentions >= 1
    assert signals.obfuscated_text is True
    assert any("零宽" in reason for reason in signals.reasons)


def test_homoglyph_brand_is_detected_after_normalization() -> None:
    # 首字母是西里尔字母 Е（U+0415），不是拉丁 E。
    extracted = extract_text("<title>Еxample 官方登录</title>")
    signals = analyze_text(extracted, brand_names=["Example"])

    assert signals.title_has_brand is True
    assert signals.obfuscated_text is True
    assert any("同形" in reason for reason in signals.reasons)
