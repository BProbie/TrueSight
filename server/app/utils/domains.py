"""域名结构处理：合法性、可注册域（eTLD+1）、IDNA、同形异义字识别。

分级降级说明
------------
完整的公共后缀列表（PSL）需要外部数据文件。为保证「零外部依赖也能跑」，
这里内置一张常见多段后缀小表；未命中时退化为「最后两段」策略。
需要更高精度时，可通过 :func:`registrable_domain` 的 ``extra_suffixes`` 参数注入。
"""

from __future__ import annotations

import ipaddress
import re
import unicodedata
from collections.abc import Iterable

from app.core.errors import InputError

#: 单个 DNS 标签的合法形式（LDH：字母/数字/连字符，不以连字符开头结尾）。
_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")

#: 常见多段公共后缀（覆盖主要金融业务辖区）。
MULTI_PART_SUFFIXES: frozenset[str] = frozenset(
    {
        # 英国
        "co.uk",
        "org.uk",
        "me.uk",
        "ltd.uk",
        "plc.uk",
        "net.uk",
        "sch.uk",
        "ac.uk",
        "gov.uk",
        # 中国
        "com.cn",
        "net.cn",
        "org.cn",
        "gov.cn",
        "edu.cn",
        "ac.cn",
        "mil.cn",
        # 香港 / 台湾
        "com.hk",
        "org.hk",
        "net.hk",
        "edu.hk",
        "gov.hk",
        "idv.hk",
        "com.tw",
        "org.tw",
        "net.tw",
        "edu.tw",
        "idv.tw",
        "gov.tw",
        # 日本 / 韩国
        "co.jp",
        "or.jp",
        "ne.jp",
        "ac.jp",
        "go.jp",
        "co.kr",
        "or.kr",
        "ne.kr",
        "re.kr",
        "go.kr",
        # 大洋洲
        "com.au",
        "net.au",
        "org.au",
        "edu.au",
        "gov.au",
        "co.nz",
        "net.nz",
        "org.nz",
        "govt.nz",
        # 新加坡 / 马来西亚 / 东南亚
        "com.sg",
        "org.sg",
        "net.sg",
        "edu.sg",
        "gov.sg",
        "com.my",
        "com.ph",
        "com.vn",
        "co.th",
        "co.id",
        # 拉美 / 欧洲 / 其他
        "com.br",
        "com.mx",
        "com.ar",
        "com.tr",
        "com.ru",
        "co.in",
        "net.in",
        "org.in",
        "gov.in",
        "co.za",
        "org.za",
    }
)

#: 已知的云元数据服务主机名（SSRF 高危目标，显式拉黑）。
METADATA_HOSTNAMES: frozenset[str] = frozenset(
    {
        "metadata.google.internal",
        "metadata.goog",
        "instance-data",
        "metadata",
        "metadata.azure.com",
    }
)

MAX_HOSTNAME_LENGTH = 253
MAX_LABEL_LENGTH = 63


def is_ip_address(host: str) -> tuple[bool, int | None]:
    """判断主机是否为 IP 字面量。

    :return: ``(是否 IP, IP 版本)``；非 IP 时版本为 ``None``。
    """
    candidate = host.strip().strip("[]")
    if not candidate:
        return False, None
    try:
        parsed = ipaddress.ip_address(candidate)
    except ValueError:
        return False, None
    return True, parsed.version


def is_valid_hostname(host: str) -> bool:
    """校验主机名（允许单标签，例如 ``localhost``）。"""
    host = host.strip().rstrip(".")
    if not host or len(host) > MAX_HOSTNAME_LENGTH:
        return False
    labels = host.split(".")
    if any(not label or len(label) > MAX_LABEL_LENGTH for label in labels):
        return False
    return all(_LABEL_RE.match(label) for label in labels)


def is_valid_domain(host: str) -> bool:
    """校验是否为一个「像域名」的主机名：至少两段，且顶级标签为纯字母且长度 >= 2。"""
    host = host.strip().rstrip(".")
    if not is_valid_hostname(host):
        return False
    labels = host.split(".")
    if len(labels) < 2:
        return False
    tld = labels[-1]
    return tld.isalpha() and len(tld) >= 2


def idna_encode(host: str) -> str:
    """把（可能含非 ASCII 的）主机名编码为 ASCII/punycode 形式。"""
    value = host.strip().lower().rstrip(".")
    if not value:
        raise InputError("主机名不能为空")
    try:
        return value.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise InputError("主机名无法转换为 ASCII", cause=exc) from exc


def idna_decode(host: str) -> str:
    """把 punycode 主机名还原为 Unicode 形式；失败时原样返回。"""
    value = host.strip().lower().rstrip(".")
    if not value:
        return value
    try:
        return value.encode("ascii").decode("idna")
    except (UnicodeError, UnicodeDecodeError):
        return value


def is_punycode_host(host: str) -> bool:
    """主机名中是否含 ``xn--`` 标签（非 ASCII 域名或同形异义字的常见信号）。"""
    return any(label.startswith("xn--") for label in host.lower().split("."))


def registrable_domain(
    host: str,
    *,
    extra_suffixes: Iterable[str] | None = None,
) -> str:
    """返回可注册域（eTLD+1）。

    * IP 字面量原样返回。
    * 少于等于两段时原样返回。
    * 命中多段后缀表时取三段，否则取最后两段。
    """
    value = host.strip().lower().rstrip(".")
    if not value:
        return value

    is_ip, _ = is_ip_address(value)
    if is_ip:
        return value

    labels = value.split(".")
    if len(labels) <= 2:
        return value

    suffixes = MULTI_PART_SUFFIXES
    if extra_suffixes is not None:
        suffixes = suffixes | frozenset(s.lower() for s in extra_suffixes)

    last_two = ".".join(labels[-2:])
    if last_two in suffixes and len(labels) >= 3:
        return ".".join(labels[-3:])
    return last_two


def parent_domains(host: str) -> tuple[str, ...]:
    """生成从最具体到最宽泛的父域链，例如 ``a.b.example.com`` → ``b.example.com``、``example.com``。"""
    value = host.strip().lower().rstrip(".")
    if not value:
        return ()
    labels = value.split(".")
    return tuple(".".join(labels[i:]) for i in range(1, len(labels) - 1))


def script_of(char: str) -> str | None:
    """返回字符所属的文字系统名（``LATIN`` / ``CYRILLIC`` / ``GREEK`` / ``CJK`` …）。

    非字母返回 ``None``。使用 Unicode 名称前缀而非硬编码区间，覆盖面更广。
    """
    if not char.isalpha():
        return None
    name = unicodedata.name(char, "")
    if not name:
        return "UNKNOWN"
    return name.split()[0]


def scripts_in(text: str) -> frozenset[str]:
    """返回文本中出现的全部文字系统。"""
    found: set[str] = set()
    for char in text:
        script = script_of(char)
        if script is not None:
            found.add(script)
    return frozenset(found)


def contains_mixed_script(text: str) -> bool:
    """是否混用了多种文字系统（同形异义字攻击的典型特征）。

    例如用西里尔字母 ``а``（U+0430）替换拉丁 ``a``，会同时出现 ``LATIN`` 与 ``CYRILLIC``。
    """
    return len(scripts_in(text)) > 1


def normalize_host(host: str) -> str:
    """统一主机名形式：小写、去尾点、IDNA 编码、校验合法性。

    :raises InputError: 主机名非法。
    """
    value = host.strip().lower().rstrip(".")
    if not value:
        raise InputError("主机名不能为空")

    is_ip, _ = is_ip_address(value)
    if is_ip:
        # IPv6 在 URL 中带方括号，这里统一去掉，便于比对与入库。
        return value.strip("[]")

    if "%" in value:
        raise InputError("主机名不应包含百分号编码", detail={"host": value})

    ascii_host = idna_encode(value)
    if not is_valid_hostname(ascii_host):
        raise InputError("主机名格式非法", detail={"host": ascii_host})
    return ascii_host
