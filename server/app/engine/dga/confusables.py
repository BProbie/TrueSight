"""形近字符与同形异义字映射表。

覆盖三类真实攻击手法（对应方案 §4①-I）：

1. **ASCII 形近替换**：``o↔0``、``l↔1``、``i↔1``、``s↔5``、``g↔9`` 等。
2. **多字符视觉混淆**：``m↔rn/nn``、``w↔vv``、``d↔cl``（文档明确点名的三种）。
3. **同形异义字（homoglyph）**：用西里尔 / 希腊字母冒充拉丁字母，
   例如西里尔 ``а``(U+0430) 冒充拉丁 ``a``。

约束
----
生成出的候选必须仍是 **合法 DNS 标签**（非 ASCII 部分交给 IDNA 编码），
因此这里只收录可被 IDNA 正常编码的字符，避免产出无法查询的垃圾候选。
"""

from __future__ import annotations

#: ASCII 字母/数字之间的视觉相似替换。
ASCII_LOOKALIKES: dict[str, tuple[str, ...]] = {
    "a": ("4",),
    "b": ("6", "8"),
    "e": ("3",),
    "g": ("9", "6"),
    "i": ("1", "l"),
    "l": ("1", "i"),
    "o": ("0",),
    "q": ("9",),
    "s": ("5",),
    "t": ("7",),
    "z": ("2",),
    "0": ("o",),
    "1": ("l", "i"),
    "2": ("z",),
    "3": ("e",),
    "4": ("a",),
    "5": ("s",),
    "6": ("b", "g"),
    "7": ("t",),
    "8": ("b",),
    "9": ("g", "q"),
}

#: 多字符视觉混淆（双向）。键为「被替换的片段」，值为候选写法。
MULTI_CHAR_SWAPS: tuple[tuple[str, str], ...] = (
    ("m", "rn"),
    ("m", "nn"),
    ("w", "vv"),
    ("d", "cl"),
    ("rn", "m"),
    ("nn", "m"),
    ("vv", "w"),
    ("cl", "d"),
)

#: 同形异义字：ASCII 字符 → 可冒充它的非 ASCII 字符。
#: 以「西里尔字母冒充拉丁字母」为主（占比最高、也最容易被 IDNA 绕过检测）。
UNICODE_HOMOGLYPHS: dict[str, tuple[str, ...]] = {
    "a": ("\u0430",),  # CYRILLIC SMALL LETTER A
    "c": ("\u0441",),  # CYRILLIC SMALL LETTER ES
    "e": ("\u0435",),  # CYRILLIC SMALL LETTER IE
    "h": ("\u043d",),  # CYRILLIC SMALL LETTER EN（形近 h）
    "i": ("\u0456",),  # CYRILLIC SMALL LETTER BYELORUSSIAN-UKRAINIAN I
    "j": ("\u0458",),  # CYRILLIC SMALL LETTER JE
    "k": ("\u043a",),  # CYRILLIC SMALL LETTER KA
    "l": ("\u04cf",),  # CYRILLIC SMALL LETTER PALOCHKA
    "m": ("\u043c",),  # CYRILLIC SMALL LETTER EM
    "n": ("\u0578",),  # ARMENIAN SMALL LETTER VO
    "o": ("\u043e",),  # CYRILLIC SMALL LETTER O
    "p": ("\u0440",),  # CYRILLIC SMALL LETTER ER
    "s": ("\u0455",),  # CYRILLIC SMALL LETTER DZE
    "t": ("\u0442",),  # CYRILLIC SMALL LETTER TE
    "u": ("\u0446",),  # CYRILLIC SMALL LETTER TSE（形近 u）
    "v": ("\u0475",),  # CYRILLIC SMALL LETTER IZHITSA
    "x": ("\u0445",),  # CYRILLIC SMALL LETTER HA
    "y": ("\u0443",),  # CYRILLIC SMALL LETTER U
}

#: 非 ASCII 形近字 → 它所冒充的 ASCII 字符（用于解释检测结论）。
NON_ASCII_TO_ASCII: dict[str, str] = {
    homoglyph: ascii_char
    for ascii_char, homoglyphs in UNICODE_HOMOGLYPHS.items()
    for homoglyph in homoglyphs
}

#: 所有非 ASCII 形近字集合。
CONFUSABLE_CHARS: frozenset[str] = frozenset(NON_ASCII_TO_ASCII)

#: 参与多字符视觉混淆的单个字符（``m`` / ``w`` / ``d``），
#: 它们虽无「一对一」形近字，却能被 ``rn`` / ``vv`` / ``cl`` 冒充。
MULTI_CHAR_SENSITIVE_CHARS: frozenset[str] = frozenset(
    pattern for pattern, _ in MULTI_CHAR_SWAPS if len(pattern) == 1
)

#: 形近字所属文字系统的中文名（用于生成可读的解释文案）。
SCRIPT_LABELS: dict[str, str] = {
    "CYRILLIC": "西里尔字母",
    "GREEK": "希腊字母",
    "ARMENIAN": "亚美尼亚字母",
    "LATIN": "拉丁字母",
    "CJK": "中日韩汉字",
}


def ascii_lookalikes(char: str) -> tuple[str, ...]:
    """返回某个字符的 ASCII 形近候选（无则空元组）。"""
    return ASCII_LOOKALIKES.get(char.lower(), ())


def unicode_homoglyphs(char: str) -> tuple[str, ...]:
    """返回某个字符的同形异义候选（无则空元组）。"""
    return UNICODE_HOMOGLYPHS.get(char.lower(), ())


def is_confusable_ascii(char: str) -> bool:
    """该字符是否属于「可被形近替换」的敏感集合。

    判定同时覆盖三类手法：ASCII 形近替换、多字符混淆、同形异义字。
    """
    lowered = char.lower()
    return bool(
        ascii_lookalikes(lowered)
        or unicode_homoglyphs(lowered)
        or lowered in MULTI_CHAR_SENSITIVE_CHARS
    )


def describe_homoglyph(char: str) -> str:
    """把形近字描述为人可读的攻击手法，例如 ``西里尔字母 а → 拉丁 a``。"""
    ascii_char = NON_ASCII_TO_ASCII.get(char)
    if ascii_char is None:
        return ""
    from app.utils.domains import script_of

    script = script_of(char) or "UNKNOWN"
    label = SCRIPT_LABELS.get(script, script)
    return f"{label} {char} → 拉丁 {ascii_char}"
