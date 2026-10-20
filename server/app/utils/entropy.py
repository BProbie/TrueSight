"""字符分布熵计算。

用于方案的「域名字符分布熵值」筛查（§4①-II）：DGA 批量注册的域名往往呈现
高熵、随机化的字符分布，而正常品牌域名熵值明显偏低。
"""

from __future__ import annotations

import math
from collections import Counter


def char_distribution(text: str) -> dict[str, int]:
    """返回字符 → 出现次数的映射（按字符排序，保证确定性）。"""
    return dict(sorted(Counter(text).items()))


def shannon_entropy(text: str) -> float:
    """香农熵（bit/symbol）。

    * 空串或单字符返回 ``0.0``。
    * 全部字符互不相同且长度为 n 时返回 ``log2(n)``。
    """
    if len(text) <= 1:
        return 0.0
    length = len(text)
    entropy = 0.0
    for count in Counter(text).values():
        probability = count / length
        entropy -= probability * math.log2(probability)
    return entropy


def normalized_entropy(text: str) -> float:
    """归一化熵，落在 ``[0, 1]``。

    以 ``log2(len(text))`` 作为上界，因此「所有字符互不相同」得 1.0，
    「所有字符相同」得 0.0，便于跨长度比较域名的随机程度。
    """
    length = len(text)
    if length <= 1:
        return 0.0
    upper_bound = math.log2(length)
    if upper_bound == 0:  # pragma: no cover - 长度 <= 1 已被上面拦截
        return 0.0
    return min(1.0, shannon_entropy(text) / upper_bound)


def digit_ratio(text: str) -> float:
    """数字字符占比。DGA 域名常以数字混淆提高熵值。"""
    if not text:
        return 0.0
    return sum(1 for char in text if char.isdigit()) / len(text)


def hyphen_ratio(text: str) -> float:
    """连字符占比。批量注册的仿冒域名常滥用连字符拼接品牌词。"""
    if not text:
        return 0.0
    return sum(1 for char in text if char == "-") / len(text)
