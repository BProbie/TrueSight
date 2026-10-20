"""通用字符串算法：编辑距离、相似度、子串命中。

放在 utils 层是为了让 DGA 生成与可疑度筛查共用同一份实现，
避免两处算法漂移导致「生成时说距离 1、筛查时算成距离 2」这类不一致。
"""

from __future__ import annotations

from collections.abc import Iterable


def levenshtein(left: str, right: str, *, cutoff: int | None = None) -> int:
    """Levenshtein 编辑距离。

    :param cutoff: 超过该值时提前返回 ``cutoff``，用于「只关心近距离」的场景。
    """
    if left == right:
        return 0
    if not left:
        return len(right)
    if not right:
        return len(left)
    if cutoff is not None and abs(len(left) - len(right)) > cutoff:
        return cutoff

    previous = list(range(len(right) + 1))
    for i, left_char in enumerate(left, start=1):
        current = [i]
        for j, right_char in enumerate(right, start=1):
            cost = 0 if left_char == right_char else 1
            current.append(min(current[j - 1] + 1, previous[j] + 1, previous[j - 1] + cost))
        if cutoff is not None and min(current) > cutoff:
            return cutoff
        previous = current
    return previous[-1]


def similarity(left: str, right: str) -> float:
    """归一化相似度，落在 ``[0, 1]``；两串皆空时为 1.0。"""
    if not left and not right:
        return 1.0
    if not left or not right:
        return 0.0
    longest = max(len(left), len(right))
    return max(0.0, 1.0 - levenshtein(left, right) / longest)


def contains_any(text: str, needles: Iterable[str]) -> str | None:
    """返回第一个出现在 ``text`` 中的候选词；没有则返回 ``None``。

    返回命中词而非布尔值，是为了让检测结论能写出「因包含品牌词 xxx」。
    """
    lowered = text.lower()
    for needle in needles:
        candidate = needle.strip().lower()
        if candidate and candidate in lowered:
            return candidate
    return None


def count_matches(text: str, needles: Iterable[str]) -> int:
    """统计 ``needles`` 中 **有多少个** 出现在 ``text`` 里（去重后）。"""
    lowered = text.lower()
    return sum(1 for needle in normalize_needles(needles) if needle in lowered)


def normalize_needles(needles: Iterable[str]) -> tuple[str, ...]:
    """把关键词列表小写、去空白、去重（保序）。

    关键词表经常同时包含 ``Example`` 与 ``example`` 这类大小写变体，
    不归一化会导致同一次命中被重复计数。
    """
    seen: dict[str, None] = {}
    for needle in needles:
        candidate = needle.strip().lower()
        if candidate:
            seen.setdefault(candidate, None)
    return tuple(seen)


def count_occurrences(text: str, needles: Iterable[str]) -> int:
    """统计关键词在 ``text`` 中的 **总出现次数**（关键词先去重）。"""
    lowered = text.lower()
    return sum(lowered.count(needle) for needle in normalize_needles(needles))
