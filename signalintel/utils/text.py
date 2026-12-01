"""短文本生成工具。

报告里的两处「短总结」都依赖这里：

- **条目简述**（``IntelItem.brief``）：不超过 :data:`BRIEF_LIMIT` 个字，
  大模型生成优先，缺失时按规则从已有摘要/正文压缩而来。
- **整期要点**（``ReportData.overview``）：把本期所有条目的简述压缩成一段话，
  大模型不可用时由 :func:`build_overview` 按规则拼接。

所有函数都只做「压缩 / 截断」，不生成新事实，不编造内容。
"""

from __future__ import annotations

import re
from typing import Any, Iterable, Optional

__all__ = [
    "BRIEF_LIMIT",
    "OVERVIEW_LIMIT",
    "MISSING_MARKER",
    "build_brief",
    "build_overview",
    "join_briefs",
    "make_brief",
]

#: 条目简述的字数上限
BRIEF_LIMIT = 50

#: 整期要点的字数上限
OVERVIEW_LIMIT = 180

#: 原文未涉及时使用的标记（不作为简述内容展示）
MISSING_MARKER = "未提及"

#: 断句标点：截断时优先在这些位置断开，尽量保留完整语义
_BREAK_CHARS = "。！？；!?;\n"

#: 连续空白
_WHITESPACE_RE = re.compile(r"\s+")


def make_brief(text: Optional[str], limit: int = BRIEF_LIMIT) -> str:
    """把一段文字压缩成不超过 ``limit`` 字的短句。

    规则：

    1. 空白归一（换行、多空格压成单空格）；
    2. 长度未超限则原样返回；
    3. 超限时先在句末标点处断开（至少保留六成内容），否则硬截断加省略号。

    返回值一定不超过 ``limit`` 个字。
    """
    if not text:
        return ""
    cleaned = _WHITESPACE_RE.sub(" ", str(text)).strip()
    if not cleaned:
        return ""
    if len(cleaned) <= limit:
        return cleaned

    # 预留一个字符给省略号，保证结果长度不超限
    window = cleaned[: max(1, limit - 1)]
    for index in range(len(window) - 1, -1, -1):
        if window[index] in _BREAK_CHARS:
            candidate = window[: index + 1].rstrip()
            if len(candidate) >= limit * 0.6:
                return candidate
    return window.rstrip() + "…"


def build_brief(item: Any, limit: int = BRIEF_LIMIT) -> str:
    """从条目已有内容中取出简述。

    取值顺序：已生成的 ``brief`` → 中文摘要 → 中文标题 → 原文摘要 → 原标题。
    「未提及」视为没有内容，继续往下取。
    """
    if item is None:
        return ""

    for source in (
        getattr(item, "brief", ""),
        getattr(item, "summary_cn", ""),
        getattr(item, "title_cn", ""),
        getattr(item, "abstract", ""),
        getattr(item, "title", ""),
    ):
        text = str(source or "").strip()
        if not text or text == MISSING_MARKER:
            continue
        brief = make_brief(text, limit)
        if brief:
            return brief
    return ""


def build_overview(items: Iterable[Any], limit: int = OVERVIEW_LIMIT) -> str:
    """按条目简述拼出整期要点（无大模型时的降级路径）。

    传入顺序即优先级，取前若干条，去重后以「；」连接，再按 ``limit`` 截断。
    """
    briefs: list[str] = []
    for item in items:
        brief = build_brief(item)
        if brief and brief not in briefs:
            briefs.append(brief)
        if len(briefs) >= 5:
            break
    return join_briefs(briefs, limit)


def join_briefs(briefs: Iterable[str], limit: int = OVERVIEW_LIMIT) -> str:
    """把若干简述连接为一段话并截断。"""
    parts = [str(b).strip() for b in briefs if str(b or "").strip()]
    if not parts:
        return ""
    return make_brief("；".join(parts), limit)
