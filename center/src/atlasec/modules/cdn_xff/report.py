"""Sanitized origin/XFF boundary evidence report builder (v3 §8)."""

from __future__ import annotations

from atlasec.core import security

FORBIDDEN_PHRASES = ("已进入内网", "已突破 CDN", "已控制后端")


def _clean_text(text):
    value = security.redact_text(text, 400)
    for phrase in FORBIDDEN_PHRASES:
        value = value.replace(phrase, "[按边界纪律未断言]")
    return value


def build_report(asset, origin_result, xff_result=None, boundary_result=None, generated_at=0):
    sections = []
    for title, data in (
        ("源站暴露", origin_result),
        ("XFF 信任边界", xff_result),
        ("综合研判", boundary_result),
    ):
        if not data:
            continue
        sections.append(
            {
                "title": title,
                "conclusion": data.get("conclusion", "not_tested"),
                "statement": _clean_text(data.get("statement", "")),
                "evidence": data.get("evidence", [])[:100],
            }
        )
    return {
        "asset": asset,
        "generated_at": generated_at,
        "sections": sections,
        "sanitized": True,
        "disclaimer": "仅描述授权评估范围内的观测与推断；疑似暴露需所有者确认，不构成入侵结论。",
    }
