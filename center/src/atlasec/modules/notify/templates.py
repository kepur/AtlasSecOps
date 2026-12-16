"""Alert and weekly report templates with channel-aware truncation (v3 §11)."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta, timezone

from atlasec.core import security
from atlasec.modules.notify.notifications import CHANNELS


def _stamp(ts, tz_minutes=480):
    if not ts:
        return "进行中"
    zone = timezone(timedelta(minutes=tz_minutes))
    return datetime.fromtimestamp(int(ts), tz=UTC).astimezone(zone).strftime("%Y-%m-%d %H:%M")


def _duration(seconds):
    seconds = int(seconds or 0)
    if seconds <= 0:
        return "—"
    hours, rem = divmod(seconds, 3600)
    minutes = rem // 60
    if hours:
        return f"{hours}小时{minutes}分"
    return f"{minutes}分"


def _cut(text, limit):
    return text if len(text) <= limit else text[: limit - 1] + "…"


def alert_event(event):
    """Normalize alert fields (UTC+8 timestamps, duration backfilled on resolve)."""
    if not isinstance(event, dict):
        raise ValueError("事件必须是对象")
    detected = int(event.get("detected_at") or event.get("ts") or 0)
    resolved = int(event.get("resolved_at") or 0)
    duration = int(event.get("duration") or (resolved - detected if resolved and detected else 0))
    return {
        "project": str(event.get("project") or "")[:80],
        "asset": str(event.get("asset") or "")[:200],
        "type": str(event.get("type") or "")[:80],
        "severity": str(event.get("severity") or "info")[:20],
        "status": str(event.get("status") or "suspected")[:20],
        "detected_at": detected,
        "resolved_at": resolved,
        "duration": max(0, duration),
        "evidence": security.redact_text(event.get("evidence") or "", 200),
        "retest_id": str(event.get("retest_id") or "")[:40],
        "detail": security.redact_text(event.get("detail") or "", 300),
    }


def format_alert(event, channel="telegram", tz_minutes=480, whatsapp_limit=280):
    if channel not in CHANNELS:
        raise ValueError("仅支持 WhatsApp 和 Telegram")
    item = alert_event(event)
    detected = _stamp(item["detected_at"], tz_minutes)
    resolved = _stamp(item["resolved_at"], tz_minutes) if item["resolved_at"] else "进行中"
    duration = _duration(item["duration"]) if item["resolved_at"] else "—"
    severity_cn = {"critical": "严重", "warning": "高危", "info": "提示"}.get(item["severity"], item["severity"])
    status_cn = {"suspected": "疑似", "confirmed": "已确认", "fixed": "已修复"}.get(item["status"], item["status"])
    if channel == "whatsapp":
        text = (
            f"[AtlasSecOps] {item['project']} {item['asset']} {status_cn} {severity_cn} {item['type']}\n"
            f"发现 {detected[5:16]}  结束 {resolved if resolved == '进行中' else resolved[5:16]}\n"
            "详见后台"
        )
        return _cut(text, whatsapp_limit)
    lines = [
        f"🔴 [AtlasSecOps] {severity_cn}事件 · {item['status']}",
        f"项目：{item['project']}  资产：{item['asset']}  类型：{item['type']}  复测号：{item['retest_id'] or '—'}",
        f"发现时间：{detected} (UTC+8)   结束时间：{resolved}   持续：{duration}",
        f"证据：{item['evidence'] or '—'}",
        f"处置：{item['detail'] or '详情见后台报告页'}",
    ]
    text = "\n".join(lines)
    if channel == "whatsapp":
        return _cut(text, whatsapp_limit)
    chunks = [text[i : i + 800] for i in range(0, len(text), 800)]
    return chunks[0] if len(chunks) == 1 else chunks


def _counts(rows):
    new = len(rows)
    confirmed = sum(1 for r in rows if r.get("status") == "confirmed")
    fixed = sum(1 for r in rows if r.get("status") == "fixed")
    pending = sum(1 for r in rows if r.get("status") not in ("fixed",))
    return new, confirmed, fixed, pending


def weekly_report(rows, start_ts, end_ts, mode="simple", channel="telegram", tz_minutes=480, top_n=3, previous_rows=None):
    """Build a weekly report; mode simple = counts, complex = breakdown + top + trend."""
    if channel not in CHANNELS:
        raise ValueError("仅支持 WhatsApp 和 Telegram")
    if mode not in ("simple", "complex"):
        raise ValueError("周报模式仅支持 simple 或 complex")
    rows = [r for r in (rows or []) if isinstance(r, dict)]
    new, confirmed, fixed, pending = _counts(rows)
    top = sorted(rows, key=lambda r: ({"critical": 0, "warning": 1, "info": 2}.get(r.get("severity"), 3), r.get("asset") or ""))
    top_item = top[0] if top else None
    top_line = (
        f"{top_item.get('asset', '')} {top_item.get('type', '')}({top_item.get('status', '')})"
        if top_item
        else "无"
    )
    period = f"{_stamp(start_ts, tz_minutes)[5:10]}–{_stamp(end_ts, tz_minutes)[5:10]}"
    if mode == "simple":
        text = (
            f"[AtlasSecOps 周报 {period}] 新增{new} 确认{confirmed} 修复{fixed} 待处理{pending}\n"
            f"最高危：{top_line}  详见后台"
        )
        if channel == "whatsapp":
            return _cut(text, 300)
        return text
    by_type = {}
    for r in rows:
        key = str(r.get("type") or "其他")[:20]
        by_type[key] = by_type.get(key, 0) + 1
    trend = ""
    if previous_rows is not None:
        prev_new, *_ = _counts([r for r in previous_rows if isinstance(r, dict)])
        delta = new - prev_new
        trend = f"（较上周 {'+' if delta >= 0 else ''}{delta}）"
    top_lines = " ".join(
        f"{i}) {r.get('asset', '')} {r.get('type', '')}({r.get('status', '')}·{r.get('severity', '')})"
        for i, r in enumerate(top[:top_n], 1)
    ) or "无"
    text = "\n".join(
        [
            f"📊 AtlasSecOps 安全周报 ({period})",
            f"总览：新增{new}·确认{confirmed}·修复{fixed}·待处理{pending}{trend}",
            "按类型：" + "·".join(f"{k}{v}" for k, v in sorted(by_type.items())) if by_type else "按类型：无",
            "Top：" + top_lines,
            "后台：详情见报告页",
        ]
    )
    if channel == "whatsapp":
        return _cut(text, 300)
    return text
