"""Scheduled weekly report generation and outbox enqueue (v3 §11).

The worker calls ``run_due`` on a timer. Reports are only enqueued into the
existing outbox for channels that are enabled; delivery itself still respects
ATLAS_LIVE and per-channel quotas in ``notifications.deliver``.
"""

from __future__ import annotations

import os
from datetime import datetime, timedelta, timezone

from atlasec.core.db import audit, get, now, put
from atlasec.modules.notify import templates
from atlasec.modules.notify.notifications import CHANNELS, defaults

MODES = ("simple", "complex")
WEEK = 7 * 86400
DEFAULTS = {
    "enabled": False,
    "mode": "simple",
    "weekday": 0,
    "hour": 9,
    "minute": 0,
    "tz_minutes": 480,
    "channels": ["telegram"],
    "top_n": 3,
}


class WeeklyError(ValueError):
    pass


def get_config(db):
    saved = get(db, "weekly_report") or {}
    cfg = dict(DEFAULTS)
    cfg["channels"] = list(DEFAULTS["channels"])
    if isinstance(saved, dict):
        for key in DEFAULTS:
            if key in saved:
                cfg[key] = saved[key]
    cfg["last_run"] = int(saved.get("last_run") or 0) if isinstance(saved, dict) else 0
    cfg["last_result"] = saved.get("last_result") if isinstance(saved, dict) else None

    def sanitize(items):
        return list(dict.fromkeys(c for c in items if c in CHANNELS)) if isinstance(items, list) else []

    cfg["channels"] = sanitize(cfg["channels"])
    if not cfg["channels"]:
        cfg["enabled"] = False
    last = cfg["last_result"]
    if isinstance(last, dict):
        last["channels"] = sanitize(last.get("channels"))
        last["skipped"] = [x for x in (last.get("skipped") or [])
                           if isinstance(x, dict) and x.get("channel") in CHANNELS]
    return cfg


def validate_config(data, existing=None):
    if not isinstance(data, dict):
        raise WeeklyError("周报配置必须是对象")
    base = dict(DEFAULTS)
    base["channels"] = list(DEFAULTS["channels"])
    if isinstance(existing, dict):
        for key in DEFAULTS:
            if key in existing:
                base[key] = existing[key]
    merged = {}
    for key in DEFAULTS:
        merged[key] = data.get(key, base[key])
    if type(merged["enabled"]) is not bool:
        raise WeeklyError("enabled 必须是布尔值")
    if merged["mode"] not in MODES:
        raise WeeklyError("周报模式仅支持 simple 或 complex")
    for key, low, high in (("weekday", 0, 6), ("hour", 0, 23), ("minute", 0, 59), ("tz_minutes", -720, 840), ("top_n", 1, 10)):
        value = merged[key]
        if type(value) is not int or not low <= value <= high:
            raise WeeklyError(f"周报参数 {key} 无效")
    channels = merged["channels"]
    if not isinstance(channels, list) or len(channels) > len(CHANNELS):
        raise WeeklyError("channels 需为渠道列表")
    clean = []
    for item in channels:
        if not isinstance(item, str) or item not in CHANNELS:
            raise WeeklyError("channels 含不支持项")
        if item not in clean:
            clean.append(item)
    if merged["enabled"] and not clean:
        raise WeeklyError("启用周报至少需要一个渠道")
    merged["channels"] = clean
    return merged


def save_config(db, actor, data):
    existing = get_config(db)
    cfg = validate_config(data, existing)
    saved = dict(cfg)
    saved["last_run"] = existing.get("last_run", 0)
    saved["last_result"] = existing.get("last_result")
    put(db, "weekly_report", saved)
    audit(db, actor, f"更新周报配置（{'启用' if cfg['enabled'] else '关闭'}，{cfg['mode']}）")
    return get_config(db)


def _local(ts, tz_minutes):
    return datetime.fromtimestamp(int(ts), tz=timezone(timedelta(minutes=tz_minutes)))


def last_slot(cfg, ts):
    """Latest scheduled weekly report timestamp at or before ts."""
    local = _local(ts, cfg["tz_minutes"])
    candidate = local.replace(hour=cfg["hour"], minute=cfg["minute"], second=0, microsecond=0)
    candidate -= timedelta(days=(local.weekday() - cfg["weekday"]) % 7)
    if candidate > local:
        candidate -= timedelta(days=7)
    return int(candidate.timestamp())


def next_slot(cfg, ts):
    slot = last_slot(cfg, ts)
    return slot if slot > ts else slot + WEEK


def collect_rows(db, start_ts, end_ts):
    try:
        rows = db.execute(
            "SELECT project,target,category,severity,status FROM events WHERE ts>=? AND ts<?",
            (int(start_ts), int(end_ts)),
        ).fetchall()
    except Exception:  # table may be missing on partially migrated DBs
        return []
    return [
        {
            "project": r[0] or "",
            "asset": r[1] or "",
            "type": r[2] or "",
            "severity": r[3] or "info",
            "status": r[4] or "suspected",
        }
        for r in rows
    ]


def channel_ready(db, channel):
    return channel in defaults(db)


def enqueue(db, channel, body, ts):
    if channel not in CHANNELS:
        raise WeeklyError("不支持的周报渠道")
    db.execute(
        "INSERT INTO outbox(event_id,channel,body,state,tries,due,live) VALUES(NULL,?,?,'pending',0,?,?)",
        (channel, body, int(ts), int(os.getenv("ATLAS_LIVE") == "1")),
    )


def run_weekly(db, actor="worker", ts=None, force=False, dry_run=False):
    ts = int(ts or now())
    cfg = get_config(db)
    if not cfg["enabled"] and not force:
        return {"state": "disabled"}
    start_ts, end_ts = ts - WEEK, ts
    rows = collect_rows(db, start_ts, end_ts)
    previous = collect_rows(db, start_ts - WEEK, start_ts)
    messages = {}
    for channel in cfg["channels"]:
        messages[channel] = templates.weekly_report(
            rows,
            start_ts,
            end_ts,
            mode=cfg["mode"],
            channel=channel,
            tz_minutes=cfg["tz_minutes"],
            top_n=cfg["top_n"],
            previous_rows=previous,
        )
    if dry_run:
        return {
            "state": "preview",
            "start_ts": start_ts,
            "end_ts": end_ts,
            "count": len(rows),
            "messages": messages,
        }
    enqueued, skipped = [], []
    for channel, text in messages.items():
        if not channel_ready(db, channel):
            skipped.append({"channel": channel, "reason": "channel_not_enabled"})
            continue
        enqueue(db, channel, text, ts)
        enqueued.append(channel)
    result = {
        "state": "enqueued" if enqueued else "skipped",
        "start_ts": start_ts,
        "end_ts": end_ts,
        "count": len(rows),
        "channels": enqueued,
        "skipped": skipped,
    }
    saved = dict(cfg)
    saved["last_run"] = ts
    saved["last_result"] = {
        "state": result["state"],
        "ts": ts,
        "channels": enqueued,
        "skipped": skipped,
        "count": len(rows),
    }
    put(db, "weekly_report", saved)
    audit(db, actor, f"生成周报（{cfg['mode']}，入队 {','.join(enqueued) or '无'}）")
    return result


def run_due(db, ts=None):
    ts = int(ts or now())
    cfg = get_config(db)
    if not cfg["enabled"]:
        return None
    if last_slot(cfg, ts) <= int(cfg.get("last_run") or 0):
        return None
    return run_weekly(db, actor="worker", ts=ts)
