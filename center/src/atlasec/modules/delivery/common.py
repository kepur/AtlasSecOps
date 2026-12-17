"""Shared helpers for delivery modules: json fields, windows, settings."""

import json
import time
from datetime import UTC, datetime, timedelta, timezone

from atlasec.modules.assets.projects import InputError
from atlasec.core.db import get, now, put


def json_load(value, default=None):
    if value in (None, ""):
        return {} if default is None else default
    if isinstance(value, (dict, list)):
        return value
    try:
        return json.loads(value)
    except (TypeError, ValueError):
        return {} if default is None else default


def window(args, default_hours=24):
    """Parse from/to (epoch seconds) or hours; clamp to [1, 2160] hours."""
    try:
        if args.get("from") and args.get("to"):
            start, end = int(args["from"]), int(args["to"])
        else:
            hours = float(args.get("hours", default_hours))
            if hours <= 0 or hours > 2160:
                raise ValueError
            end = now()
            start = end - int(hours * 3600)
    except (TypeError, ValueError):
        raise InputError("时间范围无效：请使用 hours（1–2160）或 from/to 秒级时间戳")
    if end <= start or end - start > 2160 * 3600:
        raise InputError("时间范围无效：结束时间需晚于开始时间，跨度不超过 90 天")
    return int(start), int(end)


def iso_utc(ts):
    if not ts:
        return ""
    return datetime.fromtimestamp(int(ts), UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def tzinfo(name):
    if not name or str(name).upper() in ("UTC", "Z"):
        return UTC
    try:
        return timezone(timedelta(hours=float(name)))
    except (TypeError, ValueError):
        return UTC


def fmt_time(ts, zone="UTC"):
    if not ts:
        return ""
    return datetime.fromtimestamp(int(ts), tzinfo(zone)).strftime("%Y-%m-%d %H:%M:%S")


def limits(db):
    base = {
        "collect": {"concurrency": 16, "budget_per_minute": 12, "timeout": 30},
        "intel": {"concurrency": 1, "budget_per_minute": 4, "timeout": 120},
        "audit": {"concurrency": 2, "budget_per_minute": 10, "timeout": 60},
        "export": {"concurrency": 2, "budget_per_minute": 6, "timeout": 120},
    }
    stored = get(db, "delivery_limits", {}) or {}
    for k, v in stored.items():
        if k in base and isinstance(v, dict):
            base[k].update({kk: vv for kk, vv in v.items() if kk in base[k]})
    return base


def save_limits(db, actor, payload):
    if not isinstance(payload, dict):
        raise InputError("限额配置需为对象")
    current = limits(db)
    for k, v in payload.items():
        if k not in current or not isinstance(v, dict):
            raise InputError("未知的限额类别")
        for field, value in v.items():
            if field not in current[k]:
                continue
            if field == "timeout":
                if type(value) is not int or not 1 <= value <= 3600:
                    raise InputError("超时需为 1–3600 秒")
            else:
                if type(value) is not int or not 1 <= value <= 64:
                    raise InputError("并发/预算需为 1–64 的整数")
            current[k][field] = value
    put(db, "delivery_limits", current)
    return current


def retention(db):
    base = {"request_days": 7, "risk_days": 90}
    stored = get(db, "retention_config", {}) or {}
    for k in base:
        if type(stored.get(k)) is int and 1 <= stored[k] <= 365:
            base[k] = stored[k]
    return base


def save_retention(db, actor, payload):
    if not isinstance(payload, dict):
        raise InputError("保留期配置需为对象")
    current = retention(db)
    for k in current:
        if k in payload:
            value = payload[k]
            if type(value) is not int or not 1 <= value <= 365:
                raise InputError("保留天数需为 1–365 的整数")
            current[k] = value
    put(db, "retention_config", current)
    return current


class ImportError(InputError):
    """Input error that carries structured per-row details for the UI."""

    def __init__(self, message, detail=None):
        super().__init__(message)
        self.detail = detail or {}


def budget_acquire(db, category, cost=1, ts=None):
    """Per-category rate budget (minute window). Returns (allowed, remaining)."""
    ts = int(ts if ts is not None else time.time())
    conf = limits(db).get(category)
    if not conf:
        raise InputError("未知的任务类别")
    minute = ts // 60
    state = get(db, "budget_" + category, {}) or {}
    if state.get("minute") != minute:
        state = {"minute": minute, "used": 0}
    if state.get("used", 0) + cost > conf["budget_per_minute"]:
        return False, 0
    state["used"] = state.get("used", 0) + cost
    put(db, "budget_" + category, state)
    return True, conf["budget_per_minute"] - state["used"]


def budget_status(db, ts=None):
    ts = int(ts if ts is not None else time.time())
    minute = ts // 60
    out = {}
    for category, conf in limits(db).items():
        state = get(db, "budget_" + category, {}) or {}
        used = state.get("used", 0) if state.get("minute") == minute else 0
        out[category] = {
            **conf,
            "used_this_minute": used,
            "remaining": max(0, conf["budget_per_minute"] - used),
        }
    return out
