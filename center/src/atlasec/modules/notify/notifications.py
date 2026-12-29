import os
import re
import secrets
from collections import defaultdict
from datetime import datetime, timedelta, timezone

import requests

from atlasec.core.db import audit, clean, config, database, digest, dimensions, dump, get, now
from atlasec.modules.assets.projects import InputError

CHANNELS = ("whatsapp", "telegram")
TZ = timezone(timedelta(hours=8))
HTTPS_URL_RE = re.compile(r"https://[a-zA-Z0-9.-]+(:[0-9]+)?(/[a-zA-Z0-9._~/-]*)?")
HTTPS_ORIGIN_RE = re.compile(r"https://[a-zA-Z0-9.-]+(:[0-9]+)?")
TG_TOKEN_RE = re.compile(r"[0-9]+:[a-zA-Z0-9_-]+")
FIELD_NAME_RE = re.compile(r"[a-zA-Z0-9_.-]{1,64}")
SEVERITY_ORDER = ("info", "low", "medium", "high", "critical")


def channel_config(db):
    saved = get(db, "channel_config") or {}
    tg = saved.get("telegram") or {}
    wa = saved.get("whatsapp") or {}
    return {
        "telegram": {
            "api_base": str(tg.get("api_base") or "https://api.telegram.org").rstrip("/"),
            "token": str(tg.get("token") or ""),
            "chat_id": str(tg.get("chat_id") or ""),
        },
        "whatsapp": {
            "url": str(wa.get("url") or "").rstrip("/"),
            "token": str(wa.get("token") or ""),
            "group": str(wa.get("group") or ""),
            "success_field": str(wa.get("success_field") or "success"),
        },
    }


def mask_secret(value):
    if not value:
        return ""
    if len(value) <= 8:
        return "****"
    return value[:4] + "…" + value[-4:]


def public_channel_config(db, admin):
    cfg = channel_config(db)
    tg, wa = cfg["telegram"], cfg["whatsapp"]
    tg_ok = bool(tg["token"] and tg["chat_id"])
    wa_ok = bool(wa["url"] and wa["group"] and wa["token"])
    if not admin:
        return {
            "telegram": {"configured": tg_ok},
            "whatsapp": {"configured": wa_ok},
        }
    return {
        "telegram": {
            "api_base": tg["api_base"],
            "chat_id": tg["chat_id"],
            "configured": tg_ok,
            "has_token": bool(tg["token"]),
            "token_masked": mask_secret(tg["token"]),
        },
        "whatsapp": {
            "url": wa["url"],
            "group": wa["group"],
            "success_field": wa["success_field"],
            "configured": wa_ok,
            "has_token": bool(wa["token"]),
            "token_masked": mask_secret(wa["token"]),
        },
    }


def _clean_text(value, limit=128):
    if value is None:
        return ""
    if not isinstance(value, str):
        raise TypeError("字段需要文本")
    text = value.strip()
    if re.search(r"[\x00-\x1f\x7f]", text):
        raise ValueError("字段包含非法控制字符")
    if len(text) > limit:
        raise ValueError(f"字段长度不能超过 {limit}")
    return text


def validate_channel_config(payload, existing):
    if not isinstance(payload, dict):
        raise TypeError("配置格式无效")
    if set(payload) - set(CHANNELS):
        raise ValueError("仅支持 WhatsApp 和 Telegram")
    tg_in = payload.get("telegram")
    wa_in = payload.get("whatsapp")
    if tg_in is not None and not isinstance(tg_in, dict):
        raise TypeError("Telegram 配置格式无效")
    if wa_in is not None and not isinstance(wa_in, dict):
        raise TypeError("WhatsApp 配置格式无效")

    tg = dict(existing["telegram"])
    if tg_in is not None:
        api_base = _clean_text(tg_in.get("api_base", tg["api_base"]), 256).rstrip("/")
        if not api_base:
            api_base = "https://api.telegram.org"
        if not HTTPS_URL_RE.fullmatch(api_base):
            raise ValueError("Telegram 接口地址需为有效 HTTPS URL")
        chat_id = _clean_text(tg_in.get("chat_id", tg["chat_id"]), 128)
        if tg_in.get("clear_token") is True:
            token = ""
        else:
            raw_token = _clean_text(tg_in.get("token", ""), 256)
            if raw_token:
                if not TG_TOKEN_RE.fullmatch(raw_token):
                    raise ValueError("Telegram Bot Token 格式错误")
                token = raw_token
            else:
                token = tg["token"]
        tg = {"api_base": api_base, "token": token, "chat_id": chat_id}

    wa = dict(existing["whatsapp"])
    if wa_in is not None:
        url = _clean_text(wa_in.get("url", wa["url"]), 256).rstrip("/")
        if url and not HTTPS_URL_RE.fullmatch(url):
            raise ValueError("WhatsApp 接口地址需为有效 HTTPS URL")
        group = _clean_text(wa_in.get("group", wa["group"]), 128)
        success_field = (
            _clean_text(wa_in.get("success_field", wa["success_field"]), 64)
            or "success"
        )
        if not FIELD_NAME_RE.fullmatch(success_field):
            raise ValueError("WhatsApp 成功判定字段格式无效")
        if wa_in.get("clear_token") is True:
            token = ""
        else:
            raw_token = _clean_text(wa_in.get("token", ""), 1024)
            token = raw_token if raw_token else wa["token"]
        wa = {
            "url": url,
            "token": token,
            "group": group,
            "success_field": success_field,
        }

    return {"telegram": tg, "whatsapp": wa}


def webhook_config(db):
    saved = get(db, "webhook_config") or {}
    try:
        port = int(saved.get("listen_port") or 0)
    except (TypeError, ValueError):
        port = 0
    if not 1024 <= port <= 65535 or port == 4186:
        port = 0
    return {
        "enabled": saved.get("enabled", True) is True,
        "token": str(saved.get("token") or ""),
        "anonymous": saved.get("anonymous") is True,
        "listen_port": port,
    }


def effective_webhook_token(db):
    cfg = webhook_config(db)
    return cfg["token"] or os.getenv("WEBHOOK_TOKEN", "")


def public_webhook_config(db, admin):
    cfg = webhook_config(db)
    tok = cfg["token"] or os.getenv("WEBHOOK_TOKEN", "")
    if not admin:
        return {"enabled": cfg["enabled"], "configured": bool(tok)}
    return {
        "enabled": cfg["enabled"],
        "configured": bool(tok),
        "has_token": bool(tok),
        "token_masked": mask_secret(tok),
        "source": "db" if cfg["token"] else ("env" if os.getenv("WEBHOOK_TOKEN") else "none"),
        "anonymous": cfg["anonymous"],
        "listen_port": cfg["listen_port"],
    }


def validate_webhook_config(payload, existing):
    if not isinstance(payload, dict):
        raise TypeError("Webhook 配置格式无效")
    updated = dict(existing)
    generated = {}
    if "enabled" in payload:
        updated["enabled"] = payload["enabled"] is True
    if "anonymous" in payload:
        updated["anonymous"] = payload["anonymous"] is True
    if "listen_port" in payload:
        raw = payload.get("listen_port")
        if raw in ("", None, 0, "0"):
            updated["listen_port"] = 0
        else:
            try:
                port = int(raw)
            except (TypeError, ValueError):
                raise ValueError("监听端口需要数字")
            if not 1024 <= port <= 65535 or port == 4186:
                raise ValueError("监听端口用 1024–65535。4186 是控制台端口，留空即可")
            updated["listen_port"] = port
    updated.pop("legacy_enabled", None)
    updated.pop("legacy_token", None)

    for key, gen_key, clr_key, label in (
        ("token", "generate_token", "clear_token", "Webhook Token"),
    ):
        if payload.get(gen_key) is True:
            val = secrets.token_urlsafe(32)
            updated[key] = val
            generated[key] = val
        elif payload.get(clr_key) is True:
            updated[key] = ""
        elif key in payload:
            raw = _clean_text(payload.get(key), 256)
            if raw:
                if len(raw) < 12 or re.search(r"\s", raw):
                    raise ValueError(f"{label} 需为 12–256 位且不含空格")
                updated[key] = raw

    return updated, generated


def channels(value):
    if not isinstance(value, list) or not all(x in CHANNELS for x in value):
        raise ValueError("不支持的告警渠道")
    return [c for c in CHANNELS if c in value]


def supported(value):
    """Read old settings without falling back to a different destination."""
    return [c for c in CHANNELS if isinstance(value, list) and c in value]


def defaults(db):
    return supported(get(db, "channels", ["whatsapp"]))


def choose(db, e):
    default = defaults(db)
    if not default:
        return []
    r = db.execute(
        """SELECT * FROM routes WHERE project IN ('',?) AND category IN ('',?)
        AND env IN ('',?) AND severity IN ('',?)
        ORDER BY ((project!='')+(category!='')+(env!='')+(severity!='')) DESC,
        (project!='') DESC,(category!='') DESC,id DESC LIMIT 1""",
        tuple(e[k] for k in ("project", "category", "env", "severity")),
    ).fetchone()
    if r is None:
        return default
    if r["muted"] > now():
        return []
    return supported((r["channels"] or "").split(","))


def localtime(value):
    if not value or value.startswith("0001-"):
        return ""
    dt = datetime.fromisoformat(value)
    if not dt.tzinfo:
        raise ValueError("时间缺少时区")
    return dt.astimezone(TZ).strftime("%Y-%m-%d %H:%M:%S")


def webhook_events(db, payload):
    alerts = payload.get("alerts")
    if not isinstance(alerts, list) or not 1 <= len(alerts) <= 1000:
        raise ValueError("alerts 无效")
    events = []
    _, assets = config(db)
    by_target = defaultdict(list)
    for a in assets.values():
        if a.get("target"):
            by_target[a["target"]].append(a)
    for alert in alerts:
        if not isinstance(alert, dict) or not isinstance(alert.get("labels"), dict):
            raise TypeError("labels 无效")
        labels = {**payload.get("commonLabels", {}), **alert["labels"]}
        status = alert.get("status", payload.get("status"))
        if status not in ("firing", "resolved") or not labels.get("alertname"):
            raise ValueError("告警状态或名称缺失")
        a = dimensions(labels)
        matching = [
            m
            for m in by_target[a["target"]]
            if all(
                not m.get("source_" + k, m.get(k))
                or not a[k]
                or m.get("source_" + k, m.get(k)) == a[k]
                for k in ("env", "job", "idc", "project")
            )
        ]
        if len(matching) == 1:
            for k in ("project", "category", "env"):
                a[k] = matching[0].get(k) or a[k]
        annotations = {
            **payload.get("commonAnnotations", {}),
            **alert.get("annotations", {}),
        }
        title = clean(labels["alertname"])
        summary = clean(
            annotations.get("summary") or annotations.get("description") or title, 300
        )
        events.append(
            {
                "source": "alertmanager",
                "fingerprint": digest("am/" + dump(labels)),
                "project": a["project"] or "未分组",
                "category": a["category"] or title,
                "env": a["env"],
                "severity": clean(labels.get("severity", "warning")),
                "target": a["target"] or a["idc"] or title,
                "status": status,
                "summary": summary,
                "start": localtime(alert.get("startsAt", "")),
                "end": localtime(alert.get("endsAt", ""))
                if status == "resolved"
                else "",
            }
        )
    return events


def suppression_config(db):
    saved = get(db, "suppression") or {}
    default_min = max(1, int(os.getenv("REPEAT_SECONDS", "3600")) // 60)
    push_min = str(saved.get("push_min_severity") or "")
    if push_min not in SEVERITY_ORDER:
        push_min = ""
    return {
        "enabled": saved.get("enabled", True) is True,
        "repeat_minutes": int(saved.get("repeat_minutes", default_min)),
        "max_repeats": int(saved.get("max_repeats", 3)),
        "backoff_hours": int(saved.get("backoff_hours", 12)),
        # Severity routing: only findings at or above this push to channels;
        # anything below is kept as a backend event only (后台提示). "" = push all.
        "push_min_severity": push_min,
        # Alert window (UTC+8 hour of day). start==end means all day.
        "active_start": int(saved.get("active_start", 0)),
        "active_end": int(saved.get("active_end", 0)),
        # Max channel pushes per fingerprint per day. 0 = unlimited.
        "max_per_day": int(saved.get("max_per_day", 0)),
        # Critical findings bypass the window and the daily cap (紧急修复).
        "urgent_bypass": saved.get("urgent_bypass", True) is True,
    }


def validate_suppression(payload):
    if not isinstance(payload, dict):
        raise TypeError("抑制策略格式无效")
    enabled = payload.get("enabled", True) is True
    try:
        repeat_minutes = int(payload.get("repeat_minutes", 60))
        max_repeats = int(payload.get("max_repeats", 3))
        backoff_hours = int(payload.get("backoff_hours", 12))
    except (TypeError, ValueError) as exc:
        raise ValueError("抑制参数需为整数") from exc
    if not 1 <= repeat_minutes <= 1440:
        raise ValueError("常规重复告警间隔范围为 1–1440 分钟")
    if not 1 <= max_repeats <= 50:
        raise ValueError("连续告警触发抑制次数范围为 1–50 次")
    if not 1 <= backoff_hours <= 168:
        raise ValueError("长周期退避间隔范围为 1–168 小时")
    if backoff_hours * 60 < repeat_minutes:
        raise ValueError("长周期退避间隔不能小于常规重复间隔")
    push_min = str(payload.get("push_min_severity") or "")
    if push_min and push_min not in SEVERITY_ORDER:
        raise ValueError("推送严重度阈值无效")
    try:
        active_start = int(payload.get("active_start", 0))
        active_end = int(payload.get("active_end", 0))
        max_per_day = int(payload.get("max_per_day", 0))
    except (TypeError, ValueError) as exc:
        raise ValueError("告警时段与每日上限需为整数") from exc
    if not 0 <= active_start <= 24 or not 0 <= active_end <= 24:
        raise ValueError("告警时段为 0–24 时")
    if not 0 <= max_per_day <= 1000:
        raise ValueError("每日告警上限范围为 0–1000（0 表示不限）")
    return {
        "enabled": enabled,
        "repeat_minutes": repeat_minutes,
        "max_repeats": max_repeats,
        "backoff_hours": backoff_hours,
        "push_min_severity": push_min,
        "active_start": active_start,
        "active_end": active_end,
        "max_per_day": max_per_day,
        "urgent_bypass": payload.get("urgent_bypass", True) is True,
    }


def _firing_streak(db, fingerprint, severity, route, source, summary, limit):
    recent = db.execute(
        "SELECT status,severity,route,summary FROM events WHERE fingerprint=? ORDER BY id DESC LIMIT ?",
        (fingerprint, limit),
    ).fetchall()
    streak = 0
    for row in recent:
        if (
            row["status"] == "firing"
            and row["severity"] == severity
            and row["route"] == route
            and (source != "inventory" or row["summary"] == summary)
        ):
            streak += 1
        else:
            break
    return streak


def suppression_status(db):
    cfg = suppression_config(db)
    active = 0
    if cfg["enabled"]:
        latest = db.execute(
            """SELECT fingerprint, status, severity, route, source, summary, ts
               FROM events
               WHERE id IN (SELECT MAX(id) FROM events GROUP BY fingerprint)"""
        ).fetchall()
        backoff_sec = cfg["backoff_hours"] * 3600
        ts_now = now()
        for row in latest:
            if row["status"] != "firing" or ts_now - row["ts"] >= backoff_sec:
                continue
            streak = _firing_streak(
                db,
                row["fingerprint"],
                row["severity"],
                row["route"],
                row["source"],
                row["summary"],
                cfg["max_repeats"],
            )
            if streak >= cfg["max_repeats"]:
                active += 1
    return dict(cfg, active_backoff=active)


def _severity_rank(severity):
    try:
        return SEVERITY_ORDER.index(str(severity or "").lower())
    except ValueError:
        return len(SEVERITY_ORDER)  # unknown severity never below a threshold


def _is_urgent(cfg, event):
    return cfg["urgent_bypass"] and str(event.get("severity") or "").lower() == "critical"


def _window_due(cfg, ts=None):
    """(active_now, due_ts): when a channel push may be sent given the alert window."""
    ts = ts or now()
    start, end = cfg["active_start"], cfg["active_end"]
    if start == end:
        return True, ts
    dt = datetime.fromtimestamp(ts, TZ)
    hour = dt.hour
    active = start <= hour < end if start < end else (hour >= start or hour < end)
    if active:
        return True, ts
    nxt = dt.replace(hour=start % 24, minute=0, second=0, microsecond=0)
    if nxt.timestamp() <= ts:
        nxt += timedelta(days=1)
    return False, int(nxt.timestamp())


def _pushed_today(db, fingerprint):
    day_start = int(
        datetime.now(TZ).replace(hour=0, minute=0, second=0, microsecond=0).timestamp()
    )
    row = db.execute(
        "SELECT count(*) n FROM events WHERE fingerprint=? AND status='firing' AND route!='' AND ts>=?",
        (fingerprint, day_start),
    ).fetchone()
    return int(row["n"] or 0)


def _route_for(db, sup, e):
    """Choose channels, then apply severity routing and the daily push cap.

    Firing findings below ``push_min_severity`` are kept as a backend event only
    (后台提示) with no channel route; critical findings bypass when urgent_bypass.
    """
    route = ",".join(choose(db, e))
    if not route or e.get("status") != "firing" or _is_urgent(sup, e):
        return route
    floor = sup["push_min_severity"]
    if floor and _severity_rank(e.get("severity")) < _severity_rank(floor):
        return ""
    if sup["max_per_day"] and _pushed_today(db, e["fingerprint"]) >= sup["max_per_day"]:
        return ""
    return route


_RULE_LABELS = {
    "cve-probe": "CVE 探测",
    "cve-combo": "CVE 组合检查",
    "layer-combo": "分层组合检查",
    "boundary-cross": "边界组合检查",
    "cve-combo-deep": "深度组合检查",
    "cve-combo-cross-deep": "深度边界组合检查",
    "sbom-exposure": "组件漏洞",
    "xff-real": "来源 IP 伪造",
}
_LIFECYCLE_LABELS = {
    "first_seen": "首次发现",
    "escalated": "风险升级",
    "ongoing": "持续异常",
    "relapse": "复发",
    "recovered": "恢复",
    "closed": "已关闭",
}
# These sources report candidates that a person still has to confirm.
_REVIEW_SOURCES = ("cve-poc", "sbom-scan", "real-probe", "scan-alert", "inventory")
_TIME_LINES = re.compile(r"\n(?:开始时间|结束时间|持续时间)：[^\n]*")


def _stamp(ts):
    return datetime.fromtimestamp(ts, TZ).strftime("%Y-%m-%d %H:%M:%S")


def _elapsed(start, end):
    """Length between two message timestamps as 2h 5m 0s, or an empty string."""
    try:
        gap = datetime.fromisoformat(end) - datetime.fromisoformat(start)
    except (TypeError, ValueError):
        return ""
    seconds = int(gap.total_seconds())
    if seconds < 0:
        return ""
    hours, rest = divmod(seconds, 3600)
    minutes, seconds = divmod(rest, 60)
    if hours:
        return f"{hours}h {minutes}m {seconds}s"
    return f"{minutes}m {seconds}s" if minutes else f"{seconds}s"


def _message(info, start, end, targets):
    firing = info["status"] == "firing"
    lifecycle = info["lifecycle"]
    label = _LIFECYCLE_LABELS.get(lifecycle) or ("告警" if firing else "恢复")
    mark = "❌" if firing else ("➖" if lifecycle == "closed" else "✅")
    project = info["project"] + (f" / {info['env']}" if info["env"] else "")
    lines = [
        f"[{mark}] 告警通知",
        f"项目：{project}",
        f"监控类别：{label}  级别：{info['severity']}",
        f"规则：{_RULE_LABELS.get(info['category'], info['category'])}",
        f"描述：{info['summary']}",
    ]
    if info["note"]:
        lines.append(("关闭说明：" if lifecycle == "closed" else "恢复说明：") + info["note"])
    if start:
        lines.append(f"开始时间：{start}")
    if end:
        lines.append(f"结束时间：{end}")
    lasted = _elapsed(start, end or _stamp(now()))
    # A first alert has not lasted yet, so only repeats and recoveries say how long.
    if lasted and (not firing or "m" in lasted):
        lines.append(f"持续时间：{lasted}")
    if firing:
        lines += ["", "请及时复核" if info["source"] in _REVIEW_SOURCES else "请及时修复"]
    lines.append("")
    if info["report_link"]:
        lines.append(f"报告链接：{info['report_link']}")
    if info["evidence_status"]:
        lines.append(f"证据状态：{info['evidence_status']}")
    lines.append(f"实例数：{len(targets)}")
    return "\n".join(lines + targets)


def _merge_pending(db, channel, live, info, start, end, targets, limit):
    """Add targets to a waiting message about the same fault. True when merged."""
    wanted = _TIME_LINES.sub("", _message(info, start, end, targets)).split("\n实例数：")[0]
    for row in db.execute(
        """SELECT id,body FROM outbox WHERE state='pending' AND tries=0 AND channel=?
           AND live=? AND due>? ORDER BY id DESC LIMIT 50""",
        (channel, live, now()),
    ).fetchall():
        head, found, tail = row["body"].partition("\n实例数：")
        if not found or _TIME_LINES.sub("", head) != wanted:
            continue
        count, *known = tail.split("\n")
        if count != str(len(known)):
            continue  # one part of a long, split message
        times = dict(re.findall(r"\n(开始时间|结束时间)：([^\n]*)", head))
        first = min(filter(None, (start, times.get("开始时间"))), default="")
        last = max(filter(None, (end, times.get("结束时间"))), default="")
        body = _message(info, first, last, known + [t for t in targets if t not in known])
        if len(body) > limit:
            continue
        db.execute("UPDATE outbox SET body=? WHERE id=?", (body, row["id"]))
        return True
    return False


def enqueue(db, events):
    groups = defaultdict(list)
    sup = suppression_config(db)
    repeat_sec = sup["repeat_minutes"] * 60
    backoff_sec = sup["backoff_hours"] * 3600
    for e in events:
        prev = db.execute(
            "SELECT status,ts,summary,severity,route FROM events WHERE fingerprint=? ORDER BY id DESC LIMIT 1",
            (e["fingerprint"],),
        ).fetchone()
        # The open episode: every firing record since the last recovery.
        opened = db.execute(
            """SELECT MIN(ts) AS since, MAX(route!='') AS pushed FROM events
               WHERE fingerprint=? AND status='firing' AND id>COALESCE(
                 (SELECT MAX(id) FROM events WHERE fingerprint=? AND status='resolved'),0)""",
            (e["fingerprint"], e["fingerprint"]),
        ).fetchone()
        external = e["source"] == "alertmanager"
        note = ""
        shown = e["summary"]
        if e["status"] == "resolved" and not external:
            if opened["since"] is None and prev:
                continue  # already closed
            if opened["since"] is not None:
                # Recovery keeps the level and description people saw in the alert.
                e = dict(e, severity=prev["severity"])
                shown, note = prev["summary"], e["summary"]
        route = _route_for(db, sup, e)
        if e["status"] == "resolved":
            if opened["since"] is not None:
                if not opened["pushed"]:
                    route = ""  # nobody was told, so there is nothing to call off
            elif prev:
                route = prev["route"]
            elif not external:
                route = ""
        if (
            prev
            and prev["status"] == e["status"]
            and prev["severity"] == e["severity"]
            and (e["source"] != "inventory" or prev["summary"] == e["summary"])
            and prev["route"] == route
            and not e.get("changed")
        ):
            cooldown = repeat_sec
            if e["status"] == "firing" and sup["enabled"]:
                streak = _firing_streak(
                    db,
                    e["fingerprint"],
                    e["severity"],
                    route,
                    e["source"],
                    e["summary"],
                    sup["max_repeats"],
                )
                if streak >= sup["max_repeats"]:
                    cooldown = backoff_sec
            if now() - prev["ts"] < cooldown:
                continue
        eid = db.execute(
            """INSERT INTO events(ts,source,fingerprint,project,category,env,severity,target,status,summary,route)
            VALUES(:ts,:source,:fingerprint,:project,:category,:env,:severity,:target,:status,:summary,:route)""",
            dict(e, ts=now(), route=route),
        ).lastrowid
        if route:
            start, end = e.get("start") or "", e.get("end") or ""
            if not external:
                since = opened["since"]
                if not start and (since is not None or e["status"] == "firing"):
                    start = _stamp(since if since is not None else now())
                if not end and e["status"] == "resolved":
                    end = _stamp(now())
            group = tuple(
                e.get(k) or ""
                for k in (
                    "source",
                    "project",
                    "category",
                    "env",
                    "severity",
                    "status",
                    "lifecycle",
                    "report_link",
                    "evidence_status",
                )
            ) + (shown, note)
            groups[(group, route)].append((eid, e["target"], start, end))
    limit = max(200, min(4000, int(os.getenv("MESSAGE_LIMIT", "800"))))
    live = int(os.getenv("ATLAS_LIVE") == "1")
    for (group, route), items in groups.items():
        info = dict(
            zip(
                (
                    "source",
                    "project",
                    "category",
                    "env",
                    "severity",
                    "status",
                    "lifecycle",
                    "report_link",
                    "evidence_status",
                    "summary",
                    "note",
                ),
                group,
                strict=True,
            )
        )
        # Alert window: defer non-urgent pushes to the next active hour; critical
        # findings go out immediately (紧急修复).
        if sup["urgent_bypass"] and info["severity"] == "critical":
            due = now()
        else:
            _, due = _window_due(sup)
        # Health checks finish one by one. Wait briefly so that targets which fail
        # or recover together share one message. Webhooks arrive already grouped.
        wait = max(0, min(300, int(os.getenv("ALERT_GROUP_SECONDS", "30"))))
        waiting = info["source"] == "atlas" and wait > 0
        if waiting:
            due = max(due, now() + wait)
        targets = [item[1] for item in items]
        start = min(filter(None, (item[2] for item in items)), default="")
        end = max(filter(None, (item[3] for item in items)), default="")
        text = _message(info, start, end, targets)
        for c in route.split(","):
            if waiting and _merge_pending(db, c, live, info, start, end, targets, limit):
                continue
            msg = text
            while msg:
                cut = (
                    len(msg)
                    if len(msg) <= limit
                    else msg.rfind("\n", 0, limit) + 1 or limit
                )
                chunk, msg = msg[:cut], msg[cut:]
                db.execute(
                    """INSERT INTO outbox(event_id,channel,body,state,tries,due,live)
                   VALUES(?,?,?,'pending',0,?,?)""",
                    (items[0][0], c, chunk, due, live),
                )


def alert_candidate(
    db,
    *,
    source,
    project,
    target,
    category,
    fingerprint,
    summary,
    severity="high",
    env="",
):
    """Raise an alert for a scan hit (combo / CVE probe / real-link).

    Hits are candidate evidence pending human review (§6), so the summary says so
    and the default severity is ``high``; the push policy (severity routing, alert
    window, daily cap, urgent bypass) then decides whether it reaches a channel or
    stays a backend-only notice. Alerting must never break a scan, so every failure
    is swallowed.
    """
    try:
        enqueue(
            db,
            [
                {
                    "source": source,
                    "fingerprint": fingerprint,
                    "project": project or "",
                    "category": category,
                    "env": env or "",
                    "severity": severity,
                    "target": target or "",
                    "status": "firing",
                    "summary": summary,
                }
            ],
        )
    except Exception:  # noqa: BLE001 - alerting must never interrupt a scan
        pass


def send(c, message, cfg=None):
    if cfg is None:
        with database() as db:
            cfg = channel_config(db)
    if c == "telegram":
        tg = cfg["telegram"]
        token = tg["token"]
        chat_id = tg["chat_id"]
        api_base = (tg["api_base"] or "https://api.telegram.org").rstrip("/")
        if not token or not TG_TOKEN_RE.fullmatch(token):
            raise ValueError("Telegram Bot Token 未配置或格式错误")
        if not chat_id:
            raise ValueError("Telegram Chat ID 未配置")
        if not HTTPS_URL_RE.fullmatch(api_base):
            raise ValueError("Telegram 接口地址无效")
        url = f"{api_base}/bot{token}/sendMessage"
        payload = {"chat_id": chat_id, "text": message}
        headers = {}
        success_field = "ok"
    elif c == "whatsapp":
        wa = cfg["whatsapp"]
        base = wa["url"].rstrip("/")
        group = wa["group"]
        token = wa["token"]
        success_field = wa["success_field"] or "success"
        if not base or not HTTPS_URL_RE.fullmatch(base):
            raise ValueError("请使用 HTTPS 网关")
        if not group:
            raise ValueError("WhatsApp 目标群未配置")
        if not token:
            raise ValueError("WhatsApp API Token 未配置")
        url = (
            base + "/api/v1/message/send/whatsapp"
            if HTTPS_ORIGIN_RE.fullmatch(base)
            else base
        )
        payload = {"name": group, "type": "group", "message": message}
        headers = (
            {"Authorization": token}
            if token.startswith("Bearer ")
            else {"Cookie": token}
        )
    else:
        raise ValueError("未知渠道")
    with requests.Session() as session:
        session.trust_env = False
        resp = session.post(
            url, json=payload, headers=headers, timeout=(3, 7), allow_redirects=False
        )
    if not 200 <= resp.status_code < 300:
        return False
    result = resp.json()
    return result.get(success_field) is True


def deliver(sender=send):
    with database(True) as db:
        item = db.execute(
            """SELECT * FROM outbox WHERE state IN ('pending','sending')
            AND due<=? ORDER BY due,id LIMIT 1""",
            (now(),),
        ).fetchone()
        if not item:
            return False
        c, oid = item["channel"], item["id"]
        if c not in CHANNELS:
            db.execute("UPDATE outbox SET state='disabled' WHERE id=?", (oid,))
            return True
        if (
            not item["live"]
            or os.getenv("ATLAS_LIVE") != "1"
            or not defaults(db)
        ):
            state = "mock" if not item["live"] else "held"
            db.execute("UPDATE outbox SET state=? WHERE id=?", (state, oid))
            return True
        day = datetime.now(TZ).date().isoformat()
        limit = int(os.getenv(c.upper() + "_DAILY_LIMIT", "100"))
        db.execute("INSERT OR IGNORE INTO quotas VALUES(?,?,0)", (day, c))
        if not db.execute(
            "UPDATE quotas SET used=used+1 WHERE day=? AND channel=? AND used<?",
            (day, c, limit),
        ).rowcount:
            db.execute("UPDATE outbox SET state='quota' WHERE id=?", (oid,))
            return True
        db.execute(
            "UPDATE outbox SET state='sending', tries=tries+1,due=? WHERE id=?",
            (now() + 60, oid),
        )
        message, tries = item["body"], item["tries"]
    try:
        ok = sender(c, message)
    except (
        requests.RequestException,
        KeyError,
        ValueError,
        TypeError,
        AttributeError,
        OSError,
    ):
        ok = False
    with database(True) as db:
        if not ok:
            db.execute(
                "UPDATE quotas SET used=used-1 WHERE day=? AND channel=?", (day, c)
            )
        state = "sent" if ok else ("failed" if tries >= 4 else "pending")
        db.execute(
            "UPDATE outbox SET state=?, due=? WHERE id=?",
            (state, now() + 15 * 2 ** tries, oid),
        )
    return True


def delete_events(db, actor, ids):
    """Delete resolved alert-event records (and their remediation plan) by id.

    A still-firing (unresolved) alert is never silently discarded here: it
    must resolve first. Matching ``outbox`` deliveries cascade with the event
    (schema FK); the one-off ``plans`` row has no cascade, so it is dropped
    explicitly. Covers both a single specified record and a batch.
    """
    try:
        wanted = sorted({int(i) for i in (ids or [])})
    except (TypeError, ValueError):
        raise InputError("清除条件不对")
    if not 1 <= len(wanted) <= 200:
        raise InputError("请选择 1 到 200 条告警记录")
    marks = ",".join("?" * len(wanted))
    found = db.execute(f"SELECT id,status FROM events WHERE id IN ({marks})", wanted).fetchall()
    if not found:
        return {"deleted": 0, "skipped": len(wanted)}
    if any(row["status"] == "firing" for row in found):
        raise InputError("仍在告警中（未恢复）的记录不能删除")
    keep_ids = [row["id"] for row in found]
    db.executemany("DELETE FROM plans WHERE event_id=?", [(i,) for i in keep_ids])
    db.executemany("DELETE FROM events WHERE id=?", [(i,) for i in keep_ids])
    audit(db, actor, f"删除告警记录 {len(keep_ids)} 条")
    return {"deleted": len(keep_ids), "skipped": len(wanted) - len(keep_ids)}
