"""Operator alert rules and selective deletion of finished scan records.

Each tier has a few comparisons the operator picks: field, operator, value.
A request alerts when every comparison matches, or any one of them does.
These rules do not rewrite the report's penetration verdict.
"""

import json
import re

from atlasec.core.db import audit, digest, get, put
from atlasec.modules.assets.projects import InputError
from atlasec.modules.monitors.checks import event
from atlasec.modules.notify.notifications import enqueue

KEY = "scan_alert_rules"
KINDS = ("baseline", "whitehat", "combo", "cve_global")
ACTIVE = ("queued", "running", "active", "pending")
FIELDS = ("status", "bytes", "ms", "level")
OPS = ("eq", "ne", "gt", "gte", "lt", "lte", "in", "not_in")
_FIELD_LABEL = {"status": "状态码", "bytes": "返回字节", "ms": "耗时", "level": "判定"}
_OP_LABEL = {
    "eq": "等于",
    "ne": "不等于",
    "gt": "大于",
    "gte": "大于等于",
    "lt": "小于",
    "lte": "小于等于",
    "in": "属于",
    "not_in": "不属于",
}
_LEVEL_RANK = {"pass": 1, "warn": 2, "fail": 3}
_LEVEL_NAME = {"pass": "pass", "warn": "warn", "fail": "fail", "通过": "pass", "警告": "warn", "风险": "fail"}
_DEFAULTS = {
    "baseline": {
        "enabled": True,
        "match": "all",
        "rules": [{"field": "status", "op": "not_in", "value": "403,444"}],
    },
    "cve_global": {
        "enabled": True,
        "match": "all",
        "rules": [
            {"field": "status", "op": "eq", "value": "200"},
            {"field": "bytes", "op": "gt", "value": "200"},
        ],
    },
    "whitehat": {
        "enabled": True,
        "match": "all",
        "rules": [
            {"field": "status", "op": "eq", "value": "200"},
            {"field": "bytes", "op": "gt", "value": "200"},
        ],
    },
    "combo": {
        "enabled": True,
        "match": "all",
        "rules": [
            {"field": "status", "op": "eq", "value": "200"},
            {"field": "bytes", "op": "gt", "value": "200"},
        ],
    },
}


def load(db):
    stored = get(db, KEY) or {}
    out = {}
    for kind, default in _DEFAULTS.items():
        raw = stored.get(kind) if isinstance(stored, dict) else None
        out[kind] = _normalize(kind, raw if isinstance(raw, dict) else {}, default, strict=False)
    return out


def save(db, actor, payload):
    if not isinstance(payload, dict):
        raise InputError("告警条件格式不对")
    current = load(db)
    saved = {}
    for kind, default in _DEFAULTS.items():
        raw = payload.get(kind, current[kind])
        if not isinstance(raw, dict):
            raise InputError("告警条件格式不对")
        saved[kind] = _normalize(kind, raw, default, strict=True)
    put(db, KEY, saved)
    audit(db, actor, "更新扫描告警条件")
    return saved


def notify(db, kind, scan_id, project="", target=""):
    """Raise one alert per finished scan when stored requests match the rule."""
    rules = load(db)
    rule = rules.get(kind)
    if not rule or not rule.get("enabled") or not scan_id:
        return 0
    # Every baseline scan repeats the same checks, so one target keeps one alert
    # until it recovers. Other scans cover different payloads and stay separate.
    repeats = kind == "baseline"
    key = f"{kind}/{digest(f'{project}|{target}')}" if repeats else f"{kind}/{scan_id}"
    # Scans that raised or repeated the alert since it was last closed.
    earlier = []
    for row in db.execute(
        "SELECT status,summary FROM events WHERE fingerprint=? ORDER BY id DESC",
        (digest(f"scan-alert/{key}"),),
    ):
        if row["status"] != "firing":
            break
        found = re.search(r"扫描 #(\d+)", row["summary"])
        earlier.append(int(found[1]) if found else 0)
    firing = bool(earlier)
    if firing and (not repeats or int(scan_id) in earlier):
        return 0
    asset = {"project": project or "", "target": target or project or "—", "env": ""}
    hits = _hits(db, kind, int(scan_id), rule, 2000 if repeats else 50)
    if not hits:
        if firing:
            _recover(db, kind, int(scan_id), earlier, rule, asset, key)
        return 0
    sample = hits[0]
    label = {"baseline": "基础检查", "cve_global": "CVE全量", "whitehat": "白帽交叉", "combo": "白帽交叉"}.get(kind, "扫描")
    how = "并且" if rule.get("match") != "any" else "或者"
    desc = how.join(
        _FIELD_LABEL.get(item["field"], item["field"]) + _OP_LABEL.get(item["op"], item["op"]) + str(item["value"])
        for item in rule["rules"]
    )
    extra = f" · {sample['bytes']} 字节" if sample.get("bytes") is not None else ""
    summary = (
        f"{label}扫描 #{scan_id} 有 {len(hits)} 条满足「{desc}」，"
        f"例如 {sample['method']} {sample['path']} → {sample['status']}{extra}"
    )
    # A newly matching path is news even while the alert is still open.
    fresh = []
    known, kept = _known(db, kind, earlier, rule)
    if kept:
        fresh = sorted(_paths(hits) - known)
        if fresh:
            names = "、".join(" ".join(item) for item in fresh[:5])
            summary += f"；新增 {len(fresh)} 个：{names}"
    ev = event(asset, "请求告警", summary[:500], key, "firing", "scan-alert")
    ev["severity"] = "high"
    ev["changed"] = bool(fresh)
    enqueue(db, [ev])
    return len(hits)


def _paths(records):
    return {(item["method"], item["path"]) for item in records}


def _known(db, kind, scans, rule):
    """Paths that matched during the open alert, and how many of its scans are kept."""
    paths, kept = set(), 0
    for number in scans:
        if _count_requests(db, kind, number):
            kept += 1
            paths |= _paths(_hits(db, kind, number, rule, 2000))
    return paths, kept


def _recover(db, kind, scan_id, earlier, rule, asset, key):
    """Close an open alert only when the paths that raised it answered again."""
    answered, silent = set(), set()
    for row in db.execute(
        "SELECT method,path,status FROM scan_requests WHERE kind=? AND scan_id=? LIMIT 2000",
        (kind, scan_id),
    ):
        (answered if isinstance(row["status"], int) and row["status"] else silent).add(
            (row["method"], row["path"])
        )
    answered -= silent
    known, kept = _known(db, kind, earlier, rule)
    if kept < len(earlier) and (silent or not answered):
        return  # some earlier records are gone, so require a complete scan
    if kept:
        if not known and kept == len(earlier):
            ev = event(asset, "请求告警", "告警条件已调整，原记录不再满足", key, "resolved", "scan-alert")
            enqueue(db, [dict(ev, lifecycle="closed")])
            return
        if not known <= answered:
            return
    enqueue(
        db,
        [event(asset, "请求告警", f"扫描 #{scan_id} 复查，原请求已不再满足告警条件", key, "resolved", "scan-alert")],
    )


def recent_runs(db, project, limit=40):
    project = str(project or "").strip()
    if not project:
        return []
    limit = max(1, min(int(limit or 40), 80))
    items = []
    for row in db.execute(
        """SELECT id,ts,target,state FROM baseline_scans
           WHERE project=? ORDER BY id DESC LIMIT ?""",
        (project, limit),
    ):
        items.append(_run("baseline", row["id"], row["ts"], row["state"], row["target"]))
    for row in db.execute(
        """SELECT id,ts,target,state,title FROM combo_runs
           WHERE project=? ORDER BY id DESC LIMIT ?""",
        (project, limit),
    ):
        items.append(_run("combo", row["id"], row["ts"], row["state"], row["title"] or row["target"]))
    for row in db.execute(
        "SELECT id,ts,state,summary FROM cve_sweeps WHERE project=? ORDER BY id DESC LIMIT ?",
        (project, limit),
    ):
        lane = "whitehat"
        try:
            lane = json.loads(row["summary"] or "{}").get("lane") or lane
        except (TypeError, ValueError):
            lane = "whitehat"
        kind = lane if lane in ("whitehat", "cve_global") else "whitehat"
        items.append(_run(kind, row["id"], row["ts"], row["state"], ""))
    items.sort(key=lambda item: item["ts"] or 0, reverse=True)
    items = items[:limit]
    grouped = {}
    for item in items:
        grouped.setdefault(item["kind"], []).append(item["id"])
    counts = {kind: _request_counts(db, kind, ids) for kind, ids in grouped.items()}
    for item in items:
        item["requests"] = counts.get(item["kind"], {}).get(item["id"], 0)
    return items


def clear_selected(db, actor, project="", asset_id="", since=0, until=0, scan_id=0, kind="", scans=None, quiet=False):
    """Delete finished scans and their requests by id and/or time. Never a full wipe."""
    if isinstance(scans, list):
        return _clear_scans(db, actor, project, asset_id, scans)
    project = str(project or "").strip()
    asset_id = str(asset_id or "").strip()
    kind = str(kind or "").strip()
    if kind and kind not in KINDS:
        raise InputError("未知的扫描类型")
    try:
        since, until, scan_id = int(since or 0), int(until or 0), int(scan_id or 0)
    except (TypeError, ValueError):
        raise InputError("清除条件不对")
    if since < 0 or until < 0 or not 0 <= scan_id <= 10**12:
        raise InputError("清除条件不对")
    if since and until and since > until:
        raise InputError("开始时间不能晚于结束时间")
    if scan_id and not kind:
        raise InputError("按扫描编号清除时请指定档位")
    if not scan_id and not since and not until:
        raise InputError("请选择一次扫描，或填写开始、结束时间")
    if not project and not asset_id:
        raise InputError("请指定项目或目标")
    if scan_id and asset_id and not project:
        project = _project_of(db, kind, scan_id)
    kinds = (kind,) if kind else KINDS
    deleted = requests = 0
    touched = []
    for name in kinds:
        parents = _parents(db, name, project, asset_id)
        chosen = [row for row in parents if not scan_id or row["id"] == scan_id]
        if scan_id and name == kind and not chosen:
            raise InputError("没有找到这次扫描")
        if scan_id and any(row["state"] in ACTIVE for row in chosen):
            raise InputError("进行中的扫描不能删除")
        window = bool(since or until)
        drop_ids = []
        for row in chosen:
            if row["state"] in ACTIVE:
                continue
            row["kind"] = name
            covers = window and _in_time(row["ts"], since, until)
            whole = (bool(scan_id) and not window) or covers
            requests += _delete_requests(db, name, row["id"], 0 if whole else since, 0 if whole else until)
            left = _count_requests(db, name, row["id"])
            if whole or left == 0:
                drop_ids.append(row["id"])
                touched.append(row)
        if name in ("whitehat", "cve_global"):
            drop_ids = [i for i in drop_ids if _count_requests(db, "whitehat", i) + _count_requests(db, "cve_global", i) == 0]
        deleted += _drop_parents(db, name, drop_ids)
    _resolve(db, touched)
    scope = project or asset_id
    if not quiet:
        audit(db, actor, f"按条件清除扫描记录 {scope} · 扫描 {deleted} · 请求 {requests}")
    return {"deleted": deleted, "requests": requests, "skipped": 0}


def _clear_scans(db, actor, project, asset_id, scans):
    project = str(project or "").strip()
    asset_id = str(asset_id or "").strip()
    if not project and not asset_id:
        raise InputError("请指定项目或目标")
    if not 1 <= len(scans) <= 40:
        raise InputError("请选择 1 到 40 次扫描")
    deleted = requests = skipped = 0
    seen = set()
    for item in scans:
        if not isinstance(item, dict):
            raise InputError("清除条件不对")
        kind = str(item.get("kind") or "")
        try:
            scan_id = int(item.get("id") or 0)
        except (TypeError, ValueError):
            raise InputError("清除条件不对")
        if kind not in KINDS or not 1 <= scan_id <= 10**12 or (kind, scan_id) in seen:
            if (kind, scan_id) in seen:
                continue
            raise InputError("清除条件不对")
        seen.add((kind, scan_id))
        try:
            part = clear_selected(db, actor, project, asset_id, 0, 0, scan_id, kind, quiet=True)
        except InputError as exc:
            if "进行中" not in str(exc):
                raise
            skipped += 1
            continue
        deleted += part["deleted"]
        requests += part["requests"]
    if not deleted and not requests and skipped:
        raise InputError("进行中的扫描不能删除")
    audit(db, actor, f"按条件清除扫描记录 {project or asset_id} · 扫描 {deleted} · 请求 {requests}")
    return {"deleted": deleted, "requests": requests, "skipped": skipped}


def _request_counts(db, kind, ids):
    if not ids:
        return {}
    marks = ",".join("?" * len(ids))
    found = db.execute(
        f"SELECT scan_id, COUNT(*) n FROM scan_requests WHERE kind=? AND scan_id IN ({marks}) GROUP BY scan_id",
        [kind, *ids],
    ).fetchall()
    return {row["scan_id"]: row["n"] for row in found}


def _hits(db, kind, scan_id, rule, cap=50):
    found = db.execute(
        """SELECT method,path,status,ms,level,detail FROM scan_requests
           WHERE kind=? AND scan_id=? LIMIT 2000""",
        (kind, scan_id),
    ).fetchall()
    hits = []
    for row in found:
        record = {
            "method": row["method"],
            "path": row["path"],
            "status": row["status"] if isinstance(row["status"], int) else None,
            "bytes": _stored_bytes(row["detail"]),
            "ms": row["ms"] if isinstance(row["ms"], (int, float)) and not isinstance(row["ms"], bool) else None,
            "level": _LEVEL_NAME.get(str(row["level"] or "").strip(), ""),
        }
        if _matches(record, rule):
            hits.append(record)
            if len(hits) >= cap:
                break
    return hits


def _matches(record, rule):
    checks = [_compare(record, item) for item in rule.get("rules") or []]
    if not checks:
        return False
    return any(checks) if rule.get("match") == "any" else all(checks)


def _compare(record, item):
    field, op, value = item["field"], item["op"], item["value"]
    if field == "level":
        actual = _LEVEL_RANK.get(record.get("level") or "")
        expected = [_LEVEL_RANK[part] for part in _level_list(value)]
        if actual is None:
            return False
    else:
        actual = record.get(field)
        if actual is None:
            return False
        expected = _number_list(value, field)
    if op == "eq":
        return actual == expected[0]
    if op == "ne":
        return actual != expected[0]
    if op == "gt":
        return actual > expected[0]
    if op == "gte":
        return actual >= expected[0]
    if op == "lt":
        return actual < expected[0]
    if op == "lte":
        return actual <= expected[0]
    if op == "in":
        return actual in expected
    if op == "not_in":
        return actual not in expected
    return False


def _normalize(kind, raw, default, strict):
    enabled = bool(raw.get("enabled", default["enabled"]))
    match = raw.get("match", default["match"])
    if match not in ("all", "any"):
        if strict:
            raise InputError("条件组合只能是并且或或者")
        match = "all"
    explicit = "rules" in raw or "except_status" in raw or "status" in raw or "min_bytes" in raw
    rules = _legacy_rules(raw) if "rules" not in raw else raw.get("rules")
    if not isinstance(rules, list):
        rules = []
    cleaned = []
    for item in rules[:4]:
        if not isinstance(item, dict):
            if strict:
                raise InputError("告警条件格式不对")
            continue
        field = str(item.get("field") or "")
        op = str(item.get("op") or "")
        value = str(item.get("value") or "").strip()
        if field not in FIELDS or op not in OPS:
            if strict:
                raise InputError("请选择字段和比较方式")
            continue
        try:
            _check_value(field, op, value)
        except InputError:
            if strict:
                raise
            continue
        cleaned.append({"field": field, "op": op, "value": ",".join(_split(value))})
    if not cleaned:
        if strict and enabled and explicit:
            raise InputError("启用时至少要一条有效条件")
        cleaned = [dict(item) for item in default["rules"]]
    return {"enabled": enabled, "match": match, "rules": cleaned}


def _legacy_rules(raw):
    if "except_status" in raw:
        codes = raw.get("except_status")
        text = ",".join(str(part).strip() for part in codes) if isinstance(codes, list) else str(codes or "")
        return [{"field": "status", "op": "not_in", "value": text}]
    rules = []
    if "status" in raw:
        rules.append({"field": "status", "op": "eq", "value": raw.get("status")})
    if "min_bytes" in raw:
        rules.append({"field": "bytes", "op": "gt", "value": raw.get("min_bytes")})
    return rules


def _check_value(field, op, value):
    if field == "level":
        parts = _level_list(value)
    else:
        parts = _number_list(value, field)
    if op in ("in", "not_in"):
        if not 1 <= len(parts) <= 8:
            raise InputError("属于 / 不属于要填 1 到 8 个值")
        return
    if len(parts) != 1:
        raise InputError("这个比较只填一个值，多个值请用属于或不属于")


def _stored_bytes(detail):
    try:
        data = json.loads(detail or "{}")
    except (TypeError, ValueError):
        return None
    size = (data.get("response") or {}).get("bytes") if isinstance(data, dict) else None
    return size if isinstance(size, int) and not isinstance(size, bool) else None


def _parents(db, kind, project, asset_id):
    if kind == "baseline":
        where, args = _scope("project", "asset_id", project, asset_id)
        sql = f"SELECT id,ts,state,asset_id,project,target FROM baseline_scans WHERE {where}"
    elif kind == "combo":
        where, args = _scope("project", "asset_id", project, asset_id)
        sql = f"SELECT id,ts,state,asset_id,project,target FROM combo_runs WHERE {where}"
    else:
        if asset_id and not project:
            return []
        where, args = "project=?", [project]
        sql = f"SELECT id,ts,state,'' AS asset_id,project,'' AS target FROM cve_sweeps WHERE {where}"
    return [dict(row) for row in db.execute(sql, args)]


def _scope(project_col, asset_col, project, asset_id):
    parts, args = [], []
    if project:
        parts.append(f"{project_col}=?")
        args.append(project)
    if asset_id:
        parts.append(f"{asset_col}=?")
        args.append(asset_id)
    if not parts:
        parts.append("0")
    return " AND ".join(parts), args


def _project_of(db, kind, scan_id):
    table = {"baseline": "baseline_scans", "combo": "combo_runs"}.get(kind, "cve_sweeps")
    row = db.execute(f"SELECT project FROM {table} WHERE id=?", (scan_id,)).fetchone()
    return row["project"] if row else ""


def _delete_requests(db, kind, scan_id, since, until):
    where, args = "kind=? AND scan_id=?", [kind, scan_id]
    if since:
        where += " AND ts>=?"
        args.append(since)
    if until:
        where += " AND ts<=?"
        args.append(until)
    return db.execute(f"DELETE FROM scan_requests WHERE {where}", args).rowcount


def _count_requests(db, kind, scan_id):
    return db.execute(
        "SELECT COUNT(*) FROM scan_requests WHERE kind=? AND scan_id=?",
        (kind, scan_id),
    ).fetchone()[0]


def _drop_parents(db, kind, ids):
    if not ids:
        return 0
    table = {"baseline": "baseline_scans", "combo": "combo_runs"}.get(kind, "cve_sweeps")
    removed = 0
    for start in range(0, len(ids), 400):
        chunk = ids[start : start + 400]
        marks = ",".join("?" * len(chunk))
        if table == "cve_sweeps":
            db.execute(f"DELETE FROM cve_sweep_tasks WHERE sweep_id IN ({marks})", chunk)
        removed += db.execute(f"DELETE FROM {table} WHERE id IN ({marks}) AND state NOT IN ({','.join('?' * len(ACTIVE))})", [*chunk, *ACTIVE]).rowcount
    return removed


def _resolve(db, rows):
    seen = set()
    for row in rows:
        if row.get("kind") == "combo" or not row.get("asset_id") or row["asset_id"] in seen:
            continue
        seen.add(row["asset_id"])
        enqueue(
            db,
            [
                dict(
                    event(
                        {"project": row.get("project", ""), "target": row.get("target") or "—", "env": ""},
                        "暴露面基线",
                        "选定的基线扫描记录已清除，不代表问题已修复",
                        f"baseline/{row['asset_id']}",
                        "resolved",
                        "baseline",
                    ),
                    lifecycle="closed",
                )
            ],
        )


def _run(kind, scan_id, ts, state, target):
    return {
        "kind": kind,
        "id": scan_id,
        "ts": ts or 0,
        "state": state or "",
        "stateLabel": {
            "done": "完成",
            "stopped": "已停止",
            "error": "失败",
            "running": "进行中",
            "queued": "排队",
            "active": "进行中",
            "pending": "排队",
            "skipped": "跳过",
        }.get(state or "", state or ""),
        "target": target or "",
    }


def _in_time(ts, since, until):
    if not since and not until:
        return False
    ts = ts or 0
    if since and ts < since:
        return False
    if until and ts > until:
        return False
    return True


def _split(value):
    return [part.strip() for part in str(value or "").replace("，", ",").split(",") if part.strip()]


def _level_list(value):
    found = []
    for part in _split(value):
        name = _LEVEL_NAME.get(part.lower() if part.lower() in ("pass", "warn", "fail") else part)
        if not name:
            raise InputError("判定只能是 通过、警告、风险")
        if name not in found:
            found.append(name)
    if not found:
        raise InputError("请填写判定")
    return found


def _number_list(value, field):
    low, high = {"status": (100, 599), "bytes": (0, 1_000_000), "ms": (0, 600_000)}[field]
    label = _FIELD_LABEL[field]
    found = []
    for part in _split(value):
        try:
            number = int(part) if field != "ms" else float(part)
        except ValueError:
            raise InputError(label + "要填数字")
        if isinstance(number, float) and number.is_integer() and field != "ms":
            number = int(number)
        if not low <= number <= high:
            raise InputError(f"{label}要在 {low} 到 {high}")
        if number not in found:
            found.append(number)
    if not found:
        raise InputError("请填写" + label)
    return found
