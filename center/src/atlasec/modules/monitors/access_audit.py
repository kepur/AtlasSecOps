"""Correlate existing access records only. This module never initiates network traffic."""

import json
import re

from atlasec.modules.assets.projects import InputError
from atlasec.core.db import audit, dump, merged, now, rows

SOURCES = ("client", "edge", "gateway", "app")
TOKENS = {"/ingest/access/" + s: "ACCESS_" + s.upper() + "_TOKEN" for s in SOURCES}
GROUPS = {
    "xff": "XFF",
    "uri_ip": "URI 中的 IP",
    "host": "Host 绑定",
    "cdn": "CDN 域名",
    "normal": "正常流量",
    "other": "其他",
}
VERDICTS = {
    "seen": "应用有接收记录",
    "manual": "手工记录含应用日志",
    "unknown": "缺应用证据",
    "conflict": "记录冲突，待核对",
}
FIELDS = {"asset_id", "request_id", "ts", "status", "category"}


def validate(record, source):
    if not isinstance(record, dict):
        raise InputError("记录必须是对象")
    permitted = FIELDS | (
        {"upstream_status"}
        if source == "gateway"
        else {"cache"}
        if source == "edge"
        else set()
    )
    if record.keys() - permitted:
        raise InputError("含不支持的字段，请只提交脱敏日志摘要")
    ts = record.get("ts")
    if type(ts) != int or not now() - 7 * 86400 <= ts <= now():
        raise InputError("日志时间需为最近 7 天的 Unix 秒")
    rid = record.get("request_id")
    if not isinstance(rid, str) or not re.fullmatch(
        r"[a-zA-Z0-9][a-zA-Z0-9_.:-]{0,95}", rid
    ):
        raise InputError("请使用不含敏感信息的请求关联编号")
    if record.get("category", "other") not in GROUPS:
        raise InputError("未知审计分类")
    if record.get("cache") not in (None, "hit", "miss", "bypass", "unknown"):
        raise InputError("无效的缓存状态")
    if source != "app" and record.get("status") is None:
        raise InputError("缺少本层响应状态码")
    for k in ("status", "upstream_status"):
        code = record.get(k)
        if code is not None and (type(code) != int or not 100 <= code <= 599):
            raise InputError("无效的 HTTP 状态码")


def ingest(db, records, stage=None, actor=None):
    if not isinstance(records, list) or not 1 <= len(records) <= 500:
        raise InputError("每批限 1 至 500 条记录")
    assets = {a["id"]: a for a in merged(db)}
    origin = "manual" if actor else "collector"
    saved = 0
    for item in records:
        if not isinstance(item, dict):
            raise InputError("日志格式错误")
        record = item.copy()
        source = record.pop("stage", None) if actor else stage
        if source not in SOURCES:
            raise InputError("请选择日志来源")
        validate(record, source)
        key = record.get("asset_id")
        asset = assets.get(key)
        if not asset:
            raise InputError("资产未登记")
        identity = (key, asset["project"], origin, record["request_id"])
        old = db.execute(
            "SELECT * FROM access_traces WHERE asset_id=? AND project=? AND origin=? AND rid=?",
            identity,
        ).fetchone()
        parts = json.loads(old["parts"]) if old else {}
        current = {
            k: record[k]
            for k in ("ts", "status", "cache", "upstream_status")
            if k in record and record[k] is not None
        }
        category = record.get("category", "other")
        conflict = bool(old and old["conflict"])
        if old and old["category"] != "other":
            conflict |= category not in ("other", old["category"])
            category = old["category"]
        if source in parts:
            if (
                parts[source] == current
                and old["category"] == category
                and conflict == bool(old["conflict"])
            ):
                continue
            if parts[source] != current:
                conflict = True
        else:
            parts[source] = current
        times = [v["ts"] for v in parts.values()]
        conflict |= max(times) - min(times) > 120
        conflict |= parts.get("edge", {}).get("cache") == "hit" and "app" in parts
        db.execute(
            """INSERT INTO access_traces(asset_id,project,origin,rid,target,ts,category,parts,conflict,client_status,seen)
            VALUES(?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(asset_id,project,origin,rid)
            DO UPDATE SET ts=excluded.ts,category=excluded.category,parts=excluded.parts,
            conflict=excluded.conflict,client_status=excluded.client_status,seen=excluded.seen""",
            (
                *identity,
                asset["target"],
                min(times),
                category,
                dump(parts),
                int(conflict),
                parts.get("client", {}).get("status"),
                int("app" in parts),
            ),
        )
        saved += 1
    if actor:
        audit(db, actor, f"手工导入访问审计记录 {saved} 条")
    return {"saved": saved, "skipped": len(records) - saved}


def report(db, where, params):
    stats = rows(
        db,
        f"""SELECT origin,category,count(*) total,
       count(CASE WHEN conflict=0 AND client_status=200 THEN 1 END) ok,
       count(CASE WHEN conflict=0 AND client_status IS NULL THEN 1 END) no_client,
       count(CASE WHEN conflict=0 AND seen=1 THEN 1 END) received,
       count(CASE WHEN conflict=0 AND seen=0 THEN 1 END) missing,
       sum(conflict) conflicts FROM access_traces WHERE {where}
       GROUP BY origin,category ORDER BY origin,total DESC""",
        params,
    )
    traces = rows(
        db,
        f"""SELECT project,target,origin,rid,ts,category,parts,conflict,seen
       FROM access_traces WHERE {where} ORDER BY ts DESC,rid LIMIT 300""",
        params,
    )
    for entry in stats + traces:
        entry["category"] = GROUPS[entry["category"]]
    for r in traces:
        p = json.loads(r.pop("parts"))
        r.update({k: p.get(k, {}).get("status") for k in SOURCES})
        r["upstream"] = p.get("gateway", {}).get("upstream_status")
        r["cache"] = p.get("edge", {}).get("cache")
        verdict = (
            "conflict"
            if r["conflict"]
            else "unknown"
            if not r["seen"]
            else "manual"
            if r["origin"] == "manual"
            else "seen"
        )
        r["verdict"] = VERDICTS[verdict]
        r["times"] = {k: v["ts"] for k, v in p.items()}
    return {"stats": stats, "traces": traces}


def export(data, row, stamp):
    def label(r):
        return "手工导入" if r["origin"] == "manual" else "采集日志"

    row(
        "来源",
        "审计分类",
        "请求数",
        "客户端 200",
        "缺客户端响应",
        "应用有记录",
        "缺应用证据",
        "冲突",
    )
    for r in data["stats"]:
        row(
            label(r),
            *(
                r[k]
                for k in (
                    "category",
                    "total",
                    "ok",
                    "no_client",
                    "received",
                    "missing",
                    "conflicts",
                )
            ),
        )
    row(
        "请求时间 UTC（最近 300 条）",
        "项目",
        "实例",
        "来源",
        "请求编号",
        "分类",
        "客户端",
        "CDN",
        "缓存",
        "网关",
        "上游",
        "应用",
        "接收证据",
        "客户端 UTC",
        "边缘 UTC",
        "网关 UTC",
        "应用 UTC",
    )
    for r in data["traces"]:
        row(
            stamp(r["ts"]),
            r["project"],
            r["target"],
            label(r),
            *(
                r[k]
                for k in (
                    "rid",
                    "category",
                    "client",
                    "edge",
                    "cache",
                    "gateway",
                    "upstream",
                    "app",
                    "verdict",
                )
            ),
            *(stamp(r["times"].get(k)) for k in SOURCES),
        )
