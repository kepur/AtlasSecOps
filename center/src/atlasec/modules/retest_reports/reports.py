"""Project-scoped aggregates, safe intake of pre-aggregated counters and WAF logs."""

import csv
import io
import ipaddress
import json
from datetime import UTC, datetime
from urllib.parse import urlsplit

from flask import Response, abort

import atlasec.modules.cdn_xff.pools as cdn_pools
import atlasec.modules.monitors.access_audit as access_audit
import atlasec.modules.monitors.endpoint_trials as endpoint_trials
import atlasec.modules.exposure.ip_audit as ip_audit
import atlasec.modules.monitors.journal as journal
import atlasec.core.taxonomy as layers
from atlasec.modules.cdn_xff.catalog import CDN_PRESETS
from atlasec.modules.intel_sbom.intelligence import totals
from atlasec.modules.assets.projects import InputError, project_names
from atlasec.core.db import audit, clean, digest, dump, merged, now, rows, sample_id

COUNTERS = (
    "requests",
    "transactions",
    "connections",
    "visits",
    "bytes_in",
    "bytes_out",
    "errors",
)
TOTALS = ",".join(f"SUM({field}) AS {field}" for field in COUNTERS)
RISK = {
    "critical": "high",
    "high": "high",
    "warning": "medium",
    "medium": "medium",
    "low": "low",
    "info": "low",
}


def ingest(db, b):
    metrics = b.get("traffic", [])
    events = b.get("events", [])
    if (
        not isinstance(metrics, list)
        or not isinstance(events, list)
        or not 1 <= len(metrics) + len(events) <= 1000
    ):
        raise InputError("每次需提交 1–1000 条数据")
    assets = {a["id"]: a for a in merged(db)}
    inserted = 0
    for typ, items in (("traffic", metrics), ("event", events)):
        for item in items:
            if not isinstance(item, dict):
                abort(400)
            a = assets.get(item.get("asset_id"))
            ts = item.get("ts")
            if not a or type(ts) != int or not now() - 7 * 86400 <= ts <= now():
                raise InputError("目标不存在或时间超出最近 7 天")
            if typ == "traffic":
                counters = [item.get(k) for k in COUNTERS]
                if (
                    ts % 60
                    or not any(n is not None for n in counters)
                    or not all(
                        n is None or type(n) == int and 0 <= n <= 10**11
                        for n in counters
                    )
                ):
                    raise InputError("请按 UTC 整分钟提交非负增量计数")
                if (
                    item.get("errors") is not None
                    and item.get("requests") is not None
                    and item["errors"] > item["requests"]
                ):
                    abort(400)
                db.execute(
                    "INSERT OR REPLACE INTO traffic VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                    (a["id"], a["project"], a["target"], ts, *counters),
                )
            else:
                eid = item.get("id")
                level = RISK.get(item.get("severity"))
                category = clean(item.get("category", ""), 80)
                action = item.get("action", "observe")
                path = item.get("path", "/")
                if (
                    not isinstance(eid, str)
                    or not 1 <= len(eid) <= 128
                    or not level
                    or not category
                    or action not in ("block", "allow", "observe", "challenge")
                    or not isinstance(path, str)
                    or not path.startswith("/")
                    or path.startswith("//")
                ):
                    raise InputError("事件字段无效")
                path = clean(urlsplit(path).path, 256)
                server = (
                    str(ipaddress.ip_address(item["server_ip"]))
                    if item.get("server_ip")
                    else ""
                )
                client = (
                    str(ipaddress.ip_address(item["client_ip"]))
                    if item.get("client_ip")
                    else ""
                )
                inserted += db.execute(
                    "INSERT OR IGNORE INTO waf_events VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                    (
                        digest(a["id"] + "\n" + eid),
                        a["id"],
                        ts,
                        a["project"],
                        a["target"],
                        server,
                        path,
                        category,
                        level,
                        action,
                        client,
                    ),
                ).rowcount
    return {"minutes": len(metrics), "newEvents": inserted}


def review(db, actor, role, b):
    if b.get("id") is not None:
        action = b.get("status")
        if action not in ("reviewed", "rejected", "closed") or role not in (
            "approver",
            "admin",
        ):
            abort(403)
        old = "reviewed" if action == "closed" else "pending"
        if not db.execute(
            "UPDATE ip_records SET status=?,reviewer=? WHERE id=? AND status=? AND actor!=? AND expires>?",
            (action, actor, int(b["id"]), old, actor, now()),
        ).rowcount:
            raise InputError("需要另一位审批人处理未到期且状态匹配的记录")
        audit(db, actor, f"IP 复核 #{int(b['id'])} · {action}")
    else:
        if role not in ("admin", "security_analyst"):
            abort(403)
        name = b.get("project")
        if name not in [p["name"] for p in project_names(db, merged(db))]:
            raise InputError("请选择已登记项目")
        address = str(ipaddress.ip_address(b.get("address", "")))
        reason = clean(b.get("reason", ""), 180)
        hours = int(b.get("hours", 24))
        if not reason or not 1 <= hours <= 720:
            raise InputError("需填写理由，有效期为 1 至 720 小时")
        if db.execute(
            "SELECT 1 FROM ip_records WHERE project=? AND address=? AND expires>? AND status IN ('pending','reviewed')",
            (name, address, now()),
        ).fetchone():
            raise InputError("该项目已有该 IP 的有效记录")
        i = db.execute(
            "INSERT INTO ip_records(project,address,reason,created,expires,actor,status) VALUES(?,?,?,?,?,?,'pending')",
            (name, address, reason, now(), now() + hours * 3600, actor),
        ).lastrowid
        audit(db, actor, f"新增 IP 复核 #{i} · {name}")
    return {"ok": True}


def related(db, sample_assets, start, end, project):
    """What links one domain to its alerts, scans and failed requests."""
    ids = json.dumps(sorted(sample_assets.values()))
    width = min(end - start, 86400)
    size = 12 if width <= 3600 else 48
    step = width // size
    first = end - width
    strip, uptime = {}, {}
    # Samples are by far the largest table, so one pass serves both the strip and the totals.
    for r in db.execute(
        """SELECT id,(ts-?)/? AS slot,COUNT(*) n,SUM(ok) good,AVG(ms) ms,
        SUM(ms) spent,COUNT(ms) timed,MAX(ms) worst FROM samples
        WHERE ts>=? AND ts<=? AND id IN (SELECT value FROM json_each(?)) GROUP BY id,slot ORDER BY id,slot""",
        (first, step, first, end, json.dumps(sorted(sample_assets))),
    ):
        key = sample_assets[r["id"]]
        strip.setdefault(key, []).append(
            [min(r["slot"], size - 1), r["n"], r["good"], r["ms"] and round(r["ms"], 1)]
        )
        u = uptime.setdefault(key, dict(id=key, n=0, good=0, spent=0, timed=0, max_ms=None))
        u["n"] += r["n"]
        u["good"] += r["good"] or 0
        u["spent"] += r["spent"] or 0
        u["timed"] += r["timed"]
        if r["worst"] is not None:
            u["max_ms"] = max(r["worst"], u["max_ms"] or 0)
    for u in uptime.values():
        spent, timed = u.pop("spent"), u.pop("timed")
        u["avg_ms"] = spent / timed if timed else None
    posture = {
        r["asset_id"]: {k: r[k] for k in ("id", "ts", "layer", "passed", "warn", "fail")}
        for r in db.execute(
            """SELECT s.* FROM baseline_scans s JOIN
            (SELECT MAX(id) id FROM baseline_scans WHERE state='done' GROUP BY asset_id) l USING(id)
            WHERE s.asset_id IN (SELECT value FROM json_each(?))""",
            (ids,),
        )
    }
    scope = " AND e.project=?" if project else ""
    # Vulnerability reports have their own life cycle and are counted as risks.
    alerts = rows(
        db,
        f"""SELECT e.id,e.ts,e.project,e.target,e.category,e.severity,e.summary,e.source FROM events e
        JOIN (SELECT MAX(id) id FROM events GROUP BY fingerprint) l USING(id)
        WHERE e.status='firing' AND e.source!='inventory'{scope}
        ORDER BY e.severity='critical' DESC,e.id DESC LIMIT 200""",
        (project,) if project else (),
    )
    failures = rows(
        db,
        f"""SELECT r.asset_id,r.target,json_extract(r.result,'$.status') status,
        json_extract(r.result,'$.error') error,SUM(r.n) n,MAX(max(r.ts,r.last)) last,
        MAX(r.closed=0) ongoing,MAX(r.id) id FROM request_log r
        WHERE r.origin IN ('scheduled','manual','trial') AND max(r.ts,r.last)>=?
        AND r.asset_id IN (SELECT value FROM json_each(?)) AND NOT {journal.ROUTINE}
        AND (error IS NOT NULL OR status IS NULL OR (status NOT BETWEEN 200 AND 299
             AND (r.origin='trial' OR status!=404)))
        GROUP BY r.asset_id,status,error ORDER BY ongoing DESC,n DESC LIMIT 40""",
        (start, ids),
    )
    return {
        "strip": {"start": first, "step": step, "size": size, "rows": strip},
        "uptime": list(uptime.values()),
        "posture": posture,
        "alerts": alerts,
        "failures": failures,
        "log": journal.mode(db),
    }


def asset_related(db, asset):
    """Everything known about one target, for its detail view."""
    end = now()
    data = related(
        db, {sample_id(asset["id"], asset): asset["id"]}, end - 604800, end, asset["project"]
    )
    return {
        "strip": data["strip"],
        "posture": data["posture"].get(asset["id"]),
        "alerts": [a for a in data["alerts"] if a["target"] == asset["target"]][:5],
        "failures": data["failures"][:5],
        "risks": [
            r
            for r in journal.assessments(db, asset["project"], asset["id"])
            if not r["withdrawn"] and r["status"] in ("suspected", "confirmed", "mitigated")
        ][:5],
        "cdn": cdn_pools.label(asset.get("cdn")),
    }


def feeds(db):
    """Which optional inputs have ever delivered something or are registered."""
    try:
        routes = bool(endpoint_trials.profiles(db))
    except InputError:
        routes = False
    return {
        **{
            name: bool(db.execute(f"SELECT 1 FROM {table} LIMIT 1").fetchone())
            for name, table in (
                ("access", "access_traces"),
                ("edge", "ip_checks"),
                ("findings", "exposure"),
                ("traffic", "traffic"),
                ("waf", "waf_events"),
            )
        },
        "routes": routes,
    }


def report(db, args):
    project = args.get("project", "")
    if args.get("from") and args.get("to"):
        try:
            start, end = int(args["from"]), int(args["to"])
        except (TypeError, ValueError):
            abort(400)
        if end <= start or end - start > 90 * 86400:
            abort(400)
        span = end - start
        hours = max(1, round(span / 3600))
        step = 60 if span <= 2 * 3600 else 1800 if span <= 48 * 3600 else 10800
    else:
        hours = int(args.get("hours", 1))
        if hours not in (1, 24, 168):
            abort(400)
        end = now()
        start = end - hours * 3600
        step = {1: 60, 24: 1800, 168: 10800}[hours]
    where = "ts>=? AND ts<=?" + (" AND project=?" if project else "")
    params = (start, end, project) if project else (start, end)
    # Current snapshots are separate from the selected historical window.
    assets = [a for a in merged(db) if not project or a["project"] == project]
    summary = rows(
        db,
        f"SELECT {TOTALS}, COUNT(*) samples,MAX(ts) last FROM traffic WHERE {where}",
        params,
    )[0]
    sites = rows(
        db,
        f"SELECT project,target,{TOTALS},COUNT(*) samples FROM traffic WHERE {where} GROUP BY project,target ORDER BY requests DESC",
        params,
    )
    # First sum per minute across selected assets, then average across reported minutes.
    rates = ",".join(f"AVG({field})/60.0 AS {field}" for field in COUNTERS)
    series = rows(
        db,
        f"""SELECT (ts/?)*? AS bucket,{rates},COUNT(*) AS n FROM
        (SELECT ts,{TOTALS} FROM traffic WHERE {where} GROUP BY ts)
        GROUP BY bucket ORDER BY bucket""",
        (step, step, *params),
    )
    security = f"""SELECT ts,project,target,category,severity,action,server,path,client,'waf' AS source FROM waf_events WHERE {where}
        UNION ALL SELECT ts,project,target,category,severity,'observe','','','',source FROM events WHERE {where}
        AND status='firing' AND (source IN ('edge','inventory') OR category IN ('安全基线','证书','代理链','漏洞报告'))"""
    counts = rows(
        db,
        f"SELECT category,severity,count(*) n FROM ({security}) GROUP BY category,severity",
        params * 2,
    )
    categories = {}
    risks = {"high": 0, "medium": 0, "low": 0, "unknown": 0}
    for row in counts:
        cat = row["category"]
        categories[cat] = categories.get(cat, 0) + row["n"]
        risks[RISK.get(row["severity"], "unknown")] += row["n"]
    recent = rows(
        db, f"SELECT * FROM ({security}) ORDER BY ts DESC LIMIT 300", params * 2
    )
    blocks = rows(
        db,
        f"""SELECT project,client,COUNT(*) n,MAX(ts) last FROM waf_events WHERE {where}
        AND action='block' AND client!='' GROUP BY project,client ORDER BY n DESC LIMIT 200""",
        params,
    )
    ip = rows(
        db,
        "SELECT * FROM ip_records "
        + ("WHERE project=? " if project else "")
        + "ORDER BY id DESC LIMIT 200",
        (project,) if project else (),
    )
    # Samples are retained for 24 hours. Use only assets currently in scope.
    active = {sample_id(a["id"], a): a["id"] for a in assets}
    return {
        **related(db, active, start, end, project),
        "cdnNames": {p["vendor"]: p["label"] for p in CDN_PRESETS},
        "project": project,
        "start": start,
        "end": end,
        "hours": hours,
        "step": step,
        "summary": summary,
        "risks": totals(db, project),
        "assessments": journal.assessments(db, project),
        "requests": journal.page(db, start, end, project),
        "coverage": layers.scope(db, project),
        "addresses": ip_audit.report(db, start, end, project),
        "trials": endpoint_trials.history(db, start, end, project),
        "access": access_audit.report(db, where, params),
        "sites": sites,
        "series": series,
        "risk": risks,
        "categories": sorted(categories.items(), key=lambda pair: -pair[1]),
        "events": recent,
        "blocks": blocks,
        "ip": ip,
        "assets": [
            {
                k: a.get(k)
                for k in (
                    "id",
                    "project",
                    "target",
                    "name",
                    "kind",
                    "health_path",
                    "ts",
                    "ok",
                    "up",
                    "ms",
                    "status",
                    "cpu",
                    "memory",
                    "load",
                    "expiry",
                    "stale",
                    "enabled",
                    "cdn",
                )
            }
            for a in assets
        ],
    }


def csv_response(data):
    output = io.StringIO()
    writer = csv.writer(output)

    def row(*fields):
        writer.writerow(
            [
                "'" + s
                if isinstance(s, str) and s.lstrip().startswith(("=", "+", "-", "@"))
                else s
                for s in fields
            ]
        )

    def stamp(ts):
        return datetime.fromtimestamp(ts, UTC).isoformat() if ts else ""

    row("范围", data["project"] or "全部项目", stamp(data["start"]), stamp(data["end"]))
    row(
        "项目",
        "实例",
        "请求",
        "事务",
        "新建连接",
        "访问次数",
        "入站字节",
        "出站字节",
        "错误请求",
        "分钟样本",
    )
    for r in data["sites"]:
        row(r["project"], r["target"], *(r[k] for k in COUNTERS), r["samples"])
    row("当前未关闭资产风险", "已确认", "关联 KEV")
    row(*(data["risks"][k] for k in ("active", "confirmed", "exploited")))
    row("当前审计分类", "关联评估数（可多标签）", "未关闭", "最近评估 UTC")
    for r in data["coverage"]:
        row(r["label"], r["assessed"], r["active"], stamp(r["latest"]))
    xff = data["addresses"]["xff"]
    row(
        "新日志总数",
        "有 XFF",
        "边界可判定",
        "可对照应用地址",
        "待复核",
        "异常且本层为 200",
        "应用确认接收",
        "控制失效确认",
        "缺原始对端",
        "缺策略",
        "缺应用日志",
        "无请求编号",
    )
    row(
        *(
            xff.get(k, 0)
            for k in (
                "total",
                "present",
                "boundary",
                "compared",
                "flagged",
                "review200",
                "received",
                "controlFailed",
                "missingPeer",
                "missingPolicy",
                "missingApp",
                "unlinked",
            )
        )
    )
    row(
        "XFF 分来源",
        "来源",
        "总数",
        "有 XFF",
        "边界可判定",
        "可对照应用地址",
        "待复核",
        "异常且本层 200",
        "无请求编号",
    )
    for r in xff.get("byOrigin", []):
        row(
            "XFF 分来源",
            "采集" if r["origin"] == "edge" else "手工",
            *(r[k] for k in ("total", "present", "boundary", "compared", "flagged", "review200", "unlinked")),
        )
    if xff.get("unlinkedItems"):
        row("无编号事件（单列）", "时间 UTC", "来源", "方法", "路径模板", "本层响应", "上游记录", "核验状态")
        for item in xff["unlinkedItems"]:
            row(
                "无编号事件（单列）",
                stamp(item["ts"]),
                "采集" if item["origin"] == "edge" else "手工",
                item["method"],
                item["path"],
                item.get("conclusions", {}).get("response", {}).get("text", ""),
                item.get("conclusions", {}).get("upstream", {}).get("text", ""),
                item["outcome"],
            )
    row(
        "XFF 明细 UTC",
        "项目",
        "目标",
        "来源",
        "方法",
        "路径模板",
        "本层状态",
        "上游记录",
        "地址类型顺序",
        "Nginx 地址类型",
        "与首项相同",
        "边界可判定",
        "应用地址对照",
        "应用日志",
        "核验状态",
        "依据",
        "证据缺口",
        "策略摘要",
        "策略版本",
        "离线复算",
        "本层响应结论",
        "上游记录结论",
        "应用接收结论",
        "授权决策结论",
        "业务结果结论",
        "同编号证据冲突",
        "原始判定",
    )
    for item in xff["items"]:
        conclusions = item.get("conclusions", {})
        prior = item.get("prior") or {}
        row(
            stamp(item["ts"]),
            item["project"],
            item["target"],
            item["origin"],
            item["method"],
            item["path"],
            item["status"],
            item["upstream"],
            item["shape"],
            item["nginx"],
            item["first"],
            item["boundary"],
            item["app"],
            "冲突" if item["conflict"] else "有记录" if item["seen"] else "未知",
            item["outcome"],
            "、".join(item["review"]),
            "、".join(item["gaps"]),
            item["policy"],
            item.get("policyVersion", 0),
            "是" if item.get("offlineRecomputed") else "否",
            conclusions.get("response", {}).get("text", ""),
            conclusions.get("upstream", {}).get("text", ""),
            conclusions.get("app", {}).get("text", ""),
            conclusions.get("auth", {}).get("text", ""),
            conclusions.get("business", {}).get("text", ""),
            "是" if item.get("evidenceConflict") else "否",
            (prior.get("outcome", "") + " / " + prior.get("policy", ""))
            if prior
            else "",
        )
    row("防伪造 IP 核验", "项目", "目标", "来源", "结论", "原因", "次数")
    for r in data["addresses"]["items"]:
        row(
            stamp(r["latest"]),
            r["project"],
            r["target"],
            r["origin"],
            r["outcome"],
            r["summary"],
            r["n"],
        )
    row(
        "测试接口采样 UTC",
        "项目",
        "接口",
        "方法",
        "状态",
        "计划次数",
        "成功次数",
        "响应码",
        "平均 ms",
        "P95 ms",
        "说明",
    )
    for r in data["trials"]:
        row(
            stamp(r["ts"]),
            r["project"],
            r["target"].rstrip("/") + r["path"],
            r["method"],
            r["state"],
            r["planned"],
            r["ok"],
            " / ".join(map(str, r["codes"])),
            r["avg"],
            r["p95"],
            r["reason"],
        )
    row(
        "当前资产评估 UTC",
        "项目",
        "目标",
        "CVE / 公告",
        "组件",
        "状态",
        "资产风险",
        "CVSS",
        "KEV",
        "EPSS",
        "依据",
        "修复建议",
        "已撤回",
    )
    for r in data["assessments"]:
        row(
            stamp(r["updated"]),
            r["project"],
            r["target"],
            r["ref"],
            r["component"],
            r["status"],
            r["severity"],
            r["cvss"],
            r["kev_date"],
            r["epss"],
            r["evidence"],
            r["fix"],
            r["withdrawn"],
        )
    row(
        "最近 20 条请求记录 UTC（更多见请求明细 JSONL）",
        "编号",
        "项目",
        "域名",
        "方式",
        "方法",
        "URI",
        "响应码",
        "耗时 ms",
        "TLS",
        "响应摘要",
        "当时资产关联及评估",
    )
    for r in data["requests"]["items"]:
        v = r["result"]
        row(
            stamp(r["ts"]),
            r["id"],
            r["project"],
            r["target"],
            r["origin"],
            r["method"],
            r["uri"],
            v.get("status"),
            v.get("ms"),
            v.get("tls"),
            dump(v),
            dump(r["risks"]),
        )
    access_audit.export(data["access"], row, stamp)
    row("风险", "事件数")
    for k, n in data["risk"].items():
        row(k, n)
    row("类别", "次数")
    for cat, n in data["categories"]:
        row(cat, n)
    row(
        "项目",
        "实例",
        "备注",
        "最近探测 UTC",
        "最近状态",
        "探测样本（最多24h）",
        "可用率 %",
        "平均耗时 ms",
        "最大耗时 ms",
        "证书到期 UTC",
    )
    counts = {r["id"]: r for r in data["uptime"]}
    for a in data["assets"]:
        s = counts.get(a["id"], {})
        row(
            a["project"],
            a["target"],
            a["name"],
            stamp(a["ts"]),
            a["ok"],
            s.get("n"),
            round(100 * s["good"] / s["n"], 3) if s else None,
            s.get("avg_ms"),
            s.get("max_ms"),
            stamp(a["expiry"]),
        )
    row("最近300条事件 UTC", "项目", "类别", "风险", "服务器IP", "实例", "路径", "动作")
    for e in data["events"]:
        row(
            stamp(e["ts"]),
            e["project"],
            e["category"],
            e["severity"],
            e["server"],
            e["target"],
            e["path"],
            e["action"],
        )
    return Response(
        "\ufeff" + output.getvalue(),
        content_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": "attachment; filename=atlas-report.csv"},
    )
