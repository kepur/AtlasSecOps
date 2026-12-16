"""Project-scoped aggregates, safe intake of pre-aggregated counters and WAF logs."""

import csv
import io
import ipaddress
import json
from datetime import UTC, datetime
from urllib.parse import urlsplit

from flask import Response, abort

import access_audit
import endpoint_trials
import ip_audit
import journal
import layers
from intelligence import totals
from projects import InputError, project_names
from store import audit, clean, digest, dump, merged, now, rows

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


def report(db, args):
    project = args.get("project", "")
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
    active = {a["id"] for a in assets}
    uptime = []
    if active:
        uptime = rows(
            db,
            """SELECT id, COUNT(*) n, SUM(ok) good, AVG(ms) avg_ms, MAX(ms) max_ms
            FROM samples WHERE ts>=? AND ts<=? AND id IN (SELECT value FROM json_each(?)) GROUP BY id""",
            (max(start, end - 86400), end, json.dumps(sorted(active))),
        )
    return {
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
        "uptime": uptime,
        "assets": [
            {
                k: a.get(k)
                for k in (
                    "id",
                    "project",
                    "target",
                    "name",
                    "kind",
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
        "最近 20 次检查 UTC（全量见请求明细 JSONL）",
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
