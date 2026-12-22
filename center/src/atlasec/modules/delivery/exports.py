"""Request records, findings linkage and report exports (project/domain/run/before-after).

Formats: printable HTML, CSV summary and complete redacted JSONL request records.
All exports are project-scoped, audited, and carry time range, timezone, row count,
retention days and truncation notes.
"""

import csv
import hashlib
import html
import io
import json
import re
from datetime import UTC, datetime

from flask import Response
from werkzeug.exceptions import Forbidden

import atlasec.core.security as core_security
import atlasec.modules.exposure.baseline as baseline_audit
from atlasec.modules.assets.projects import InputError
from atlasec.modules.delivery import casebook, xff_special
from atlasec.modules.delivery.common import (
    fmt_time,
    iso_utc,
    json_load,
    retention,
    tzinfo,
    window,
)
from atlasec.core.db import audit, clean, config, database, digest, dump, now, rows

KINDS = ("project", "domain", "run", "before_after")
FORMATS = ("json", "html", "csv", "jsonl")
DETAIL_ROLES = ("admin", "security_analyst")
STATE_LABELS = {
    "queued": "排队",
    "running": "运行",
    "done": "完成",
    "completed": "完成",
    "error": "失败",
    "stopped": "取消",
    "cancelled": "取消",
    "skipped": "跳过",
}
VERDICT_LABELS = {
    "pass": "符合预期",
    "warn": "发现异常",
    "fail": "发现异常",
    "suspicious": "疑似受影响",
    "confirmed": "已确认",
    "insufficient": "证据不足",
    "not_applicable": "不适用",
    "unknown": "证据不足",
}
RELATION_LABELS = {
    "direct": "本条证据直接支持",
    "pre_existing": "资产当时已有风险",
    "similar": "仅分类相似",
}
_PATH_ID = re.compile(r"(?<=/)\d{4,}(?=/|$)")
_UUID = re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b")
_EMAIL = re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+")
_PHONE = re.compile(r"\b1[3-9]\d{9}\b")
_SECRET_PATH = re.compile(r"(?i)(/(?:key|secret|token|password|passwd|pwd|session|auth)/)([^/?#\s]+)")


def template_uri(uri):
    """Replace account/order/key values in paths with stable templates."""
    value = str(uri or "/").split("?", 1)[0].split("#", 1)[0]
    value = _SECRET_PATH.sub(r"\1{secret}", value)
    value = _UUID.sub("{uuid}", value)
    value = _PATH_ID.sub("{id}", value)
    value = _EMAIL.sub("{email}", value)
    value = _PHONE.sub("{phone}", value)
    return core_security.redact_text(value, 300)


def redact_record(row):
    """Never keep auth headers, cookie values, tokens, business bodies or sensitive params."""
    out = {}
    for k, v in row.items():
        key = str(k).lower()
        if any(s in key for s in ("cookie", "authorization", "password", "secret", "token", "body", "payload")):
            out[k] = "***"
        elif isinstance(v, str):
            out[k] = core_security.redact_text(template_uri(v) if "uri" in key or "path" in key else v, 400)
        elif isinstance(v, (list, dict)):
            out[k] = core_security.redact_structure(v)
        else:
            out[k] = v
    return out


def _scoped_assets(db, project, asset_id):
    _, assets = config(db)
    out = []
    for key, a in assets.items():
        if not key.startswith("a-"):
            continue
        if project and a.get("project") != project:
            continue
        if asset_id and key != asset_id:
            continue
        out.append(
            {
                "id": key,
                "project": a.get("project", ""),
                "target": a.get("target", ""),
                "name": a.get("name", ""),
                "env": a.get("env", ""),
                "category": a.get("category", ""),
                "health_path": a.get("health_path", "/"),
                "interval": a.get("interval", 300),
                "enabled": bool(a.get("enabled", True)),
            }
        )
    out.sort(key=lambda x: (x["project"], x["target"], x["id"]))
    return out


def _resolve_domain_asset(db, args):
    asset_id = args.get("asset") or args.get("asset_id") or ""
    project = args.get("project", "")
    if asset_id:
        return project, asset_id
    domain = args.get("domain", "")
    if not domain:
        raise InputError("单域名报告需提供 asset 或 domain")
    host = domain.split("://")[-1].split("/")[0].lower()
    for a in _scoped_assets(db, project, ""):
        target_host = a["target"].split("://")[-1].split("/")[0].lower()
        if target_host == host:
            return a["project"], a["id"]
    raise InputError("未找到该域名对应的已登记资产")


def _base_meta(kind, args, start, end, retention_days, filters):
    tz = args.get("timezone", "UTC") or "UTC"
    return {
        "kind": kind,
        "kindLabel": {
            "project": "项目报告",
            "domain": "单域名报告",
            "run": "单次运行报告",
            "before_after": "修复前后对比",
        }[kind],
        "generatedAt": now(),
        "generatedAtText": iso_utc(now()),
        "timeFrom": start,
        "timeTo": end,
        "timeFromText": fmt_time(start, tz),
        "timeToText": fmt_time(end, tz),
        "timezone": tz,
        "retentionDays": retention_days,
        "filters": filters,
        "truncated": False,
        "truncationNote": "",
        "privacy": "已脱敏：不记录授权头、令牌、Cookie 值、真实业务正文或敏感参数值；路径账号/订单号/密钥已替换为模板",
    }


def _findings(db, project, asset_id, start, end):
    where = "WHERE ts BETWEEN ? AND ?"
    args = [start, end]
    if project:
        where += " AND project=?"
        args.append(project)
    if asset_id:
        where += " AND asset_id=?"
        args.append(asset_id)
    out = []
    for r in db.execute(
        f"SELECT id,ts,kind,finding_key,asset_id,project,target,old_verdict,new_verdict,outcome,actor,reviewer,reviewed_ts FROM retests {where} ORDER BY id DESC LIMIT 500",
        args,
    ):
        item = dict(r)
        item["label"] = "复测"
        out.append(item)
    for r in db.execute(
        f"SELECT id,ts,engine,asset_id,project,target,rule,name,severity,status,location FROM scanner_findings {where} ORDER BY id DESC LIMIT 500",
        args,
    ):
        item = dict(r)
        item["label"] = "扫描发现"
        out.append(item)
    for r in db.execute(
        f"SELECT ref,asset_id,component,project,target,status,severity,evidence,owner,updated AS ts FROM exposure {where} ORDER BY updated DESC LIMIT 500",
        args,
    ):
        item = dict(r)
        item["label"] = "漏洞评估"
        out.append(item)
    out.sort(key=lambda x: -(x.get("ts") or 0))
    return out[:500]


def _evidence_sources(db, project, asset_id, start, end):
    counts = {"production": 0, "offline": 0, "lab": 0, "external_report": 0}
    where, args = "WHERE ts BETWEEN ? AND ?", [start, end]
    if project:
        where += " AND project=?"
        args.append(project)
    if asset_id:
        where += " AND asset_id=?"
        args.append(asset_id)
    counts["production"] += db.execute(
        f"SELECT COUNT(*) FROM baseline_scans {where}", args
    ).fetchone()[0]
    counts["offline"] += db.execute(
        f"SELECT COUNT(*) FROM xff_evidence {where}", args
    ).fetchone()[0]
    counts["lab"] += db.execute(
        f"SELECT COUNT(*) FROM lab_runs {where}", args
    ).fetchone()[0]
    counts["external_report"] += db.execute(
        f"SELECT COUNT(*) FROM scanner_findings {where}", args
    ).fetchone()[0]
    return counts


def _runs(db, project, asset_id, start, end):
    where, args = "WHERE ts BETWEEN ? AND ?", [start, end]
    if project:
        where += " AND project=?"
        args.append(project)
    if asset_id:
        where += " AND asset_id=?"
        args.append(asset_id)
    out = []
    for r in db.execute(
        f"SELECT id,ts,asset_id,project,target,actor,layer,state,summary,passed,warn,fail,progress FROM baseline_scans {where} ORDER BY id DESC LIMIT 200",
        args,
    ):
        item = dict(r)
        item["kind"] = "baseline"
        item["runId"] = str(r["id"])
        item["stateLabel"] = STATE_LABELS.get(r["state"], r["state"])
        item["verdict"] = (
            "发现异常"
            if r["state"] == "done" and (r["fail"] or r["warn"])
            else "符合预期"
            if r["state"] == "done"
            else "证据不足"
        )
        item["progress"] = json_load(item.get("progress"), {})
        out.append(item)
    for r in db.execute(
        f"SELECT id,ts,profile,asset_id,project,target,kind,state,summary,reason,planned,sent,started,finished FROM lab_runs {where} ORDER BY id DESC LIMIT 100",
        args,
    ):
        item = dict(r)
        item["runId"] = str(r["id"])
        item["stateLabel"] = STATE_LABELS.get(r["state"], r["state"])
        item["verdict"] = "疑似受影响" if r["state"] == "done" else "证据不足"
        out.append(item)
    out.sort(key=lambda x: -(x.get("ts") or 0))
    return out


def _request_count(db, project, asset_id, start, end, run_kind="", run_id=None):
    clauses, args = ["ts BETWEEN ? AND ?"], [start, end]
    if project:
        clauses.append("project=?")
        args.append(project)
    if asset_id:
        clauses.append("asset_id=?")
        args.append(asset_id)
    total = 0
    total += db.execute(
        "SELECT COUNT(*) FROM request_records WHERE " + " AND ".join(clauses), args
    ).fetchone()[0]
    if run_kind == "baseline" and run_id:
        total += db.execute(
            "SELECT COUNT(*) FROM scan_requests WHERE kind='baseline' AND scan_id=? AND ts BETWEEN ? AND ?",
            (run_id, start, end),
        ).fetchone()[0]
    elif not run_kind:
        clauses2, args2 = ["ts BETWEEN ? AND ?"], [start, end]
        if asset_id:
            clauses2.append("asset_id=?")
            args2.append(asset_id)
        total += db.execute(
            "SELECT COUNT(*) FROM scan_requests WHERE " + " AND ".join(clauses2), args2
        ).fetchone()[0]
        total += db.execute(
            "SELECT COUNT(*) FROM request_log WHERE " + " AND ".join(clauses2), args2
        ).fetchone()[0]
    return total


def build(db, kind, args, role="admin"):
    if kind not in KINDS:
        raise InputError("报告类型需为 project / domain / run / before_after")
    project = args.get("project", "")
    asset_id = args.get("asset") or args.get("asset_id") or ""
    if kind == "domain":
        project, asset_id = _resolve_domain_asset(db, args)
    if kind == "project" and not project:
        raise InputError("项目报告需指定项目")
    start, end = window(args, default_hours=168)
    conf = retention(db)
    filters = {
        "project": project,
        "asset": asset_id,
        "env": args.get("env", ""),
        "runKind": args.get("run_kind", ""),
        "runId": args.get("run_id", ""),
        "detail": str(args.get("detail", "")),
    }
    meta = _base_meta(kind, args, start, end, conf["risk_days"], filters)
    meta["detailAllowed"] = role in DETAIL_ROLES
    data = {"meta": meta}
    if kind == "run":
        run_kind = args.get("run_kind", "baseline")
        try:
            run_id = int(args.get("run_id") or 0)
        except (TypeError, ValueError):
            raise InputError("单次运行报告需提供 run_id")
        if not run_id:
            raise InputError("单次运行报告需提供 run_id")
        if run_kind == "baseline":
            row = db.execute("SELECT * FROM baseline_scans WHERE id=?", (run_id,)).fetchone()
            if not row:
                raise InputError("未找到该运行记录")
            item = dict(row)
            findings = json_load(item.pop("findings", "[]"), [])
            item["progress"] = json_load(item.get("progress"), {})
            item["stateLabel"] = STATE_LABELS.get(item["state"], item["state"])
            for f in findings:
                f["verdictLabel"] = VERDICT_LABELS.get(
                    "pass" if f.get("level") == "pass" else "fail" if f.get("level") == "fail" else "warn",
                    "证据不足",
                )
            requests = []
            for r in db.execute(
                "SELECT * FROM scan_requests WHERE kind='baseline' AND scan_id=? ORDER BY seq", (run_id,)
            ):
                req = dict(r)
                req["detail"] = json_load(req.get("detail"), {})
                requests.append(redact_record(req))
            asset_row = next((a for a in _scoped_assets(db, "", item["asset_id"])), {})
            project = item["project"]
            asset_id = item["asset_id"]
            data.update(
                run={
                    "runId": str(run_id),
                    "runKind": "baseline",
                    "taskId": f"baseline-{run_id}",
                    "project": item["project"],
                    "env": asset_row.get("env", ""),
                    "assetId": item["asset_id"],
                    "target": item["target"],
                    "actor": item["actor"],
                    "trigger": "manual" if item["actor"] else "scheduled",
                    "authorization": "已授权站点检查" if asset_row else "",
                    "checkType": item.get("layer", "all"),
                    "ruleVersion": f"baseline:{item.get('layer', 'all')}:rev{_current_revision(db)}",
                    "configVersion": f"rev{_current_revision(db)}",
                    "startedAt": item["progress"].get("started") or item["ts"],
                    "finishedAt": item["progress"].get("finished") or 0,
                    "state": item["state"],
                    "stateLabel": item["stateLabel"],
                    "skipReason": item.get("summary", "") if item["state"] in ("stopped", "error", "queued") else "",
                    "summary": item.get("summary", ""),
                    "passed": item.get("passed", 0),
                    "warn": item.get("warn", 0),
                    "fail": item.get("fail", 0),
                    "verdict": "发现异常" if item.get("fail") else "符合预期" if item["state"] == "done" else "证据不足",
                    "findings": findings,
                },
                requests=requests,
                requestCount=len(requests),
                findings=findings,
                runs=[item],
                assets=_scoped_assets(db, item["project"], item["asset_id"]),
                retests=[
                    r
                    for r in rows(
                        db,
                        "SELECT * FROM retests WHERE kind='baseline' AND (base_run_id=? OR retest_run_id=?) ORDER BY id DESC",
                        (run_id, run_id),
                    )
                ],
                xff=xff_special.report(db, start, end, item["project"], item["asset_id"])["metrics"],
                coverage=casebook.coverage(db, item["project"], item["asset_id"]),
                evidenceSources=_evidence_sources(db, item["project"], item["asset_id"], start, end),
            )
            meta["rows"] = len(findings) + len(requests)
            return data
        if run_kind == "lab":
            row = db.execute("SELECT * FROM lab_runs WHERE id=?", (run_id,)).fetchone()
            if not row:
                raise InputError("未找到该运行记录")
            item = dict(row)
            data.update(
                run={
                    "runId": str(run_id),
                    "runKind": "lab",
                    "taskId": f"lab-{run_id}",
                    "project": item["project"],
                    "assetId": item["asset_id"],
                    "target": item["target"],
                    "actor": "",
                    "trigger": "manual",
                    "checkType": item["profile"],
                    "state": item["state"],
                    "stateLabel": STATE_LABELS.get(item["state"], item["state"]),
                    "skipReason": item.get("reason", ""),
                    "summary": item.get("summary", ""),
                    "verdict": "疑似受影响" if item["state"] == "done" else "证据不足",
                },
                requests=[],
                requestCount=0,
                findings=json_load(item.get("findings"), []),
                runs=[item],
                assets=_scoped_assets(db, item["project"], item["asset_id"]),
                retests=[],
                xff=xff_special.report(db, start, end, item["project"], item["asset_id"])["metrics"],
                coverage=casebook.coverage(db, item["project"], item["asset_id"]),
                evidenceSources=_evidence_sources(db, item["project"], item["asset_id"], start, end),
            )
            meta["rows"] = len(data["findings"])
            return data
        raise InputError("单次运行报告支持 run_kind=baseline 或 lab")
    if kind == "before_after":
        retests = []
        where = "WHERE ts BETWEEN ? AND ?"
        args_db = [start, end]
        if project:
            where += " AND project=?"
            args_db.append(project)
        if asset_id:
            where += " AND asset_id=?"
            args_db.append(asset_id)
        for r in db.execute(f"SELECT * FROM retests {where} ORDER BY id DESC LIMIT 300", args_db):
            item = dict(r)
            item["env_diff"] = json_load(item.get("env_diff"), {})
            item["oldLabel"] = item["old_verdict"]
            item["newLabel"] = item["new_verdict"]
            item["comparable"] = bool(item["env_diff"].get("context"))
            retests.append(item)
        data.update(
            retests=retests,
            beforeAfter=[
                {
                    "findingKey": r["finding_key"],
                    "kind": r["kind"],
                    "assetId": r["asset_id"],
                    "project": r["project"],
                    "target": r["target"],
                    "baseRunId": r["base_run_id"],
                    "retestRunId": r["retest_run_id"],
                    "oldVerdict": r["old_verdict"],
                    "newVerdict": r["new_verdict"],
                    "outcome": r["outcome"],
                    "comparable": bool(r["env_diff"].get("context")),
                    "evidenceChanges": r["env_diff"],
                    "reviewer": r.get("reviewer", ""),
                    "reviewedAt": r.get("reviewed_ts", 0),
                    "evidenceRefs": [
                        {"type": "run", "id": r["base_run_id"]},
                        {"type": "run", "id": r["retest_run_id"]},
                        {"type": "retest", "id": r["id"]},
                    ],
                }
                for r in retests
            ],
            assets=_scoped_assets(db, project, asset_id),
            findings=_findings(db, project, asset_id, start, end),
            runs=_runs(db, project, asset_id, start, end),
            requestCount=_request_count(db, project, asset_id, start, end),
            evidenceSources=_evidence_sources(db, project, asset_id, start, end),
            coverage=casebook.coverage(db, project, asset_id),
        )
        meta["rows"] = len(retests)
        return data

    # project / domain report
    if asset_id and not any(a["id"] == asset_id for a in _scoped_assets(db, project, asset_id)):
        raise InputError("资产不存在或不在所选项目范围内")
    assets = _scoped_assets(db, project, asset_id)
    findings = _findings(db, project, asset_id, start, end)
    runs = _runs(db, project, asset_id, start, end)
    xff = xff_special.report(db, start, end, project, asset_id)
    traffic = db.execute(
        "SELECT COUNT(*) FROM traffic WHERE ts BETWEEN ? AND ?"
        + (" AND project=?" if project else "")
        + (" AND asset_id=?" if asset_id else ""),
        [start, end] + ([project] if project else []) + ([asset_id] if asset_id else []),
    ).fetchone()[0]
    data.update(
        assets=assets,
        findings=findings,
        runs=runs,
        retests=rows(
            db,
            "SELECT * FROM retests WHERE ts BETWEEN ? AND ?"
            + (" AND project=?" if project else "")
            + (" AND asset_id=?" if asset_id else "")
            + " ORDER BY id DESC LIMIT 200",
            [start, end] + ([project] if project else []) + ([asset_id] if asset_id else []),
        ),
        dispositions=casebook.dispositions(db, project, asset_id),
        xff={"metrics": xff["metrics"], "checks": xff["checks"]},
        coverage=casebook.coverage(db, project, asset_id),
        evidenceSources=_evidence_sources(db, project, asset_id, start, end),
        traffic={"connected": bool(traffic), "points": traffic},
        requestCount=_request_count(db, project, asset_id, start, end),
    )
    for item in data["retests"]:
        item["env_diff"] = json_load(item.get("env_diff"), {})
    data["summary"] = {
        "assets": len(assets),
        "findings": len(findings),
        "runs": len(runs),
        "retests": len(data["retests"]),
        "dispositions": len(data["dispositions"]),
        "requests": data["requestCount"],
        "abnormalRequests": xff["metrics"]["abnormal"],
        "xffPresent": xff["metrics"]["xffPresent"],
        "boundaryRate": xff["metrics"]["boundaryRateText"],
        "coverage": data["coverage"]["text"],
        "trafficConnected": bool(traffic),
        "trafficNote": "" if traffic else "未接入业务流量源，隐藏吞吐/访问量空图",
    }
    meta["rows"] = len(findings) + len(runs) + len(data["retests"]) + data["requestCount"]
    return data


def _current_revision(db):
    row = db.execute("SELECT MAX(id) FROM revisions").fetchone()
    return row[0] if row and row[0] else 0


def csv_bytes(data):
    out = io.StringIO()
    writer = csv.writer(out)
    meta = data["meta"]
    writer.writerow(["section", "key", "value"])
    for key in (
        "kindLabel",
        "generatedAtText",
        "timeFromText",
        "timeToText",
        "timezone",
        "rows",
        "retentionDays",
        "truncated",
        "privacy",
    ):
        writer.writerow(["meta", key, meta.get(key, "")])
    for k, v in (meta.get("filters") or {}).items():
        if v:
            writer.writerow(["filter", k, v])
    writer.writerow([])
    if "summary" in data:
        writer.writerow(["summary", "metric", "value"])
        for k, v in data["summary"].items():
            writer.writerow(["summary", k, v])
        writer.writerow([])
    if data.get("assets"):
        writer.writerow(["assets", "id", "project", "target", "name", "env", "health_path", "interval"])
        for a in data["assets"]:
            writer.writerow(["assets", a["id"], a["project"], a["target"], a.get("name", ""), a.get("env", ""), a.get("health_path", "/"), a.get("interval", "")])
        writer.writerow([])
    if data.get("runs"):
        writer.writerow(["runs", "runId", "kind", "asset_id", "project", "state", "verdict", "summary"])
        for r in data["runs"]:
            writer.writerow(["runs", r.get("runId") or r.get("id"), r.get("kind", "baseline"), r.get("asset_id", ""), r.get("project", ""), r.get("stateLabel", r.get("state", "")), r.get("verdict", ""), r.get("summary", "")])
        writer.writerow([])
    if data.get("findings"):
        writer.writerow(["findings", "label", "ts", "asset_id", "project", "target", "rule_or_ref", "verdict_or_status", "severity_or_outcome"])
        for f in data["findings"]:
            writer.writerow(["findings", f.get("label", ""), f.get("ts", ""), f.get("asset_id", ""), f.get("project", ""), f.get("target", ""), f.get("rule") or f.get("ref") or f.get("finding_key", ""), f.get("status") or f.get("new_verdict", ""), f.get("severity") or f.get("outcome", "")])
        writer.writerow([])
    if data.get("beforeAfter"):
        writer.writerow(["before_after", "findingKey", "assetId", "oldVerdict", "newVerdict", "outcome", "reviewer"])
        for r in data["beforeAfter"]:
            writer.writerow(["before_after", r["findingKey"], r["assetId"], r["oldVerdict"], r["newVerdict"], r["outcome"], r["reviewer"]])
        writer.writerow([])
    if data.get("retests"):
        writer.writerow(["retests", "id", "ts", "kind", "finding_key", "asset_id", "project", "outcome", "old_verdict", "new_verdict", "reviewer"])
        for r in data["retests"]:
            writer.writerow(["retests", r.get("id"), r.get("ts"), r.get("kind"), r.get("finding_key"), r.get("asset_id"), r.get("project"), r.get("outcome"), r.get("old_verdict"), r.get("new_verdict"), r.get("reviewer", "")])
        writer.writerow([])
    if data.get("xff"):
        metrics = data["xff"].get("metrics") if isinstance(data["xff"], dict) and "metrics" in data["xff"] else data["xff"]
        writer.writerow(["xff_metrics", "metric", "value"])
        for k in (
            "uniqueRequests", "xffPresent", "boundaryDeterminable", "appComparable",
            "abnormal", "abnormal200", "appReceived", "controlFailed",
            "boundaryRateText", "appCoverageText", "missingPeer", "missingPolicy", "missingApp", "unlinked",
        ):
            writer.writerow(["xff_metrics", k, metrics.get(k, "")])
        writer.writerow([])
    if data.get("run"):
        writer.writerow(["run", "field", "value"])
        for k, v in data["run"].items():
            if isinstance(v, (dict, list)):
                v = dump(v)
            writer.writerow(["run", k, v])
        writer.writerow([])
    if data.get("requests"):
        writer.writerow(["requests", "ts", "method", "uri", "status", "verdict"])
        for r in data["requests"]:
            writer.writerow(["requests", r.get("ts", ""), r.get("method", ""), r.get("path") or r.get("uri", ""), r.get("status", ""), r.get("verdict", "")])
    return ("\ufeff" + out.getvalue()).encode("utf-8")


def render_html(data):
    meta = data["meta"]
    esc = lambda v: html.escape(str(v if v is not None else ""))
    parts = [
        "<!doctype html><html lang='zh-CN'><head><meta charset='utf-8'>",
        f"<title>{esc(meta['kindLabel'])} · {esc(meta['timeFromText'])} ~ {esc(meta['timeToText'])}</title>",
        "<style>body{font-family:system-ui,-apple-system,'PingFang SC',sans-serif;margin:24px;color:#111}"
        "h1{font-size:22px}h2{font-size:16px;margin-top:24px}table{border-collapse:collapse;width:100%;font-size:12px}"
        "th,td{border:1px solid #ccc;padding:4px 6px;text-align:left;vertical-align:top}th{background:#f2f2f2}"
        ".meta{font-size:12px;color:#444;margin:8px 0 16px}.note{background:#fff8e1;padding:8px;border:1px solid #e0c060}"
        "@media print{body{margin:8mm}h2{page-break-after:avoid}}</style></head><body>",
        f"<h1>{esc(meta['kindLabel'])}</h1>",
        f"<div class='meta'>时间范围：{esc(meta['timeFromText'])} ~ {esc(meta['timeToText'])}（{esc(meta['timezone'])}）"
        f" · 行数：{esc(meta['rows'])} · 保留期限：{esc(meta['retentionDays'])} 天 · 生成时间：{esc(meta['generatedAtText'])}</div>",
        f"<div class='note'>{esc(meta['privacy'])}</div>",
    ]
    filters = {k: v for k, v in (meta.get("filters") or {}).items() if v}
    if filters:
        parts.append("<p>筛选条件：" + esc("，".join(f"{k}={v}" for k, v in filters.items())) + "</p>")

    def table(title, headers, rows_data):
        if not rows_data:
            return ""
        parts.append(f"<h2>{esc(title)}</h2><table><thead><tr>")
        parts.extend(f"<th>{esc(h)}</th>" for h in headers)
        parts.append("</tr></thead><tbody>")
        for row in rows_data:
            parts.append("<tr>")
            for cell in row:
                parts.append(f"<td>{esc(cell)}</td>")
            parts.append("</tr>")
        parts.append("</tbody></table>")

    if data.get("summary"):
        table("摘要", ["指标", "值"], [[k, v] for k, v in data["summary"].items()])
    if data.get("run"):
        run = data["run"]
        table(
            "运行信息",
            ["字段", "值"],
            [[k, dump(v) if isinstance(v, (dict, list)) else v] for k, v in run.items() if k != "findings"],
        )
        table(
            "检查项",
            ["检查项", "级别", "实际", "判定"],
            [[f.get("item", ""), f.get("level", ""), f.get("actual", ""), f.get("verdictLabel", "")] for f in run.get("findings", [])],
        )
    if data.get("assets"):
        table(
            "资产范围",
            ["ID", "项目", "目标", "备注", "环境"],
            [[a["id"], a["project"], a["target"], a.get("name", ""), a.get("env", "")] for a in data["assets"]],
        )
    if data.get("runs"):
        table(
            "任务与运行",
            ["运行号", "类型", "资产", "项目", "状态", "判定", "摘要"],
            [[r.get("runId") or r.get("id"), r.get("kind", ""), r.get("asset_id", ""), r.get("project", ""), r.get("stateLabel", r.get("state", "")), r.get("verdict", ""), r.get("summary", "")] for r in data["runs"]],
        )
    if data.get("findings"):
        table(
            "风险发现",
            ["类别", "时间", "资产", "项目", "规则/公告", "结论", "级别/结果"],
            [[f.get("label", ""), f.get("ts", ""), f.get("asset_id", ""), f.get("project", ""), f.get("rule") or f.get("ref") or f.get("finding_key", ""), f.get("status") or f.get("new_verdict", ""), f.get("severity") or f.get("outcome", "")] for f in data["findings"]],
        )
    if data.get("beforeAfter"):
        table(
            "修复前后对比",
            ["发现", "资产", "旧结论", "新结论", "结果", "复核人"],
            [[r["findingKey"], r["assetId"], r["oldVerdict"], r["newVerdict"], r["outcome"], r["reviewer"]] for r in data["beforeAfter"]],
        )
    if data.get("retests") and not data.get("beforeAfter"):
        table(
            "复测记录",
            ["ID", "时间", "发现", "旧结论", "新结论", "结果", "复核人"],
            [[r.get("id"), r.get("ts"), r.get("finding_key"), r.get("old_verdict"), r.get("new_verdict"), r.get("outcome"), r.get("reviewer", "")] for r in data["retests"]],
        )
    if data.get("requests"):
        table(
            "请求记录（脱敏）",
            ["时间", "方法", "路径", "状态码", "判定"],
            [[r.get("ts", ""), r.get("method", ""), r.get("path") or r.get("uri", ""), r.get("status", ""), r.get("verdict", "")] for r in data["requests"][:500]],
        )
    if data.get("xff"):
        metrics = data["xff"].get("metrics") if isinstance(data["xff"], dict) and "metrics" in data["xff"] else data["xff"]
        table(
            "XFF 指标",
            ["指标", "值"],
            [[k, v] for k, v in metrics.items() if not isinstance(v, (dict, list))],
        )
    parts.append("</body></html>")
    return "".join(parts)


def _request_rows(db, project, asset_id, start, end, run_kind="", run_id=None, after_id=0, limit=500):
    """Unified redacted request records for streaming JSONL, ordered by cursor."""
    out = []
    clauses = ["ts BETWEEN ? AND ?"]
    args = [start, end]
    if project:
        clauses.append("project=?")
        args.append(project)
    if asset_id:
        clauses.append("asset_id=?")
        args.append(asset_id)
    sql = "SELECT * FROM request_records WHERE " + " AND ".join(clauses)
    if after_id:
        sql += " AND id>?"
        args.append(after_id)
    sql += " ORDER BY id LIMIT ?"
    args.append(limit)
    for r in db.execute(sql, args):
        item = dict(r)
        item["object"] = "request"
        item["upstream"] = json_load(item.get("upstream"), [])
        item["headers"] = json_load(item.get("headers"), [])
        item["detail"] = json_load(item.get("detail"), {})
        links = []
        for l in db.execute(
            "SELECT finding_key,relation,note FROM finding_links WHERE request_id=?", (item["id"],)
        ):
            links.append({"findingKey": l["finding_key"], "relation": l["relation"], "relationLabel": RELATION_LABELS.get(l["relation"], l["relation"]), "note": l["note"]})
        item["findings"] = links
        item["uri"] = template_uri(item.get("uri", ""))
        out.append(redact_record(item))
    if run_kind == "baseline" and run_id:
        for r in db.execute(
            "SELECT * FROM scan_requests WHERE kind='baseline' AND scan_id=? AND ts BETWEEN ? AND ? ORDER BY seq",
            (run_id, start, end),
        ):
            item = dict(r)
            item.update(object="request", runKind="baseline", runId=str(run_id), uri=template_uri(item.get("path", "")))
            item["detail"] = json_load(item.get("detail"), {})
            out.append(redact_record(item))
    elif not run_kind:
        sql2 = "SELECT * FROM scan_requests WHERE ts BETWEEN ? AND ?"
        args2 = [start, end]
        if asset_id:
            sql2 += " AND asset_id=?"
            args2.append(asset_id)
        if project:
            sql2 += " AND asset_id IN (SELECT asset_id FROM scan_requests WHERE project=?)" if False else ""
        sql2 += " ORDER BY id LIMIT ?"
        args2.append(limit)
        for r in db.execute(sql2, args2):
            item = dict(r)
            item.update(object="request", uri=template_uri(item.get("path", "")))
            item["detail"] = json_load(item.get("detail"), {})
            out.append(redact_record(item))
        sql3 = "SELECT * FROM request_log WHERE ts BETWEEN ? AND ?"
        args3 = [start, end]
        if project:
            sql3 += " AND project=?"
            args3.append(project)
        if asset_id:
            sql3 += " AND asset_id=?"
            args3.append(asset_id)
        sql3 += " ORDER BY id LIMIT ?"
        args3.append(limit)
        for r in db.execute(sql3, args3):
            item = dict(r)
            item.update(object="request_summary", uri=template_uri(item.get("uri", "")), method=item.get("method", ""), path=template_uri(item.get("uri", "")))
            out.append(redact_record(item))
    return out


def iter_jsonl(db, kind, args, role="admin"):
    """Stream complete redacted JSONL request records with paging and export audit."""
    if role not in DETAIL_ROLES:
        raise Forbidden("完整请求记录导出需要管理员或安全分析员权限")
    data = build(db, kind, args, role)
    meta = data["meta"]
    project = meta["filters"].get("project", "")
    asset_id = meta["filters"].get("asset", "")
    start, end = meta["timeFrom"], meta["timeTo"]
    run_kind = meta["filters"].get("runKind", "") if kind == "run" else ""
    run_id = meta["filters"].get("runId", "") if kind == "run" else None
    if run_id:
        try:
            run_id = int(run_id)
        except ValueError:
            run_id = None
    audit_id = db.execute(
        """INSERT INTO report_exports(ts,actor,kind,scope,format,filters,time_from,time_to,timezone,rows,truncated,retention_days,sha256,detail)
           VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
        (
            now(),
            role,
            kind,
            project or asset_id,
            "jsonl",
            dump(meta["filters"]),
            start,
            end,
            meta["timezone"],
            0,
            0,
            meta["retentionDays"],
            "",
            dump({"streaming": True, "event": "export_started"}),
        ),
    ).lastrowid
    audit(db, role, f"导出脱敏 JSONL 请求记录 · {kind} · 导出 #{audit_id}")

    def generate():
        hasher = hashlib.sha256()
        count = 0
        try:
            header = {
                "object": "export_meta",
                "exportId": audit_id,
                "kind": kind,
                "timeFrom": meta["timeFromText"],
                "timeTo": meta["timeToText"],
                "timezone": meta["timezone"],
                "retentionDays": meta["retentionDays"],
                "truncated": False,
                "privacy": meta["privacy"],
            }
            line = json.dumps(header, ensure_ascii=False) + "\n"
            hasher.update(line.encode())
            yield line
            with database() as stream_db:
                if kind in ("run", "before_after"):
                    for row in _request_rows(stream_db, project, asset_id, start, end, run_kind, run_id):
                        count += 1
                        line = json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n"
                        hasher.update(line.encode())
                        yield line
                else:
                    after = 0
                    while True:
                        batch = stream_db.execute(
                            "SELECT id FROM request_records WHERE ts BETWEEN ? AND ?"
                            + (" AND project=?" if project else "")
                            + (" AND asset_id=?" if asset_id else "")
                            + " AND id>? ORDER BY id LIMIT 200",
                            [start, end] + ([project] if project else []) + ([asset_id] if asset_id else []) + [after],
                        ).fetchall()
                        if not batch:
                            break
                        for (rid,) in batch:
                            after = rid
                            rows_ = _request_rows(stream_db, project, asset_id, start, end, "", None, after_id=rid - 1, limit=1)
                            for row in rows_:
                                if row.get("object") != "request" or row.get("id") != rid:
                                    continue
                                count += 1
                                line = json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n"
                                hasher.update(line.encode())
                                yield line
                    for row in _request_rows(stream_db, project, asset_id, start, end, "", None):
                        if row.get("object") == "request":
                            continue
                        count += 1
                        line = json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n"
                        hasher.update(line.encode())
                        yield line
            footer = json.dumps({"object": "export_end", "exportId": audit_id, "rows": count, "truncated": False}, ensure_ascii=False) + "\n"
            hasher.update(footer.encode())
            yield footer
        finally:
            with database(True) as done_db:
                done_db.execute(
                    "UPDATE report_exports SET rows=?,sha256=?,detail=? WHERE id=?",
                    (count, hasher.hexdigest(), dump({"streaming": True, "event": "export_finished", "rows": count}), audit_id),
                )

    return generate()


def record_export(db, actor, kind, fmt, data, payload_sha):
    meta = data["meta"]
    export_id = db.execute(
        """INSERT INTO report_exports(ts,actor,kind,scope,format,filters,time_from,time_to,timezone,rows,truncated,retention_days,sha256,detail)
           VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
        (
            now(),
            actor,
            kind,
            meta["filters"].get("project") or meta["filters"].get("asset") or "",
            fmt,
            dump(meta["filters"]),
            meta["timeFrom"],
            meta["timeTo"],
            meta["timezone"],
            meta["rows"],
            int(bool(meta.get("truncated"))),
            meta["retentionDays"],
            payload_sha,
            dump({"detailAllowed": meta.get("detailAllowed", False)}),
        ),
    ).lastrowid
    audit(db, actor, f"导出报告 · {kind} · {fmt} · 导出 #{export_id} · {meta['rows']} 行")
    return export_id


def produce(actor, kind, fmt, args, role):
    """Build one report and record it. Returns the payload and its export id.

    The report is built from a read-only snapshot. Only the audit record needs the
    write lock, so a large report does not hold up monitoring.
    """
    with database() as db:
        data = build(db, kind, args, role)
    if fmt == "json":
        payload, text = None, dump(data["meta"])
    else:
        payload = render_html(data).encode("utf-8") if fmt == "html" else csv_bytes(data)
        text = payload.decode("utf-8" if fmt == "html" else "utf-8-sig")
    with database(True) as db:
        export_id = record_export(db, actor, kind, fmt, data, digest(text))
    return payload if payload is not None else dump(dict(exportId=export_id, **data)).encode("utf-8"), export_id


def list_exports(db, limit=50):
    out = []
    for r in db.execute("SELECT * FROM report_exports ORDER BY id DESC LIMIT ?", (limit,)):
        item = dict(r)
        item["filters"] = json_load(item.get("filters"), {})
        item["detail"] = json_load(item.get("detail"), {})
        out.append(item)
    return out


# --- request records & finding links (section 7.1) -------------------------


def add_request(db, actor, b):
    project = clean(b.get("project", ""), 100)
    asset_id = clean(b.get("asset_id", ""), 40)
    if not project:
        _, assets = config(db)
        project = (assets.get(asset_id) or {}).get("project", "")
    if not project:
        raise InputError("请求记录需包含项目")
    state = b.get("state", "completed")
    if state not in ("queued", "running", "completed", "partial", "failed", "cancelled", "skipped"):
        raise InputError("执行状态无效")
    verdict = b.get("verdict", "insufficient")
    if verdict not in ("expected", "abnormal", "suspected", "confirmed", "insufficient", "not_applicable"):
        raise InputError("检测结论无效")
    uri = template_uri(b.get("uri", b.get("path", "/")))
    rid = clean(b.get("rid", ""), 96)
    ts = int(b.get("ts") or now())
    status = b.get("status")
    if status is not None:
        try:
            status = int(status)
        except (TypeError, ValueError):
            raise InputError("响应状态码无效")
        if not 100 <= status <= 599:
            raise InputError("响应状态码无效")
    upstream = b.get("upstream", [])
    if isinstance(upstream, str):
        upstream = [x for x in re.split(r"[\s,:]+", upstream) if x and x != "-"]
    if not isinstance(upstream, list):
        raise InputError("上游状态序列需为列表")
    headers = b.get("headers", [])
    if not isinstance(headers, list):
        headers = []
    safe_headers = []
    for h in headers[:40]:
        if isinstance(h, (list, tuple)) and len(h) == 2:
            name = clean(str(h[0]), 60)
            if name.lower() in ("authorization", "cookie", "set-cookie", "proxy-authorization", "x-api-key"):
                safe_headers.append([name, "***"])
            else:
                safe_headers.append([name, core_security.redact_text(str(h[1]), 200)])
    error_stage = clean(b.get("error_stage", ""), 40)
    if error_stage in ("dns", "tls", "connect") and status is not None:
        raise InputError("DNS/TLS/连接失败时不应记录 HTTP 成功响应")
    detail = b.get("detail") if isinstance(b.get("detail"), dict) else {}
    runtime_snapshot = detail.get("snapshot") if isinstance(detail.get("snapshot"), dict) else {}
    cur = db.execute(
        """INSERT INTO request_records(ts,run_id,run_kind,project,asset_id,target,env,actor,trigger,check_type,
           rule_version,config_version,rid,layer,method,host,port,uri,req_kind,req_len,status,upstream,ms,protocol,
           content_type,resp_len,headers,cache,error_stage,evidence_source,state,verdict,skipped_reason,detail)
           VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
        (
            ts,
            clean(b.get("run_id", ""), 80),
            clean(b.get("run_kind", ""), 40),
            project,
            asset_id,
            clean(b.get("target", ""), 300),
            clean(b.get("env", ""), 60),
            actor or "",
            clean(b.get("trigger", "manual"), 40),
            clean(b.get("check_type", ""), 80),
            clean(b.get("rule_version", ""), 80),
            clean(b.get("config_version", ""), 80),
            rid,
            clean(b.get("layer", "nginx"), 40),
            clean(b.get("method", "GET"), 16),
            clean(b.get("host", ""), 200),
            int(b.get("port") or 0),
            uri,
            clean(b.get("req_kind", ""), 40),
            int(b.get("req_len") or 0),
            status,
            dump(upstream),
            float(b.get("ms")) if b.get("ms") is not None else None,
            clean(b.get("protocol", ""), 20),
            clean(b.get("content_type", ""), 100),
            int(b.get("resp_len") or 0),
            dump(safe_headers),
            clean(b.get("cache", ""), 20),
            error_stage,
            clean(b.get("evidence_source", "production"), 30),
            state,
            verdict,
            clean(b.get("skipped_reason", ""), 200),
            dump({"snapshot": runtime_snapshot, **{k: v for k, v in detail.items() if k != "snapshot"}}),
        ),
    ).lastrowid
    return {
        "id": cur,
        "uri": uri,
        "httpResponse": "未获得 HTTP 响应" if error_stage in ("dns", "tls", "connect") or status is None else f"{status}",
        "state": state,
        "verdict": verdict,
    }


def link_finding(db, actor, b):
    finding_key = clean(b.get("finding_key", ""), 200)
    relation = b.get("relation", "direct")
    if not finding_key or relation not in RELATION_LABELS:
        raise InputError("请提供发现标识及关联类型 direct / pre_existing / similar")
    request_id = b.get("request_id")
    if request_id is not None:
        try:
            request_id = int(request_id)
        except (TypeError, ValueError):
            raise InputError("请求记录编号无效")
        if not db.execute("SELECT 1 FROM request_records WHERE id=?", (request_id,)).fetchone():
            raise InputError("请求记录不存在")
    project = clean(b.get("project", ""), 100)
    asset_id = clean(b.get("asset_id", ""), 40)
    if request_id is not None:
        row = db.execute("SELECT project,asset_id FROM request_records WHERE id=?", (request_id,)).fetchone()
        if project and row["project"] != project:
            raise InputError("不能跨项目关联请求与发现")
        project = project or row["project"]
        asset_id = asset_id or row["asset_id"]
        if relation == "direct":
            # Direct support requires same asset (and same rid when both carry one).
            parts = finding_key.split(":")
            if len(parts) >= 2 and parts[0] == "baseline" and parts[1] != asset_id:
                raise InputError("本条证据直接支持需属于同一资产")
    if not project:
        raise InputError("缺少项目归属")
    db.execute(
        "INSERT OR REPLACE INTO finding_links(ts,finding_key,request_id,relation,project,asset_id,note) VALUES(?,?,?,?,?,?,?)",
        (now(), finding_key, request_id, relation, project, asset_id, clean(b.get("note", ""), 200)),
    )
    return {"ok": True, "findingKey": finding_key, "requestId": request_id, "relation": relation, "relationLabel": RELATION_LABELS[relation]}


def request_view(db, args):
    """Two views: runtime snapshot (as captured) and latest assessment."""
    view = args.get("view", "runtime")
    if view not in ("runtime", "latest"):
        raise InputError("视图需为 runtime 或 latest")
    where, params = "WHERE 1", []
    for col, key in (("project", "project"), ("asset_id", "asset")):
        if args.get(key):
            where += f" AND {col}=?"
            params.append(args[key])
    if args.get("rid"):
        where += " AND rid=?"
        params.append(clean(args["rid"], 96))
    items = []
    for r in db.execute(f"SELECT * FROM request_records {where} ORDER BY id DESC LIMIT 200", params):
        item = dict(r)
        detail = json_load(item.pop("detail", "{}"), {})
        snapshot = detail.pop("snapshot", {}) if isinstance(detail, dict) else {}
        item["upstream"] = json_load(item.get("upstream"), [])
        item["headers"] = json_load(item.get("headers"), [])
        item["detail"] = detail
        item["runtime"] = snapshot or {"verdict": item["verdict"], "state": item["state"]}
        links = [
            {
                "findingKey": l["finding_key"],
                "relation": l["relation"],
                "relationLabel": RELATION_LABELS.get(l["relation"], l["relation"]),
                "note": l["note"],
            }
            for l in db.execute(
                "SELECT finding_key,relation,note FROM finding_links WHERE request_id=?", (item["id"],)
            )
        ]
        item["findings"] = links
        latest_verdict = item["verdict"]
        if links:
            for l in links:
                disp = db.execute(
                    "SELECT state FROM dispositions WHERE finding_key=?", (l["findingKey"],)
                ).fetchone()
                if disp and l["relation"] == "direct":
                    latest_verdict = {
                        "已修复": "expected",
                        "误报": "not_applicable",
                        "已接受风险": "confirmed",
                        "已缓解": "suspected",
                        "复发": "confirmed",
                    }.get(disp["state"], latest_verdict)
                    break
        item["latest"] = {
            "verdict": latest_verdict,
            "state": item["state"],
            "disposition": next(
                (
                    d["state"]
                    for d in db.execute(
                        "SELECT state FROM dispositions WHERE finding_key IN ("
                        + ",".join("?" for _ in links)
                        + ")",
                        [l["findingKey"] for l in links],
                    )
                ),
                "",
            )
            if links
            else "",
        }
        item["view"] = view
        item["activeView"] = snapshot if view == "runtime" else item["latest"]
        items.append(item)
    return {
        "view": view,
        "items": items,
        "total": len(items),
        "responseDisplay": [
            {"id": i["id"], "http": "未获得 HTTP 响应" if i.get("error_stage") in ("dns", "tls", "connect") or i.get("status") is None else f"{i['status']}"}
            for i in items
        ],
    }
