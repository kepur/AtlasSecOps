"""One record per managed health endpoint observation or provisioned sandbox sample."""

import json
import re

from flask import Response

from atlasec.modules.assets.projects import InputError
from atlasec.core.db import audit, clean, database, digest, dump, get, now, put, rows


def headers(response):
    fields = {}
    for k in ("Content-Type", "Content-Length", "Server"):
        value = response.getheader(k, "")
        if isinstance(value, str) and value:
            if k == "Content-Type":
                value = value.split(";")[0]
            if k == "Server":
                value = value.split(" ")[0]
            if re.fullmatch(r"[a-zA-Z0-9_./+-]{1,80}", value):
                fields[k] = value
    for k in ("Strict-Transport-Security", "Content-Security-Policy"):
        fields[k] = bool(response.getheader(k))
    return fields


def assessments(db, project="", asset=""):
    where = " WHERE 1"
    args = []
    for field, val in (("project", project), ("asset_id", asset)):
        if val:
            where += f" AND e.{field}=?"
            args.append(val)
    return rows(
        db,
        """SELECT e.*,i.cvss,i.kev_date,i.epss,i.epss_date,i.withdrawn,i.fix,
    coalesce(i.title,i.kev_title,i.nvd_title) title FROM exposure e JOIN intel i USING(ref)"""
        + where
        + " ORDER BY e.updated DESC,e.ref,e.asset_id,e.component",
        args,
    )


# A scheduled check or a sample that simply worked explains nothing afterwards.
ROUTINE = """(r.origin IN ('scheduled','trial') AND json_extract(r.result,'$.error') IS NULL
    AND (json_extract(r.result,'$.status') BETWEEN 200 AND 299
         OR (r.origin='scheduled' AND json_extract(r.result,'$.status')=404)))"""
REPEAT_WINDOW = 86400


def mode(db):
    """What the request log keeps. Debugging ends by itself unless told otherwise."""
    saved = get(db, "request_log", {})
    until = saved.get("until", 0)
    debug = saved.get("mode") == "debug" and (not until or until > now())
    return {"mode": "debug" if debug else "issues", "until": until if debug else 0}


def configure(db, actor, b):
    wanted, hours = b.get("mode"), b.get("hours", 24)
    if wanted not in ("issues", "debug") or type(hours) != int or hours not in (0, 1, 24, 168):
        raise InputError("请选择记录方式和时长")
    until = now() + hours * 3600 if wanted == "debug" and hours else 0
    put(db, "request_log", {"mode": wanted, "until": until})
    audit(
        db,
        actor,
        "请求记录改为"
        + (
            "仅异常与安全扫描"
            if wanted == "issues"
            else "调试（全部记录" + (f"，{hours} 小时后自动恢复）" if hours else "，手动关闭）")
        ),
    )
    return mode(db)


def request_path(profile, origin):
    if profile.get("managed") and origin in ("scheduled", "manual"):
        return profile.get("health_path", "/")
    return profile.get("path", "/")


def observe(db, key, profile, result, origin):
    """Store a health endpoint check only when it says something.

    The same failure on every cycle is one entry with a count, not one row each."""
    if mode(db)["mode"] == "debug":
        db.execute("UPDATE request_log SET closed=-1 WHERE asset_id=? AND closed=0", (key,))
        return record(db, key, profile, result, origin)
    if origin != "scheduled":
        return record(db, key, profile, result, origin)
    ts = result.get("ts", now())
    if result.get("ok") == 1:
        db.execute("UPDATE request_log SET closed=? WHERE asset_id=? AND closed=0", (ts, key))
        return None
    last = db.execute(
        "SELECT id,ts,uri,result FROM request_log WHERE asset_id=? AND closed=0 ORDER BY id DESC LIMIT 1",
        (key,),
    ).fetchone()
    if last:
        old = json.loads(last["result"])
        if (
            (old.get("status"), old.get("error")) == (result.get("status"), result.get("error"))
            and last["uri"] == request_path(profile, origin)
            and last["ts"] > ts - REPEAT_WINDOW
        ):
            db.execute(
                "UPDATE request_log SET n=n+1,last=?,result=? WHERE id=?",
                (ts, dump(_fields(result)), last["id"]),
            )
            return None
        db.execute("UPDATE request_log SET closed=-1 WHERE asset_id=? AND closed=0", (key,))
    return record(db, key, profile, result, origin, closed=0)


def _fields(result):
    return {
        k: result[k]
        for k in (
            "status",
            "error",
            "notes",
            "sent",
            "headers",
            "http",
            "tls",
            "expiry",
            "dns",
            "ms",
            "redirects",
            "trial",
            "request_id",
            "exchange",
        )
        if k in result
    }


def record(db, key, profile, result, origin, matched=None, closed=-1):
    project = profile["project"]
    risks = assessments(db, project, key)
    if matched:
        risks = [r for r in risks if (r["ref"], r["component"]) == matched]
    snapshot = None
    if risks:
        data = dump(risks)
        fp = digest(data)
        db.execute(
            "INSERT OR IGNORE INTO assessment_snapshots(fingerprint,body) VALUES(?,?)",
            (fp, data),
        )
        snapshot = db.execute(
            "SELECT id FROM assessment_snapshots WHERE fingerprint=?", (fp,)
        ).fetchone()[0]
    db.execute(
        """INSERT INTO request_log(ts,asset_id,project,target,method,uri,origin,result,snapshot,closed)
    VALUES(?,?,?,?,?,?,?,?,?,?)""",
        (
            result.get("ts", now()),
            key,
            project,
            profile["target"],
            profile.get("method", "GET"),
            request_path(profile, origin),
            origin,
            dump(_fields(result)),
            snapshot,
            closed,
        ),
    )


def page(db, start, end, project="", asset="", before=0, size=20, every=False):
    where = "max(r.ts,r.last)>=? AND r.ts<=?"
    args = [start, end]
    if not every:
        where += " AND NOT " + ROUTINE
    for field, val in (("project", project), ("asset_id", asset)):
        if val:
            where += f" AND r.{field}=?"
            args.append(val)
    if before:
        where += " AND r.id<?"
        args.append(before)
    data = rows(
        db,
        f"""SELECT r.*,s.body FROM request_log r LEFT JOIN assessment_snapshots s ON s.id=r.snapshot
          WHERE {where} ORDER BY r.id DESC LIMIT ?""",
        [*args, size + 1],
    )
    for item in data[:size]:
        item["result"] = json.loads(item["result"])
        item["risks"] = json.loads(item.pop("body") or "[]")
    return {
        "items": data[:size],
        "before": data[size - 1]["id"] if len(data) > size else 0,
    }


def export(start, end, project, asset, every=False):
    def stream():
        before = 0
        with database() as db:
            current = assessments(db, project, asset)
        yield (
            dump(
                {
                    "project": project,
                    "asset": asset,
                    "start": start,
                    "end": end,
                    "current": current,
                }
            )
            + "\n"
        )
        while True:
            with database() as db:
                chunk = page(db, start, end, project, asset, before, 100, every)
            for item in chunk["items"]:
                yield dump(item) + "\n"
            before = chunk["before"]
            if not before:
                return

    return Response(
        stream(),
        mimetype="application/x-ndjson",
        headers={
            "Content-Disposition": "attachment; filename=AtlasSecOps-requests.jsonl"
        },
    )


def cleanup(db, ts):
    db.execute("DELETE FROM audit_receipts WHERE ts<?", (ts - 604800,))
    db.execute("DELETE FROM request_log WHERE ts<?", (ts - 604800,))
    db.execute(
        "DELETE FROM assessment_snapshots WHERE NOT EXISTS(SELECT 1 FROM request_log WHERE snapshot=assessment_snapshots.id)"
    )


def from_audit(db, finding, asset, manual=False):
    """Optional, sanitized request evidence from the finding's original audit."""
    req = finding["request"]
    if not isinstance(req, dict) or set(req) - {
        "ts",
        "method",
        "uri",
        "status",
        "ms",
        "request_id",
        "type",
        "bytes",
    }:
        raise InputError("仅支持审计请求摘要")
    method = req.get("method")
    path = req.get("uri")
    code = req.get("status")
    ts = req.get("ts")
    rid = req.get("request_id")
    if (
        not asset.get("managed")
        or method not in ("GET", "HEAD", "POST", "PUT", "OPTIONS", "PATCH", "DELETE")
        or not isinstance(path, str)
        or not re.fullmatch(r"/[A-Za-z0-9_./{}~-]{0,199}", path)
        or "//" in path
        or set(path.split("/")) & {".", ".."}
        or not isinstance(rid, str)
        or not re.fullmatch(r"[A-Za-z0-9._-]{1,80}", rid)
        or type(ts) != int
        or not now() - 604800 <= ts <= now()
        or type(code) != int
        or not 100 <= code <= 599
    ):
        raise InputError("请检查审计请求编号、方法、脱敏路径、时间和响应码")
    data = {"ts": ts, "status": code, "request_id": rid, "headers": {}}
    for field, label in (("bytes", "Content-Length"), ("type", "Content-Type")):
        if field not in req:
            continue
        val = req[field]
        if (field == "bytes" and (type(val) != int or not 0 <= val < 2**53)) or (
            field == "type"
            and (
                not isinstance(val, str)
                or not re.fullmatch(r"[a-zA-Z0-9_.+-]+/[a-zA-Z0-9_.+-]+", val)
                or len(val) > 80
            )
        ):
            raise InputError("无效的响应信息")
        data["headers"][label] = val
    if "ms" in req:
        if type(req["ms"]) not in (int, float) or not 0 <= req["ms"] < 86400000:
            raise InputError("无效的响应耗时")
        data["ms"] = req["ms"]
    key = finding["asset_id"]
    component = clean(finding["component"], 100)
    token = digest(
        dump([manual, key, asset["project"], rid, finding["cve"], component])
    )
    if db.execute(
        "INSERT OR IGNORE INTO audit_receipts VALUES(?,?)", (token, ts)
    ).rowcount:
        record(
            db,
            key,
            dict(asset, method=method, path=path),
            data,
            "manual_audit" if manual else "audit",
            (finding["cve"], component),
        )
