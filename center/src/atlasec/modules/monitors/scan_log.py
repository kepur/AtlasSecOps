"""Live progress and sanitized request details of scans executed by the worker."""

import json

from flask import Response

from atlasec.modules.assets.projects import InputError
from atlasec.core.db import database, dump, get, rows

KINDS = ("baseline", "lab", "trial")
RETENTION = 604800
PAGE = 200


def add(db, kind, scan, item):
    """Persist one finished (or failed) request of a running scan."""
    exchange = item.get("exchange") or {}
    db.execute(
        """INSERT OR REPLACE INTO scan_requests
        (ts,kind,scan_id,seq,asset_id,method,path,stage,note,status,ms,level,verdict,error,detail)
        VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
        (
            item["ts"],
            kind,
            scan["id"],
            item["seq"],
            scan.get("asset_id", ""),
            item["method"],
            exchange.get("path") or item["path"],
            item.get("stage", ""),
            item.get("note", ""),
            item.get("status"),
            (exchange.get("timing") or {}).get("total", item.get("ms")),
            item.get("level", ""),
            item.get("verdict", ""),
            item.get("error", ""),
            dump(exchange),
        ),
    )


def cleanup(db, ts):
    db.execute("DELETE FROM scan_requests WHERE ts<?", (ts - RETENTION,))


def _trial_rows(db, scan_id):
    task = db.execute("SELECT * FROM trials WHERE id=?", (scan_id,)).fetchone()
    if not task:
        return []
    found = []
    for r in db.execute(
        "SELECT * FROM request_log WHERE asset_id=? AND origin='trial' AND ts>=? ORDER BY id",
        (task["asset_id"], task["ts"]),
    ):
        result = json.loads(r["result"])
        if result.get("trial") != scan_id:
            continue
        status = result.get("status")
        ok = status is not None and 200 <= status < 300
        found.append(
            {
                "id": r["id"],
                "ts": r["ts"],
                "seq": len(found) + 1,
                "method": r["method"],
                "path": r["uri"],
                "stage": "sample",
                "note": f"第 {len(found) + 1} 次采样",
                "status": status,
                "ms": result.get("ms"),
                "level": "pass" if ok else "warn",
                "verdict": "" if ok else result.get("error") or "非 2xx 响应",
                "error": result.get("error", ""),
                "detail": result.get("exchange") or {},
            }
        )
    return found


def listing(db, kind, scan_id, after=0, limit=PAGE, detail=False):
    if kind not in KINDS:
        raise InputError("未知的扫描类型")
    if kind == "trial":
        data = [r for r in _trial_rows(db, scan_id) if r["seq"] > after][:limit]
    else:
        data = rows(
            db,
            """SELECT id,ts,seq,method,path,stage,note,status,ms,level,verdict,error,detail
            FROM scan_requests WHERE kind=? AND scan_id=? AND seq>? ORDER BY seq LIMIT ?""",
            (kind, scan_id, after, limit),
        )
        for r in data:
            r["detail"] = json.loads(r["detail"] or "{}")
    for r in data:
        response = r["detail"].get("response") or {}
        headers = {k.lower(): v for k, v in response.get("headers") or []}
        # Samplers do not read the body: the announced length is all there is.
        length = str(headers.get("content-length", ""))
        r["bytes"] = response.get("bytes", int(length) if length.isdecimal() else None)
        r["type"] = headers.get("content-type", "").split(";")[0]
        if not detail:
            r.pop("detail")
    return data


def recent(db, start, end, assets, before=0, size=20, problems=False):
    """Requests of every scan in scope, newest first, for the shared request log."""
    where, args = "ts BETWEEN ? AND ? AND asset_id IN (SELECT value FROM json_each(?))", [
        start,
        end,
        json.dumps(sorted(assets)),
    ]
    if problems:
        where += " AND (level IN ('warn','fail') OR error!='')"
    if before:
        where += " AND id<?"
        args.append(before)
    data = rows(
        db,
        f"""SELECT id,ts,kind,scan_id,seq,asset_id,method,path,stage,note,status,ms,level,verdict,error
        FROM scan_requests WHERE {where} ORDER BY id DESC LIMIT ?""",
        [*args, size + 1],
    )
    for item in data[:size]:
        item["target"] = assets[item["asset_id"]]
    return {"items": data[:size], "before": data[size - 1]["id"] if len(data) > size else 0}


def detail(db, kind, scan_id, seq):
    found = listing(db, kind, scan_id, seq - 1, 1, detail=True)
    return found[0] if found and found[0]["seq"] == seq else None


def export(kind, scan_id):
    def stream():
        after = 0
        while True:
            with database() as db:
                chunk = listing(db, kind, scan_id, after, 100, detail=True)
            for item in chunk:
                yield dump(item) + "\n"
            if len(chunk) < 100:
                return
            after = chunk[-1]["seq"]

    return Response(
        stream(),
        mimetype="application/x-ndjson",
        headers={
            "Content-Disposition": f"attachment; filename=AtlasSecOps-{kind}-{scan_id}-requests.jsonl"
        },
    )


def _baseline(db, where, args, label):
    items = []
    for r in rows(
        db,
        f"""SELECT id,ts,asset_id,project,target,layer,state,summary,passed,warn,fail,progress
        FROM baseline_scans WHERE {where} ORDER BY id""",
        args,
    ):
        r["progress"] = json.loads(r["progress"] or "{}")
        items.append(dict(r, kind="baseline", label=label(r["layer"])))
    return items


def _lab(db, where, args):
    items = []
    for r in rows(
        db,
        f"""SELECT id,ts,asset_id,project,target,kind AS layer,state,summary,reason,planned,sent,started,finished
        FROM lab_runs WHERE {where} ORDER BY id""",
        args,
    ):
        last = db.execute(
            "SELECT method,path,note,ts FROM scan_requests WHERE kind='lab' AND scan_id=? ORDER BY seq DESC LIMIT 1",
            (r["id"],),
        ).fetchone()
        r["progress"] = {
            "total": r.pop("planned"),
            "done": r.pop("sent"),
            "queued": r["ts"],
            "started": r.pop("started") or 0,
            "finished": r.pop("finished") or 0,
            "step": f"{last['method']} {last['path']}" if last else "",
            "note": last["note"] if last else "",
        }
        items.append(
            dict(
                r,
                kind="lab",
                label="IP 伪造头与 CDN 边界" if r["layer"] == "ip" else "参数注入验证",
            )
        )
    return items


def _trial(db, where, args):
    items = []
    for r in rows(
        db,
        f"SELECT id,ts,asset_id,project,target,method,path,planned,state,samples,reason FROM trials WHERE {where} ORDER BY id",
        args,
    ):
        r["progress"] = {
            "total": r.pop("planned"),
            "done": len(json.loads(r.pop("samples") or "[]")),
            "queued": r["ts"],
            "started": r["ts"],
            "step": f"{r['method']} {r['path']}",
        }
        progress = r["progress"]
        if r["state"] == "running" and progress["done"] < progress["total"]:
            progress["note"] = f"第 {progress['done'] + 1} 次采样"
        items.append(dict(r, kind="trial", label="测试接口采样", summary=r["reason"]))
    return items


def progress(db, label, project="", asset="", kind="", scan_id=0, after=0, probes=()):
    """Everything a page needs to follow running work without reloading itself."""
    where, args = "state IN ('queued','running')", []
    for field, value in (("project", project), ("asset_id", asset)):
        if value:
            where += f" AND {field}=?"
            args.append(value)
    queue = [
        r[0]
        for r in db.execute(
            "SELECT id FROM baseline_scans WHERE state IN ('queued','running') ORDER BY state='queued',id"
        )
    ]
    active = _baseline(db, where, args, label) + _lab(db, where, args) + _trial(db, where, args)
    result = {"active": active, "worker": get(db, "worker", 0)}
    if scan_id:
        if kind not in KINDS:
            raise InputError("未知的扫描类型")
        one = [scan_id]
        found = (
            _baseline(db, "id=?", one, label)
            if kind == "baseline"
            else _lab(db, "id=?", one)
            if kind == "lab"
            else _trial(db, "id=?", one)
        )
        result["scan"] = found[0] if found else None
        if found and kind == "baseline":
            # Verdicts appear while the scan is still running.
            result["scan"]["findings"] = json.loads(
                db.execute("SELECT findings FROM baseline_scans WHERE id=?", one).fetchone()[0] or "[]"
            )
        result["requests"] = listing(db, kind, scan_id, after)
    for item in [*active, *([result["scan"]] if result.get("scan") else [])]:
        if item["kind"] == "baseline" and item["id"] in queue:
            item["ahead"] = queue.index(item["id"])
    if probes:
        marks = ",".join("?" * len(probes))
        result["observed"] = {}
        for r in db.execute(
            f"SELECT id,ts,body FROM observations WHERE id IN ({marks})", list(probes)
        ):
            row = json.loads(r["body"])
            result["observed"][r["id"]] = {
                "ts": r["ts"],
                **{k: row.get(k) for k in ("ok", "status", "ms", "error")},
            }
    return result
