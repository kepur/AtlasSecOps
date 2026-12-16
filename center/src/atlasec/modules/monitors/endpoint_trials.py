"""Single-worker, low-rate timing checks for operator-provisioned sandbox routes."""

import http.client
import ipaddress
import json
import math
import os
import re
import socket
import ssl
import time
from contextlib import closing
from pathlib import Path
from urllib.parse import urlsplit

import atlasec.modules.monitors.journal as journal
import atlasec.modules.assets.projects as projects
import atlasec.modules.assets.sources as sources
from atlasec.modules.monitors.checks import public_ip
from atlasec.modules.monitors.exchange import Trace
from atlasec.modules.assets.projects import InputError
from atlasec.core.db import ROOT, audit, config, database, digest, dump, now, rows

METHODS = ("GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH")
WRITES = {"POST", "PUT", "PATCH"}


def profiles(db):
    path = Path(os.getenv("ATLAS_TEST_ROUTES") or ROOT / "deploy" / "test-routes.json")
    if not path.exists():
        return []
    try:
        if path.is_symlink() or not path.is_file() or path.stat().st_size > 131072:
            raise ValueError()
        specs = json.loads(path.read_text())
        if not isinstance(specs, list) or len(specs) > 500:
            raise ValueError()
        assets = {
            (a["project"], a["target"]): k
            for k, a in config(db)[1].items()
            if a.get("managed") and a.get("enabled") and projects.allowed(db, k, a)
        }
        result = {}
        for spec in specs:
            if not isinstance(spec, dict) or spec.get("sandbox") is not True:
                raise ValueError()
            origin = projects.normalize(spec["domain"])
            route = spec["path"]
            method = spec["method"]
            if (
                not origin.startswith("https://")
                or not re.fullmatch(r"/[a-zA-Z0-9_./~-]{0,199}", route)
                or "//" in route
                or set(route.split("/")) & {".", ".."}
                or method not in METHODS
            ):
                raise ValueError()
            body = spec.get("json")
            if method in WRITES:
                if not isinstance(body, dict) or len(dump(body).encode()) > 2048:
                    raise ValueError()
            elif body is not None:
                raise ValueError()
            asset_id = assets.get((spec["project"], origin))
            if not asset_id:
                continue
            pid = digest(dump([spec, asset_id]))
            result[pid] = {
                "profile": pid,
                "asset_id": asset_id,
                "project": spec["project"],
                "target": origin,
                "path": route,
                "method": method,
                "repeat": spec.get("repeat_safe") is True,
                "body": body,
            }
        return list(result.values())
    except (
        ValueError,
        KeyError,
        OSError,
        TypeError,
        RecursionError,
        AttributeError,
    ) as e:
        raise InputError("请核对部署目录的 test-routes.json 格式") from e


def resolve(db, key):
    if not sources.site_active(sources.settings(db)):
        raise InputError("当前模式已暂停独立检查")
    for p in profiles(db):
        if p["profile"] == key:
            return p
    raise InputError("测试接口未授权或配置已更新")


def submit(db, actor, b):
    if set(b) != {"profile", "count", "confirmed"} or b.get("confirmed") is not True:
        raise InputError("请确认仅测试隔离环境中获准的接口")
    p = resolve(db, b["profile"])
    count = b["count"]
    if type(count) != int or count not in ((1, 5, 10) if p["repeat"] else (1,)):
        raise InputError("未授权的采样次数")
    if db.execute(
        "SELECT 1 FROM trials WHERE state IN ('queued','running') OR ts>?",
        (now() - 30,),
    ).fetchone():
        raise InputError("已有任务或尚在 30 秒冷却期")
    task = db.execute(
        """INSERT INTO trials(ts,profile,asset_id,project,target,method,path,planned,state,samples,reason)
        VALUES(?,?,?,?,?,?,?,?,'queued','[]','')""",
        (
            now(),
            p["profile"],
            p["asset_id"],
            p["project"],
            p["target"],
            p["method"],
            p["path"],
            count,
        ),
    ).lastrowid
    audit(db, actor, f"提交测试环境接口采样 #{task} · {p['project']} · {count} 次")
    return {"id": task}


def cancel(db, actor, key):
    if not db.execute(
        "UPDATE trials SET state='stopped',reason='手动停止' WHERE id=? AND state IN ('queued','running')",
        (key,),
    ).rowcount:
        raise InputError("任务已结束")
    audit(db, actor, f"停止接口采样 #{key}")
    return {"ok": True}


def claim(db):
    db.execute(
        "UPDATE trials SET state='stopped',reason='任务超时，未重试' WHERE state IN ('queued','running') AND ts<?",
        (now() - 90,),
    )
    task = db.execute(
        "SELECT * FROM trials WHERE state='queued' ORDER BY id LIMIT 1"
    ).fetchone()
    if task:
        db.execute("UPDATE trials SET state='running' WHERE id=?", (task["id"],))
        return dict(task)
    return None


def measure(p):
    """One sample. A failure carries its sanitized exchange on the exception."""
    trace = Trace(p["method"], p["path"], "https", urlsplit(p["target"]).hostname)
    try:
        return _measure(p, trace)
    except Exception as exc:
        trace.fail(exc)
        exc.exchange = trace.finish()
        raise


def _measure(p, trace):
    host = urlsplit(p["target"]).hostname
    start = time.monotonic()
    addresses = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
    if not addresses or not all(
        public_ip(ipaddress.ip_address(a[4][0])) for a in addresses
    ):
        raise InputError("解析地址超出允许范围")
    trace.lap("dns")
    family, typ, proto, _, address = addresses[0]
    payload = dump(p["body"]).encode() if p["method"] in WRITES else None
    headers = {"Connection": "close", "Accept": "application/json"}
    if payload is not None:
        headers["Content-Type"] = "application/json"
    with socket.socket(family, typ, proto) as sock:
        sock.settimeout(3)
        sock.connect(address)
        trace.connected(sock)
        # HTTPSConnection has no context manager of its own.
        with closing(http.client.HTTPSConnection(host, timeout=3)) as conn:
            conn.sock = ssl.create_default_context().wrap_socket(
                sock, server_hostname=host
            )
            trace.secured(conn.sock)
            tls = conn.sock.version()  # The connection lets go of it once the response starts.
            conn.request(p["method"], p["path"], body=payload, headers=headers)
            trace.request({"Host": host, **headers}, payload)
            with conn.getresponse() as response:
                trace.response(response)
                return {
                    "status": response.status,
                    "headers": journal.headers(response),
                    "sent": True,
                    "tls": tls,
                    "http": {10: "1.0", 11: "1.1"}.get(response.version),
                    "ms": round((time.monotonic() - start) * 1000, 1),
                    "exchange": trace.finish(),
                }


def run(task):
    samples = []
    reason = ""
    for i in range(task["planned"]):
        if i:
            time.sleep(1)
        sample = None
        exchange = None
        attempted = False
        started = now()
        try:
            with database() as db:
                row = db.execute(
                    "SELECT state FROM trials WHERE id=?", (task["id"],)
                ).fetchone()
                if not row or row[0] != "running":
                    return
                if now() - task["ts"] > 60:
                    raise InputError("超过任务时间上限")
                p = resolve(db, task["profile"])
            attempted = True
            sample = measure(p)
            exchange = sample.pop("exchange", None)
            samples.append(sample)
            if not 200 <= sample["status"] < 300:
                reason = "收到非 2xx 响应，停止后续采样"
        except InputError as e:
            reason = str(e)
            exchange = getattr(e, "exchange", None)
        except Exception as e:  # noqa: BLE001 - never store response bodies or exception data
            exchange = getattr(e, "exchange", None)
            detail = (exchange or {}).get("error", "")
            reason = "连接、证书或响应异常，未重试" + (f"（{detail}）" if detail else "")
        final = bool(reason) or i + 1 == task["planned"]
        with database(True) as db:
            if attempted:
                journal.record(
                    db,
                    task["asset_id"],
                    task,
                    {
                        **(sample or {"error": reason}),
                        "ts": started,
                        "trial": task["id"],
                        **({"exchange": exchange} if exchange else {}),
                    },
                    "trial",
                )
            db.execute(
                """UPDATE trials SET samples=?,state=?,reason=? WHERE id=? AND state='running'""",
                (
                    dump(samples),
                    "stopped" if reason else "done" if final else "running",
                    reason,
                    task["id"],
                ),
            )
        if final:
            return


def history(db, start, end, project="", asset=""):
    where = "ts BETWEEN ? AND ?"
    params = [start, end]
    for field, val in (("project", project), ("asset_id", asset)):
        if val:
            where += " AND " + field + "=?"
            params.append(val)
    items = rows(
        db,
        f"SELECT id,ts,project,target,path,method,planned,state,samples,reason FROM trials WHERE {where} ORDER BY id DESC LIMIT 100",
        params,
    )
    for r in items:
        samples = json.loads(r.pop("samples"))
        times = sorted(s["ms"] for s in samples)
        r["codes"] = [s["status"] for s in samples]
        r["ok"] = sum(200 <= c < 300 for c in r["codes"])
        r["avg"] = round(sum(times) / len(times), 1) if times else None
        r["p95"] = times[math.ceil(len(times) * 0.95) - 1] if times else None
    return items
