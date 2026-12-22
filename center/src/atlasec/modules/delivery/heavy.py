"""Bounded queue for heavy offline imports and exports. One runs at a time.

The worker starts each job in a short-lived child process. The child has a low
priority and its own memory limit, and gives all memory back when it exits, so
health monitoring keeps its own budget. Small exports skip the queue and are
downloaded directly; both paths share one lock across processes.
"""

import contextlib
import fcntl
import hashlib
import json
import os
import re
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path
from urllib.parse import urlencode

from werkzeug.exceptions import Forbidden, HTTPException, NotFound

from atlasec.core import db as core_db
from atlasec.core.db import audit, clean, database, dump, get, now
from atlasec.modules.assets.projects import InputError

ANALYSTS = ("admin", "security_analyst")
KINDS = {
    "report_csv": "监控报告 CSV",
    "delivery_export": "交付报告",
    "xff_export": "XFF 明细",
    "nuclei_import": "Nuclei 模板目录导入",
}
ARGS = {
    "report_csv": ("project", "hours", "from", "to"),
    "delivery_export": ("kind", "format", "project", "hours", "from", "to", "timezone", "asset", "asset_id",
                        "env", "run_kind", "run_id", "detail"),
    "xff_export": ("project", "asset", "hours"),
    "nuclei_import": ("source_dir", "cve_ids", "limit", "dry_run"),
}
# Rows an export has to read before it is worth queueing. Reading samples is much
# cheaper than redacting single request records.
DIRECT_ROWS = {"report_csv": 100_000, "delivery_export": 20_000, "xff_export": 20_000}
SOURCES = {
    "report_csv": ("samples", "traffic", "waf_events", "request_log"),
    "delivery_export": ("request_records", "scan_requests", "request_log"),
    "xff_export": ("xff_evidence",),
}
MAX_ACTIVE = 20
MAX_ATTEMPTS = 3
MAX_SECONDS = 1800
KEEP_FILE_SECONDS = 86400
KEEP_ROW_SECONDS = 30 * 86400
MAX_TOTAL_BYTES = 200 * 2**20
MEMORY_TEXT = "数据量超过内存上限，请缩小时间范围或只选一个项目"
OUTPUT = re.compile(r"(\d+)\.(csv|json|html|jsonl)|\.(\d+)\.tmp")


class Busy(Exception):
    """Another heavy import or export holds the slot."""


def folder():
    return core_db.STATE / "exports"


def memory_mib():
    try:
        return max(128, int(os.getenv("ATLAS_HEAVY_MB", "256")))
    except ValueError:
        return 256


@contextlib.contextmanager
def slot(wait=0.0):
    """The single place for heavy work, shared by Web, worker and child processes."""
    with (core_db.STATE / "heavy.lock").open("w") as lock:
        until = time.monotonic() + wait
        while True:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= until:
                    raise Busy() from None
                time.sleep(0.1)
        yield


# --- requests ----------------------------------------------------------------

def _arguments(kind, role, raw):
    if kind not in KINDS:
        raise InputError("不支持的任务类型")
    if not isinstance(raw, dict):
        raise InputError("任务参数格式无效")
    args = {}
    for key in ARGS[kind]:
        value = raw.get(key)
        if value in (None, "", False, []):
            continue
        if isinstance(value, list):
            value = ",".join(str(v) for v in value[:500])
        value = str(value)
        if len(value) > (10_000 if key == "cve_ids" else 500):
            raise InputError("任务参数过长")
        args[key] = value
    if kind == "nuclei_import":
        if role not in ANALYSTS:
            raise Forbidden("模板导入需要管理员或安全分析员权限")
        from atlasec.cve_poc.payloads import importer

        path = args.get("source_dir")
        if not (Path(path).expanduser() if path else importer.default_source_dir()).is_dir():
            raise InputError("模板目录不存在")
        if not args.get("limit", "1").isdigit():
            raise InputError("导入条数无效")
        return args
    if not all(args.get(k, "0").isdigit() for k in ("hours", "from", "to", "run_id")):
        raise InputError("时间范围或编号无效")
    if kind == "delivery_export":
        from atlasec.modules.delivery import exports

        args.setdefault("kind", "project")
        args.setdefault("format", "json")
        if args["kind"] not in exports.KINDS or args["format"] not in exports.FORMATS:
            raise InputError("报告类型或格式无效")
        if args["kind"] == "project" and not args.get("project"):
            raise InputError("项目报告需指定项目")
        if (args["format"] == "jsonl" or args.get("detail") in ("1", "true")) and role not in ANALYSTS:
            raise Forbidden("详细证据与完整请求记录导出需要管理员或安全分析员权限")
    elif not (args.get("from") and args.get("to")) and args.get("hours", "1") not in ("1", "24", "168"):
        raise InputError("时间范围需为 1、24 或 168 小时")
    return args


def _small(db, kind, args):
    """True when the export reads few enough rows to answer at once. Stops counting early."""
    if kind not in DIRECT_ROWS:
        return False
    at = now()
    start = int(args["from"]) if args.get("from") else at - int(args.get("hours") or (1 if kind == "report_csv" else 168)) * 3600
    left = DIRECT_ROWS[kind]
    for table in SOURCES[kind]:
        left -= db.execute(
            f"SELECT COUNT(*) FROM (SELECT 1 FROM {table} WHERE ts>=? LIMIT ?)", (start, left + 1)
        ).fetchone()[0]
        if left < 0:
            return False
    return True


def direct_url(kind, args):
    path = {"report_csv": "/api/report", "delivery_export": "/api/delivery/reports/export",
            "xff_export": "/api/ip-audit/export"}[kind]
    return path + "?" + urlencode({**args, "format": "csv"} if kind == "report_csv" else args)


def submit(db, actor, role, b):
    kind = str(b.get("kind") or "")
    args = _arguments(kind, role, b.get("args") or {})
    if _small(db, kind, args):
        return {"direct": direct_url(kind, args)}
    body = dump(args)
    # A second click joins the job that is already waiting or running.
    same = db.execute(
        "SELECT * FROM heavy_jobs WHERE state IN ('queued','running') AND actor=? AND kind=? AND args=?",
        (actor, kind, body),
    ).fetchone()
    if same:
        return {"job": public(db, same)}
    if db.execute("SELECT COUNT(*) FROM heavy_jobs WHERE state IN ('queued','running')").fetchone()[0] >= MAX_ACTIVE:
        raise InputError(f"排队任务已满（{MAX_ACTIVE} 项），请等待完成或取消后再试")
    key = db.execute(
        "INSERT INTO heavy_jobs(ts,actor,role,kind,args) VALUES(?,?,?,?,?)", (now(), actor, role, kind, body)
    ).lastrowid
    audit(db, actor, f"提交后台任务 #{key} · {KINDS[kind]}")
    return {"job": public(db, _row(db, key))}


def _row(db, key):
    return db.execute("SELECT * FROM heavy_jobs WHERE id=?", (key,)).fetchone()


def _owned(db, actor, role, key):
    row = _row(db, key)
    # Do not reveal that somebody else's job exists.
    if not row or (row["actor"] != actor and role != "admin"):
        raise NotFound()
    return row


def public(db, row):
    args, done = json.loads(row["args"]), json.loads(row["checkpoint"])
    ahead = 0
    if row["state"] == "queued":
        ahead = db.execute(
            "SELECT COUNT(*) FROM heavy_jobs WHERE state='running' OR (state='queued' AND id<?)", (row["id"],)
        ).fetchone()[0]
    return dict(
        id=row["id"], ts=row["ts"], actor=row["actor"], kind=row["kind"], label=KINDS.get(row["kind"], row["kind"]),
        scope=args.get("project") or args.get("asset") or "", format=args.get("format", ""),
        state=row["state"], ahead=ahead, started=row["started"], finished=row["finished"],
        progress=dict(done=done.get("scanned", 0), total=done.get("files", 0)),
        result=json.loads(row["result"]), error=row["error"], bytes=row["bytes"], ready=bool(row["file"]),
        worker=now() - (get(db, "worker", 0) or 0) <= 60,
    )


def view(db, actor, role, key):
    return public(db, _owned(db, actor, role, key))


def listing(db, actor, role):
    data = db.execute(
        "SELECT * FROM heavy_jobs WHERE ?='admin' OR actor=? ORDER BY id DESC LIMIT 20", (role, actor)
    ).fetchall()
    return [public(db, r) for r in data]


def cancel(db, actor, role, key):
    row = _owned(db, actor, role, key)
    if row["state"] not in ("queued", "running"):
        raise InputError("任务已结束，不能取消")
    db.execute("UPDATE heavy_jobs SET state='cancelled',finished=? WHERE id=?", (now(), key))
    audit(db, actor, f"取消后台任务 #{key} · {KINDS[row['kind']]}")
    return public(db, _row(db, key))


def download(db, actor, role, key):
    row = _owned(db, actor, role, key)
    args = json.loads(row["args"])
    # The role may have been lowered after the export was made.
    if (args.get("format") == "jsonl" or args.get("detail") in ("1", "true")) and role not in ANALYSTS:
        raise Forbidden("详细证据与完整请求记录导出需要管理员或安全分析员权限")
    path = folder() / row["file"]
    if not row["file"] or not path.is_file():
        raise InputError("文件已过期清理，请重新导出")
    return path, f"atlas-{row['kind'].replace('_', '-')}-{key}{path.suffix}"


# --- execution in the child process ------------------------------------------

def _write(key, extension, chunks):
    """Write to a temporary name first, so an interrupted export never looks complete."""
    root = folder()
    root.mkdir(mode=0o700, exist_ok=True)
    temporary, target = root / f".{key}.tmp", root / f"{key}.{extension}"
    size, sha = 0, hashlib.sha256()
    try:
        with temporary.open("wb") as f:
            for chunk in chunks:
                chunk = chunk.encode() if isinstance(chunk, str) else chunk
                size += len(chunk)
                if size > MAX_TOTAL_BYTES:
                    raise InputError(f"导出文件超过 {MAX_TOTAL_BYTES // 2**20} MiB，请缩小时间范围")
                sha.update(chunk)
                f.write(chunk)
            f.flush()
            os.fsync(f.fileno())
        os.replace(temporary, target)
    finally:
        temporary.unlink(missing_ok=True)
    return dict(file=target.name, bytes=size, result=dict(sha256=sha.hexdigest()))


def _perform(row):
    key, kind, args = row["id"], row["kind"], json.loads(row["args"])
    if kind == "report_csv":
        from atlasec.modules.retest_reports import reports

        with database() as db:
            data = reports.report(db, args)
        return _write(key, "csv", [reports.csv_response(data).get_data()])
    if kind == "delivery_export":
        from atlasec.modules.delivery import exports

        if args["format"] == "jsonl":
            with database() as db:
                stream = exports.iter_jsonl(db, args["kind"], args, row["role"])
            return _write(key, "jsonl", stream)
        payload, _ = exports.produce(row["actor"], args["kind"], args["format"], args, row["role"])
        return _write(key, args["format"], [payload])
    if kind == "xff_export":
        from atlasec.modules.waf_nginx import xff

        end = now()
        return _write(key, "jsonl", xff.lines(end - int(args.get("hours", 168)) * 3600, end,
                                              args.get("project", ""), args.get("asset", "")))
    from atlasec.cve_poc.payloads import importer

    def saved(db, state):
        """Runs in the transaction that stores a batch, so progress and drafts always agree."""
        changed = db.execute("UPDATE heavy_jobs SET checkpoint=? WHERE id=? AND state='running'", (dump(state), key))
        if not changed.rowcount:
            raise InputError("任务已取消")

    result = importer.import_directory(
        row["actor"], args.get("source_dir"), cve_ids=[c for c in re.split(r"[,\s]+", args.get("cve_ids", "")) if c],
        limit=args.get("limit"), dry_run=args.get("dry_run") in ("1", "true", "True"),
        resume=json.loads(row["checkpoint"]), saved=saved)
    return dict(file="", bytes=0, result=result)


def _limits():
    """Yield to monitoring: low priority, bounded memory, first to go when memory runs out."""
    with contextlib.suppress(OSError):
        os.nice(10)
    if sys.platform != "linux":
        return
    import resource

    with contextlib.suppress(OSError, ValueError):
        resource.setrlimit(resource.RLIMIT_DATA, (memory_mib() * 2**20,) * 2)
    with contextlib.suppress(OSError):
        Path("/proc/self/oom_score_adj").write_text("900")


def execute(key):
    with slot(MAX_SECONDS):
        with database() as db:
            row = _row(db, key)
        if not row or row["state"] != "running":
            return
        out, error = {}, ""
        try:
            out = _perform(row)
        except MemoryError:
            error = MEMORY_TEXT
        except HTTPException:
            error = "任务参数无效，或对象已被删除"
        except ValueError as exc:  # Input errors carry a message meant for the user.
            error = clean(str(exc), 300) or "任务参数无效"
        with database(True) as db:
            changed = db.execute(
                "UPDATE heavy_jobs SET state=?,finished=?,result=?,error=?,file=?,bytes=? WHERE id=? AND state='running'",
                ("failed" if error else "done", now(), dump(out.get("result", {})), error,
                 out.get("file", ""), out.get("bytes", 0), key),
            ).rowcount
        if not changed and out.get("file"):
            (folder() / out["file"]).unlink(missing_ok=True)


# --- scheduling in the worker ------------------------------------------------

class Runner:
    """Starts at most one child and watches it. ``tick`` never waits for the child."""

    def __init__(self):
        self.child, self.key, self.since = None, 0, 0.0

    def start(self, key):
        env = dict(os.environ, PYTHONPATH=str(core_db.ROOT / "src"), ATLAS_STATE=str(core_db.STATE))
        self.child = subprocess.Popen(
            [sys.executable, "-m", "atlasec.modules.delivery.heavy", str(key)], cwd=core_db.ROOT, env=env,
            stdin=subprocess.DEVNULL)
        self.key, self.since = key, time.monotonic()

    def stop(self):
        if self.child and self.child.poll() is None:
            self.child.kill()
            self.child.wait(5)
        self.child = None

    def tick(self):
        if self.child:
            with database() as db:
                row = _row(db, self.key)
            running = bool(row) and row["state"] == "running"
            code = self.child.poll()
            if code is None:
                late = time.monotonic() - self.since > MAX_SECONDS
                if running and not late:
                    return
                self.stop()
                if running:
                    self._settle(self.key, "运行超过 30 分钟，已停止，请缩小范围")
            else:
                self.child = None
                if running:
                    # Killed by the kernel or crashed: once more, then give up with a reason.
                    self._settle(self.key, "" if row["attempts"] < 2 and code != 0 else
                                 MEMORY_TEXT if code == -signal.SIGKILL else "执行进程异常退出")
        with database() as db:
            waiting = db.execute("SELECT 1 FROM heavy_jobs WHERE state IN ('queued','running') LIMIT 1").fetchone()
        if not waiting:
            return
        try:
            # Free slot: anything still marked running was interrupted by a restart.
            with slot():
                self._recover()
        except Busy:
            return
        with database(True) as db:
            row = db.execute("SELECT id FROM heavy_jobs WHERE state='queued' ORDER BY id LIMIT 1").fetchone()
            if not row:
                return
            db.execute("UPDATE heavy_jobs SET state='running',started=?,attempts=attempts+1 WHERE id=?",
                       (now(), row["id"]))
        self.start(row["id"])

    def _settle(self, key, error):
        with database(True) as db:
            db.execute(
                "UPDATE heavy_jobs SET state=?,error=?,finished=? WHERE id=? AND state='running'",
                ("failed" if error else "queued", error, now() if error else 0, key))

    def _recover(self):
        with database(True) as db:
            db.execute(
                """UPDATE heavy_jobs SET state=CASE WHEN attempts>=? THEN 'failed' ELSE 'queued' END,
                   error=CASE WHEN attempts>=? THEN '多次中断，已停止重试' ELSE '' END,
                   finished=CASE WHEN attempts>=? THEN ? ELSE 0 END WHERE state='running'""",
                (MAX_ATTEMPTS, MAX_ATTEMPTS, MAX_ATTEMPTS, now()))


def cleanup(db, ts):
    """Remove expired exports. Only files this module generated are ever touched."""
    db.execute("DELETE FROM heavy_jobs WHERE finished>0 AND finished<?", (ts - KEEP_ROW_SECONDS,))
    keep, total = set(), 0
    for r in db.execute("SELECT id,file,bytes,finished FROM heavy_jobs WHERE file!='' ORDER BY id DESC").fetchall():
        total += r["bytes"]
        if r["finished"] < ts - KEEP_FILE_SECONDS or total > MAX_TOTAL_BYTES:
            db.execute("UPDATE heavy_jobs SET file='' WHERE id=?", (r["id"],))
        else:
            keep.add(r["file"])
    active = {str(r[0]) for r in db.execute("SELECT id FROM heavy_jobs WHERE state='running'")}
    if folder().is_dir():
        for path in folder().iterdir():
            m = OUTPUT.fullmatch(path.name)
            if m and path.name not in keep and (m[1] or m[3]) not in active and path.is_file():
                path.unlink(missing_ok=True)


def main():
    _limits()
    # The worker may be gone after a crash. Never outlive the time limit either way.
    guard = threading.Timer(MAX_SECONDS + 60, os._exit, (1,))
    guard.daemon = True
    guard.start()
    execute(int(sys.argv[1]))


if __name__ == "__main__":
    main()
