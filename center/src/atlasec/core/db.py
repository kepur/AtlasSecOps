import contextlib
import hashlib
import json
import os
import re
import sqlite3
import time
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[3]
STATE = Path(os.getenv("ATLAS_STATE", ROOT / "state"))
DB = STATE / "atlas.sqlite"
os.umask(0o077)


def now():
    return int(time.time())


def dump(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, allow_nan=False)


def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


@contextlib.contextmanager
def database(write=False):
    db = sqlite3.connect(DB, timeout=5, isolation_level=None)
    db.row_factory = sqlite3.Row
    try:
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("BEGIN IMMEDIATE" if write else "BEGIN")
        yield db
        db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


SCHEMA_VERSION = 19


def apply_migrations(db):
    """Apply incremental SQL migrations in migrations/ (idempotent, tracked)."""
    directory = ROOT / "migrations"
    if not directory.is_dir():
        return []
    db.executescript(
        "CREATE TABLE IF NOT EXISTS schema_migrations(name TEXT PRIMARY KEY, applied INTEGER NOT NULL);"
    )
    applied = {r[0] for r in db.execute("SELECT name FROM schema_migrations")}
    done = []
    for path in sorted(directory.glob("*.sql")):
        if path.name in applied:
            continue
        db.executescript(path.read_text(encoding="utf-8"))
        db.execute(
            "INSERT OR IGNORE INTO schema_migrations(name,applied) VALUES(?,?)",
            (path.name, now()),
        )
        done.append(path.name)
    return done


def backup_to(dst):
    """Online consistent SQLite backup with integrity verification."""
    dst = Path(dst)
    dst.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with sqlite3.connect(DB) as source, sqlite3.connect(dst) as output:
        source.backup(output)
        if output.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
            raise RuntimeError("备份校验失败")
    return dst


def init():
    STATE.mkdir(mode=0o700, parents=True, exist_ok=True)
    with database() as db:
        if db.execute("PRAGMA user_version").fetchone()[0] > SCHEMA_VERSION:
            raise RuntimeError("数据库版本过高")
        db.executescript((ROOT / "schema.sql").read_text())
        apply_migrations(db)
    with database(True) as db:
        if not get(db, "inventory_migrated"):
            migrate_inventory(db)
            put(db, "inventory_migrated", True)
        if get(db, "tags_version", 0) < 2:
            from atlasec.core.taxonomy import classify

            for (ref,) in db.execute("SELECT ref FROM intel"):
                classify(db, ref)
            put(db, "tags_indexed", True)
            put(db, "tags_version", 2)
        cols = {r[1] for r in db.execute("PRAGMA table_info(baseline_scans)")}
        if "layer" not in cols:
            db.execute("ALTER TABLE baseline_scans ADD COLUMN layer TEXT NOT NULL DEFAULT 'all'")
        if "progress" not in cols:
            db.execute("ALTER TABLE baseline_scans ADD COLUMN progress TEXT NOT NULL DEFAULT '{}'")
        rcols = {r[1] for r in db.execute("PRAGMA table_info(request_log)")}
        for col, ddl in (
            ("n", "INTEGER NOT NULL DEFAULT 1"),
            ("last", "INTEGER NOT NULL DEFAULT 0"),
            ("closed", "INTEGER NOT NULL DEFAULT -1"),
        ):
            if col not in rcols:
                db.execute(f"ALTER TABLE request_log ADD COLUMN {col} {ddl}")
        xcols = {r[1] for r in db.execute("PRAGMA table_info(xff_evidence)")}
        for col, ddl in (
            ("env", "TEXT NOT NULL DEFAULT ''"),
            ("entry", "TEXT NOT NULL DEFAULT ''"),
            ("recomputed_ts", "INTEGER NOT NULL DEFAULT 0"),
            ("raw_meta", "TEXT NOT NULL DEFAULT '{}'"),
        ):
            if col not in xcols:
                db.execute(f"ALTER TABLE xff_evidence ADD COLUMN {col} {ddl}")
        rcols2 = {r[1] for r in db.execute("PRAGMA table_info(retests)")}
        for col, ddl in (
            ("reviewer", "TEXT NOT NULL DEFAULT ''"),
            ("reviewed_ts", "INTEGER NOT NULL DEFAULT 0"),
        ):
            if col not in rcols2:
                db.execute(f"ALTER TABLE retests ADD COLUMN {col} {ddl}")
        icols = {r[1] for r in db.execute("PRAGMA table_info(intel)")}
        for col, ddl in (
            ("affected_range", "TEXT NOT NULL DEFAULT ''"),
            ("fixed_version", "TEXT NOT NULL DEFAULT ''"),
            ("cvss_vector", "TEXT NOT NULL DEFAULT ''"),
            ("cvss_version", "TEXT NOT NULL DEFAULT ''"),
            ("cvss_source", "TEXT NOT NULL DEFAULT ''"),
            ("severity", "TEXT NOT NULL DEFAULT ''"),
            ("cpe", "TEXT NOT NULL DEFAULT '[]'"),
        ):
            if col not in icols:
                db.execute(f"ALTER TABLE intel ADD COLUMN {col} {ddl}")


def migrate_inventory(db):
    """Recover legacy assessments only when the exact old fingerprint can be verified."""
    if not db.execute(
        "SELECT 1 FROM events WHERE source='inventory' LIMIT 1"
    ).fetchone():
        return
    states = {"疑似受影响": "suspected", "已确认": "confirmed", "已修复": "fixed"}
    by_target = {}
    for a in merged(db):
        by_target.setdefault(a["target"], []).append(a)
    for e in db.execute(
        "SELECT * FROM events WHERE source='inventory' ORDER BY id DESC"
    ):
        parts = e["summary"].split(" · ", 1)
        if len(parts) != 2 or not re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,12}", parts[0]):
            continue
        ref = parts[0]
        component, _, label = parts[1].rpartition(" · ")
        if not component or label not in states:
            continue
        for a in by_target.get(e["target"], []):
            if (
                digest("inventory/" + dump([a["id"], ref, component]))
                != e["fingerprint"]
            ):
                continue
            db.execute(
                "INSERT OR IGNORE INTO intel(ref,updated) VALUES(?,?)", (ref, e["ts"])
            )
            db.execute(
                "INSERT OR IGNORE INTO exposure VALUES(?,?,?,?,?,?,?,?,?,?)",
                (
                    ref,
                    a["id"],
                    component,
                    e["project"],
                    e["target"],
                    states[label],
                    e["severity"],
                    "历史审计报告",
                    "",
                    e["ts"],
                ),
            )
            break


def rows(db, sql, args=()):
    return [dict(r) for r in db.execute(sql, args)]


def get(db, key, default=None):
    r = db.execute("SELECT v FROM settings WHERE k=?", (key,)).fetchone()
    return json.loads(r[0]) if r else default


def put(db, key, value):
    db.execute("INSERT OR REPLACE INTO settings VALUES(?,?)", (key, dump(value)))


def audit(db, user, action):
    db.execute(
        "INSERT INTO audit(ts,actor,action) VALUES(?,?,?)", (now(), user, action)
    )


def config(db, rev=None):
    r = (
        db.execute("SELECT id,body FROM revisions WHERE id=?", (rev,)).fetchone()
        if rev
        else db.execute(
            "SELECT id,body FROM revisions ORDER BY id DESC LIMIT 1"
        ).fetchone()
    )
    if not r:
        raise ValueError("版本不存在")
    return r[0], json.loads(r[1])


def clean(s, size=128):
    if not isinstance(s, str):
        raise TypeError("字段需要文本")
    s = re.sub(r"[\x00-\x1f\x7f]", " ", s.strip())
    s = re.sub(r"(?i)(https?://)[^/\s]*@", r"\1***@", s)
    s = re.sub(r"[?#][^\s]*", "?…", s)
    s = re.sub(
        r"(?i)\b(authorization|cookie|bearer|token|password|secret|api[_-]?key)\b\s*[:= ]+.*",
        "***",
        s,
    )
    return s[:size]


FIELDS = {
    "company": ("company", "org"),
    "project": ("project", "team"),
    "category": ("category", "group", "type", "module", "job"),
    "env": ("env", "environment"),
    "name": ("name", "service"),
    "idc": ("idc",),
    "job": ("job",),
    "target": ("instance", "target"),
}


def dimensions(labels):
    return {
        k: next(
            (
                clean(labels[n], 512 if k == "target" else 100)
                for n in names
                if labels.get(n)
            ),
            "",
        )
        for k, names in FIELDS.items()
    }


def authorized():
    path = os.getenv("ATLAS_ALLOW_FILE")
    if not path:
        return set()
    return {
        line.strip()
        for line in Path(path).read_text().splitlines()
        if line.strip() and not line.strip().startswith("#")
    }


def health_path(value):
    """Only a path on the registered origin, never a URL, query or fragment."""
    if value == "":
        return "/"
    if (not isinstance(value, str) or not re.fullmatch(r"/[A-Za-z0-9._~/-]{0,511}", value)
            or "//" in value or any(part in (".", "..") for part in value.split("/"))):
        raise ValueError("健康检查路径需以 / 开头，限 512 个字符，不含域名、参数、空格或相对路径")
    return value


def sample_id(key, asset):
    """Keep the original time series for / and separate each custom health endpoint."""
    path = asset.get("health_path", "/")
    return key if path == "/" else key + "@" + digest(path)[:24]


def validate_asset(raw, *, managed=False):
    if not isinstance(raw, dict):
        raise TypeError("资产格式有误")
    a = dimensions(raw)
    if not isinstance(raw.get("target"), str):
        raise TypeError("目标需要文本")
    target = raw.get("target", "").strip()
    if not target or target != a["target"] or re.search(r"[\s@?#\\]", target):
        raise ValueError("请输入不含凭据、空格、参数或片段的目标")
    kind = raw.get("kind", "observe")
    if kind not in ("observe", "http", "tcp", "dns"):
        raise ValueError("检查类型无效")
    u = urlsplit(target if "://" in target else "//" + target)
    if (
        not u.hostname
        or (u.scheme and u.scheme not in ("http", "https"))
        or u.port == 0
    ):
        raise ValueError("目标格式有误")
    if kind == "http" and not u.scheme:
        raise ValueError("HTTP 需要完整 URL")
    if kind in ("tcp", "dns") and (
        u.scheme or u.path or bool(u.port) != (kind == "tcp")
    ):
        raise ValueError("TCP 需要 host:port，DNS 只填写主机名")
    interval = int(raw.get("interval", 60))
    if not 30 <= interval <= 86400:
        raise ValueError("周期范围为 30–86400 秒")
    if kind != "observe" and not a["project"]:
        raise ValueError("请填写项目")
    a.update(kind=kind, interval=interval, enabled=raw.get("enabled", True) is True)
    if managed:
        if kind != "http":
            raise ValueError("项目域名只允许 HTTP 类检查")
        a["managed"] = True
        a["health_path"] = health_path(raw.get("health_path", "/"))
    elif kind != "observe" and a["enabled"] and kind + " " + target not in authorized():
        raise ValueError("目标未列入独立授权清单，仅可先登记为观察")
    return a


def asset_id(a):
    return (
        "a-"
        + digest(
            dump(
                [
                    a[k]
                    for k in (
                        "job",
                        "target",
                        "env",
                        "idc",
                        "category",
                        "company",
                        "project",
                    )
                ]
            )
        )[:24]
    )


def merged(db, availability=True):
    """Every asset with its last observation. ``availability`` adds the last hour's average."""
    _, assets = config(db)
    result = {}
    opts = get(db, "source_config", {})
    interval = opts.get("interval", int(os.getenv("PROM_INTERVAL", "60")))
    for r in db.execute("SELECT * FROM observations"):
        row = json.loads(r["body"])
        key = r["id"]
        if key.startswith("a-") and key not in assets:
            continue
        asset = assets.get(key, {})
        if asset.get("managed") and row.get("health_path", "/") != asset.get("health_path", "/"):
            continue
        row.update(asset)
        result[key] = dict(row, id=key, ts=r["ts"])
    for key, a in assets.items():
        if key.startswith("a-"):
            result.setdefault(key, dict(a, id=key, ts=0))
    current = {sample_id(key, a): a for key, a in result.items() if key.startswith("a-")}
    if availability and current:
        # One index range per target. A GROUP BY here would walk a whole day of samples.
        for key, value in db.execute(
            """SELECT j.value,(SELECT AVG(ok)*100 FROM samples WHERE id=j.value AND ts>=?)
               FROM json_each(?) j""",
            (now() - 3600, json.dumps(list(current))),
        ):
            if value is not None and current[key]["ts"]:
                current[key]["availability"] = value
    for row in result.values():
        old = now() - row["ts"] > max(120, 3 * row.get("interval", interval))
        row["stale"] = old or not row.get("enabled", True)
        if row["stale"]:
            row["ok"] = None
    return list(result.values())
