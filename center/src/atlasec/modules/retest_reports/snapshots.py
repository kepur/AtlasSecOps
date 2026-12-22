"""Stored home-page reports: save, compare with the previous one, page, clean up.

A previous problem is closed only by newer evidence for the same target. When the
target left the scope or its data is missing, the problem is carried forward.
"""

import json
from collections import Counter

import atlasec
from atlasec.core import db as core_db
from atlasec.core.db import audit, digest, dump, merged, now
from atlasec.modules.assets.projects import InputError, project_names
from atlasec.modules.retest_reports.summary import issue_key

PARTS = ("issues", "resolved", "gaps", "items")
PAGE = 50
MAX_PAGE = 500
MAX_REPORTS = 200
MAX_BYTES = 20 * 2**20
REPEAT_SECONDS = 10


def _head(row):
    head = dict(id=row["id"], at=row["ts"], actor=row["actor"], project=row["project"],
                revision=row["revision"], version=row["version"], previous=row["previous"])
    head.update(json.loads(row["summary"]))
    return head


def _last(db, project):
    return db.execute(
        "SELECT * FROM assessment_reports WHERE project=? ORDER BY id DESC LIMIT 1", (project,)
    ).fetchone()


def _rows(db, report, part, offset=0, limit=-1):
    return [json.loads(r[0]) for r in db.execute(
        "SELECT body FROM assessment_report_rows WHERE report_id=? AND part=? AND seq>=? ORDER BY seq LIMIT ?",
        (report, part, offset, limit),
    )]


def _verified(db, issue, items):
    """True only when current evidence for the same target shows the problem is gone."""
    if issue["kind"] == "component":
        for r in db.execute("SELECT component,status FROM exposure WHERE ref=? AND asset_id=?",
                            (issue["ref"], issue["asset_id"])):
            if issue_key("component", issue["ref"], issue["asset_id"], r["component"]) == issue["key"]:
                return r["status"] in ("fixed", "false_positive")
        return False
    item = items.get((issue["asset_id"], issue["target"]))
    signal = {"down": "monitor", "certificate": "certificate", "baseline": "baseline"}[issue["kind"]]
    # The issue is not in the new list, so a known signal means it now passes.
    return bool(item) and item[signal]["state"] == "known"


def compare(db, data):
    """Add the difference from the last stored report of the same scope to a fresh assessment."""
    last = _last(db, data["project"])
    at, live = data["at"], {i["key"] for i in data["issues"]}
    before = {i["key"]: i for i in _rows(db, last["id"], "issues")} if last else {}
    dismissed = {r["issue_key"]: r["ts"] for r in db.execute(
        "SELECT issue_key,ts FROM assessment_dismissals WHERE project=?", (data["project"],))}
    items = {(i["id"], i["target"]): i for i in data["items"]}
    issues, resolved = [], []
    for i in data["issues"]:
        old = before.get(i["key"])
        issues.append(dict(i, change="same" if old else "new" if last else "first",
                           since=old["since"] if old else at, seen=at))
    for key, old in before.items():
        if key in live:
            continue
        if _verified(db, old, items):
            resolved.append(dict(old, change="resolved"))
        elif dismissed.get(key, 0) < old["seen"]:
            issues.append(dict(old, change="unverified"))
    issues.sort(key=lambda i: (i["rank"], i["project"], i["target"], i["kind"], i["key"]))
    changes = Counter(i["change"] for i in issues)
    groups = Counter((g["signals"][0], g["state"], g["step"]) for g in data["gaps"])
    states = {
        k: Counter(i[k]["state"] for i in data["items"] if i["enabled"])
        for k in ("monitor", "certificate", "baseline")
    }
    summary = dict(
        targets=data["targets"], disabled=data["disabled"],
        previousAt=last["ts"] if last else 0,
        changes=dict(new=changes["new"], same=changes["same"], unverified=changes["unverified"],
                     resolved=len(resolved)),
        groups=[dict(signal=k[0], state=k[1], step=k[2], count=n) for k, n in groups.most_common()],
        states=states, components=data["components"],
    )
    return dict(data, issues=issues, resolved=resolved, summary=summary, previous=last["id"] if last else 0)


def _digest(data):
    def stable(row):
        return {k: v for k, v in row.items() if k not in ("ts", "since", "seen", "change")}

    return digest(dump([data["revision"], [stable(i) for i in data["issues"]], [stable(g) for g in data["gaps"]]]))


def live(db, data):
    """An unsaved report for roles that may read but not write."""
    full = compare(db, data)
    return dict(
        id=None, at=data["at"], project=data["project"], revision=data["revision"],
        version=atlasec.VERSION, previous=full["previous"], **full["summary"],
        parts={p: dict(total=len(full[p]), rows=full[p]) for p in PARTS},
    )


def check_scope(db, project):
    if not isinstance(project, str) or (
        project and project not in {p["name"] for p in project_names(db, merged(db))}
    ):
        raise InputError("项目不存在或已改名，请重新选择")
    return project


def save(db, actor, data):
    full = compare(db, data)
    mark, last = _digest(full), _last(db, data["project"])
    # Two tabs or a retried request must not leave two identical reports.
    if last and last["digest"] == mark and 0 <= data["at"] - last["ts"] <= REPEAT_SECONDS:
        return last["id"]
    rows = [(p, n, dump(body)) for p in PARTS for n, body in enumerate(full[p])]
    summary = dump(dict(full["summary"], totals={p: len(full[p]) for p in PARTS}))
    size = len(summary.encode()) + sum(len(r[2].encode()) for r in rows)
    key = db.execute(
        """INSERT INTO assessment_reports(ts,actor,project,revision,version,previous,digest,bytes,summary)
           VALUES(?,?,?,?,?,?,?,?,?)""",
        (data["at"], actor, data["project"], data["revision"], atlasec.VERSION, full["previous"], mark, size, summary),
    ).lastrowid
    db.executemany(
        "INSERT INTO assessment_report_rows VALUES(?,?,?,?)", ((key, *row) for row in rows)
    )
    audit(db, actor, f"生成检查报告 #{key} · {data['project'] or '全部项目'}")
    trim(db)
    return key


def load(db, key):
    row = db.execute("SELECT * FROM assessment_reports WHERE id=?", (key,)).fetchone()
    if not row:
        raise InputError("报告不存在或已按保留期清理")
    head = _head(row)
    totals = head.pop("totals")
    head["parts"] = {p: dict(total=totals[p], rows=_rows(db, key, p, 0, PAGE)) for p in PARTS}
    return head


def page(db, key, part, offset, limit):
    if part not in PARTS or offset < 0 or not 1 <= limit <= MAX_PAGE:
        raise InputError("分页参数无效")
    return dict(id=key, part=part, offset=offset, rows=_rows(db, key, part, offset, limit))


def history(db, project, limit=10):
    items = []
    for row in db.execute(
        "SELECT * FROM assessment_reports WHERE project=? ORDER BY id DESC LIMIT ?", (project, limit)
    ):
        head = _head(row)
        items.append({k: head[k] for k in ("id", "at", "actor", "totals", "changes", "targets")})
    return dict(project=project, items=items, latest=load(db, items[0]["id"]) if items else None)


def dismiss(db, actor, project, key):
    """An explicit, audited decision to stop tracking an old problem that cannot be re-checked."""
    last = _last(db, project)
    issue = next((i for i in _rows(db, last["id"], "issues") if i["key"] == key), None) if last else None
    if not issue or issue["change"] != "unverified":
        raise InputError("只能结束最近一次报告中未能复核的旧问题")
    db.execute("INSERT OR REPLACE INTO assessment_dismissals VALUES(?,?,?,?)", (project, key, actor, now()))
    audit(db, actor, f"结束跟踪旧问题 {issue['kind']} · {issue['project']} · {issue['target']}")
    return dict(ok=True)


def trim(db, cutoff=0):
    """Apply age, count and size limits. The newest report of every scope always stays."""
    kept = {r[0] for r in db.execute("SELECT max(id) FROM assessment_reports GROUP BY project")}
    drop, count, size = [], 0, 0
    for r in db.execute("SELECT id,ts,bytes FROM assessment_reports ORDER BY id DESC"):
        count, size = count + 1, size + r["bytes"]
        if r["id"] not in kept and (r["ts"] < cutoff or count > MAX_REPORTS or size > MAX_BYTES):
            drop.append((r["id"],))
            count, size = count - 1, size - r["bytes"]
    db.executemany("DELETE FROM assessment_report_rows WHERE report_id=?", drop)
    db.executemany("DELETE FROM assessment_reports WHERE id=?", drop)
    return len(drop)


def trim_files(cutoff):
    """Bound the generated capacity results. Backups and anything else are never touched."""
    removed, size = 0, 0
    try:
        found = sorted((core_db.STATE / "capacity").glob("capacity_*.json"),
                       key=lambda p: p.stat().st_mtime, reverse=True)
        for path in found:
            stat = path.stat()
            size += stat.st_size
            if stat.st_mtime < cutoff or size > MAX_BYTES:
                path.unlink()
                size -= stat.st_size
                removed += 1
    except OSError:
        pass
    return removed
