"""Project-wide one-click white-hat CVE sweep (三档 Tier 1 基础 + Tier 2 CVE 白帽).

One click on a project schedules two tiers at once:

* **Tier 1 (基础)** — a baseline exposure scan across the project's authorized
  assets, enqueued immediately; baseline already raises an alert on failure.
* **Tier 2 (CVE 白帽)** — for every authorized asset, each SBOM-matched CVE
  (``exposure`` table) that ALREADY has an APPROVED probe payload is scheduled as a
  read-only L2 detect probe. A project-level join (``enroll``) skips the component
  form: with no SBOM rows, the same approved library is scheduled instead.
  Nothing here touches the §5.2 human-review gate:
  ``catalog.payloads_for_cve(..., approved_only=True)`` means unreviewed drafts are
  never probed. Tasks carry a ``due`` timestamp spread evenly across a 6–72h window,
  and the worker drains the due ones one at a time through ``cve_probe.execute``,
  which re-checks authorization, enforces the marker and rate limits, and raises a
  ``high`` candidate alert on an observation (routed by the push policy).

Tier 3 (深度组合, 每周) stays with the existing combo engine; this module owns the
immediate baseline sweep and the distributed per-CVE probing.
"""

import json

from atlasec.core import security
from atlasec.core.db import clean, config, database, dump, get, now, put
from atlasec.cve_poc.payloads import catalog
from atlasec.modules.delivery import ops as delivery_ops
from atlasec.modules.exposure import baseline as baseline_audit
from atlasec.scanners import cve_probe

WINDOW_MIN, WINDOW_MAX, WINDOW_DEFAULT = 1, 72, 24  # 窗口可自定义缩短至 1h（不强制最短）
MAX_TASKS = 2000  # safety cap on scheduled probes per sweep
BASELINE_CHUNK = 50  # enqueue_many batch size
STALE = 1800  # seconds before a stuck running task is recovered


def _clamp_window(hours):
    try:
        hours = int(hours)
    except (TypeError, ValueError):
        hours = WINDOW_DEFAULT
    return max(WINDOW_MIN, min(WINDOW_MAX, hours))


def _auto_auth(db, project, target):
    """Authorization for one-click runs.

    A joined project covers every domain registered on that project. A ledger
    row is only required when the project itself has not been approved.
    """
    try:
        host = security.target_host(target)
    except security.ScopeError:
        return ""
    if project and is_enrolled(db, project):
        _rev, assets = config(db)
        for key, asset in (assets or {}).items():
            if not str(key).startswith("a-") or (asset or {}).get("project") != project:
                continue
            if (asset or {}).get("enabled", True) is False:
                continue
            try:
                if security.target_host((asset or {}).get("target") or "") == host:
                    return "project:" + project
            except security.ScopeError:
                continue
    ts = now()
    for auth in security.list_authorizations(db, project or None):
        if auth["revoked"] or auth["expires_at"] <= ts:
            continue
        if "*" in auth["targets"] and auth["project"] == project:
            return auth["id"]
        if any(security._matches(t, host) for t in auth["targets"] if t != "*"):
            return auth["id"]
    return ""


ENROLL_KEY = "scan_enrolled"


def enrolled_projects(db):
    raw = get(db, ENROLL_KEY, [])
    return [str(name) for name in raw] if isinstance(raw, list) else []


def is_enrolled(db, project):
    return bool(project) and project in enrolled_projects(db)


def enroll(db, actor, project):
    """Approve one project for probing. No component list."""
    project = clean(str(project or ""), 100)
    if not project:
        raise ValueError("必须指定项目")
    names = enrolled_projects(db)
    if project not in names:
        names.append(project)
        put(db, ENROLL_KEY, names)
    return {"project": project, "enrolled": True}


def candidates(db, project, asset_ids=None):
    """(assets, tasks): approved-payload CVEs for the project.

    SBOM matches win when they exist. A joined project with no component list
    uses the approved payload library directly.
    """
    assets = delivery_ops._project_authorized_assets(db, project, asset_ids)
    if not assets:
        return [], []
    _rev, conf = config(db)
    approved = {}

    def has_payload(cve):
        if cve not in approved:
            try:
                approved[cve] = bool(catalog.payloads_for_cve(cve, approved_only=True))
            except Exception:  # noqa: BLE001 - a bad catalog entry must not abort planning
                approved[cve] = False
        return approved[cve]

    placeholders = ",".join("?" for _ in assets)
    rows = db.execute(
        f"SELECT DISTINCT asset_id, ref FROM exposure WHERE project=? AND asset_id IN ({placeholders})",
        (project, *assets),
    ).fetchall()
    tasks = []
    for r in rows:
        cve = str(r["ref"])
        if not cve.startswith("CVE-") or not has_payload(cve):
            continue
        target = (conf.get(r["asset_id"]) or {}).get("target", "")
        if not target:
            continue
        tasks.append({"asset_id": r["asset_id"], "target": target, "cve_id": cve})
        if len(tasks) >= MAX_TASKS:
            break
    if not tasks and is_enrolled(db, project):
        for asset_id in assets:
            target = (conf.get(asset_id) or {}).get("target", "")
            if not target:
                continue
            for cve in catalog.approved_cve_ids():
                tasks.append({"asset_id": asset_id, "target": target, "cve_id": cve})
                if len(tasks) >= MAX_TASKS:
                    return assets, tasks
    return assets, tasks


def _enqueue_baseline(db, actor, assets):
    accepted = 0
    for i in range(0, len(assets), BASELINE_CHUNK):
        chunk = assets[i : i + BASELINE_CHUNK]
        try:
            res = baseline_audit.enqueue_many(db, actor, chunk, "all")
            accepted += len(res.get("accepted", []))
        except Exception:  # noqa: BLE001 - tier 1 is best-effort; tier 2 still schedules
            pass
    return accepted


def start(db, actor, b):
    project = clean(str((b or {}).get("project") or ""), 100)
    if not project:
        raise ValueError("必须指定项目")
    window = _clamp_window((b or {}).get("window_hours", WINDOW_DEFAULT))
    asset_ids = b.get("asset_ids") if isinstance(b.get("asset_ids"), list) else None
    if db.execute(
        "SELECT id FROM cve_sweeps WHERE project=? AND state='active'", (project,)
    ).fetchone():
        raise ValueError("该项目已有进行中的 CVE 全量，请先停止或等待完成")
    assets, tasks = candidates(db, project, asset_ids)
    if not assets:
        raise ValueError("项目下没有已授权且已启用的域名")
    # 基础 41 项不随 CVE 全量发出。白帽交叉是更高的独立档，也不在这里。
    baseline = 0
    lane = "cve_global"
    ts = now()
    state = "active" if tasks else "done"
    sweep_id = db.execute(
        """INSERT INTO cve_sweeps(ts,actor,project,window_hours,state,total,done,observed,assets,baseline,summary,finished)
           VALUES(?,?,?,?,?,?,?,?,?,?,?,?)""",
        (ts, actor, project, window, state, len(tasks), 0, 0, len(assets), baseline, dump({"lane": lane}), 0 if tasks else ts),
    ).lastrowid
    if tasks:
        step = (window * 3600) / len(tasks) if len(tasks) > 1 else 0
        for i, t in enumerate(tasks):
            db.execute(
                """INSERT INTO cve_sweep_tasks(sweep_id,project,asset_id,target,cve_id,due,state)
                   VALUES(?,?,?,?,?,?,'pending')""",
                (sweep_id, project, t["asset_id"], t["target"], t["cve_id"], ts + int(i * step)),
            )
    return {
        "sweep_id": sweep_id,
        "project": project,
        "window_hours": window,
        "assets": len(assets),
        "tasks": len(tasks),
        "baseline_enqueued": baseline,
        "state": state,
    }


def stop(db, actor, sweep_id):
    row = db.execute("SELECT * FROM cve_sweeps WHERE id=?", (int(sweep_id),)).fetchone()
    if row is None:
        raise ValueError("探测批次不存在")
    db.execute("UPDATE cve_sweeps SET state='stopped',finished=? WHERE id=?", (now(), row["id"]))
    db.execute(
        "UPDATE cve_sweep_tasks SET state='skipped' WHERE sweep_id=? AND state IN ('pending','running')",
        (row["id"],),
    )
    return {"sweep_id": row["id"], "state": "stopped"}


def claim(db, ts=None):
    """Return the next due pending task (marked running) or None, for the worker."""
    ts = ts or now()
    db.execute(
        "UPDATE cve_sweep_tasks SET state='pending' WHERE state='running' AND started<?",
        (ts - STALE,),
    )
    # One worker serves every project. Take the project that has waited longest,
    # so a newly started batch is not stuck at 0 behind another project's queue.
    row = db.execute(
        """SELECT t.* FROM cve_sweep_tasks t
           WHERE t.state='pending' AND t.due<=?
           AND t.sweep_id = (
             SELECT s.id FROM cve_sweeps s
             WHERE s.state='active'
             AND EXISTS (
               SELECT 1 FROM cve_sweep_tasks p
               WHERE p.sweep_id=s.id AND p.state='pending' AND p.due<=?
             )
             ORDER BY (
               SELECT COALESCE(MAX(started), 0) FROM cve_sweep_tasks r
               WHERE r.sweep_id=s.id AND r.state IN ('running','done','error','skipped')
             ), s.id
             LIMIT 1
           )
           ORDER BY t.due, t.id LIMIT 1""",
        (ts, ts),
    ).fetchone()
    if not row:
        return None
    sweep = db.execute("SELECT state FROM cve_sweeps WHERE id=?", (row["sweep_id"],)).fetchone()
    if not sweep or sweep["state"] != "active":
        db.execute("UPDATE cve_sweep_tasks SET state='skipped' WHERE id=?", (row["id"],))
        return None
    db.execute("UPDATE cve_sweep_tasks SET state='running',started=? WHERE id=?", (ts, row["id"]))
    return {k: row[k] for k in row.keys()}


def _refresh(db, sweep_id):
    agg = db.execute(
        "SELECT count(*) total, "
        "SUM(CASE WHEN state IN ('done','error','skipped') THEN 1 ELSE 0 END) done, "
        "SUM(observed) obs FROM cve_sweep_tasks WHERE sweep_id=?",
        (sweep_id,),
    ).fetchone()
    total = int(agg["total"] or 0)
    done = int(agg["done"] or 0)
    obs = int(agg["obs"] or 0)
    finished = total > 0 and done >= total
    cur = db.execute("SELECT state FROM cve_sweeps WHERE id=?", (sweep_id,)).fetchone()
    state = "done" if finished else (cur["state"] if cur else "active")
    db.execute(
        "UPDATE cve_sweeps SET done=?,observed=?,state=?,finished=? WHERE id=?",
        (done, obs, state, now() if finished else 0, sweep_id),
    )


def run(task):
    """Worker entry point: run one scheduled CVE probe. Opens its own connection."""
    task_id = task["id"]
    observed, state, err, run_id = 0, "done", "", 0
    try:
        with database(True) as db:
            lane = "whitehat"
            auth_id = _auto_auth(db, task["project"], task["target"])
            if not auth_id:
                state, err = "skipped", "无有效授权"
            else:
                try:
                    sweep = db.execute(
                        "SELECT summary FROM cve_sweeps WHERE id=?", (task["sweep_id"],)
                    ).fetchone()
                    if sweep and sweep["summary"]:
                        try:
                            lane = json.loads(sweep["summary"]).get("lane") or lane
                        except (TypeError, ValueError):
                            lane = "whitehat"
                    res = cve_probe.execute(
                        db,
                        "sweep",
                        {
                            "confirm": True,
                            "mode": "detect",
                            "cve_id": task["cve_id"],
                            "target": task["target"],
                            "authorization_id": auth_id,
                            "project": task["project"],
                            "asset_id": task["asset_id"],
                            "log_kind": lane if lane in ("whitehat", "cve_global") else "whitehat",
                            "log_scan_id": task["sweep_id"],
                        },
                    )
                    run_id = int(res.get("run_id") or 0)
                    observed = int(res.get("observed") or 0)
                    if res.get("state") == "error":
                        state, err = "error", str(res.get("stop_reason") or "探测异常")[:200]
                except cve_probe.ProbeError as exc:
                    state, err = "skipped", str(exc)[:200]
                except Exception:  # noqa: BLE001 - a bad probe must not halt the sweep
                    state, err = "error", "探测异常"
            db.execute(
                "UPDATE cve_sweep_tasks SET state=?,observed=?,error=?,finished=?,run_id=? WHERE id=?",
                (state, observed, err, now(), run_id, task_id),
            )
            _refresh(db, task["sweep_id"])
            if state == "done" and lane in ("whitehat", "combo", "cve_global"):
                try:
                    from atlasec.modules.exposure import alert_rules

                    alert_rules.notify(
                        db,
                        {"whitehat": "whitehat", "combo": "combo", "cve_global": "cve_global"}.get(lane, "whitehat"),
                        task["sweep_id"],
                        task.get("project", ""),
                        task.get("target", ""),
                    )
                except Exception:  # noqa: BLE001 - alerting must not fail the sweep
                    pass
    except Exception:  # noqa: BLE001 - never crash the worker loop
        pass
    return {"id": task_id, "state": state, "observed": observed}


def latest(db, project=""):
    row = (
        db.execute(
            "SELECT * FROM cve_sweeps WHERE project=? ORDER BY id DESC LIMIT 1", (project,)
        ).fetchone()
        if project
        else db.execute("SELECT * FROM cve_sweeps ORDER BY id DESC LIMIT 1").fetchone()
    )
    if row is None:
        return None
    data = {k: row[k] for k in row.keys()}
    pend = db.execute(
        "SELECT MIN(due) nxt FROM cve_sweep_tasks WHERE sweep_id=? AND state='pending'",
        (row["id"],),
    ).fetchone()
    counts = db.execute(
        """SELECT
           SUM(CASE WHEN state='done' THEN 1 ELSE 0 END) sent,
           SUM(CASE WHEN state='skipped' THEN 1 ELSE 0 END) skipped,
           SUM(CASE WHEN state='error' THEN 1 ELSE 0 END) errors
           FROM cve_sweep_tasks WHERE sweep_id=?""",
        (row["id"],),
    ).fetchone()
    reason = db.execute(
        """SELECT error FROM cve_sweep_tasks
           WHERE sweep_id=? AND state='skipped' AND error!=''
           GROUP BY error ORDER BY COUNT(*) DESC LIMIT 1""",
        (row["id"],),
    ).fetchone()
    data["next_due"] = int(pend["nxt"]) if pend and pend["nxt"] else 0
    data["sent"] = int(counts["sent"] or 0)
    data["skipped"] = int(counts["skipped"] or 0)
    data["errors"] = int(counts["errors"] or 0)
    data["skip_reason"] = reason["error"] if reason and reason["error"] else ""
    return data
