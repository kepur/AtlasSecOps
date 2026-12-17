"""Project-wide one-click white-hat CVE sweep (三档 Tier 1 基础 + Tier 2 CVE 白帽).

One click on a project schedules two tiers at once:

* **Tier 1 (基础)** — a baseline exposure scan across the project's authorized
  assets, enqueued immediately; baseline already raises an alert on failure.
* **Tier 2 (CVE 白帽)** — for every authorized asset, each SBOM-matched CVE
  (``exposure`` table) that ALREADY has an APPROVED probe payload is scheduled as a
  read-only L2 detect probe. Nothing here touches the §5.2 human-review gate:
  ``catalog.payloads_for_cve(..., approved_only=True)`` means unreviewed drafts are
  never probed. Tasks carry a ``due`` timestamp spread evenly across a 6–72h window,
  and the worker drains the due ones one at a time through ``cve_probe.execute``,
  which re-checks authorization, enforces the marker and rate limits, and raises a
  ``high`` candidate alert on an observation (routed by the push policy).

Tier 3 (深度组合, 每周) stays with the existing combo engine; this module owns the
immediate baseline sweep and the distributed per-CVE probing.
"""

from atlasec.core import security
from atlasec.core.db import clean, config, database, now
from atlasec.cve_poc.payloads import catalog
from atlasec.modules.delivery import ops as delivery_ops
from atlasec.modules.exposure import baseline as baseline_audit
from atlasec.scanners import cve_probe

WINDOW_MIN, WINDOW_MAX, WINDOW_DEFAULT = 6, 72, 24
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
    """A valid (non-revoked, unexpired, in-scope) authorization for one-click runs."""
    try:
        host = security.target_host(target)
    except security.ScopeError:
        return ""
    ts = now()
    for auth in security.list_authorizations(db, project or None):
        if auth["revoked"] or auth["expires_at"] <= ts:
            continue
        if any(security._matches(t, host) for t in auth["targets"]):
            return auth["id"]
    return ""


def candidates(db, project, asset_ids=None):
    """(assets, tasks): SBOM-matched CVEs with an APPROVED payload, per asset."""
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
        raise ValueError("该项目已有进行中的白帽探测，请先停止或等待完成")
    assets, tasks = candidates(db, project, asset_ids)
    if not assets:
        raise ValueError("项目下没有已授权且已启用的域名")
    baseline = _enqueue_baseline(db, actor, assets)
    ts = now()
    state = "active" if tasks else "done"
    sweep_id = db.execute(
        """INSERT INTO cve_sweeps(ts,actor,project,window_hours,state,total,done,observed,assets,baseline,summary,finished)
           VALUES(?,?,?,?,?,?,?,?,?,?,?,?)""",
        (ts, actor, project, window, state, len(tasks), 0, 0, len(assets), baseline, "", 0 if tasks else ts),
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
    row = db.execute(
        "SELECT * FROM cve_sweep_tasks WHERE state='pending' AND due<=? ORDER BY due,id LIMIT 1",
        (ts,),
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
    observed, state, err = 0, "done", ""
    try:
        with database(True) as db:
            auth_id = _auto_auth(db, task["project"], task["target"])
            if not auth_id:
                state, err = "skipped", "无有效授权"
            else:
                try:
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
                        },
                    )
                    observed = int(res.get("observed") or 0)
                    if res.get("state") == "error":
                        state, err = "error", str(res.get("stop_reason") or "探测异常")[:200]
                except cve_probe.ProbeError as exc:
                    state, err = "skipped", str(exc)[:200]
                except Exception:  # noqa: BLE001 - a bad probe must not halt the sweep
                    state, err = "error", "探测异常"
            db.execute(
                "UPDATE cve_sweep_tasks SET state=?,observed=?,error=?,finished=? WHERE id=?",
                (state, observed, err, now(), task_id),
            )
            _refresh(db, task["sweep_id"])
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
    data["next_due"] = int(pend["nxt"]) if pend and pend["nxt"] else 0
    return data
