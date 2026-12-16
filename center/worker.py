import fcntl
import time
from concurrent import futures

import baseline_audit
import endpoint_trials
import intel_feeds
import journal
import lab_probes
from checks import evaluate
from notifications import deliver
from probes import LocalProvider, observation_key, observe
from prometheus import collect, query
from sources import active_local, discover, settings, site_active
from store import STATE, config, database, dump, get, init, now, put


def record(db, key, row):
    ts = row["ts"]
    db.execute(
        "INSERT OR REPLACE INTO observations VALUES(?,?,?)", (key, ts, dump(row))
    )
    if ts and row.get("ok") is not None:
        db.execute(
            "INSERT OR REPLACE INTO samples VALUES(?,?,?,?)",
            (key, ts, row["ok"], row.get("ms")),
        )


def sync(fetch=collect, opts=None):
    try:
        data, warnings = fetch()
        with database(True) as db:
            if opts is not None and settings(db) != opts:
                return
            db.execute("DELETE FROM observations WHERE id LIKE 'p-%'")
            for key, row in data.items():
                record(db, key, row)
            put(db, "prom", {"ts": now(), "count": len(data), "warnings": warnings})
    except Exception:  # noqa: BLE001 - isolate the data source, preserve last good snapshot
        with database(True) as db:
            if opts is not None and settings(db) != opts:
                return
            put(
                db,
                "prom",
                dict(get(db, "prom", {}), error="查询失败，保留最后一次结果"),
            )


def pull(opts):
    def fetch(expr):
        with database() as db:
            if settings(db) != opts:
                raise RuntimeError("来源已变更")
        return query(expr, opts["url"])

    sync(lambda: collect(fetch), opts)


def local_task(provider, asset, rev, opts):
    # Re-check immediately before dispatch. The worker refreshes its cache every 3s.
    with database() as db:
        latest = db.execute("SELECT MAX(id) FROM revisions").fetchone()[0]
        if (
            latest != rev
            or settings(db) != opts
            or not (site_active(opts) if asset.get("managed") else active_local(opts))
        ):
            return None
    return observe(provider, asset)


def run():
    init()
    lock = (STATE / "worker.lock").open("w")
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    checks = futures.ThreadPoolExecutor(16)
    services = futures.ThreadPoolExecutor(3)
    feeds = futures.ThreadPoolExecutor(1, thread_name_prefix="advisories")
    trials = futures.ThreadPoolExecutor(1, thread_name_prefix="endpoint-sample")
    lab_pool = futures.ThreadPoolExecutor(1, thread_name_prefix="lab-probe")
    baseline_pool = futures.ThreadPoolExecutor(1, thread_name_prefix="baseline")
    trial_job = None
    lab_job = None
    baseline_job = None
    baseline_active = None
    sync_job = None
    provider = LocalProvider()
    discovery = opts = None
    next_scan = 0
    pending = False
    ongoing, due, assets = {}, {}, {}
    prom = notify = None
    next_prom = cleanup = refresh = 0
    rev = None
    budget_ts, budget = 0, 0
    manual = set()
    while True:
        ts = now()
        if ts >= refresh:
            with database(True) as db:
                current = db.execute("SELECT MAX(id) FROM revisions").fetchone()[0]
                selected = settings(db)
                if selected != opts:
                    opts = selected
                    rev = None
                    next_prom = next_scan = 0
                    put(db, "source_ack", opts["version"])
                if not trial_job or trial_job.done():
                    trial = endpoint_trials.claim(db)
                    if trial:
                        trial_job = trials.submit(endpoint_trials.run, trial)
                if not lab_job or lab_job.done():
                    lab_task = lab_probes.claim(db)
                    if lab_task:
                        lab_job = lab_pool.submit(lab_probes.run, lab_task)
                if baseline_job and baseline_job.done():
                    try:
                        res = baseline_job.result()
                    except Exception:
                        res = {"state": "error", "summary": "基线核查执行异常", "passed": 0, "warn": 0, "fail": 0, "findings": []}
                    baseline_audit.finish(db, baseline_active, res)
                    baseline_job = None
                    baseline_active = None
                if not baseline_job:
                    scan = baseline_audit.claim(db)
                    if scan:
                        baseline_active = scan
                        baseline_job = baseline_pool.submit(
                            baseline_audit.run_probe,
                            scan["target"],
                            scan.get("layer", "all"),
                        )
                if not sync_job or sync_job.done():
                    job = intel_feeds.claim(db, ts)
                    if job:
                        sync_job = feeds.submit(intel_feeds.run, job)
                pending = get(db, "discover_now", False)
                if current != rev:
                    previous = assets
                    rev, assets = config(db)
                    authorized_sites = {
                        r[0] for r in db.execute("SELECT asset_id FROM site_grants")
                    }
                    scheduled = [
                        key
                        for key, a in assets.items()
                        if a.get("enabled")
                        and (
                            (
                                a.get("managed")
                                and site_active(opts)
                                and key in authorized_sites
                            )
                            or (
                                not a.get("managed")
                                and active_local(opts)
                                and a.get("kind") in ("http", "dns", "tcp")
                            )
                        )
                    ]
                    due = {
                        key: (
                            max(ts, due[key])
                            if key in due and previous.get(key) == assets[key]
                            else ts + i // 10
                        )
                        for i, key in enumerate(scheduled)
                    }
                    put(db, "ack", rev)
                put(db, "worker", ts)
                if ts >= cleanup:
                    db.execute("DELETE FROM samples WHERE ts<?", (ts - 86400,))
                    db.execute(
                        "DELETE FROM events WHERE ts<? AND id NOT IN (SELECT event_id FROM plans) AND id NOT IN (SELECT event_id FROM outbox WHERE state IN ('pending','sending','held'))",
                        (ts - 30 * 86400,),
                    )
                    db.execute("DELETE FROM sessions WHERE expires<?", (ts,))
                    db.execute("DELETE FROM audit WHERE ts<?", (ts - 90 * 86400,))
                    db.execute("DELETE FROM traffic WHERE ts<?", (ts - 7 * 86400,))
                    db.execute("DELETE FROM waf_events WHERE ts<?", (ts - 7 * 86400,))
                    db.execute(
                        "DELETE FROM access_traces WHERE ts<?", (ts - 7 * 86400,)
                    )
                    db.execute("DELETE FROM ip_checks WHERE ts<?", (ts - 604800,))
                    db.execute("DELETE FROM ip_seen WHERE ts<?", (ts - 604800,))
                    db.execute("DELETE FROM xff_evidence WHERE ts<?", (ts - 604800,))
                    db.execute("DELETE FROM xff_recompute_runs WHERE ts<?", (ts - 90 * 86400,))
                    db.execute("DELETE FROM trials WHERE ts<?", (ts - 604800,))
                    db.execute("DELETE FROM baseline_scans WHERE ts<?", (ts - 30 * 86400,))
                    db.execute("DELETE FROM lab_runs WHERE ts<?", (ts - 30 * 86400,))
                    db.execute("DELETE FROM nginx_audits WHERE ts<?", (ts - 90 * 86400,))
                    journal.cleanup(db, ts)
                    cleanup = ts + 600
                if get(db, "refresh", False):
                    put(db, "refresh", False)
                    next_prom = 0
                probe_req = get(db, "probe_now", [])
                if probe_req:
                    put(db, "probe_now", [])
                    for key in probe_req:
                        if key in due:
                            due[key] = ts
                            manual.add(key)
            refresh = ts + 3
        if opts["mode"] != "standalone":
            if opts["url"] and ts >= next_prom and (not prom or prom.done()):
                prom = services.submit(pull, opts)
                next_prom = ts + opts["interval"]
            if (
                opts["method"] != "off"
                and (pending or (opts["auto"] and ts >= next_scan))
                and (not discovery or discovery.done())
            ):
                discovery = services.submit(discover, opts)
                pending = False
                next_scan = ts + opts["period"]
        if not notify or notify.done():
            if notify and notify.exception():
                with database(True) as db:
                    put(db, "notification_error", ts)
            notify = services.submit(deliver)
        finished = [key for key, task in ongoing.items() if task.done()]
        if finished:
            with database(True) as db:
                latest = db.execute("SELECT MAX(id) FROM revisions").fetchone()[0]
                for key in finished:
                    task = ongoing.pop(key)
                    if latest != task.revision or task.options != settings(db):
                        if key in due:
                            due[key] = ts
                        continue
                    try:
                        row = task.result()
                    except Exception:  # noqa: BLE001 - one check must not halt the worker
                        row = {"ts": ts, "ok": None, "error": "检查器异常"}
                    if row is None:
                        continue
                    record(db, observation_key(key, provider.site), row)
                    if assets[key].get("managed"):
                        journal.record(db, key, assets[key], row, task.origin)
                    evaluate(db, key, assets[key], row)
        if active_local(opts) or site_active(opts):
            if ts != budget_ts:
                budget_ts, budget = ts, 12
            ready = sorted(
                (when, key)
                for key, when in due.items()
                if when <= ts and key not in ongoing
            )
            for _, key in ready:
                if len(ongoing) >= 16 or budget <= 0:
                    break
                asset = assets[key]
                if asset.get("kind") in ("http", "tcp", "dns") and asset["enabled"]:
                    budget -= 1
                    future = checks.submit(local_task, provider, asset, rev, opts)
                    future.origin = "manual" if key in manual else "scheduled"
                    manual.discard(key)
                    future.options = opts
                    future.revision = rev
                    ongoing[key] = future
                    due[key] = ts + asset["interval"]
                else:
                    due.pop(key)
        time.sleep(0.2)


if __name__ == "__main__":
    run()
