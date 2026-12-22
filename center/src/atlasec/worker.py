import fcntl
import os
import time
from concurrent import futures

import atlasec.modules.exposure.baseline as baseline_audit
import atlasec.modules.monitors.endpoint_trials as endpoint_trials
import atlasec.modules.cdn_xff.pools as cdn_pools
import atlasec.modules.intel_sbom.feeds as intel_feeds
import atlasec.modules.monitors.journal as journal
import atlasec.modules.monitors.scan_log as scan_log
import atlasec.modules.web_audit.lab as lab_probes
import atlasec.modules.web_audit.combos as combos
from atlasec.modules.monitors.checks import evaluate
from atlasec.modules.campaigns import engine as campaigns_engine
from atlasec.modules.notify import weekly as notify_weekly
from atlasec.modules.pentest import engine as pentest_engine
from atlasec.modules.delivery import heavy
from atlasec.modules.delivery import ops as delivery_ops
from atlasec.modules.notify.notifications import deliver
from atlasec.scanners import cve_sweep
from atlasec.scanners import combo_sweep
from atlasec.scanners import dispatch as scanner_dispatch
from atlasec.scanners import scheduler
from atlasec.modules.monitors.probes import LocalProvider, observation_key, observe
from atlasec.modules.exporter.prometheus import collect, query
from atlasec.modules.assets import projects
from atlasec.modules.assets.sources import active_local, discover, settings, site_active
from atlasec.core.db import STATE, config, database, dump, get, init, now, put, sample_id


# Survives a restart of the loop, so a running child is still watched afterwards.
heavy_runner = heavy.Runner()


def record(db, key, row):
    ts = row["ts"]
    db.execute(
        "INSERT OR REPLACE INTO observations VALUES(?,?,?)", (key, ts, dump(row))
    )
    if ts and row.get("ok") is not None:
        db.execute(
            "INSERT OR REPLACE INTO samples VALUES(?,?,?,?)",
            (sample_id(key, row), ts, row["ok"], row.get("ms")),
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


def _warm_payload_catalog():
    """预热载荷库派生缓存（大库首算 summary()/all_payloads() 需数秒），避免首次 sweep 卡顿。"""
    try:
        from atlasec.cve_poc.payloads import catalog

        catalog.summary()
        catalog.all_payloads(valid_only=True)
    except Exception:  # noqa: BLE001 - 预热失败不得影响 worker 启动
        pass


def run():
    init()
    with (STATE / "worker.lock").open("w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        while True:
            try:
                _run_locked()
                return
            except Exception:
                # A locked database used to kill the process and leave sweeps at 0.
                time.sleep(2)


def _run_locked():
    lite = os.getenv("ATLAS_LITE", "1") != "0"
    check_limit = 4 if lite else 16
    if not lite:
        _warm_payload_catalog()
    with database(True) as db:
        baseline_audit.recover(db)
    checks = futures.ThreadPoolExecutor(check_limit)
    services = futures.ThreadPoolExecutor(3)
    feeds = futures.ThreadPoolExecutor(1, thread_name_prefix="advisories")
    pool_feed = futures.ThreadPoolExecutor(1, thread_name_prefix="cdn-pools")
    trials = futures.ThreadPoolExecutor(1, thread_name_prefix="endpoint-sample")
    lab_pool = futures.ThreadPoolExecutor(1, thread_name_prefix="lab-probe")
    combo_pool = futures.ThreadPoolExecutor(1, thread_name_prefix="combo-scan")
    baseline_pool = futures.ThreadPoolExecutor(1, thread_name_prefix="baseline")
    sweep_pool = futures.ThreadPoolExecutor(1, thread_name_prefix="cve-sweep")
    csweep_pool = futures.ThreadPoolExecutor(1, thread_name_prefix="combo-sweep")
    pentest_pool = futures.ThreadPoolExecutor(1, thread_name_prefix="pentest")
    trial_job = None
    lab_job = None
    combo_job = None
    sweep_job = None
    csweep_job = None
    pentest_job = None
    baseline_job = None
    baseline_active = None
    sync_job = None
    pool_job = None
    provider = LocalProvider()
    discovery = opts = None
    next_scan = 0
    pending = False
    ongoing, due, assets = {}, {}, {}
    prom = notify = None
    next_prom = cleanup = refresh = next_sched = 0
    v3_next = scan_next = 0
    rev = None
    budget_ts, budget = 0, 0
    manual = set()
    while True:
        ts = now()
        trial = lab_task = combo_task = scan = vendor = sweep_task = csweep_task = pentest_task = None
        # A finished layered scan is stored at once, so the next queued one can start.
        if ts >= refresh or (baseline_job and baseline_job.done()):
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
                if not lab_job or lab_job.done():
                    lab_task = lab_probes.claim(db)
                if not combo_job or combo_job.done():
                    combo_task = combos.claim(db)
                if not sweep_job or sweep_job.done():
                    sweep_task = cve_sweep.claim(db, ts)
                if not csweep_job or csweep_job.done():
                    csweep_task = combo_sweep.claim(db, ts)
                if not pentest_job or pentest_job.done():
                    pentest_task = pentest_engine.claim_step(db, ts)
                if ts >= next_sched:  # 按项目三档定时调度：到期档次排进既有队列
                    next_sched = ts + 60
                    try:
                        scheduler.tick(db, "scheduler", ts)
                    except Exception:  # noqa: BLE001 - 调度异常不得中断 worker 主循环
                        pass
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
                if not sync_job or sync_job.done():
                    job = intel_feeds.claim(db, ts)
                    if job:
                        sync_job = feeds.submit(intel_feeds.run, job)
                if not pool_job or pool_job.done():
                    vendor = cdn_pools.claim(db, ts)
                pending = get(db, "discover_now", False)
                if current != rev:
                    previous = assets
                    rev, assets = config(db)
                    authorized_sites = projects.grants(db)
                    scheduled = [
                        key
                        for key, a in assets.items()
                        if a.get("enabled")
                        and (
                            (
                                a.get("managed")
                                and site_active(opts)
                                and projects.grant_matches(authorized_sites.get(key), a)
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
                    db.execute("DELETE FROM ip_checks WHERE ts<?", (ts - 604800,))
                    db.execute("DELETE FROM ip_seen WHERE ts<?", (ts - 604800,))
                    db.execute("DELETE FROM xff_recompute_runs WHERE ts<?", (ts - 90 * 86400,))
                    db.execute("DELETE FROM trials WHERE ts<?", (ts - 604800,))
                    db.execute("DELETE FROM lab_runs WHERE ts<?", (ts - 30 * 86400,))
                    db.execute("DELETE FROM combo_runs WHERE ts<?", (ts - 30 * 86400,))
                    db.execute("DELETE FROM nginx_audits WHERE ts<?", (ts - 90 * 86400,))
                    # Request/risk tables follow configurable retention (default 7/90 days).
                    delivery_ops.run_retention_cleanup(db, "worker", ts)
                    journal.cleanup(db, ts)
                    scan_log.cleanup(db, ts)
                    heavy.cleanup(db, ts)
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
                if ts >= v3_next:
                    v3_next = ts + 60
                    try:
                        campaigns_engine.enforce_running(db, ts)
                    except Exception:  # noqa: BLE001 - guard failure must not stop monitoring
                        put(db, "v3_worker_error", {"stage": "campaigns", "ts": ts})
                    try:
                        notify_weekly.run_due(db, ts)
                    except Exception:  # noqa: BLE001
                        put(db, "v3_worker_error", {"stage": "weekly", "ts": ts})
                    try:
                        delivery_ops.tick(db, ts)
                    except Exception:  # noqa: BLE001
                        put(db, "v3_worker_error", {"stage": "delivery", "ts": ts})
                    try:
                        pentest_engine.enforce_running(db, ts)
                    except Exception:  # noqa: BLE001
                        put(db, "v3_worker_error", {"stage": "pentest", "ts": ts})
                if ts >= scan_next:
                    scan_next = ts + 10
                    try:
                        scanner_dispatch.recover_stale(db, ts)
                        scanner_dispatch.drain(db, executor=None)
                    except Exception:  # noqa: BLE001
                        put(db, "v3_worker_error", {"stage": "scanner", "ts": ts})
            refresh = ts + 3
            # Heavy imports and exports run in their own process, never in these pools.
            try:
                heavy_runner.tick()
            except Exception:  # noqa: BLE001 - monitoring goes on without exports
                with database(True) as db:
                    put(db, "v3_worker_error", {"stage": "heavy", "ts": ts})
            # Only start work after the claim is committed. A thread that still reads
            # "queued" treats the run as stopped and leaves it hanging.
            if trial:
                trial_job = trials.submit(endpoint_trials.run, trial)
            if lab_task:
                lab_job = lab_pool.submit(lab_probes.run, lab_task)
            if combo_task:
                combo_job = combo_pool.submit(combos.execute, combo_task)
            if sweep_task:
                sweep_job = sweep_pool.submit(cve_sweep.run, sweep_task)
            if csweep_task:
                csweep_job = csweep_pool.submit(combo_sweep.run, csweep_task)
            if pentest_task:
                pentest_job = pentest_pool.submit(pentest_engine.run_step, pentest_task)
            if scan:
                baseline_active = scan
                baseline_job = baseline_pool.submit(baseline_audit.execute, scan)
            if vendor:
                pool_job = pool_feed.submit(cdn_pools.run, vendor)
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
                    # Request details belong to the request log, not to every page refresh.
                    exchange = row.pop("exchange", None)
                    place = observation_key(key, provider.site)
                    peer = ((exchange or {}).get("peer") or {}).get("ip")
                    # Without a connection the last known edge is still the best answer.
                    row["cdn"] = (
                        cdn_pools.locate(db, peer)[0]
                        if peer
                        else cdn_pools.asset_vendor(db, place)
                    )
                    if assets[key].get("managed"):
                        row["health_path"] = assets[key].get("health_path", "/")
                    record(db, place, row)
                    if assets[key].get("managed"):
                        journal.observe(
                            db,
                            key,
                            assets[key],
                            {**row, "exchange": exchange} if exchange else row,
                            task.origin,
                        )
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
                if len(ongoing) >= check_limit or budget <= 0:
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
