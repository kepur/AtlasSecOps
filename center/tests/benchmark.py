"""Offline synthetic capacity benchmark (100 / 300 / 500 targets, AT-12).

Quick latency baseline:
    PYTHONPATH=.:src:tests python3 tests/benchmark.py
AT-12 capacity acceptance (tiers, 24h sustained option, artifact + unmet tiers):
    PYTHONPATH=.:src:tests python3 tests/benchmark.py --acceptance --tiers 100,300,500 --hours 24
"""

import json
import resource
import statistics
import sys
import time

from test_center import HEAD, app, database, now, prometheus, store, vector, worker

import ip_audit
import sbom_match

with database(True) as db:
    db.execute(
        "INSERT INTO sessions VALUES(?,?,?,?)",
        (store.digest("bench"), "bench", "admin", now() + 300),
    )
    db.execute(
        "INSERT OR REPLACE INTO intel(ref,updated,title,affected_range,fixed_version) VALUES(?,?,?,?,?)",
        ("CVE-2026-7777", now(), "nginx advisory", "< 1.25.0", "1.25.0"),
    )
client = app.test_client()
client.set_cookie("atlas", "bench")
rss_div = 2**10 if sys.platform == "linux" else 2**20

if "--acceptance" in sys.argv:
    from atlasec.modules.delivery import capacity

    tiers = [100, 300, 500]
    hours = 0.0
    if "--tiers" in sys.argv:
        tiers = [int(x) for x in sys.argv[sys.argv.index("--tiers") + 1].split(",") if x.strip()]
    if "--hours" in sys.argv:
        hours = float(sys.argv[sys.argv.index("--hours") + 1])
    result = capacity.run_isolated(
        "benchmark",
        {"tiers": tiers, "hours": hours, "require_24h": hours >= 24},
        timeout=max(180, int(hours * 3600 + 180)),
    )
    print(
        "AT-12 capacity state=", result["state"],
        "tiers=", [(t["targets"], t["result"]) for t in result["tiers"]],
        "unmet=", result["unmet"],
        "cpuSeconds=", result["metrics"]["cpuSeconds"],
        "peakRssMiB=", result["metrics"]["peakRssMiB"],
        "diskGrowthBytes=", result["metrics"]["diskGrowthBytes"],
        "queueLatencyMs=", result["metrics"]["queueLatencyMs"],
        "pageResponseMaxMs=", result["metrics"]["pageResponseMaxMs"],
        "missedRecords=", result["metrics"]["missedRecords"],
        "duplicateRecords=", result["metrics"]["duplicateRecords"],
        "artifact=", result["artifact"],
    )
    sys.exit(0 if result["state"] == "pass" else 2)

for size in (100, 300, 500):
    samples = []
    for _ in range(10):
        start = time.perf_counter()
        worker.sync(lambda n=size: prometheus.collect(vector(n)))
        synced = time.perf_counter()
        response = client.get("/api/state")
        end = time.perf_counter()
        assert response.status_code == 200 and len(response.json["assets"]) == size + 1
        samples.append(((synced - start) * 1000, (end - synced) * 1000))

    # Measure XFF batch ingest (500 records) & SBOM evaluation at this target scale
    with database(True) as db:
        db.execute("DELETE FROM components")
        assets_json = response.json["assets"][:size]
        t_sbom0 = time.perf_counter()
        for a in assets_json:
            db.execute(
                "INSERT OR IGNORE INTO components(asset_id,project,target,name,version,ecosystem,patch_note,source,actor,ts) VALUES(?,?,?,?,?,?,?,?,?,?)",
                (a["id"], a.get("project") or "p", a["target"], "nginx", "1.24.0", "os", "", "bench", "bench", now()),
            )
        eval_res = sbom_match.evaluate(db)
        sbom_ms = (time.perf_counter() - t_sbom0) * 1000

        batch = [
            {
                "asset_id": assets_json[0]["id"],
                "ts": now(),
                "request_id": f"bench-{size}-{i}",
                "peer": "10.0.0.2",
                "xff": "8.8.8.8, 10.0.0.2",
                "real_user_ip": "8.8.8.8",
                "client_ip": "8.8.8.8",
                "status": 200,
            }
            for i in range(size)
        ]
        t_xff0 = time.perf_counter()
        ip_audit.collect(db, batch, "bench")
        xff_ms = (time.perf_counter() - t_xff0) * 1000

    db_kb = round(store.DB.stat().st_size / 1024, 1)
    rss_mib = round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / rss_div, 1)
    print(
        f"targets={size}",
        "median sync/GET ms=",
        [round(statistics.median(s), 2) for s in zip(*samples)],
        "max ms=",
        [round(max(s), 2) for s in zip(*samples)],
        "xff_ms=",
        round(xff_ms, 2),
        "sbom_ms=",
        round(sbom_ms, 2),
        "sbom_matches=",
        len(eval_res["matches"]),
        "state_bytes=",
        len(response.data),
        "db_KiB=",
        db_kb,
        "peak_RSS_MiB=",
        rss_mib,
    )
