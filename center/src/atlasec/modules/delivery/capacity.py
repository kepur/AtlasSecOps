"""AT-12 single-host capacity acceptance (100 / 300 / 500 synthetic targets).

Measures CPU, memory, disk growth, queue latency, page response, missed and
duplicate records per tier. The highest tier requires a 24-hour sustained run
to pass acceptance; shorter runs are reported as unmet with explicit reasons.
"""

import json
import os
import resource
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from atlasec.modules.delivery.common import json_load
from atlasec.core import db as core_db
from atlasec.core.db import audit, database, digest, dump, now

DEFAULT_TIERS = (100, 300, 500)
LIMITS = {
    "syncMaxMs": 5000.0,
    "pageMaxMs": 3000.0,
    "queueMaxMs": 5000.0,
    "rssMiB": 8192.0,
    "missedRecords": 0,
    "duplicateRecords": 0,
}
RSS_DIV = 2**10 if sys.platform == "linux" else 2**20


def _vector(n):
    from atlasec.modules.exporter import prometheus
    from atlasec.core.db import now as ts_now

    def fetch(expr):
        key = next(k for k, v in prometheus.QUERIES.items() if v == expr)
        if key in ("load", "cpu", "memory"):
            return [{"metric": {"instance": "host:9100", "job": "node"}, "value": [ts_now(), "1"]}]
        series = (
            {
                "up": 1,
                "probe_success": 1,
                "probe_duration_seconds": 0.12,
                "probe_dns_lookup_time_seconds": 0.05,
                "probe_http_status_code": 200,
                "probe_http_redirects": 1,
                "probe_http_version": 2,
                "probe_ssl_earliest_cert_expiry": ts_now() + 86400 * 20,
                "probe_tls_version_info": 1,
                "probe_http_duration_seconds": 0.03,
                "probe_custom_metric": 2,
            }
            if key == "probes"
            else {"": 99.9}
        )
        out = []
        for i in range(n):
            for name, value in series.items():
                labels = {
                    "job": "probe-" + str(i % 3),
                    "instance": f"https://host{i}.example.org/health",
                    "project": "容量验收",
                    "group": "http",
                    "idc": "DC01",
                }
                if name == "probe_tls_version_info":
                    labels["version"] = "TLS 1.3"
                if name == "probe_http_duration_seconds":
                    labels["phase"] = "connect"
                out.append(
                    {
                        "metric": dict(labels, __name__=name),
                        "value": [ts_now(), str(value)],
                    }
                )
        if key == "probes":
            out.append(
                {
                    "metric": {"instance": "host:9100", "job": "node", "__name__": "up"},
                    "value": [ts_now(), "1"],
                }
            )
        return out

    return fetch


def _client(actor):
    from atlasec.main import app
    from atlasec.core.db import digest as dg

    token = "capacity-" + digest(f"{actor}-{now()}")[:16]
    with database(True) as db:
        db.execute(
            "INSERT OR REPLACE INTO sessions VALUES(?,?,?,?)",
            (dg(token), actor, "admin", now() + 3600),
        )
    client = app.test_client()
    client.set_cookie("atlas", token)
    return client


def _db_bytes():
    try:
        return core_db.DB.stat().st_size if core_db.DB.exists() else 0
    except OSError:
        return 0


def _queue_latency_ms(db, tag):
    started = time.perf_counter()
    jid = db.execute(
        """INSERT INTO delivery_jobs(ts,actor,project,kind,state,dedupe,total,done,failed,skipped,attempts,paused,next_run_at,asset_ids,payload,result,error,updated)
           VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
        (now(), "capacity", "容量验收", "capacity_probe", "queued", tag, 1, 0, 0, 0, 1, 0, now(), "[]", "{}", "{}", "", now()),
    ).lastrowid
    db.execute(
        "SELECT id FROM delivery_jobs WHERE state='queued' AND project='容量验收' ORDER BY id LIMIT 1"
    ).fetchone()
    elapsed = (time.perf_counter() - started) * 1000
    db.execute("DELETE FROM delivery_jobs WHERE id=?", (jid,))
    return round(elapsed, 3)


def _cycle(client, size, tag):
    import atlasec.modules.exposure.baseline as baseline_audit
    import atlasec.modules.exposure.ip_audit as ip_audit
    import atlasec.modules.intel_sbom.sbom as sbom_match
    from atlasec.core.db import config, now as ts_now
    from atlasec.modules.exporter import prometheus
    from atlasec.modules.assets import projects as projects_mod
    from atlasec.modules.delivery import onboarding
    import atlasec.worker as worker

    db_before = _db_bytes()
    cpu0 = time.process_time()
    t0 = time.perf_counter()
    worker.sync(lambda n=size: prometheus.collect(_vector(n)))
    sync_ms = (time.perf_counter() - t0) * 1000
    p0 = time.perf_counter()
    response = client.get("/api/state")
    page_ms = (time.perf_counter() - p0) * 1000
    errors = []
    if response.status_code != 200:
        errors.append(f"/api/state 返回 {response.status_code}")
    assets = response.json.get("assets", []) if response.status_code == 200 else []
    expected_assets = len(prometheus.collect(_vector(size))[0])
    observed_assets = len(assets)
    missed = max(0, expected_assets - observed_assets)
    asset_ids = [a["id"] for a in assets]
    duplicates = max(0, len(asset_ids) - len(set(asset_ids)))
    with database(True) as db:
        queue_ms = _queue_latency_ms(db, tag)
        # XFF batch (200 unique records) and duplicate re-import check
        now_ts = ts_now()
        asset_id = asset_ids[0] if asset_ids else "missing"
        batch = [
            {
                "asset_id": asset_id,
                "ts": now_ts,
                "request_id": f"{tag}-{i}",
                "peer": "10.0.0.2",
                "xff": "8.8.8.8, 10.0.0.2",
                "real_user_ip": "8.8.8.8",
                "client_ip": "8.8.8.8",
                "status": 200,
                "method": "GET",
                "uri": "/",
            }
            for i in range(200)
        ]
        x0 = time.perf_counter()
        try:
            ip_audit.collect(db, batch, "capacity")
            xff_ms = (time.perf_counter() - x0) * 1000
            count1 = db.execute("SELECT COUNT(*) FROM xff_evidence").fetchone()[0]
            ip_audit.collect(db, batch, "capacity")
            count2 = db.execute("SELECT COUNT(*) FROM xff_evidence").fetchone()[0]
            duplicate_records = max(0, count2 - count1) + duplicates
        except Exception as exc:  # noqa: BLE001
            xff_ms = (time.perf_counter() - x0) * 1000
            duplicate_records = duplicates
            errors.append("XFF 导入失败: " + str(exc)[:80])
        # SBOM evaluation at this scale
        db.execute("DELETE FROM components")
        for aid in asset_ids[: min(size, 50)]:
            db.execute(
                "INSERT OR IGNORE INTO components(asset_id,project,target,name,version,ecosystem,patch_note,source,actor,ts) VALUES(?,?,?,?,?,?,?,?,?,?)",
                (aid, "容量验收", f"https://{aid}.example.org/", "nginx", "1.24.0", "os", "", "capacity", "capacity", ts_now()),
            )
        s0 = time.perf_counter()
        sbom_match.evaluate(db)
        sbom_ms = (time.perf_counter() - s0) * 1000
        # Simulated queue start (kept lightweight: only for a synthetic authorized asset when available)
        try:
            _, cfg_assets = config(db)
            probe_assets = [k for k, a in cfg_assets.items() if a.get("project") == "容量验收" and a.get("managed")]
            if probe_assets:
                onboarding.tick(db)
        except Exception:  # noqa: BLE001
            pass
    cpu = time.process_time() - cpu0
    db_growth = max(0, _db_bytes() - db_before)
    rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / RSS_DIV
    return {
        "syncMs": round(sync_ms, 2),
        "pageMs": round(page_ms, 2),
        "xffMs": round(xff_ms, 2),
        "sbomMs": round(sbom_ms, 2),
        "queueLatencyMs": queue_ms,
        "cpuSeconds": round(cpu, 3),
        "diskGrowthBytes": db_growth,
        "rssMiB": round(rss, 1),
        "missedRecords": missed,
        "duplicateRecords": duplicate_records,
        "errors": errors,
        "observedAssets": observed_assets,
        "expectedAssets": expected_assets,
    }


def _summarize(samples, targets, duration, require_24h, highest):
    def med(key):
        return round(statistics.median(s[key] for s in samples), 2)

    def mx(key):
        return round(max(s[key] for s in samples), 2)

    item = {
        "targets": targets,
        "samples": len(samples),
        "syncMedianMs": med("syncMs"),
        "syncMaxMs": mx("syncMs"),
        "pageMedianMs": med("pageMs"),
        "pageMaxMs": mx("pageMs"),
        "xffMs": med("xffMs"),
        "sbomMs": med("sbomMs"),
        "queueLatencyMs": mx("queueLatencyMs"),
        "cpuSeconds": round(sum(s["cpuSeconds"] for s in samples), 3),
        "diskGrowthBytes": max(s["diskGrowthBytes"] for s in samples),
        "rssMiB": max(s["rssMiB"] for s in samples),
        "missedRecords": sum(s["missedRecords"] for s in samples),
        "duplicateRecords": sum(s["duplicateRecords"] for s in samples),
        "errors": [e for s in samples for e in s["errors"]],
    }
    reasons = []
    if item["syncMaxMs"] > LIMITS["syncMaxMs"]:
        reasons.append(f"采集同步最大耗时 {item['syncMaxMs']}ms 超过 {LIMITS['syncMaxMs']}ms")
    if item["pageMaxMs"] > LIMITS["pageMaxMs"]:
        reasons.append(f"页面响应最大耗时 {item['pageMaxMs']}ms 超过 {LIMITS['pageMaxMs']}ms")
    if item["queueLatencyMs"] > LIMITS["queueMaxMs"]:
        reasons.append(f"队列延迟 {item['queueLatencyMs']}ms 超过 {LIMITS['queueMaxMs']}ms")
    if item["rssMiB"] > LIMITS["rssMiB"]:
        reasons.append(f"峰值内存 {item['rssMiB']}MiB 超过 {LIMITS['rssMiB']}MiB")
    if item["missedRecords"] > 0:
        reasons.append(f"漏报/漏记 {item['missedRecords']} 条")
    if item["duplicateRecords"] > 0:
        reasons.append(f"重复记录 {item['duplicateRecords']} 条")
    if item["errors"]:
        reasons.append("执行错误：" + "；".join(item["errors"][:3]))
    if highest and require_24h and duration < 24 * 3600:
        reasons.append(f"最高档持续 {duration / 3600:.2f} 小时，未达 24 小时验收要求")
    item["reasons"] = reasons
    item["result"] = "pass" if not reasons else "unmet"
    return item


def run_local(actor, b, client=None):
    """Run capacity tiers in the current (disposable) state and persist the result."""
    tiers = b.get("tiers") or list(DEFAULT_TIERS)
    try:
        tiers = sorted({int(t) for t in tiers})
    except (TypeError, ValueError):
        raise ValueError("目标档位无效")
    if not tiers or any(t < 1 or t > 1000 for t in tiers):
        raise ValueError("目标档位需在 1–1000 之间")
    duration = int(b.get("duration_seconds") or 0)
    if b.get("hours"):
        duration = int(float(b["hours"]) * 3600)
    duration = max(0, min(duration, 24 * 3600))
    require_24h = b.get("require_24h", True) is not False
    interval = float(b.get("interval", 0.05 if duration < 5 else 1.0))
    client = client or _client(actor)
    started = time.time()
    samples = {t: [] for t in tiers}
    errors = []
    cycle = 0
    try:
        if duration <= 0:
            for t in tiers:
                samples[t].append(_cycle(client, t, f"cap{t}-{cycle}"))
                cycle += 1
        else:
            while time.time() - started < duration:
                for t in tiers:
                    samples[t].append(_cycle(client, t, f"cap{t}-{cycle}"))
                    cycle += 1
                if time.time() - started < duration:
                    time.sleep(min(interval, max(0.0, duration - (time.time() - started))))
    except Exception as exc:  # noqa: BLE001
        errors.append(str(exc)[:200])
    elapsed = int(max(1, round(time.time() - started)))
    tier_rows = []
    for idx, t in enumerate(tiers):
        if not samples[t]:
            tier_rows.append({"targets": t, "result": "unmet", "reasons": errors or ["未采集到样本"], "samples": 0})
            continue
        tier_rows.append(
            _summarize(samples[t], t, elapsed, require_24h, idx == len(tiers) - 1)
        )
    unmet = [
        {"targets": t["targets"], "reasons": t.get("reasons", [])}
        for t in tier_rows
        if t.get("result") != "pass"
    ]
    metrics = {
        "tiers": tier_rows,
        "unmet": unmet,
        "durationSeconds": elapsed,
        "limits": LIMITS,
        "require24h": require_24h,
        "cpuSeconds": round(sum(t.get("cpuSeconds", 0) for t in tier_rows), 3),
        "peakRssMiB": max((t.get("rssMiB", 0) for t in tier_rows), default=0),
        "diskGrowthBytes": max((t.get("diskGrowthBytes", 0) for t in tier_rows), default=0),
        "queueLatencyMs": max((t.get("queueLatencyMs", 0) for t in tier_rows), default=0),
        "pageResponseMaxMs": max((t.get("pageMaxMs", 0) for t in tier_rows), default=0),
        "missedRecords": sum(t.get("missedRecords", 0) for t in tier_rows),
        "duplicateRecords": sum(t.get("duplicateRecords", 0) for t in tier_rows),
        "errors": errors,
    }
    state = "pass" if not unmet and not errors else "partial"
    artifact_path = ""
    try:
        directory = core_db.STATE / "capacity"
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        path = directory / f"capacity_{now()}.json"
        path.write_text(dump(metrics), encoding="utf-8")
        artifact_path = str(path)
    except OSError:
        artifact_path = ""
    with database(True) as db:
        rid = db.execute(
            """INSERT INTO capacity_runs(ts,actor,tier,targets,duration_seconds,state,metrics,artifact)
               VALUES(?,?,?,?,?,?,?,?)""",
            (
                now(),
                actor,
                len(tiers),
                tiers[-1],
                elapsed,
                state,
                dump(metrics),
                artifact_path,
            ),
        ).lastrowid
        audit(db, actor, f"容量验收 #{rid} · 档位 {tiers} · 持续 {elapsed}s · {state}")
    return {
        "id": rid,
        "state": state,
        "durationSeconds": elapsed,
        "tiers": tier_rows,
        "unmet": unmet,
        "metrics": metrics,
        "artifact": artifact_path,
    }


def run_isolated(actor, b, timeout=600):
    """Run capacity acceptance in a temporary state directory so samples never pollute production."""
    src = str(Path(__file__).resolve().parents[3])
    with tempfile.TemporaryDirectory() as tmp:
        env = {
            **os.environ,
            "ATLAS_STATE": tmp,
            "ATLAS_CHECKS": "0",
            "ATLAS_SITE_CHECKS": "0",
            "ATLAS_LIVE": "0",
            "ATLAS_INTEL": "0",
            "LOCAL_LOGIN": "1",
            "PROM_URL": "",
            "PYTHONPATH": src + (os.pathsep + os.environ["PYTHONPATH"] if os.environ.get("PYTHONPATH") else ""),
        }
        payload = json.dumps({"actor": actor, "args": b})
        proc = subprocess.run(
            [sys.executable, "-m", "atlasec.modules.delivery.capacity", "--isolated-run"],
            input=payload,
            capture_output=True,
            text=True,
            env=env,
            timeout=timeout,
        )
        if proc.returncode != 0:
            raise RuntimeError("容量验收执行失败：" + (proc.stderr or proc.stdout)[-300:])
        lines = [line for line in proc.stdout.splitlines() if line.strip()]
        if not lines:
            raise RuntimeError("容量验收无输出")
        result = json.loads(lines[-1])
        # Keep the deliverable artifact after the temporary state directory is removed.
        artifact = result.get("artifact")
        if artifact and Path(artifact).is_file():
            try:
                target_dir = core_db.STATE / "capacity"
                target_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
                target = target_dir / f"capacity_isolated_{now()}.json"
                shutil.copyfile(artifact, target)
                result["artifact"] = str(target)
            except OSError:
                pass
        return result


def latest(db):
    row = db.execute("SELECT * FROM capacity_runs ORDER BY id DESC LIMIT 1").fetchone()
    if not row:
        return None
    item = dict(row)
    item["metrics"] = json_load(item.get("metrics"), {})
    return item


def _parse_cli(argv):
    opts = {"tiers": list(DEFAULT_TIERS), "hours": 0.0, "require_24h": True, "local": False}
    i = 0
    while i < len(argv):
        arg = argv[i]
        if arg == "--tiers" and i + 1 < len(argv):
            opts["tiers"] = [int(x) for x in argv[i + 1].split(",") if x.strip()]
            i += 2
            continue
        if arg == "--hours" and i + 1 < len(argv):
            opts["hours"] = float(argv[i + 1])
            i += 2
            continue
        if arg == "--duration" and i + 1 < len(argv):
            opts["duration_seconds"] = int(float(argv[i + 1]))
            i += 2
            continue
        if arg == "--local":
            opts["local"] = True
        elif arg == "--no-require-24h":
            opts["require_24h"] = False
        i += 1
    return opts


def _main():
    if "--isolated-run" in sys.argv:
        payload = json.loads(sys.stdin.read() or "{}")
        actor = payload.get("actor", "capacity")
        args = payload.get("args", {})
        result = run_local(actor, args)
        print(json.dumps(result, ensure_ascii=False))
        return
    opts = _parse_cli(sys.argv[1:])
    payload = {
        "tiers": opts["tiers"],
        "hours": opts["hours"],
        "require_24h": opts["require_24h"],
    }
    if "duration_seconds" in opts:
        payload["duration_seconds"] = opts["duration_seconds"]
    if opts["local"]:
        result = run_local("capacity-cli", payload)
    else:
        timeout = max(120, int(opts["hours"] * 3600 + 180))
        result = run_isolated("capacity-cli", payload, timeout=timeout)
    print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    _main()
