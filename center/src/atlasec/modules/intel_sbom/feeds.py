"""Public bulletin metadata only. No asset IDs, domains or product queries leave Atlas."""

import csv
import gzip
import io
import json
import os
import re
from datetime import UTC, date, datetime

import requests

import atlasec.core.taxonomy as layers
from atlasec.modules.monitors.checks import event
from atlasec.modules.notify.notifications import enqueue
from atlasec.modules.assets.projects import InputError
from atlasec.core.db import audit, clean, database, dump, get, merged, now, put

CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,12}")
URLS = {
    "kev": "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    "nvd": "https://services.nvd.nist.gov/rest/json/cves/2.0",
    "epss": "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz",
}
INTERVAL = {"kev": 3600, "nvd": 7200, "epss": 86400}


def enabled():
    return os.getenv("ATLAS_INTEL") == "1"


def archive_status(db):
    return get(db, "nvd_archive", {})


def plan_archive(db, days):
    state = archive_status(db)
    if type(days) != int or days not in (365, 1095, 1825, 0):
        raise InputError("回填范围无效")
    anchor = state.get("anchor") or now()
    floor = max(915148800, anchor - days * 86400) if days else 915148800
    if state.get("floor", anchor) <= floor:
        return
    if state.get("running", 0) > now():
        raise InputError("正在保存当前页，请稍后调整范围")
    state.update(
        anchor=anchor, floor=floor, end=state.get("end", anchor), days=days, active=True
    )
    put(db, "nvd_archive", state)


def status(db):
    feeds = {k: get(db, "feed_" + k, {}) for k in URLS}
    total = db.execute("SELECT COUNT(*) FROM intel").fetchone()[0]
    span = db.execute(
        "SELECT MIN(updated),MAX(updated) FROM intel"
    ).fetchone()
    last_success = max((info.get("last", 0) for info in feeds.values()), default=0)
    failures = [
        {"feed": name, "errors": info.get("errors", 0), "error": info.get("error", ""),
         "retry": info.get("retry", 0), "retryIn": max(0, info.get("retry", 0) - now())}
        for name, info in feeds.items() if info.get("errors", 0) > 0
    ]
    return {
        "allowed": enabled(),
        "archive": archive_status(db),
        "total": total,
        "unique": total,
        "range": {"from": span[0] or 0, "to": span[1] or 0},
        "lastSuccess": last_success,
        "failure": failures[0] if failures else None,
        "retryProgress": [
            {"feed": name, "errors": info.get("errors", 0), "retry": info.get("retry", 0),
             "retryIn": max(0, info.get("retry", 0) - now())}
            for name, info in feeds.items() if info.get("errors", 0) > 0 or info.get("retry", 0) > now()
        ],
        "scoredAt": {
            "epss": max((info.get("published", "") for name, info in feeds.items() if name == "epss"), default=""),
            "kev": max((info.get("published", "") for name, info in feeds.items() if name == "kev"), default=""),
            "nvd": max((info.get("published", "") for name, info in feeds.items() if name == "nvd"), default=""),
        },
        "auto": get(db, "intel_auto", False),
        "feeds": feeds,
    }


def configure(db, actor, body):
    if not enabled():
        raise InputError("部署未开启公开情报源")
    if "days" in body:
        plan_archive(db, body["days"])
        audit(db, actor, "申请 NVD 历史回填")
    elif type(body.get("auto")) is bool:
        put(db, "intel_auto", body["auto"])
        audit(db, actor, "公开情报定时同步 " + ("开启" if body["auto"] else "关闭"))
    elif body.get("sync") is True:
        for name in URLS:
            key = "feed_" + name
            info = get(db, key, {})
            if info.get("running", 0) <= now():
                info["pending"] = True
                put(db, key, info)
        audit(db, actor, "请求同步公开漏洞情报")
    else:
        raise InputError("操作无效")
    if body.get("sync") or body.get("auto"):
        plan_archive(db, 365)
    return status(db)


def claim(db, ts):
    if not enabled():
        return None
    auto = get(db, "intel_auto", False)
    if auto and not archive_status(db):
        plan_archive(db, 365)
    for name in URLS:
        if name == "nvd" and get(db, "nvd_wait", 0) > ts:
            continue
        key = "feed_" + name
        info = get(db, key, {})
        if info.get("running", 0) > ts or info.get("retry", 0) > ts:
            continue
        if info.get("pending") or (
            (auto or info.get("offset")) and info.get("next", 0) <= ts
        ):
            info.update(running=ts + 300, pending=False)
            put(db, key, info)
            if name == "nvd":
                put(db, "nvd_wait", ts + 10)
            return name
    a = archive_status(db)
    if (
        a.get("active")
        and max(a.get("retry", 0), a.get("running", 0), get(db, "nvd_wait", 0)) <= ts
    ):
        a["running"] = ts + 300
        put(db, "nvd_archive", a)
        put(db, "nvd_wait", ts + 10)
        return "archive"
    return None


def download(url, params):
    with requests.Session() as session:
        session.trust_env = False
        with session.get(
            url,
            params=params,
            timeout=(5, 25),
            stream=True,
            allow_redirects=False,
            headers={"User-Agent": "AtlasSecOps/1.5", "Accept-Encoding": "identity"},
        ) as r:
            if r.status_code != 200:
                raise ValueError()
            data = bytearray()
            for chunk in r.iter_content(65536):
                data.extend(chunk)
                if len(data) > 24 * 1024**2:
                    raise ValueError()
            return data


def valid_id(ref):
    if not CVE.fullmatch(ref):
        raise ValueError()
    return ref


def kev(raw, old_count):
    doc = json.loads(raw)
    entries = doc["vulnerabilities"]
    if not entries or doc["count"] != len(entries) or len(entries) < old_count * 0.9:
        raise ValueError()
    result = {}
    for item in entries:
        key = valid_id(item["cveID"])
        added = date.fromisoformat(item["dateAdded"]).isoformat()
        title = clean(item["vulnerabilityName"], 300)
        result[key] = (key, added, title, clean(item.get("requiredAction", ""), 400))
    if len(result) != len(entries):
        raise ValueError()
    return list(result.values()), {"published": doc["dateReleased"][:10]}


def iso(ts):
    return datetime.fromtimestamp(ts, UTC).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def nvd(raw, start, stop, offset):
    doc = json.loads(raw)
    records = doc["vulnerabilities"]
    end = offset + len(records)
    total = int(doc["totalResults"])
    if doc["startIndex"] != offset or end > total or (end < total and not records):
        raise ValueError()
    result = []
    versions = {"cvssMetricV40": "4.0", "cvssMetricV31": "3.1", "cvssMetricV30": "3.0", "cvssMetricV2": "2.0"}
    for row in records:
        c = row["cve"]
        score = None
        vector = ""
        version = ""
        severity = ""
        source = ""
        for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            metrics = c.get("metrics", {}).get(key, [])
            if metrics:
                metric = next(
                    (m for m in metrics if m.get("type") == "Primary"), metrics[0]
                )
                data = metric["cvssData"]
                score = float(data["baseScore"])
                if not 0 <= score <= 10:
                    raise ValueError()
                vector = clean(str(data.get("vectorString") or ""), 160)
                version = clean(str(data.get("version") or versions.get(key, "")), 10)
                severity = clean(str(data.get("baseSeverity") or metric.get("baseSeverity") or ""), 20)
                source = clean(str(metric.get("source") or "NVD"), 80)
                break
        cpes = []
        for conf in c.get("configurations") or []:
            for node in conf.get("nodes") or []:
                for match in node.get("cpeMatch") or []:
                    criteria = match.get("criteria")
                    if isinstance(criteria, str) and criteria not in cpes:
                        cpes.append(criteria)
                    if len(cpes) >= 50:
                        break
        summary = next(
            (x["value"] for x in c.get("descriptions", []) if x["lang"] == "en"), ""
        )
        result.append(
            (
                valid_id(c["id"]),
                clean(summary, 480),
                c["lastModified"],
                score,
                int(c["vulnStatus"] == "Rejected"),
                vector,
                version,
                severity,
                source,
                json.dumps(cpes, ensure_ascii=False),
            )
        )
    more = end < total
    return result, {
        "cursor": start if more else stop,
        "stop": stop if more else 0,
        "offset": end if more else 0,
        "published": iso(stop),
        "next": now() + 10 if more else now() + INTERVAL["nvd"],
    }


def epss(raw, refs):
    with gzip.GzipFile(fileobj=io.BytesIO(raw)) as f:
        data = f.read(40 * 1024**2 + 1)
    if len(data) > 40 * 1024**2:
        raise ValueError()
    stream = io.TextIOWrapper(io.BytesIO(data), encoding="utf-8-sig")
    header = stream.readline()
    match = re.search(r"score_date:\s*(\d{4}-\d{2}-\d{2})", header)
    if not match:
        raise ValueError()
    stamp = date.fromisoformat(match[1]).isoformat()
    reader = csv.reader(stream)
    if next(reader)[:2] != ["cve", "epss"]:
        raise ValueError()
    result = []
    count = 0
    for row in reader:
        key = valid_id(row[0])
        score = float(row[1])
        if not 0 <= score <= 1:
            raise ValueError()
        count += 1
        if key in refs:
            result.append((score, stamp, key))
    if count < 10000:
        raise ValueError()
    return result, {"published": stamp}


def fetch(name, info):
    params = {}
    if name == "nvd":
        start = info.get("cursor", now() - 86400)
        stop = info.get("stop") or min(now(), start + 30 * 86400)
        offset = info.get("offset", 0)
        params = {
            "lastModStartDate": iso(max(0, start - 60)),
            "lastModEndDate": iso(stop),
            "startIndex": offset,
            "resultsPerPage": 500,
        }
    raw = download(URLS[name], params)
    if name == "nvd":
        return nvd(raw, start, stop, offset)
    if name == "kev":
        return kev(raw, info.get("count", 0))
    with database() as db:
        refs = {
            r[0] for r in db.execute("SELECT ref FROM intel WHERE ref LIKE 'CVE-%'")
        }
    return epss(raw, refs)


def apply(db, name, data, ts):
    if name == "kev":
        db.execute("CREATE TEMP TABLE membership(ref TEXT PRIMARY KEY)")
        db.executemany("INSERT INTO membership VALUES(?)", [(r[0],) for r in data])
        newly_listed = list(
            db.execute("""SELECT e.* FROM exposure e JOIN membership USING(ref)
            JOIN intel i USING(ref) WHERE i.kev_date IS NULL AND i.withdrawn=0
            AND e.status IN ('suspected','confirmed','mitigated')""")
        )
        if newly_listed:
            current = {a["id"]: a for a in merged(db)}
            alerts = []
            for r in newly_listed:
                a = current.get(r["asset_id"])
                if (
                    not a
                    or a.get("enabled") is False
                    or a.get("project") != r["project"]
                ):
                    continue
                ident = dump([a["id"], r["ref"], r["component"]])
                alert = event(
                    a,
                    "漏洞报告",
                    f"{r['ref']} · {r['component']} · 新增 KEV 记录，请复核",
                    ident,
                    source="inventory",
                )
                alert["severity"] = "critical"
                alerts.append(alert)
            enqueue(db, alerts)
        db.execute(
            "UPDATE intel SET kev_date=NULL,kev_title=NULL,kev_action=NULL,updated=? WHERE kev_date IS NOT NULL AND ref NOT IN (SELECT ref FROM membership)",
            (ts,),
        )
        db.executemany(
            """INSERT INTO intel(ref,kev_date,kev_title,kev_action,updated) VALUES(?,?,?,?,?)
          ON CONFLICT(ref) DO UPDATE SET kev_date=excluded.kev_date,kev_title=excluded.kev_title,
          kev_action=excluded.kev_action,updated=excluded.updated
          WHERE kev_date IS NOT excluded.kev_date OR kev_title IS NOT excluded.kev_title OR kev_action IS NOT excluded.kev_action""",
            [(*r, ts) for r in data],
        )
    elif name == "nvd":
        from atlasec.modules.delivery import intel_explain

        history = []
        for r in data:
            old_row = db.execute(
                "SELECT withdrawn,cvss,cvss_vector,cvss_version,cvss_source,severity,cpe,affected_range,fixed_version FROM intel WHERE ref=?",
                (r[0],),
            ).fetchone()
            history.append((r[0], old_row, r))
        db.executemany(
            """INSERT INTO intel(ref,nvd_title,nvd_at,cvss,withdrawn,cvss_vector,cvss_version,cvss_source,severity,cpe,updated)
           VALUES(?,?,?,?,?,?,?,?,?,?,?)
           ON CONFLICT(ref) DO UPDATE SET nvd_title=excluded.nvd_title,nvd_at=excluded.nvd_at,
           cvss=excluded.cvss,withdrawn=excluded.withdrawn,cvss_vector=excluded.cvss_vector,
           cvss_version=excluded.cvss_version,cvss_source=excluded.cvss_source,
           severity=excluded.severity,cpe=excluded.cpe,updated=excluded.updated
           WHERE nvd_at IS NULL OR nvd_at<excluded.nvd_at""",
            [(r[0], r[1], r[2], r[3], r[4], r[5], r[6], r[7], r[8], r[9], ts) for r in data],
        )
        for ref, old_row, r in history:
            if not old_row:
                continue
            before = {
                "withdrawn": old_row["withdrawn"],
                "cvss": old_row["cvss"],
                "cvssVector": old_row["cvss_vector"],
                "severity": old_row["severity"],
                "affectedRange": old_row["affected_range"],
                "fixedVersion": old_row["fixed_version"],
            }
            after = {
                "withdrawn": r[4],
                "cvss": r[3],
                "cvssVector": r[5],
                "severity": r[7],
                "affectedRange": old_row["affected_range"],
                "fixedVersion": old_row["fixed_version"],
            }
            action = None
            if int(old_row["withdrawn"] or 0) != int(r[4]):
                action = "withdrawn" if r[4] else "reinstated"
            elif old_row["cvss"] != r[3] or old_row["cvss_vector"] != r[5]:
                action = "corrected"
            if action:
                intel_explain.record_history(db, ref, action, before, after, "feed:nvd")

    else:
        db.execute("UPDATE intel SET epss=NULL,epss_date=NULL WHERE epss IS NOT NULL")
        db.executemany("UPDATE intel SET epss=?,epss_date=? WHERE ref=?", data)


def index_page(db, data):
    for item in data:
        layers.classify(db, item[0])


def backfill():
    with database() as db:
        a = archive_status(db)
    if not a.get("active"):
        return
    end = a["end"]
    start = a.get("start") or max(a["floor"], end - 30 * 86400)
    offset = a.get("offset", 0)
    try:
        payload = download(
            URLS["nvd"],
            {
                "pubStartDate": iso(start),
                "pubEndDate": iso(end),
                "startIndex": offset,
                "resultsPerPage": 500,
            },
        )
        data, page = nvd(payload, start, end, offset)
        more = page["offset"]
        with database(True) as db:
            if archive_status(db) != a:
                return
            apply(db, "nvd", data, now())
            index_page(db, data)
            a.update(
                count=a.get("count", 0) + len(data),
                start=start if more else 0,
                end=end if more else start,
                offset=more,
                active=bool(more or start > a["floor"]),
                running=0,
                last=now(),
                retry=now() + 10,
                errors=0,
            )
            put(db, "nvd_archive", a)
    except Exception:  # noqa: BLE001 - preserve last committed cursor
        with database(True) as db:
            if archive_status(db) == a:
                errors = a.get("errors", 0) + 1
                a.update(
                    errors=errors,
                    running=0,
                    retry=now() + min(3600, 60 * 2 ** min(6, errors - 1)),
                )
                put(db, "nvd_archive", a)


def run(name):
    if name == "archive":
        return backfill()
    key = "feed_" + name
    with database() as db:
        info = get(db, key, {})
    try:
        data, extra = fetch(name, info)
        if name != "nvd" and extra["published"] < info.get("published", ""):
            raise ValueError()
        ts = now()
        with database(True) as db:
            apply(db, name, data, ts)
            if name in ("nvd", "kev"):
                index_page(db, data)
            info.update(
                running=0,
                last=ts,
                count=len(data),
                errors=0,
                error="",
                retry=ts + (10 if extra.get("offset") else 60),
                next=ts + INTERVAL[name],
            )
            info.update(extra)
            put(db, key, info)
    except Exception:  # noqa: BLE001 - preserve the previous snapshot on any feed error
        with database(True) as db:
            errors = info.get("errors", 0) + 1
            retry = now() + min(3600, 60 * 2 ** min(6, errors - 1))
            info.update(running=0, errors=errors, next=retry, retry=retry, error="同步失败，保留上次有效快照")
            put(db, key, info)
