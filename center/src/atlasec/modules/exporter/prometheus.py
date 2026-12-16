import json
import math
import os
from urllib.parse import urlsplit

import requests

from atlasec.core.db import clean, digest, dimensions, dump

# Fixed queries only. No client-provided PromQL or exporter URLs.
QUERIES = {
    "probes": '{__name__=~"probe_.*|up"}',
    "availability": "avg_over_time(probe_success[1h]) * 100",
    "cpu": '100 - avg by(job,instance) (rate(node_cpu_seconds_total{mode="idle"}[5m])) * 100',
    "memory": "100 * (1 - node_memory_MemAvailable_bytes / node_memory_MemTotal_bytes)",
    "load": "node_load1",
}
METRICS = {
    "probe_success": "ok",
    "up": "up",
    "probe_http_status_code": "status",
    "probe_http_redirects": "redirects",
    "probe_duration_seconds": "ms",
    "probe_dns_lookup_time_seconds": "dns",
    "probe_http_version": "http",
    "probe_ssl_earliest_cert_expiry": "expiry",
    "availability": "availability",
    "cpu": "cpu",
    "memory": "memory",
    "load": "load",
}


def endpoints():
    configured = [
        os.getenv("PROM_URL", ""),
        *os.getenv("PROM_ALLOWED_URLS", "").split(","),
    ]
    result = []
    for raw in configured:
        url = raw.strip().rstrip("/")
        if not url:
            continue
        parsed = urlsplit(url)
        if (
            parsed.scheme in ("http", "https")
            and parsed.hostname
            and parsed.username is None
            and not parsed.query
            and not parsed.fragment
            and "\\" not in url
            and url not in result
        ):
            result.append(url)
    return result


def request_data(base, resource, params):
    if base not in endpoints() or resource not in ("query", "targets"):
        raise ValueError("数据源未获授权")
    headers = {}
    if os.getenv("PROM_TOKEN") and base == os.getenv("PROM_URL", "").rstrip("/"):
        headers["Authorization"] = "Bearer " + os.environ["PROM_TOKEN"]
    with requests.Session() as session:
        session.trust_env = False
        with session.get(
            base + "/api/v1/" + resource,
            params=params,
            timeout=(3, 8),
            headers=headers,
            stream=True,
            allow_redirects=False,
            verify=os.getenv("PROM_CA") or True,
        ) as resp:
            if resp.status_code != 200:
                raise ValueError("查询失败")
            data = bytearray()
            for chunk in resp.iter_content(65536):
                data.extend(chunk)
                if len(data) > 24 * 1024 * 1024:
                    raise ValueError("数据源响应超限")
    result = json.loads(data)
    if result.get("status") != "success":
        raise ValueError("查询失败")
    return result["data"]


def query(expr, base=None):
    data = request_data(
        base or os.environ["PROM_URL"].rstrip("/"),
        "query",
        {"query": expr, "timeout": "6s"},
    )
    if data["resultType"] != "vector":
        raise ValueError("无有效向量")
    return data["result"]


def collect(fetch=query):
    targets = {}
    warnings = []
    by_pair = {}
    for q, expr in QUERIES.items():
        try:
            vector = fetch(expr)
        except Exception:
            if q == "probes":
                raise
            warnings.append(q)
            continue
        for sample in vector:
            labels = sample["metric"]
            name = labels.get("__name__", "") if q == "probes" else q
            ts, v = sample["value"]
            val = float(v)
            if not labels.get("instance") or not math.isfinite(val):
                continue
            key = "p-" + digest(dump([labels.get("job", ""), labels["instance"]]))[:24]
            # Distinguish multiple label sets on the same job/instance. Node aggregates
            # contain no extra dimensions, so attach them after matching the pair.
            if q in ("cpu", "memory", "load"):
                for row in by_pair.get(key, []):
                    row[q] = val
                continue
            ident = {
                k: v
                for k, v in labels.items()
                if k
                in (
                    "job",
                    "instance",
                    "company",
                    "org",
                    "project",
                    "team",
                    "category",
                    "group",
                    "type",
                    "module",
                    "env",
                    "environment",
                    "name",
                    "service",
                    "idc",
                    "region",
                    "cluster",
                    "probe",
                    "node",
                )
            }
            ident_key = "p-" + digest(dump(ident))[:24]
            if ident_key not in targets:
                targets[ident_key] = dict(
                    dimensions(labels), ts=0, kind="prom", extra={}
                )
                by_pair.setdefault(key, []).append(targets[ident_key])
            row = targets[ident_key]
            if name in ("up", "probe_success"):
                row["ts"] = max(row["ts"], int(ts))
            if name in METRICS:
                field = METRICS[name]
                row[field] = val * 1000 if field in ("ms", "dns") else val
            elif name == "probe_tls_version_info" and val == 1:
                row["tls"] = clean(labels.get("version", ""), 24)
            elif labels.get("phase") and name.endswith("_duration_seconds"):
                row["extra"][clean(labels["phase"], 40)] = round(val * 1000, 3)
            elif len(row["extra"]) < 64 and name.startswith("probe_"):
                row["extra"][clean(name, 100)] = val
    for r in targets.values():
        if "ok" not in r and any(k in r for k in ("cpu", "memory", "load")):
            r["kind"] = "node"
        if r.get("up") == 0:
            r["ok"] = None
    return targets, warnings
