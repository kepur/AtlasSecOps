"""Who returned a 403, read from records that already exist. No outbound I/O.

Log records of one request are joined by project, asset, origin and request ID.
A layer is named only when the records themselves show it. One record is never
enough for a conclusion about a site, and a missing application log is reported
as a gap, never as "the request did not arrive".

The platform's own checks see responses from the outside only. What their
headers show is returned separately as a hint and never counted as a conclusion.
"""

import json
import re

from atlasec.core.db import merged, rows

DENIED = 403
MAX_ROWS = 5000
MAX_GROUPS = 50
MAX_EXAMPLES = 5
MAX_HINTS = 2000
# Same limit as the trace and evidence joins elsewhere.
SKEW = 120

DECIDED = ("cdn", "gateway", "upstream", "app")
# The one next step a group offers is the first of these among its most common gaps.
GAPS = ("conflict", "rid", "gateway", "upstream", "app", "edge")
IDENTITY_GAPS = ("log", "xff", "peer", "policy", "app")

CDN_HEADERS = (
    ("cf-ray", "Cloudflare"),
    ("eo-log-uuid", "EdgeOne"),
    ("ali-swift-global-savetime", "Alibaba Cloud CDN"),
    ("x-amz-cf-id", "CloudFront"),
    ("fastly-debug-digest", "Fastly"),
    ("x-azure-ref", "Azure Front Door"),
    ("x-ws-request-id", "Wangsu CDN"),
)
# A CDN also writes Via. Only another hop's name says something about what is behind it.
_CDN_VIA = re.compile(r"cloudflare|cloudfront|varnish|fastly|akamai|cdn|cache|ens-|kunlun", re.I)


def _last_status(raw):
    """Final upstream status of a possibly retried request."""
    values = re.findall(r"[1-5]\d\d", str(raw or ""))
    return int(values[-1]) if values else None


def judge(r):
    """Return (layer, reason, gap) for one request. ``layer`` is "" when undecided."""
    if r["conflict"]:
        return "", "conflict", "conflict"
    if not r["rid"]:
        return "", "no_rid", "rid"
    app, gateway, edge = r["app"], r["gateway"], r["edge"]
    upstream = r["upstream"]
    if r["seen"] and r["no_upstream"]:
        return "", "conflict", "conflict"
    if app == DENIED:
        if upstream not in (None, DENIED):
            return "", "conflict", "conflict"
        return "app", "app_log", ""
    if gateway == DENIED:
        if app is not None:
            # The proxy got a 403 from behind while the application logged something else.
            return ("", "conflict", "conflict") if upstream == DENIED else ("gateway", "app_differs", "")
        if upstream == DENIED:
            return "upstream", "upstream_denied", "app"
        if upstream is not None:
            return "gateway", "upstream_differs", ""
        if r["no_upstream"]:
            return "gateway", "not_forwarded", ""
        return "", "no_upstream_status", "upstream"
    if edge == DENIED:
        if r["cache"] == "hit":
            return "cdn", "cached", ""
        if gateway is not None:
            return "cdn", "gateway_differs", ""
        return "", "edge_only", "gateway"
    return "", "client_only", "gateway" if edge is not None else "edge"


def _identity(info):
    """Client address as the application saw it, against the trusted-proxy chain."""
    if info is None:
        return "unknown", "log"
    if info.get("app") == "一致":
        return "match", ""
    if info.get("app") == "不一致":
        return "mismatch", ""
    gaps = info.get("gaps") or []
    if "缺 XFF" in gaps:
        return "unknown", "xff"
    if info.get("missingPeer"):
        return "unknown", "peer"
    if info.get("missingPolicy"):
        return "unknown", "policy"
    return "unknown", "app"


def _scope(start, end, project, asset):
    where, args = "ts BETWEEN ? AND ?", [start, end]
    for field, value in (("project", project), ("asset_id", asset)):
        if value:
            where += f" AND {field}=?"
            args.append(value)
    return where, args


def _blank(key, ts):
    asset_id, project, origin, rid = key
    return {
        "asset_id": asset_id, "project": project, "origin": origin, "rid": rid, "ts": ts,
        "client": None, "edge": None, "gateway": None, "app": None, "upstream": None,
        "cache": "", "seen": False, "no_upstream": False, "conflict": False, "info": None,
    }


def _from_trace(row):
    parts = json.loads(row["parts"])
    record = _blank((row["asset_id"], row["project"], row["origin"], row["rid"]), row["ts"])
    for layer in ("client", "edge", "gateway", "app"):
        record[layer] = parts.get(layer, {}).get("status")
    record["upstream"] = parts.get("gateway", {}).get("upstream_status")
    record["cache"] = parts.get("edge", {}).get("cache") or ""
    record["seen"] = "app" in parts
    record["conflict"] = bool(row["conflict"])
    record["target"] = row["target"]
    return record


def _add_proxy(record, row, forwards):
    """Merge one reverse-proxy log line into the request it belongs to."""
    info = json.loads(row["detail"])
    status, upstream = row["status"], _last_status(info.get("upstream"))
    if "同编号证据冲突" in (info.get("review") or []):
        record["conflict"] = True
    for field, value in (("gateway", status), ("upstream", upstream)):
        if record[field] is None:
            record[field] = value
        elif value is not None and record[field] != value:
            record["conflict"] = True
    # An empty upstream column proves something only where that column is really collected.
    record["no_upstream"] = bool(
        record["upstream"] is None and info.get("upstreamEmpty")
        and (row["asset_id"], row["project"], row["origin"]) in forwards
    )
    record["info"] = info
    record["target"] = row["target"]


def _requests(db, start, end, project, asset):
    """Every logged request in scope whose final answer may have been a 403."""
    where, args = _scope(start, end, project, asset)
    found, loose, matched = {}, [], []
    traces = rows(
        db,
        f"""SELECT * FROM access_traces WHERE {where} AND {DENIED} IN (
        json_extract(parts,'$.client.status'),json_extract(parts,'$.edge.status'),
        json_extract(parts,'$.gateway.status'),json_extract(parts,'$.app.status'))
        ORDER BY ts DESC,rid LIMIT ?""",
        [*args, MAX_ROWS + 1],
    )
    denied = rows(
        db,
        f"""SELECT asset_id,project,target,ts,origin,rid,status,detail FROM xff_evidence
        WHERE {where} AND status={DENIED} ORDER BY ts DESC,id DESC LIMIT ?""",
        [*args, MAX_ROWS + 1],
    )
    capped = len(traces) > MAX_ROWS or len(denied) > MAX_ROWS
    for row in traces[:MAX_ROWS]:
        record = _from_trace(row)
        found[record["asset_id"], record["project"], record["origin"], record["rid"]] = record
    origins = {"edge": "collector", "manual": "manual"}
    forwards = {
        tuple(r) for r in db.execute(
            f"""SELECT DISTINCT asset_id,project,origin FROM xff_evidence
            WHERE {where} AND coalesce(json_extract(detail,'$.upstream'),'') GLOB '*[1-5][0-9][0-9]*'""",
            args,
        )
    }
    for row in denied[:MAX_ROWS]:
        key = (row["asset_id"], row["project"], origins.get(row["origin"], "manual"), row["rid"])
        if not row["rid"]:
            record = _blank(key, row["ts"])
            loose.append(record)
        else:
            record = found.get(key)
            if record is None:
                record = found[key] = _blank(key, row["ts"])
                # The other layers may be on file without a 403 of their own.
                trace = db.execute(
                    "SELECT * FROM access_traces WHERE asset_id=? AND project=? AND origin=? AND rid=?", key
                ).fetchone()
                if trace and abs(trace["ts"] - row["ts"]) <= SKEW:
                    record = found[key] = _from_trace(trace)
            elif abs(record["ts"] - row["ts"]) > SKEW:
                record["conflict"] = True
        _add_proxy(record, row, forwards)
        matched.append(key)
    known = set(matched)
    for key, record in found.items():
        if key in known:
            continue
        # The proxy line of this request, needed for the client address and the final status.
        origin = "edge" if key[2] == "collector" else "manual"
        for row in db.execute(
            """SELECT asset_id,project,target,ts,origin,rid,status,detail FROM xff_evidence
            WHERE asset_id=? AND project=? AND origin=? AND rid=? AND abs(ts-?)<=? LIMIT 2""",
            (key[0], key[1], origin, key[3], record["ts"], SKEW),
        ):
            _add_proxy(record, dict(row), forwards)
    result = [r for r in found.values() if DENIED in (r["client"], r["edge"], r["gateway"], r["app"])]
    return result + loose, capped


def _conclude(group):
    """(verdict, layer) of one site. A single request never settles anything."""
    counts = group["layers"]
    decided = sum(counts.values())
    if group["total"] == 1:
        return "single", ""
    if decided < 2:
        return "insufficient", ""
    top = max(DECIDED, key=lambda layer: counts.get(layer, 0))
    if counts[top] < decided:
        return "mixed", ""
    return ("clear" if decided == group["total"] else "partial"), top


def _example(r):
    return {
        "rid": r["rid"], "ts": r["ts"], "origin": r["origin"], "layer": r["layer"], "reason": r["reason"],
        "gap": r["gap"], "identity": r["identity"], "identityGap": r["identityGap"],
        "client": r["client"], "edge": r["edge"], "cache": r["cache"], "gateway": r["gateway"],
        "upstream": r["upstream"], "notForwarded": r["no_upstream"], "app": r["app"], "seen": r["seen"],
    }


def _groups(records, targets):
    groups = {}
    for r in sorted(records, key=lambda r: (-r["ts"], r["rid"])):
        r["layer"], r["reason"], r["gap"] = judge(r)
        r["identity"], r["identityGap"] = _identity(r["info"])
        key = (r["project"], r["asset_id"])
        group = groups.setdefault(key, {
            "project": r["project"], "asset_id": r["asset_id"],
            "target": targets.get(r["asset_id"]) or r.get("target", ""),
            "total": 0, "first": r["ts"], "last": r["ts"], "layers": {}, "gaps": {},
            "identity": {"match": 0, "mismatch": 0, "unknown": 0}, "identityGaps": {}, "examples": [],
        })
        group["total"] += 1
        group["first"] = min(group["first"], r["ts"])
        group["last"] = max(group["last"], r["ts"])
        if r["layer"]:
            group["layers"][r["layer"]] = group["layers"].get(r["layer"], 0) + 1
        if r["gap"]:
            group["gaps"][r["gap"]] = group["gaps"].get(r["gap"], 0) + 1
        group["identity"][r["identity"]] += 1
        if r["identityGap"]:
            group["identityGaps"][r["identityGap"]] = group["identityGaps"].get(r["identityGap"], 0) + 1
        if len(group["examples"]) < MAX_EXAMPLES:
            group["examples"].append(_example(r))
    for group in groups.values():
        group["verdict"], group["layer"] = _conclude(group)
        gaps = group["gaps"]
        group["step"] = min(gaps, key=lambda g: (-gaps[g], GAPS.index(g))) if gaps else ""
        gaps = group["identityGaps"]
        group["identityStep"] = (
            min(gaps, key=lambda g: (-gaps[g], IDENTITY_GAPS.index(g))) if gaps else ""
        )
    return sorted(groups.values(), key=lambda g: (-g["total"], g["target"], g["asset_id"]))


def _hint(detail):
    """What one response header set shows: (vendor, where)."""
    try:
        response = json.loads(detail or "{}").get("response") or {}
        headers = {str(k).lower(): str(v) for k, v in response.get("headers") or []}
    except (AttributeError, TypeError, ValueError):
        return "", "unknown"
    vendor = next((name for key, name in CDN_HEADERS if key in headers), "")
    if not vendor:
        return "", "unknown"
    if headers.get("cf-mitigated"):
        return vendor, "cdn"
    via = headers.get("via", "")
    if via and not _CDN_VIA.search(via):
        return vendor, "behind"
    return vendor, "cdn_only"


def _outside(db, start, end, project, asset, assets):
    """403 answers to the platform's own checks, with header hints from the latest ones."""
    allowed = {
        key: a for key, a in assets.items()
        if (not project or a.get("project") == project) and (not asset or key == asset)
    }
    found = {}
    for r in db.execute(
        f"""SELECT asset_id,COUNT(*) n,MAX(ts) last,SUM(path='/') home FROM scan_requests
        WHERE ts BETWEEN ? AND ? AND status={DENIED} GROUP BY asset_id""",
        (start, end),
    ):
        if r["asset_id"] in allowed:
            a = allowed[r["asset_id"]]
            found[r["asset_id"]] = {
                "asset_id": r["asset_id"], "project": a.get("project", ""), "target": a.get("target", ""),
                "total": r["n"], "home": r["home"] or 0, "last": r["last"], "vendor": "",
                "sampled": 0, "cdn": 0, "behind": 0, "cdn_only": 0, "unknown": 0,
            }
    if not found:
        return []
    for r in db.execute(
        f"""SELECT asset_id,detail FROM scan_requests WHERE ts BETWEEN ? AND ? AND status={DENIED}
        ORDER BY ts DESC LIMIT ?""",
        (start, end, MAX_HINTS),
    ):
        item = found.get(r["asset_id"])
        if item:
            vendor, where = _hint(r["detail"])
            item["vendor"] = item["vendor"] or vendor
            item["sampled"] += 1
            item[where] += 1
    return sorted(found.values(), key=lambda x: (-x["home"], -x["total"], x["target"]))


def report(db, start, end, project="", asset=""):
    assets = {a["id"]: a for a in merged(db)}
    records, capped = _requests(db, start, end, project, asset)
    groups = _groups(records, {key: a.get("target", "") for key, a in assets.items()})
    outside = _outside(db, start, end, project, asset, assets)
    return {
        "start": start, "end": end, "project": project, "asset": asset, "capped": capped,
        "total": len(records), "sites": len(groups), "groups": groups[:MAX_GROUPS],
        "outsideSites": len(outside), "outside": outside[:MAX_GROUPS],
    }
