"""One read-only inventory review. No target input, network I/O or changes to trust."""
from collections import defaultdict
import ipaddress
import json
from urllib.parse import urlsplit

from atlasec.core import security
from atlasec.core.db import merged, now
from atlasec.modules.assets import projects
from atlasec.modules.cdn_xff import pools
from atlasec.modules.web_audit import lab_checks, replay


def _ledger(db, ts):
    scopes = defaultdict(list)
    for row in db.execute(
        """SELECT id,project,environment,targets FROM authorizations
           WHERE revoked=0 AND approved_at<=? AND expires_at>? ORDER BY approved_at DESC,id""",
        (ts, ts),
    ):
        scopes[row["project"]].append((row["id"], row["environment"], json.loads(row["targets"])))
    return scopes


def _match(asset, scopes):
    env = (asset.get("env") or "").strip().lower()
    env = {"prod": "production", "prd": "production", "stg": "staging"}.get(env, env)
    target = asset["target"]
    try:
        host = security.target_host(target)
        parsed = urlsplit(target if "://" in target else "//" + target)
        port = parsed.port or {"https": 443, "http": 80}.get(parsed.scheme)
    except ValueError:
        return "", "目标格式无法匹配"
    reason = "项目暂无生效授权" if not scopes else "域名或端口不在授权范围"
    matches = []
    for aid, environment, targets in scopes:
        for name in targets:
            if not security._matches(name, host):
                continue
            if ":" in name and name.rsplit(":", 1)[1] != str(port):
                continue
            if (env and env != environment) or (not env and environment == "lab"):
                reason = "环境与授权不符"
                continue
            matches.append((aid, environment))
            break
    if len({environment for _, environment in matches}) > 1:
        return "", "缺少环境，匹配到多个授权环境"
    return matches[0] if matches else ("", reason)


def _catalog(db, ts):
    # Build a prefix index once per review. Retain overlaps and project boundaries.
    index = defaultdict(lambda: defaultdict(set))

    def add(project, cidr, label):
        net = ipaddress.ip_network(cidr, strict=False)
        index[(project, net.version)][int(net.netmask), int(net.network_address)].add(label)

    for preset in pools.CDN_PRESETS:
        nets, fetched = pools._pool(db, preset["vendor"])
        if fetched and fetched + 30 * 86400 <= ts:
            continue
        label = preset["label"] + ("" if fetched else "（内置）")
        for net in nets:
            add("", net, label)
    aliases = defaultdict(set)
    for row in db.execute("SELECT project,name,node_host,connect_ip,cidr_refs FROM cdn_nodes WHERE enabled=1"):
        if row["node_host"]:
            aliases[row["project"], row["node_host"]].add("登记节点 · " + row["name"])
        for cidr in [row["connect_ip"], *row["cidr_refs"].split(",")]:
            if cidr.strip():
                add(row["project"], cidr.strip(), "登记节点 · " + row["name"])
    masks = {key: {mask for mask, _ in entries} for key, entries in index.items()}

    def lookup(project, address):
        ip = ipaddress.ip_address(address)
        labels = set()
        for key in {("", ip.version), (project, ip.version)}:
            for mask in masks.get(key, ()):
                labels.update(index[key].get((mask, int(ip) & mask), ()))
        return labels

    def canonical_labels(project, name):
        if not name:
            return []
        labels = {p["label"] for p in pools.CDN_PRESETS
                  if p["host_hint"].startswith("*.") and name.endswith(p["host_hint"][1:])}
        for scope in ("", project):
            labels.update(aliases.get((scope, name), ()))
        return sorted(labels)

    return lookup, canonical_labels


def _edge(asset, lookup, canonical_labels):
    answers = asset.get("dnsAnswers") or []
    names, hits = set(), 0
    for address in answers:
        labels = lookup(asset["project"], address)
        names.update(labels)
        hits += bool(labels)
    server = (asset.get("headers") or {}).get("Server", "").lower()
    hint = {"cloudflare": "Cloudflare", "cloudfront": "CloudFront",
            "akamaighost": "Akamai"}.get(server, "")
    canonical = asset.get("dnsCanonical", "")
    return dict(canonical=canonical, aliases=canonical_labels(asset["project"], canonical),
                dns=asset.get("dnsCount", len(answers)), checked=len(answers),
                matched=hits, vendors=sorted(names),
                peer=pools.label(asset.get("cdn")), hint=hint, ts=asset["ts"], stale=asset["stale"],
                error=asset.get("error", ""))


def _logs(db, ts, project, asset):
    where = "ts BETWEEN ? AND ?"
    args = [ts - 7 * 86400, ts]
    for column, value in (("project", project), ("asset_id", asset)):
        if value:
            where += f" AND {column}=?"
            args.append(value)
    return {
        (r["asset_id"], r["project"], r["target"]): dict(r)
        for r in db.execute(
            f"""SELECT asset_id,project,target,count(*) total,sum(present) present,
                sum(present AND compared) compared,sum(outcome='review') flagged,
                sum(json_extract(detail,'$.app')='不一致') mismatches,
                sum(json_extract(detail,'$.policyExpected')='deny'
                    AND json_extract(detail,'$.authDecision')='allow') conflicts,
                sum(json_extract(detail,'$.controlFailure')='confirmed') failures,
                sum(json_extract(detail,'$.app')='不一致' AND EXISTS (
                    SELECT 1 FROM json_each(raw_meta,'$.chain') h
                    WHERE json_extract(h.value,'$.a')=json_extract(raw_meta,'$.app.a')
                )) adopted,
                sum(json_extract(detail,'$.missingPeer')=1) missingPeer,
                sum(json_extract(detail,'$.missingPolicy')=1) missingPolicy,
                sum(json_extract(detail,'$.missingApp')=1) missingApp,
                sum(outcome='consistent' AND present AND compared) consistent
                FROM xff_evidence WHERE {where} GROUP BY asset_id,project,target""", args
        )
    }


def _steps(db, key, steps, ts):
    results = []
    for step in steps:
        ref = step["ref"]
        evidence = lab_checks.inventory_evidence(db, key, ref, ts)
        if ref in (replay.FORWARDED, "client_ip") and evidence["state"] == "not_tested":
            # An anomaly can justify review, but consistent logs cannot stand in
            # for a missing controlled test.
            log = replay.read_step(db, key, "xff_log", ts)
            if log["state"] == "inferred":
                evidence = log
        results.append(dict(step, **evidence))
    states = {s["state"] for s in results}
    if states & {"observed", "inferred", "needs_authorization"}:
        return results, "review"
    return results, "clear" if states == {"not_reproduced"} else "unknown"


def _log_state(log):
    if any(log.get(k) for k in ("flagged", "mismatches", "conflicts", "failures")):
        return "review"
    if log and log["consistent"] == log["total"]:
        return "consistent"
    return "unknown"


def run(db, project="", asset="", definition=None):
    ts = now()
    steps = lab_checks.definition(db, definition) if definition else []
    ledger = _ledger(db, ts)
    if not steps:
        grants = projects.grants(db)
        lookup, canonical_labels = _catalog(db, ts)
        logs = _logs(db, ts, project, asset)
    items = []
    for a in merged(db):
        if (asset and a["id"] != asset) or (project and a["project"] != project):
            continue
        key = (a["id"], a["project"], a["target"])
        aid, reason = _match(a, ledger.get(a["project"], []))
        row = dict(id=a["id"], project=a["project"], target=a["target"], auth=aid, scope=reason)
        if steps:
            row["steps"], row["state"] = _steps(db, key, steps, ts) if aid else ([], "skipped")
        else:
            log = logs.get(key, {})
            if not log and a.get("kind") not in ("http", "dns") and not a.get("managed"):
                continue
            row.update(health=projects.grant_matches(grants.get(a["id"]), a),
                       edge=_edge(a, lookup, canonical_labels), log=log, state=_log_state(log))
        items.append(row)
    order = ["review", "unknown", "consistent", "clear", "skipped"]
    items.sort(key=lambda r: (order.index(r["state"]), r["project"], r["target"]))
    return dict(ts=ts, items=items, steps=steps)
