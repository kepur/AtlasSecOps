"""Small, read-only assessment of existing local records. No worker or network.

Every signal carries a state, the time and origin of its evidence, and at most
one next step. Anything that is not ``known`` or ``na`` is a gap, never a pass.
"""

import json
from urllib.parse import urlsplit

from atlasec.core.db import authorized, clean, config, digest, get, merged, now
from atlasec.modules.assets import projects, sources
from atlasec.modules.intel_sbom.intelligence import OPEN

DAY = 86400
BASELINE_DAYS = 30  # A stored baseline describes the site for this long.
COMPONENT_DAYS = 90
CERT_DAYS = 30
WORKER_SECONDS = 60
SETTLED = ("known", "na")
SIGNALS = ("monitor", "certificate", "baseline")


def issue_key(kind, *parts):
    return digest("/".join([kind, *map(str, parts)]))[:24]


def _signal(state, step="", ts=0, basis="", **extra):
    return dict(state=state, step=step, ts=ts or 0, basis=basis, **extra)


def _follow(gap, basis):
    """A signal blocked by another one points at the same single next step."""
    return _signal(gap["state"], gap["step"], gap["ts"], basis)


class _Context:
    def __init__(self, db, at):
        opts = sources.settings(db)
        self.at = at
        self.web = projects.web_enabled()
        self.site = sources.site_active(opts)
        self.local = sources.active_local(opts)
        self.grants = projects.grants(db)
        self.worker = at - (get(db, "worker", 0) or 0) <= WORKER_SECONDS
        try:
            self.allowed = authorized()
        except OSError:
            self.allowed = set()


def _monitor(a, ctx):
    ts, local = a.get("ts") or 0, a["id"].startswith("a-")
    basis = "site" if a.get("managed") else "local" if local and a.get("kind") != "observe" else "source"
    fresh = ts and ts <= ctx.at and not a.get("stale")
    if fresh and a.get("ok") is not None:
        return _signal("known", "", ts, basis, ok=int(bool(a["ok"])),
                       error=clean(str(a.get("error") or ""), 80), status=a.get("status"))
    if a.get("managed"):
        if not ctx.web:
            return _signal("paused", "enable_site", ts, basis)
        if not ctx.site:
            return _signal("paused", "enable_local", ts, basis)
        if not projects.grant_matches(ctx.grants.get(a["id"]), a):
            return _signal("unauthorized", "authorize", ts, basis)
    elif basis == "local":
        if not ctx.local:
            return _signal("paused", "enable_local", ts, basis)
        if a["kind"] + " " + a["target"] not in ctx.allowed:
            return _signal("unauthorized", "allowlist", ts, basis)
    elif not ts:
        return _signal("none", "connect", 0, basis)
    if not ctx.worker:
        return _signal("stale" if ts else "none", "worker", ts, basis)
    if fresh:
        return _signal("failed", "probe" if basis != "source" else "source", ts, basis)
    if not ts:
        return _signal("none", "wait", 0, basis)
    return _signal("stale", "probe" if basis != "source" else "source", ts, basis)


def _certificate(a, monitor, ctx):
    target = a.get("target", "")
    if monitor["state"] == "known" and a.get("expiry"):
        return _signal("known", "", monitor["ts"], monitor["basis"], expiry=int(a["expiry"]))
    scheme = urlsplit(target).scheme if "://" in target else ""
    if scheme == "http" or a.get("kind") == "dns" or (not scheme and not target.endswith(":443")):
        return _signal("na", "", 0, "plain")
    if monitor["state"] != "known":
        return _follow(monitor, monitor["basis"])
    if not scheme:
        return _signal("none", "connect", monitor["ts"], monitor["basis"])
    return _signal("failed", "tls", monitor["ts"], monitor["basis"])


def _baseline(a, row, monitor, ctx):
    if not a.get("managed"):
        return _signal("na", "", 0, "managed_only")
    if row is None:
        if monitor["state"] in ("paused", "unauthorized"):
            return _follow(monitor, "scan")
        return _signal("none", "baseline", 0, "scan")
    ts, run = row["ts"] or 0, dict(run=row["id"])
    if row["state"] in ("queued", "running"):
        return _signal("running", "wait" if ctx.worker else "worker", ts, "scan", **run)
    counts = {k: row[c] or 0 for k, c in (("passed", "passed"), ("warn", "warn"), ("fail", "fail"))}
    if row["state"] != "done" or not sum(counts.values()) or not 0 < ts <= ctx.at:
        return _signal("failed", "baseline", ts, "scan", **run)
    try:
        version = str(json.loads(row["progress"] or "{}").get("version") or "")
    except (ValueError, AttributeError):
        version = ""
    until = ts + BASELINE_DAYS * DAY
    stale = ctx.at > until
    return _signal("stale" if stale else "known", "baseline" if stale else "", ts, "scan",
                   version=version, until=until, **counts, **run)


def _components(db, items, at):
    """Coverage of the component inventory. Absence is reported, never read as safe."""
    have = {}
    for r in db.execute("SELECT project,asset_id,max(ts) ts FROM components GROUP BY project,asset_id"):
        have.setdefault(r["project"], {})[r["asset_id"]] = r["ts"]
    intel = db.execute("SELECT 1 FROM intel LIMIT 1").fetchone()
    scope = {}
    for i in items:
        scope.setdefault(i["project"], []).append(i["id"])
    out = []
    for name, ids in sorted(scope.items()):
        seen = [have.get(name, {})[k] for k in ids if k in have.get(name, {})]
        cover = dict(project=name, covered=len(seen), total=len(ids))
        ts = min(seen, default=0)
        if len(seen) < len(ids):
            out.append(_signal("none", "sbom", ts, "inventory", **cover))
        elif at - ts > COMPONENT_DAYS * DAY:
            out.append(_signal("stale", "sbom", ts, "inventory", **cover))
        elif not intel:
            out.append(_signal("none", "intel", ts, "inventory", **cover))
        else:
            out.append(_signal("known", "", ts, "inventory", **cover))
    return out


def _item_issues(item, at):
    where = dict(project=item["project"], target=item["target"], asset_id=item["id"])
    monitor, cert, base = (item[k] for k in SIGNALS)
    if monitor["state"] == "known" and not monitor["ok"]:
        yield dict(where, kind="down", rank=0, ts=monitor["ts"], key=issue_key("down", item["id"], item["target"]),
                   error=monitor["error"], status=monitor["status"])
    if cert["state"] == "known" and cert["expiry"] <= at + CERT_DAYS * DAY:
        expired = cert["expiry"] <= at
        yield dict(where, kind="certificate", rank=0 if expired else 1, ts=cert["ts"], expired=expired,
                   key=issue_key("certificate", item["id"], item["target"]), expiry=cert["expiry"])
    # An expired baseline stops counting as evidence of health, not as a finding.
    if base.get("fail") or base.get("warn"):
        yield dict(where, kind="baseline", rank=1 if base["fail"] else 2, ts=base["ts"],
                   key=issue_key("baseline", item["id"], item["target"]), fail=base["fail"], warn=base["warn"],
                   run=base["run"], version=base["version"], until=base["until"], stale=base["state"] == "stale")


def assess(db, project=""):
    at = now()
    ctx = _Context(db, at)
    assets = [a for a in merged(db, availability=False) if not project or a.get("project") == project]
    # Keep the latest attempt, including failed and incomplete ones. Never
    # substitute an older success, or data from a previous project or URL.
    latest = {}
    for r in db.execute(
        """SELECT id,asset_id,target,project,ts,state,passed,warn,fail,progress
           FROM baseline_scans JOIN (
             SELECT max(id) AS id FROM baseline_scans
             WHERE layer='all' AND (?='' OR project=?)
             GROUP BY project,asset_id,target
           ) USING(id)""", (project, project)
    ):
        latest[r["project"], r["asset_id"], r["target"]] = r
    items, disabled = [], []
    for a in sorted(assets, key=lambda a: (a.get("project") or "", a.get("target", ""), a["id"])):
        name, target = a.get("project") or "", a.get("target", "")
        item = dict(id=a["id"], project=name, target=target, enabled=a.get("enabled") is not False)
        if not item["enabled"]:
            for k in SIGNALS:
                item[k] = _signal("paused", "enable", a.get("ts"), "asset")
            disabled.append(item)
            continue
        monitor = _monitor(a, ctx)
        item.update(
            monitor=monitor,
            certificate=_certificate(a, monitor, ctx),
            baseline=_baseline(a, latest.get((name, a["id"], target)), monitor, ctx),
        )
        items.append(item)
    issues = [i for item in items for i in _item_issues(item, at)]
    # Exposure records have a separate lifecycle. Keep them at project level.
    for r in db.execute(
        f"""SELECT project,target,ref,asset_id,component,status,updated FROM exposure
            WHERE {OPEN} AND (?='' OR project=?)""", (project, project)
    ):
        issues.append(dict(
            kind="component", rank={"confirmed": 0, "suspected": 1}.get(r["status"], 2),
            project=r["project"], target=r["target"], asset_id=r["asset_id"], ts=r["updated"],
            key=issue_key("component", r["ref"], r["asset_id"], r["component"]),
            ref=r["ref"], component=clean(r["component"], 128), status=r["status"],
        ))
    issues.sort(key=lambda i: (i["rank"], i["project"], i["target"], i["kind"], i["key"]))
    gaps = []
    for item in items:
        missing = [k for k in SIGNALS if item[k]["state"] not in SETTLED]
        if missing:
            # One target, one next step: the first missing signal blocks the others.
            first = item[missing[0]]
            gaps.append(dict(project=item["project"], target=item["target"], signals=missing,
                             state=first["state"], step=first["step"], ts=first["ts"]))
    components = _components(db, items, at)
    for c in components:
        if c["state"] not in SETTLED:
            gaps.append(dict(project=c["project"], target="", signals=["components"], state=c["state"],
                             step=c["step"], ts=c["ts"], covered=c["covered"], total=c["total"]))
    return dict(at=at, project=project, revision=config(db)[0], issues=issues, gaps=gaps,
                items=items + disabled, components=components,
                targets=len(items), disabled=len(disabled))
