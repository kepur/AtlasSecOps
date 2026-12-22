"""Tier 3 deep cross-layer combination sweep (每周深度白帽组合).

One click on a project auto-generates **cross-layer CVE combinations** — picking
one SBOM-matched, APPROVED-payload CVE from each of 2–4 different OSI layers
(e.g. an L3/L4 network CVE x an L6 framework CVE) — ranks them high-risk first,
caps the count, and spreads them across a window (weekly by default). The worker
drains due combinations one at a time; each is probed by running its member CVEs'
approved detect payloads through ``cve_probe`` (read-only, L2 授权, §5.2 门禁不变:
``approved_only=True`` so unreviewed drafts are never probed). A combination with
``MIN_OBSERVED`` or more observed members becomes a **reachable candidate** that
enters the review queue and raises a candidate alert.

Nothing here confirms a vulnerability: the machine only surfaces co-located
cross-layer weaknesses as prioritized candidates (§6). Real chaining / exploit
reproduction stays a human job in the isolated lab. The actual combining is NOT a
generated exploit — members are probed independently with their own approved
payloads; ``rank_combinations`` is the seam where a future AI correlation model
may re-order candidates, never fabricate payloads.
"""

import itertools

from atlasec.core.db import audit, clean, config, database, now
from atlasec.core.taxonomy import LAYER_BY_TAG, LAYER_NAMES, LAYERS
from atlasec.cve_poc.payloads import catalog
from atlasec.modules.delivery import ops as delivery_ops
from atlasec.modules.cdn_xff import boundary as boundary_variants
from atlasec.modules.cdn_xff import catalog as cdn_nodes
from atlasec.modules.web_audit import cross as boundary_cross
from atlasec.modules.web_audit import lab as web_lab
from atlasec.scanners import cve_probe, cve_sweep
from atlasec.scanners import importer as findings_queue

WINDOW_MIN, WINDOW_MAX, WINDOW_DEFAULT = 1, 168, 168  # hours; Tier3 weekly default（可自定义缩短至 1h）
DEPTH_MIN, DEPTH_MAX, DEPTH_DEFAULT = 2, 4, 2  # how many layers one combination spans
MAX_PER_LAYER = 40  # cap CVEs taken per layer before combining (keeps N×M bounded)
MAX_TASKS = 500  # safety cap on scheduled combinations per sweep
GEN_CAP = 5000  # stop generating raw combinations past this (then rank + cap)
MIN_OBSERVED = 2  # observed members for a combination to count as reachable candidate
STALE = 1800  # seconds before a stuck running task is recovered
CROSS_BOUNDARY_INTERVAL = 0.5  # seconds between boundary discovery requests
CROSS_SWEEP_MAX_VARIANTS = 2

SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0, "": 0}
LAYER_ORDER = [layer for layer, _, _ in LAYERS]


def _clamp(value, lo, hi, default):
    try:
        value = int(value)
    except (TypeError, ValueError):
        return default
    return max(lo, min(hi, value))


def rank_combinations(combos):
    """Ranking seam for cross-layer combinations (AI correlation hook).

    Today it ranks by combined member severity, then span (more layers first),
    then CVE ids for determinism. A future AI model may replace or wrap this to
    score real exploit correlation between layers — but it may only RE-ORDER these
    already-approved candidates, never invent new payloads or combinations.
    """
    return sorted(
        combos, key=lambda c: (-c["score"], -len(c["layers"]), tuple(c["cve_ids"]))
    )


def _severity(db):
    return {
        str(ref): SEVERITY_RANK.get(str(sev or "").lower(), 0)
        for ref, sev in db.execute("SELECT ref, severity FROM intel")
    }


def _layer_candidates(db, project, asset_ids=None):
    """(assets, per_asset): per asset_id, {layer: [cve_id,...]} for SBOM-matched,
    APPROVED-payload CVEs, each CVE placed in every layer it is classified into."""
    assets = delivery_ops._project_authorized_assets(db, project, asset_ids)
    if not assets:
        return [], {}
    ref_layers = {}
    for ref, tag in db.execute("SELECT ref, tag FROM intel_tags"):
        layer = LAYER_BY_TAG.get(tag)
        if layer:
            ref_layers.setdefault(str(ref), set()).add(layer)
    approved_cache = {}

    def has_payload(cve):
        if cve not in approved_cache:
            try:
                approved_cache[cve] = bool(
                    catalog.payloads_for_cve(cve, approved_only=True)
                )
            except Exception:  # noqa: BLE001 - a bad catalog entry must not abort planning
                approved_cache[cve] = False
        return approved_cache[cve]

    placeholders = ",".join("?" for _ in assets)
    rows = db.execute(
        f"SELECT DISTINCT asset_id, ref FROM exposure WHERE project=? AND asset_id IN ({placeholders})",
        (project, *assets),
    ).fetchall()
    per_asset = {}
    for r in rows:
        cve = str(r["ref"])
        if not cve.startswith("CVE-") or not has_payload(cve):
            continue
        for layer in ref_layers.get(cve, ()):
            per_asset.setdefault(r["asset_id"], {}).setdefault(layer, set()).add(cve)
    return assets, per_asset


def _combinations(db, project, asset_ids, depth):
    """Generate ranked cross-layer combinations (capped at GEN_CAP before ranking)."""
    assets, per_asset = _layer_candidates(db, project, asset_ids)
    if not per_asset:
        return assets, []
    _rev, conf = config(db)
    sev = _severity(db)
    combos = []
    stop = False
    for asset_id, layers_map in per_asset.items():
        if stop:
            break
        target = (conf.get(asset_id) or {}).get("target", "")
        if not target:
            continue
        present = [L for L in LAYER_ORDER if layers_map.get(L)]
        if len(present) < 2:
            continue  # a cross-layer combination needs at least two different layers
        ranked = {
            L: sorted(layers_map[L], key=lambda c: -sev.get(c, 0))[:MAX_PER_LAYER]
            for L in present
        }
        for k in range(2, min(depth, len(present)) + 1):
            for subset in itertools.combinations(present, k):
                for members in itertools.product(*(ranked[L] for L in subset)):
                    combos.append(
                        {
                            "asset_id": asset_id,
                            "target": target,
                            "layers": list(subset),
                            "cve_ids": list(members),
                            "score": sum(sev.get(c, 0) for c in members),
                        }
                    )
                    if len(combos) >= GEN_CAP:
                        stop = True
                        break
                if stop:
                    break
            if stop:
                break
    return assets, rank_combinations(combos)


def plan(db, project, asset_ids=None, depth=DEPTH_DEFAULT):
    """Dry-run: how many cross-layer combinations would be scheduled, by layer pair.

    Lets the UI show the combination matrix scale before starting a sweep, without
    writing anything or probing."""
    project = clean(str(project or ""), 100)
    depth = _clamp(depth, DEPTH_MIN, DEPTH_MAX, DEPTH_DEFAULT)
    if not project:
        return {"project": "", "depth": depth, "assets": 0, "total": 0, "scheduled": 0, "pairs": []}
    assets, combos = _combinations(db, project, asset_ids, depth)
    pair_counts = {}
    for c in combos:
        key = " × ".join(LAYER_NAMES.get(L, L).split(" · ")[0] for L in c["layers"])
        pair_counts[key] = pair_counts.get(key, 0) + 1
    pairs = sorted(
        ({"pair": k, "count": v} for k, v in pair_counts.items()),
        key=lambda x: -x["count"],
    )
    return {
        "project": project,
        "depth": depth,
        "assets": len(assets),
        "total": len(combos),
        "scheduled": min(len(combos), MAX_TASKS),
        "capped": len(combos) > MAX_TASKS,
        "pairs": pairs,
    }


def start(db, actor, b):
    project = clean(str((b or {}).get("project") or ""), 100)
    if not project:
        raise ValueError("必须指定项目")
    window = _clamp((b or {}).get("window_hours", WINDOW_DEFAULT), WINDOW_MIN, WINDOW_MAX, WINDOW_DEFAULT)
    depth = _clamp((b or {}).get("depth", DEPTH_DEFAULT), DEPTH_MIN, DEPTH_MAX, DEPTH_DEFAULT)
    cross_boundary = 1 if (b or {}).get("cross_boundary") is True else 0
    asset_ids = b.get("asset_ids") if isinstance(b.get("asset_ids"), list) else None
    if db.execute(
        "SELECT id FROM combo_sweeps WHERE project=? AND state='active'", (project,)
    ).fetchone():
        raise ValueError("该项目已有进行中的深度组合探测，请先停止或等待完成")
    assets, combos = _combinations(db, project, asset_ids, depth)
    if not assets:
        raise ValueError("项目下没有已授权且已启用的域名")
    combos = combos[:MAX_TASKS]
    ts = now()
    state = "active" if combos else "done"
    sweep_id = db.execute(
        """INSERT INTO combo_sweeps(ts,actor,project,window_hours,depth,state,total,done,observed,assets,candidates,summary,finished,cross_boundary)
           VALUES(?,?,?,?,?,?,?,0,0,?,0,?,?,?)""",
        (
            ts,
            actor,
            project,
            window,
            depth,
            state,
            len(combos),
            len(assets),
            "" if combos else "无可组合的已核准 CVE（需 SBOM 命中且已核准载荷，且跨至少两层）",
            0 if combos else ts,
            cross_boundary,
        ),
    ).lastrowid
    if combos:
        step = (window * 3600) / len(combos) if len(combos) > 1 else 0
        for i, c in enumerate(combos):
            db.execute(
                """INSERT INTO combo_sweep_tasks(sweep_id,project,asset_id,target,layers,cve_ids,members,score,due,state)
                   VALUES(?,?,?,?,?,?,?,?,?,'pending')""",
                (
                    sweep_id,
                    project,
                    c["asset_id"],
                    c["target"],
                    ",".join(c["layers"]),
                    ",".join(c["cve_ids"]),
                    len(c["cve_ids"]),
                    c["score"],
                    ts + int(i * step),
                ),
            )
    audit(db, actor, f"启动深度跨层组合探测 #{sweep_id} · 项目 {project} · 组合 {len(combos)} · 跨 {depth} 层 · 窗口 {window}h")
    return {
        "sweep_id": sweep_id,
        "project": project,
        "window_hours": window,
        "depth": depth,
        "assets": len(assets),
        "tasks": len(combos),
        "state": state,
        "cross_boundary": bool(cross_boundary),
    }


def stop(db, actor, sweep_id):
    row = db.execute("SELECT * FROM combo_sweeps WHERE id=?", (int(sweep_id),)).fetchone()
    if row is None:
        raise ValueError("组合探测批次不存在")
    db.execute("UPDATE combo_sweeps SET state='stopped',finished=? WHERE id=?", (now(), row["id"]))
    db.execute(
        "UPDATE combo_sweep_tasks SET state='skipped' WHERE sweep_id=? AND state IN ('pending','running')",
        (row["id"],),
    )
    audit(db, actor, f"停止深度跨层组合探测 #{row['id']}")
    return {"sweep_id": row["id"], "state": "stopped"}


def claim(db, ts=None):
    """Return the next due pending combination (marked running) or None, for the worker."""
    ts = ts or now()
    db.execute(
        "UPDATE combo_sweep_tasks SET state='pending' WHERE state='running' AND started<?",
        (ts - STALE,),
    )
    row = db.execute(
        "SELECT * FROM combo_sweep_tasks WHERE state='pending' AND due<=? ORDER BY due,id LIMIT 1",
        (ts,),
    ).fetchone()
    if not row:
        return None
    sweep = db.execute(
        "SELECT state, cross_boundary FROM combo_sweeps WHERE id=?", (row["sweep_id"],)
    ).fetchone()
    if not sweep or sweep["state"] != "active":
        db.execute("UPDATE combo_sweep_tasks SET state='skipped' WHERE id=?", (row["id"],))
        return None
    db.execute("UPDATE combo_sweep_tasks SET state='running',started=? WHERE id=?", (ts, row["id"]))
    claimed = {k: row[k] for k in row.keys()}
    claimed["cross_boundary"] = int(sweep["cross_boundary"] or 0)
    return claimed


def _refresh(db, sweep_id):
    agg = db.execute(
        "SELECT count(*) total, "
        "SUM(CASE WHEN state IN ('done','error','skipped') THEN 1 ELSE 0 END) done, "
        "SUM(observed) obs, SUM(reachable) cand FROM combo_sweep_tasks WHERE sweep_id=?",
        (sweep_id,),
    ).fetchone()
    total = int(agg["total"] or 0)
    done = int(agg["done"] or 0)
    cur = db.execute("SELECT state FROM combo_sweeps WHERE id=?", (sweep_id,)).fetchone()
    finished = total > 0 and done >= total
    state = "done" if finished else (cur["state"] if cur else "active")
    db.execute(
        "UPDATE combo_sweeps SET done=?,observed=?,candidates=?,state=?,finished=? WHERE id=?",
        (done, int(agg["obs"] or 0), int(agg["cand"] or 0), state, now() if finished else 0, sweep_id),
    )


def _discover_boundary(db, task):
    """Boundary discovery for an opt-in deep sweep (vhost dict / CDN node / XFF)."""
    target = str(task.get("target") or "")
    if not target.startswith(("http://", "https://")):
        target = "https://" + target
    profile = {
        "asset_id": task.get("asset_id", ""),
        "project": task.get("project", ""),
        "target": target,
        "name": "边界交叉发现",
        "method": "GET",
        "path": "/",
        "query": {},
        "form": None,
        "json": None,
        "headers": {},
        "login": None,
        "ip": web_lab._ip_spec({"enabled": True, "cdn_hosts": []}),
        "params": [],
        "profile": "combo-sweep-cross",
    }
    nodes = cdn_nodes.active_for_profile(db, task.get("project", ""))
    try:
        nodes = boundary_cross.official_edge_nodes(
            db, target, task.get("asset_id", ""), limit=2
        ) + list(nodes)
    except Exception:  # noqa: BLE001 - optional official-edge enrichment
        pass
    prober = web_lab.Prober(profile, interval=CROSS_BOUNDARY_INTERVAL)
    found = boundary_cross.probe_boundary(prober, profile, nodes)
    return found.get("bypass_variants") or []


def run(task):
    """Worker entry point: probe one cross-layer combination. Opens its own connection."""
    task_id = task["id"]
    cve_ids = [c for c in str(task["cve_ids"]).split(",") if c]
    layers = [L for L in str(task["layers"]).split(",") if L]
    layer_label = " × ".join(LAYER_NAMES.get(L, L).split(" · ")[0] for L in layers) or "跨层"
    observed_members, state, err, reachable = 0, "done", "", 0
    hit_cves = []
    cross_hits = []
    try:
        with database(True) as db:
            auth_id = cve_sweep._auto_auth(db, task["project"], task["target"])
            if not auth_id:
                state, err = "skipped", "无有效授权"
            else:
                bypass_variants = []
                if int(task.get("cross_boundary") or 0):
                    try:
                        bypass_variants = _discover_boundary(db, task)
                    except Exception:  # noqa: BLE001 - discovery failure falls back to base probing
                        bypass_variants = []
                for cve in cve_ids:
                    try:
                        if bypass_variants:
                            for variant in bypass_variants[:CROSS_SWEEP_MAX_VARIANTS]:
                                res = cve_probe.execute(
                                    db,
                                    "combo-sweep",
                                    {
                                        "confirm": True,
                                        "mode": "detect",
                                        "cve_id": cve,
                                        "target": task["target"],
                                        "authorization_id": auth_id,
                                        "project": task["project"],
                                        "asset_id": task["asset_id"],
                                        "max_requests": 10,
                                        "boundary": boundary_variants.to_cve_boundary(variant),
                                        "log_kind": "combo",
                                        "log_scan_id": task["sweep_id"],
                                        "log_combo": {
                                            "name": "深度跨层组合 · 边界交叉",
                                            "layers_label": layer_label,
                                            "cve_ids": cve_ids,
                                            "steps": "边界变体 " + variant.get("label", ""),
                                        },
                                    },
                                )
                                if int(res.get("observed") or 0) > 0:
                                    observed_members += 1
                                    hit_cves.append(cve)
                                    cross_hits.append(
                                        {
                                            "cve": cve,
                                            "variant": variant.get("label", ""),
                                            "kind": variant.get("kind", ""),
                                            "host": variant.get("host", ""),
                                            "connect_ip": variant.get("connect_ip", ""),
                                            "segment": variant.get("segment", ""),
                                            "xff_ip": variant.get("xff_ip", ""),
                                        }
                                    )
                                    break
                            continue
                        res = cve_probe.execute(
                            db,
                            "combo-sweep",
                            {
                                "confirm": True,
                                "mode": "detect",
                                "cve_id": cve,
                                "target": task["target"],
                                "authorization_id": auth_id,
                                "project": task["project"],
                                "asset_id": task["asset_id"],
                                "log_kind": "combo",
                                "log_scan_id": task["sweep_id"],
                                "log_combo": {
                                    "name": "深度跨层组合",
                                    "layers_label": layer_label,
                                    "cve_ids": cve_ids,
                                },
                            },
                        )
                        if int(res.get("observed") or 0) > 0:
                            observed_members += 1
                            hit_cves.append(cve)
                    except cve_probe.ProbeError:
                        continue
                    except Exception:  # noqa: BLE001 - one bad member must not abort the combination
                        continue
                reachable = (
                    1
                    if observed_members >= MIN_OBSERVED
                    or (cross_hits and observed_members >= 1)
                    else 0
                )
            if reachable:
                _record_candidate(db, task, layers, hit_cves, cross_hits)
            db.execute(
                "UPDATE combo_sweep_tasks SET state=?,observed=?,reachable=?,error=?,finished=? WHERE id=?",
                (state, observed_members, reachable, err, now(), task_id),
            )
            _refresh(db, task["sweep_id"])
    except Exception:  # noqa: BLE001 - never crash the worker loop
        pass
    return {"id": task_id, "state": state, "observed": observed_members, "reachable": reachable}


def _record_candidate(db, task, layers, hit_cves, cross_hits=None):
    """A cross-layer combination with enough observed members: candidate for review + alert."""
    label = " × ".join(LAYER_NAMES.get(L, L).split(" · ")[0] for L in layers) or "跨层"
    members = "、".join(hit_cves)
    cross_hits = list(cross_hits or [])
    cross_labels = list(dict.fromkeys(str(h.get("variant") or "") for h in cross_hits if h.get("variant")))
    cross_note = ("；边界绕过变体：" + "、".join(cross_labels[:4])) if cross_labels else ""
    cross_flag = bool(cross_hits)
    crit = any(
        SEVERITY_RANK.get(str(s or "").lower(), 0) >= 4
        for (s,) in db.execute(
            "SELECT severity FROM intel WHERE ref IN (%s)" % ",".join("?" for _ in hit_cves),
            hit_cves,
        )
    ) if hit_cves else False
    try:
        findings_queue.record_finding(
            db,
            engine="atlas-combo",
            asset_id=task["asset_id"],
            project=task.get("project", ""),
            target=task.get("target", ""),
            rule=(
                f"combo-deep-cross:{task['sweep_id']}:{'+'.join(hit_cves)}"
                if cross_flag
                else f"combo-deep:{task['sweep_id']}:{'+'.join(hit_cves)}"
            ),
            name=f"[深度跨层组合 {label}] {members} 同点可达候选"
            + ("（边界绕过变体上）" if cross_flag else ""),
            severity="risk" if crit else "review",
            category="跨层组合",
            location=task.get("target", ""),
            parameter=label,
            evidence=(
                f"同一资产上 {label} 多层 CVE 均观测到可达候选：{members}{cross_note}；"
                "跨层串联复现需人工在隔离靶场确认。"
            ),
            tags=["深度跨层组合", label] + (["边界×CVE"] if cross_flag else []),
            actor="combo-sweep",
        )
    except Exception:  # noqa: BLE001
        pass
    try:
        from atlasec.modules.notify import notifications

        notifications.alert_candidate(
            db,
            source="cve-poc",
            project=task.get("project", ""),
            target=task.get("target", ""),
            category="cve-combo-cross-deep" if cross_flag else "cve-combo-deep",
            fingerprint=(
                f"combo-deep-cross:{task['asset_id']}:{'+'.join(sorted(hit_cves))}:{'+'.join(cross_labels[:2])}"
                if cross_flag
                else f"combo-deep:{task['asset_id']}:{'+'.join(sorted(hit_cves))}"
            ),
            summary=f"深度跨层组合「{label}」可达候选命中（{members}）"
            + ("· 边界绕过变体上" if cross_flag else "")
            + " · 待人工复核",
            severity="critical" if crit else "high",
        )
    except Exception:  # noqa: BLE001
        pass


def latest(db, project=""):
    row = (
        db.execute(
            "SELECT * FROM combo_sweeps WHERE project=? ORDER BY id DESC LIMIT 1", (project,)
        ).fetchone()
        if project
        else db.execute("SELECT * FROM combo_sweeps ORDER BY id DESC LIMIT 1").fetchone()
    )
    if row is None:
        return None
    data = {k: row[k] for k in row.keys()}
    pend = db.execute(
        "SELECT MIN(due) nxt FROM combo_sweep_tasks WHERE sweep_id=? AND state='pending'",
        (row["id"],),
    ).fetchone()
    data["next_due"] = int(pend["nxt"]) if pend and pend["nxt"] else 0
    return data
