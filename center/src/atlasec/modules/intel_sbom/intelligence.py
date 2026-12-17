"""Separate bulletins and explicit, asset-specific assessments."""

import re
import secrets
from urllib.parse import urlsplit

import atlasec.core.taxonomy as layers
from atlasec.modules.monitors.checks import event
from atlasec.modules.intel_sbom.feeds import CVE, status
from atlasec.modules.assets.projects import InputError
from atlasec.core.db import audit, clean, dump, now, rows

LABELS = {
    "unknown": "未知",
    "suspected": "疑似受影响",
    "confirmed": "已确认",
    "mitigated": "已缓解",
    "fixed": "已修复",
    "false_positive": "误报",
}
OPEN = "status IN ('suspected','confirmed','mitigated')"


def field(data, key, size, required=False):
    value = data.get(key, "")
    if (
        not isinstance(value, str)
        or len(value) > size
        or (required and not value.strip())
    ):
        raise InputError("请检查必填字段和长度")
    return clean(value, size)


def bulletin(db, b, actor):
    prior = b.get("ref", "")
    if not isinstance(prior, str) or (
        prior and not (CVE.fullmatch(prior) or re.fullmatch(r"ADV-[0-9A-F]{12}", prior))
    ):
        raise InputError("公告编号无效")
    cve = field(b, "cve", 24).upper()
    if cve and not CVE.fullmatch(cve):
        raise InputError("请填写有效 CVE 编号，未分配时留空")
    ref = cve or prior or "ADV-" + secrets.token_hex(6).upper()
    title = field(b, "title", 240, True)
    fix = field(b, "fix", 400)
    affected_range = field(b, "affected_range", 120)
    fixed_version = field(b, "fixed_version", 60)
    link = b.get("url", "")
    if not isinstance(link, str):
        raise InputError("公告链接需为 HTTPS")
    u = urlsplit(link)
    if (
        len(link) > 600
        or u.scheme != "https"
        or not u.hostname
        or u.username is not None
        or u.query
        or u.fragment
        or re.search(r"[\s\\?#]", link)
        or u.port not in (None, 443)
    ):
        raise InputError("请填写不含账号、参数或片段的 HTTPS 厂商公告链接")
    if prior and not db.execute("SELECT 1 FROM intel WHERE ref=?", (prior,)).fetchone():
        raise InputError("预警已更新，请刷新")
    if prior and prior != ref and not prior.startswith("ADV-"):
        raise InputError("已分配的 CVE 不能修改")
    existing = db.execute("SELECT title FROM intel WHERE ref=?", (ref,)).fetchone()
    if existing and existing[0] and prior != ref:
        raise InputError("此 CVE 已有公告，请在原记录编辑")
    from atlasec.modules.delivery import intel_explain

    old_row = db.execute(
        "SELECT * FROM intel WHERE ref=?", (prior or ref,)
    ).fetchone()
    before_snapshot = dict(old_row) if old_row else {}
    if prior and prior != ref:
        if existing:
            if db.execute(
                """SELECT 1 FROM exposure a JOIN exposure b USING(asset_id,component)
               WHERE a.ref=? AND b.ref=?""",
                (ref, prior),
            ).fetchone():
                raise InputError("两条记录已有相同资产和组件的评估，需先人工核对")
            db.execute("UPDATE exposure SET ref=? WHERE ref=?", (ref, prior))
            db.execute(
                "INSERT OR REPLACE INTO intel_tags SELECT ?,tag,manual FROM intel_tags WHERE ref=? AND manual=1",
                (ref, prior),
            )
            db.execute("DELETE FROM intel WHERE ref=?", (prior,))
        else:
            db.execute("UPDATE intel SET ref=? WHERE ref=?", (ref, prior))
    db.execute(
        """INSERT INTO intel(ref,updated,title,url,zero_day,fix,affected_range,fixed_version) VALUES(?,?,?,?,?,?,?,?)
        ON CONFLICT(ref) DO UPDATE SET title=excluded.title,url=excluded.url,
        updated=excluded.updated,zero_day=excluded.zero_day,fix=excluded.fix,
        affected_range=excluded.affected_range,fixed_version=excluded.fixed_version""",
        (ref, now(), title, link, int(b.get("zero_day") is True), fix, affected_range, fixed_version),
    )
    after_row = db.execute("SELECT * FROM intel WHERE ref=?", (ref,)).fetchone()
    after_snapshot = dict(after_row) if after_row else {}
    if prior and prior != ref:
        action = "merged"
    elif old_row:
        action = "updated"
    else:
        action = "created"
    if action != "updated" or before_snapshot != after_snapshot:
        intel_explain.record_history(db, ref, action, before_snapshot, after_snapshot, actor)
    audit(
        db,
        actor,
        "登记厂商公告 " + (prior + " → " if prior and prior != ref else "") + ref,
    )
    if "tags" in b:
        layers.save_tags(db, ref, b["tags"])
    else:
        layers.classify(db, ref)
    return {"ref": ref}


def assess(db, b, assets, actor=None):
    key, ref = b.get("asset_id"), b.get("cve")
    a = assets.get(key)
    state = b.get("status")
    severity = b.get("severity")
    if (
        not a
        or not isinstance(ref, str)
        or severity not in ("critical", "warning", "info")
    ):
        raise InputError("请选择已登记资产和风险级别")
    if actor is None:
        if not CVE.fullmatch(ref) or state not in ("suspected", "confirmed", "fixed"):
            raise InputError("报告格式有误")
        db.execute("INSERT OR IGNORE INTO intel(ref,updated) VALUES(?,?)", (ref, now()))
    elif (
        state not in LABELS
        or not db.execute("SELECT 1 FROM intel WHERE ref=?", (ref,)).fetchone()
    ):
        raise InputError("请检查公告编号和评估状态")
    component = field(b, "component", 100, True)
    evidence = field(b, "evidence", 400, actor is not None)
    owner = field(b, "owner", 80)
    ts = now()
    old = db.execute(
        "SELECT status,severity FROM exposure WHERE ref=? AND asset_id=? AND component=?",
        (ref, key, component),
    ).fetchone()
    db.execute(
        """INSERT INTO exposure VALUES(?,?,?,?,?,?,?,?,?,?)
       ON CONFLICT(ref,asset_id,component) DO UPDATE SET project=excluded.project,target=excluded.target,
       status=excluded.status,severity=excluded.severity,updated=excluded.updated,
       owner=coalesce(nullif(excluded.owner,''),owner), evidence=coalesce(nullif(excluded.evidence,''),evidence)""",
        (
            ref,
            key,
            component,
            a.get("project") or "未分组",
            a["target"],
            state,
            severity,
            evidence,
            owner,
            ts,
        ),
    )
    layers.classify(db, ref)
    if old and tuple(old) == (state, severity) and actor is None:
        return None
    audit(
        db,
        actor or "inventory",
        f"资产评估 {ref} · {key} · {component} · {LABELS[state]}",
    )
    if (
        state == "unknown"
        or (
            state in ("fixed", "false_positive")
            and (not old or old[0] in ("fixed", "false_positive", "unknown"))
        )
        or (old and tuple(old) == (state, severity))
    ):
        return None
    kev = db.execute("SELECT kev_date FROM intel WHERE ref=?", (ref,)).fetchone()[0]
    suffix = " · KEV" if kev else ""
    result = event(
        a,
        "漏洞报告",
        f"{ref} · {component} · {LABELS[state]}{suffix}",
        dump([key, ref, component]),
        "resolved" if state in ("fixed", "false_positive") else "firing",
        "inventory",
    )
    result["severity"] = severity
    return result


def totals(db, project=""):
    where = " AND e.project=?" if project else ""
    return rows(
        db,
        f"""SELECT COUNT(*) AS active,COUNT(i.kev_date) AS exploited,
        COUNT(CASE WHEN e.status='confirmed' THEN 1 END) AS confirmed
        FROM exposure e JOIN intel i USING(ref) WHERE {OPEN}{where}""",
        (project,) if project else (),
    )[0]


def catalog(db, args):
    project = args.get("project", "")
    search = args.get("q", "").strip()[:100]
    tab = args.get("tab", "all")
    page = max(1, min(int(args.get("page", 1)), 100000))
    filter_sql = {
        "all": "1",
        "kev": "kev_date IS NOT NULL",
        "zero": "zero_day=1",
        "open": "COALESCE(active,0)>0",
        "linked": "linked>0",
        "pending": "linked IS NULL",
    }
    if tab not in filter_sql:
        raise InputError("筛选项无效")
    asset = args.get("asset", "")
    params = [project] if project else []
    scope = "WHERE project=?" if project else ""
    if asset:
        scope += (" AND " if scope else " WHERE ") + "asset_id=?"
        params.append(asset)
    base = f"""FROM intel i LEFT JOIN (SELECT ref, COUNT(*) linked,
        SUM({OPEN}) active FROM exposure {scope} GROUP BY ref) j USING(ref)
        WHERE """ + ("linked>0" if project or asset else "1")
    layer = args.get("layer", "")
    tag = args.get("tag", "")
    tags = (
        next((t for k, _, t in layers.LAYERS if k == layer), {})
        if layer
        else layers.TAGS
    )
    if layer == "other":
        base += " AND NOT EXISTS(SELECT 1 FROM intel_tags t WHERE t.ref=i.ref)"
    elif layer or tag:
        if not tags or (tag and tag not in tags):
            raise InputError("无效的情报层级")
        chosen = [tag] if tag else list(tags)
        base += (
            " AND i.ref IN (SELECT ref FROM intel_tags WHERE tag IN ("
            + ",".join("?" for _ in chosen)
            + "))"
        )
        params.extend(chosen)
    if search:
        base += " AND instr(lower(i.ref||' '||coalesce(i.title,'')||' '||coalesce(kev_title,'')||' '||coalesce(nvd_title,'')),lower(?))>0"
        params.append(search)
    stats = rows(
        db,
        "SELECT COUNT(*) total, COUNT(kev_date) kev, COALESCE(SUM(zero_day),0) zero, COUNT(CASE WHEN active>0 THEN 1 END) affected "
        + base,
        params,
    )[0]
    base += " AND " + filter_sql[tab]
    total = db.execute("SELECT count(*) " + base, params).fetchone()[0]
    page = min(page, max(1, (total + 39) // 40))
    items = rows(
        db,
        "SELECT i.*,coalesce(linked,0) linked,coalesce(active,0) active "
        + base
        + " ORDER BY (active>0) DESC,zero_day DESC,updated DESC,kev_date DESC,i.ref DESC LIMIT 40 OFFSET ?",
        [*params, (page - 1) * 40],
    )
    return {
        "stats": stats,
        "total": total,
        "page": page,
        "items": layers.labels(db, items),
        "layers": layers.LAYERS,
        "layerCounts": layers.tag_counts(db, project),
        "sync": status(db),
        "projects": [
            r[0]
            for r in db.execute(
                "SELECT DISTINCT project FROM exposure ORDER BY project"
            )
        ],
    }


def details(db, args):
    ref = args.get("ref", "")
    project = args.get("project", "")
    info = rows(db, "SELECT * FROM intel WHERE ref=?", (ref,))
    if not info:
        raise InputError("找不到此记录")
    where = " AND project=?" if project else ""
    items = rows(
        db,
        "SELECT * FROM exposure WHERE ref=?" + where + " ORDER BY updated DESC,target",
        (ref, project) if project else (ref,),
    )
    if args.get("asset"):
        items = [r for r in items if r["asset_id"] == args.get("asset")]
    from atlasec.modules.delivery import intel_explain

    return {
        "item": layers.labels(db, info)[0],
        "items": items,
        "cvss_detail": intel_explain.cvss_detail(info[0]),
        "history": intel_explain.history(db, ref),
    }
