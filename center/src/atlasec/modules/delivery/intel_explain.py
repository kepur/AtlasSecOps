"""Explainable CVE matching helpers: CVSS fidelity, priority, custom findings, history."""

import json
import re

from atlasec.modules.assets.projects import InputError
from atlasec.modules.delivery.common import json_load
from atlasec.core.db import audit, clean, digest, dump, get, now, put, rows

SEVERITY_BY_SCORE = ((9.0, "critical"), (7.0, "high"), (4.0, "medium"), (0.1, "low"))
SEVERITY_LABEL = {
    "critical": "严重",
    "high": "高危",
    "medium": "中危",
    "low": "低危",
    "none": "无",
    "": "未评分",
}
BUSINESS_WEIGHT = {"critical": 12, "high": 9, "medium": 5, "low": 2}
REACH_WEIGHT = {"high": 8, "medium": 4, "low": 1, "unknown": 0}
EVIDENCE_WEIGHT = {"strong": 6, "medium": 3, "weak": 1}
PRIORITY_LEVELS = ((80, "P0"), (55, "P1"), (30, "P2"), (0, "P3"))


def severity_from_score(score):
    if score is None:
        return ""
    for floor, name in SEVERITY_BY_SCORE:
        if float(score) >= floor:
            return name
    return "none"


def cvss_detail(b):
    """Preserve original CVSS score, version, source and vector; missing = 未评分."""
    score = b.get("cvss")
    try:
        score = float(score) if score is not None else None
    except (TypeError, ValueError):
        score = None
    vector = str(b.get("cvss_vector") or "")
    version = str(b.get("cvss_version") or "")
    if not version and vector:
        if vector.startswith("CVSS:4"):
            version = "4.0"
        elif vector.startswith("CVSS:3.1"):
            version = "3.1"
        elif vector.startswith("CVSS:3.0"):
            version = "3.0"
        elif vector.startswith("AV:"):
            version = "2.0"
    severity = str(b.get("severity") or "") or severity_from_score(score)
    source = str(b.get("cvss_source") or "")
    if not source and score is not None:
        source = "NVD" if b.get("nvd_at") else "人工登记"
    rated = score is not None
    display = (
        f"CVSS {score}（v{version or '未知'} · {SEVERITY_LABEL.get(severity, severity)}）"
        + (f" · {vector}" if vector else "")
        + (f" · 来源 {source}" if source else "")
        if rated
        else "未评分"
    )
    return {
        "score": score,
        "version": version,
        "vector": vector,
        "severity": severity or "",
        "severityLabel": SEVERITY_LABEL.get(severity or "", "未评分"),
        "source": source,
        "rated": rated,
        "display": display,
    }


def priority_factors(bulletin, match, asset, disposition=None, exposure=None):
    cvss = cvss_detail(bulletin)
    kev = bool(bulletin.get("kev_date"))
    epss = bulletin.get("epss")
    try:
        epss = float(epss) if epss is not None else None
    except (TypeError, ValueError):
        epss = None
    criticality = str(
        (asset or {}).get("criticality")
        or (asset or {}).get("businessCriticality")
        or (asset or {}).get("business_criticality")
        or "medium"
    ).lower()
    if criticality not in BUSINESS_WEIGHT:
        criticality = "medium"
    verdict = match.get("verdict", "unknown")
    if verdict == "affected":
        reachability = "high" if exposure and exposure.get("status") == "confirmed" else "medium"
    elif verdict == "excluded":
        reachability = "low"
    else:
        reachability = "unknown"
    source = match.get("condition_source", "")
    evidence_strength = (
        "strong" if source == "explicit" and verdict != "unknown" else "medium" if source else "weak"
    )
    mitigation = ""
    if match.get("patch_note"):
        mitigation = "已登记补丁：" + str(match["patch_note"])[:80]
    elif exposure and exposure.get("status") == "mitigated":
        mitigation = "已记录缓解（如 WAF 拦截）"
    owner = (exposure or {}).get("owner") or (asset or {}).get("owner") or ""
    score = 0.0
    reasons = []
    if cvss["rated"]:
        score += cvss["score"] * 4
        reasons.append(f"CVSS {cvss['score']}（v{cvss['version'] or '未知'}）")
    else:
        reasons.append("未评分（不计入分值）")
    if kev:
        score += 30
        reasons.append(f"已列入 KEV（{bulletin.get('kev_date')}）")
    if epss is not None:
        score += epss * 30
        reasons.append(f"EPSS {epss:.4f}" + (f"（{bulletin.get('epss_date')}）" if bulletin.get("epss_date") else ""))
    score += BUSINESS_WEIGHT[criticality]
    reasons.append(f"业务关键性 {criticality}")
    score += REACH_WEIGHT[reachability]
    reasons.append(f"可达范围 {reachability}")
    score += EVIDENCE_WEIGHT[evidence_strength]
    reasons.append(f"证据强度 {evidence_strength}")
    if mitigation:
        score -= 5
        reasons.append(f"现有缓解：{mitigation}")
    level = next(name for floor, name in PRIORITY_LEVELS if score >= floor)
    return {
        "score": round(score, 2),
        "level": level,
        "factors": {
            "cvss": cvss["score"],
            "cvssVersion": cvss["version"],
            "cvssVector": cvss["vector"],
            "cvssSource": cvss["source"],
            "unrated": not cvss["rated"],
            "kev": kev,
            "kevDate": bulletin.get("kev_date") or "",
            "epss": epss,
            "epssDate": bulletin.get("epss_date") or "",
            "businessCriticality": criticality,
            "reachability": reachability,
            "evidenceStrength": evidence_strength,
            "mitigation": mitigation,
            "owner": owner,
            "disposition": (disposition or {}).get("state", ""),
            "dispositionOwner": (disposition or {}).get("owner", ""),
            "dueAt": (disposition or {}).get("due_at", 0),
        },
        "reasons": reasons,
    }


def custom_findings(db, project="", asset_id=""):
    """No-CVE custom policy defects are tracked independently from CVE bulletins."""
    where = "WHERE (s.engine='custom_policy' OR s.rule LIKE 'POLICY-%')"
    args = []
    if project:
        where += " AND s.project=?"
        args.append(project)
    if asset_id:
        where += " AND s.asset_id=?"
        args.append(asset_id)
    out = []
    for r in db.execute(
        f"""SELECT s.*, d.state AS disposition_state, d.owner AS disposition_owner,
        d.due_at AS disposition_due, d.reviewer AS disposition_reviewer,
        d.reviewed_ts AS disposition_reviewed
        FROM scanner_findings s LEFT JOIN dispositions d ON d.finding_key='scanner:'||s.fingerprint
        {where} ORDER BY s.id DESC LIMIT 200""",
        args,
    ):
        item = dict(r)
        item["severityLabel"] = SEVERITY_LABEL.get(item.get("severity", ""), item.get("severity", ""))
        item["advisoryKind"] = "CUSTOM"
        item["disposition"] = {
            "state": item.pop("disposition_state", "") or "",
            "owner": item.pop("disposition_owner", "") or "",
            "due_at": item.pop("disposition_due", 0) or 0,
            "reviewer": item.pop("disposition_reviewer", "") or "",
            "reviewed_ts": item.pop("disposition_reviewed", 0) or 0,
        }
        out.append(item)
    return out


def register_custom(db, actor, b):
    """Register a no-CVE custom policy defect as an independent finding."""
    asset_id = b.get("asset_id", "")
    name = clean(b.get("name", ""), 200)
    rule = clean(b.get("rule", ""), 80) or "POLICY-CUSTOM"
    if not name:
        raise InputError("请填写自定义策略缺陷名称")
    if not rule.upper().startswith("POLICY-"):
        rule = "POLICY-" + rule.upper().replace(" ", "-")[:60]
    severity = b.get("severity", "warning")
    if severity not in ("critical", "high", "warning", "medium", "low", "info"):
        raise InputError("风险级别无效")
    from atlasec.core.db import config

    _, assets = config(db)
    a = assets.get(asset_id)
    if not a:
        raise InputError("请选择已登记资产")
    fp = digest(f"custom|{asset_id}|{rule}|{name}")[:32]
    ts = now()
    db.execute(
        """INSERT INTO scanner_findings(ts,engine,asset_id,project,target,fingerprint,rule,name,severity,raw_severity,category,location,parameter,evidence,tags,status,first_seen,last_seen,actor)
           VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
           ON CONFLICT(fingerprint) DO UPDATE SET name=excluded.name,severity=excluded.severity,
           evidence=excluded.evidence,last_seen=excluded.last_seen""",
        (
            ts,
            "custom_policy",
            asset_id,
            a.get("project", ""),
            a["target"],
            fp,
            rule,
            name,
            severity,
            severity,
            clean(b.get("category", "自定义策略"), 80),
            clean(b.get("location", ""), 200),
            "",
            clean(b.get("evidence", ""), 400),
            "custom,no-cve",
            "suspected",
            ts,
            ts,
            actor,
        ),
    )
    audit(db, actor, f"登记无 CVE 自定义策略缺陷 · {rule} · {name}")
    return {"ok": True, "fingerprint": fp, "rule": rule, "name": name, "severity": severity, "advisoryKind": "CUSTOM"}


def record_history(db, ref, action, before, after, actor=""):
    db.execute(
        "INSERT INTO advisory_history(ts,ref,action,before,after,actor) VALUES(?,?,?,?,?,?)",
        (now(), ref, action, dump(before or {}), dump(after or {}), actor),
    )


def history(db, ref, limit=50):
    return [
        {
            "id": r["id"],
            "ts": r["ts"],
            "ref": r["ref"],
            "action": r["action"],
            "before": json_load(r["before"], {}),
            "after": json_load(r["after"], {}),
            "actor": r["actor"],
        }
        for r in db.execute(
            "SELECT * FROM advisory_history WHERE ref=? ORDER BY id DESC LIMIT ?",
            (ref, limit),
        )
    ]


def snapshot_key(project, asset_id):
    return f"{project or '*'}|{asset_id or '*'}"


def apply_snapshot(db, project, asset_id, result, persist=False):
    """Compare current verdicts with the previous snapshot; only affected assets recompute.

    The caller passes the freshly computed result for the requested scope. When
    persist=True the new snapshot and diff are stored in settings.
    """
    cache = get(db, "sbom_snapshot", {}) or {}
    key = snapshot_key(project, asset_id)
    current_verdicts = {
        f"{m['ref']}|{m['asset_id']}|{m['component']}": m["verdict"] for m in result["matches"]
    }
    previous = cache.get(key, {})
    old_verdicts = previous.get("verdicts", {}) if isinstance(previous, dict) else {}
    added, removed, changed = [], [], []
    for k, v in current_verdicts.items():
        if k not in old_verdicts:
            added.append({"key": k, "verdict": v})
        elif old_verdicts[k] != v:
            changed.append({"key": k, "old": old_verdicts[k], "new": v})
    for k, v in old_verdicts.items():
        if k not in current_verdicts:
            removed.append({"key": k, "verdict": v})
    diff = {
        "key": key,
        "project": project or "",
        "asset_id": asset_id or "",
        "added": added[:100],
        "removed": removed[:100],
        "changed": changed[:100],
        "addedCount": len(added),
        "removedCount": len(removed),
        "changedCount": len(changed),
        "firstSnapshot": not bool(previous),
    }
    if persist:
        cache[key] = {
            "ts": now(),
            "verdicts": current_verdicts,
            "summary": result["summary"],
        }
        # Keep the snapshot store bounded.
        if len(cache) > 100:
            for stale in list(cache)[: len(cache) - 100]:
                cache.pop(stale, None)
        put(db, "sbom_snapshot", cache)
    return diff


def explanation(db, project, asset_id, result, matches_all, comps, assets, feeds_status=None):
    from atlasec.modules.intel_sbom import feeds as feeds_module

    summary = result["summary"]
    if feeds_status is None:
        try:
            feeds_status = feeds_module.status(db)
        except Exception:  # noqa: BLE001
            feeds_status = {}
    feed_info = feeds_status.get("feeds", {}) if isinstance(feeds_status, dict) else {}
    source_incomplete = bool(
        not feeds_status.get("total")
        or any((info or {}).get("errors", 0) > 0 for info in feed_info.values())
        or any(not (info or {}).get("last") for name, info in feed_info.items() if name in ("nvd", "kev"))
    )
    source_detail = []
    if not feeds_status.get("total"):
        source_detail.append("全库尚未同步公开情报")
    for name, info in feed_info.items():
        info = info or {}
        if info.get("errors", 0) > 0:
            source_detail.append(f"{name} 同步失败 {info['errors']} 次")
        elif not info.get("last"):
            source_detail.append(f"{name} 尚未成功同步")
    reason_counts = {}
    unknown_counts = {}
    for m in matches_all:
        for r in m.get("excluded_reasons", []):
            key = r.split("：")[0].split("(")[0][:40]
            reason_counts[key] = reason_counts.get(key, 0) + 1
        for r in m.get("unknown_reasons", []):
            key = r[:48]
            unknown_counts[key] = unknown_counts.get(key, 0) + 1
    no_match_components = 0
    matched_pairs = {(m["asset_id"], m["component"].lower()) for m in matches_all}
    for c in comps:
        if (c["asset_id"], c["name"].lower()) not in matched_pairs:
            no_match_components += 1
    missing_inventory = summary.get("missingInventoryAssets", 0)
    unknown_version = max(
        0,
        summary.get("identifiedComponents", 0) - summary.get("versionedComponents", 0),
    )
    project_filtered = bool(project or asset_id)
    reasons = {
        "missingInventory": missing_inventory,
        "unknownVersion": unknown_version,
        "sourceIncomplete": source_incomplete,
        "sourceIncompleteDetail": source_detail,
        "projectFiltered": project_filtered,
        "projectFilter": project or "",
        "assetFilter": asset_id or "",
        "noMatch": no_match_components,
        "excluded": summary.get("excludedCount", 0),
        "unknown": summary.get("unknownCount", 0),
        "excludedReasons": [
            {"reason": k, "count": v}
            for k, v in sorted(reason_counts.items(), key=lambda kv: -kv[1])[:10]
        ],
        "unknownReasons": [
            {"reason": k, "count": v}
            for k, v in sorted(unknown_counts.items(), key=lambda kv: -kv[1])[:10]
        ],
        "unrated": sum(1 for m in matches_all if not m.get("cvss_detail", {}).get("rated")),
    }
    statements = [
        f"全库公告 {summary.get('totalBulletins', 0)} 条；已识别组件 {summary.get('identifiedComponents', 0)} 个"
        f"（具备版本 {summary.get('versionedComponents', 0)} 个）；候选匹配 {summary.get('candidateMatches', 0)} 条；"
        f"受影响 {summary.get('affectedCount', 0)} / 排除 {summary.get('excludedCount', 0)} / 待确认 {summary.get('unknownCount', 0)}"
    ]
    if missing_inventory:
        statements.append(f"{missing_inventory} 个资产缺少组件清单，不能据此判定为无漏洞")
    if unknown_version:
        statements.append(f"{unknown_version} 个组件版本未知，仅能标记待确认")
    if source_incomplete:
        statements.append("情报源同步不全：" + "；".join(source_detail or ["存在失败或未同步源"]))
    if project_filtered:
        statements.append("当前结果已按项目/资产筛选，仅展示所选范围")
    if no_match_components:
        statements.append(f"{no_match_components} 个组件未命中任何公告")
    return {
        "totalBulletins": summary.get("totalBulletins", 0),
        "identifiedComponents": summary.get("identifiedComponents", 0),
        "versionedComponents": summary.get("versionedComponents", 0),
        "candidateAdvisories": len({m["ref"] for m in matches_all}),
        "candidateMatches": summary.get("candidateMatches", 0),
        "confirmedFindings": summary.get("affectedCount", 0),
        "reasons": reasons,
        "statements": statements,
        "neverZeroOnly": "禁止将缺少清单/版本/同步/筛选导致的 0 命中写成零漏洞",
    }
