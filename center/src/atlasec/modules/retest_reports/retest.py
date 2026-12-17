"""Comparable pre/post-fix vulnerability retest tracking (AT-08)."""

import json

import atlasec.modules.exposure.baseline as baseline_audit
import atlasec.modules.intel_sbom.sbom as sbom_match
from atlasec.modules.monitors.checks import event
from atlasec.modules.notify.notifications import enqueue
from atlasec.modules.assets.projects import InputError
from atlasec.core.db import audit, clean, config, dump, now, rows


def run_retest(db, actor: str, b: dict) -> dict:
    kind = b.get("kind", "")
    if kind not in ("baseline", "exposure", "scanner"):
        raise InputError("复测类型需为 baseline、exposure 或 scanner")

    evidence_note = clean(b.get("evidence", ""), 300)
    prev_retest = None

    if kind == "baseline":
        base_id = int(b.get("base_run_id") or 0)
        retest_id = int(b.get("retest_run_id") or 0)
        base = db.execute("SELECT * FROM baseline_scans WHERE id=?", (base_id,)).fetchone()
        if not base:
            raise InputError("未找到基线原始运行记录")
        if not retest_id:
            # Find latest subsequent scan for same asset & layer, or queue one if requested
            later = db.execute(
                "SELECT * FROM baseline_scans WHERE asset_id=? AND layer=? AND id>? ORDER BY id DESC LIMIT 1",
                (base["asset_id"], base["layer"], base_id),
            ).fetchone()
            if not later:
                if b.get("trigger"):
                    queued = baseline_audit.enqueue_scan(db, actor, base["asset_id"], base["layer"])
                    return {"ok": True, "queued": queued}
                raise InputError("请先对该域名再次运行同层级基线核查，或勾选立即发起复测")
            retest_id = later["id"]
        new_run = db.execute("SELECT * FROM baseline_scans WHERE id=?", (retest_id,)).fetchone()
        if not new_run or new_run["asset_id"] != base["asset_id"]:
            raise InputError("复测运行记录与原资产不匹配")

        finding_key = f"baseline:{base['asset_id']}:{base['layer']}"
        prev_retest = db.execute(
            "SELECT outcome FROM retests WHERE kind='baseline' AND finding_key=? ORDER BY id DESC LIMIT 1",
            (finding_key,),
        ).fetchone()
        old_findings = json.loads(base["findings"] or "[]")
        new_findings = json.loads(new_run["findings"] or "[]")
        old_fails = sorted(f["item"] for f in old_findings if f.get("level") == "fail")
        new_fails = sorted(f["item"] for f in new_findings if f.get("level") == "fail")
        old_verdict = f"风险 {base['fail']} / 警告 {base['warn']}"
        new_verdict = (
            f"风险 {new_run['fail']} / 警告 {new_run['warn']}"
            if new_run["state"] == "done"
            else f"状态 {new_run['state']}"
        )
        env_diff = {
            "layer": base["layer"],
            "retest_layer": new_run["layer"],
            "old_checks": len(old_findings),
            "new_checks": len(new_findings),
            "resolved_items": [x for x in old_fails if x not in new_fails],
            "remaining_items": [x for x in new_fails if x in old_fails],
            "new_items": [x for x in new_fails if x not in old_fails],
        }
        if new_run["state"] != "done" or base["layer"] != new_run["layer"]:
            outcome = "复测不完整"
        elif new_fails:
            if prev_retest and prev_retest["outcome"] == "已修复":
                outcome = "复发"
            else:
                outcome = "风险保留"
        elif old_fails:
            outcome = "已修复"
        else:
            outcome = "维持正常"

        asset_id, project, target = base["asset_id"], base["project"], base["target"]
        base_run_id, retest_run_id = base["id"], new_run["id"]

    elif kind == "exposure":
        ref = clean(b.get("ref", ""), 24)
        asset_id = clean(b.get("asset_id", ""), 40)
        component = clean(b.get("component", ""), 100)
        exp = db.execute(
            "SELECT * FROM exposure WHERE ref=? AND asset_id=? AND component=?",
            (ref, asset_id, component),
        ).fetchone()
        if not exp:
            raise InputError("未找到对应的漏洞评估记录")
        finding_key = f"exposure:{ref}:{asset_id}:{component}"
        prev_retest = db.execute(
            "SELECT outcome FROM retests WHERE kind='exposure' AND finding_key=? ORDER BY id DESC LIMIT 1",
            (finding_key,),
        ).fetchone()
        sbom = sbom_match.evaluate(db, exp["project"], asset_id)
        matched = [
            m
            for m in sbom["matches"]
            if m["ref"] == ref and m["component"].lower() == component.lower()
        ]
        old_verdict = exp["status"]
        if matched:
            m = matched[0]
            new_verdict = m["verdict"]
            env_diff = {
                "actual_version": m["actual_version"],
                "advisory_condition": m["advisory_condition"],
                "excluded_reasons": m["excluded_reasons"],
                "unknown_reasons": m["unknown_reasons"],
            }
            if m["verdict"] == "excluded":
                outcome = "已修复"
            elif m["verdict"] == "affected":
                outcome = "复发" if prev_retest and prev_retest["outcome"] == "已修复" else "风险保留"
            else:
                outcome = "复测不完整"
        elif exp["status"] == "fixed":
            new_verdict = "fixed"
            env_diff = {"note": "评估记录已标记为已修复（未登记 SBOM 版本）"}
            outcome = "已修复" if evidence_note else "复测不完整"
        else:
            new_verdict = "unknown"
            env_diff = {"note": "缺少该组件的 SBOM 版本清单"}
            outcome = "复测不完整"
        project, target = exp["project"], exp["target"]
        base_run_id = retest_run_id = None

    else:  # scanner
        fid = int(b.get("finding_id") or 0)
        row = db.execute("SELECT * FROM scanner_findings WHERE id=?", (fid,)).fetchone()
        if not row:
            raise InputError("未找到扫描发现记录")
        finding_key = f"scanner:{row['fingerprint']}"
        prev_retest = db.execute(
            "SELECT outcome FROM retests WHERE kind='scanner' AND finding_key=? ORDER BY id DESC LIMIT 1",
            (finding_key,),
        ).fetchone()
        old_verdict = clean(b.get("old_verdict", row["status"]), 40)
        new_verdict = row["status"]
        env_diff = {
            "engine": row["engine"],
            "rule": row["rule"],
            "first_seen": row["first_seen"],
            "last_seen": row["last_seen"],
        }
        if row["status"] == "dismissed":
            outcome = "已修复"
        elif prev_retest and prev_retest["outcome"] == "已修复" and row["status"] in ("suspected", "confirmed"):
            outcome = "复发"
        else:
            outcome = "风险保留"
        asset_id, project, target = row["asset_id"], row["project"], row["target"]
        base_run_id = retest_run_id = fid

    if isinstance(b.get("context"), dict) and b["context"]:
        env_diff = {**env_diff, "context": b["context"]}
    if b.get("evidence_missing") or b.get("missingEvidence"):
        outcome = "复测不完整"
        env_diff = {**env_diff, "evidenceMissing": True}
    reviewer = clean(b.get("reviewer", ""), 80) or actor
    reviewed_ts = int(b.get("reviewed_ts") or now())
    rid = db.execute(
        """INSERT INTO retests(ts,kind,finding_key,asset_id,project,target,base_run_id,retest_run_id,old_verdict,new_verdict,outcome,env_diff,evidence,actor,reviewer,reviewed_ts)
           VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
        (
            now(),
            kind,
            finding_key,
            asset_id,
            project,
            target,
            base_run_id,
            retest_run_id,
            old_verdict,
            new_verdict,
            outcome,
            dump(env_diff),
            evidence_note,
            actor,
            reviewer,
            reviewed_ts,
        ),
    ).lastrowid

    if outcome == "复发":
        _, assets = config(db)
        asset = assets.get(asset_id, {"project": project, "target": target})
        ev = event(
            asset,
            "复测复发",
            f"此前已修复风险复发：{finding_key} ({new_verdict})",
            f"retest/{finding_key}",
            "firing",
            "retest",
        )
        ev["severity"] = "critical"
        enqueue(db, [ev])

    audit(db, actor, f"复测记录 #{rid} · {finding_key} · {outcome}")
    return {
        "id": rid,
        "kind": kind,
        "finding_key": finding_key,
        "old_verdict": old_verdict,
        "new_verdict": new_verdict,
        "outcome": outcome,
        "env_diff": env_diff,
        "reviewer": reviewer,
        "reviewed_ts": reviewed_ts,
    }


def history(db, project: str = "", asset_id: str = "", limit: int = 50):
    where = "WHERE 1"
    args = []
    if project:
        where += " AND project=?"
        args.append(project)
    if asset_id:
        where += " AND asset_id=?"
        args.append(asset_id)
    data = rows(db, f"SELECT * FROM retests {where} ORDER BY id DESC LIMIT ?", [*args, limit])
    for item in data:
        item["env_diff"] = json.loads(item["env_diff"] or "{}")
    return data
