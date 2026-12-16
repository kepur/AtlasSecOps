"""Combine existing evidence for one inventory asset. No network or engine dispatch."""
import json

from atlasec.core.db import audit, dump, merged, now, rows
from atlasec.modules.web_audit import chain_engine

ORIGIN = "cdn_xff/origin_exposure"
FORWARDED = "cdn_xff/xff_spoofable"
SKILLS = {
    "baseline": "最近一次基线风险",
    "xff_log": "近 7 天 XFF 异常记录",
    "retest": "最近一次复测风险",
    "report/nuclei": "Nuclei 报告复核",
    "report/zap": "OWASP ZAP 报告复核",
    ORIGIN: "源站暴露评估",
    FORWARDED: "XFF 信任评估",
}


def catalog(cves):
    return {**SKILLS, **{c["id"]: c["id"] + " 影响记录" for c in cves}}


def scope(db, asset_id):
    for asset in merged(db):
        if asset["id"] == asset_id:
            return asset_id, asset.get("project", ""), asset["target"]
    raise ValueError("请选择当前资产清单中的资产")


def save_boundary(db, actor, asset_id, target, origin, xff):
    key = scope(db, asset_id)
    if key[2] != target:
        raise ValueError("评估目标与资产不一致")
    db.execute(
        """INSERT INTO boundary_snapshots(ts,actor,asset_id,project,target,origin,xff)
        VALUES(?,?,?,?,?,?,?)""",
        (now(), actor, *key, origin["conclusion"], xff["conclusion"]),
    )


def read_step(db, key, ref, ts):
    def evidence(state, note, source=None, stamp=None):
        return dict(state=state, note=note, evidence_refs=[source] if source else [], ts=stamp)

    missing = evidence("not_tested", "该资产暂无对应记录")
    if ref in (ORIGIN, FORWARDED):
        row = db.execute(
            """SELECT * FROM boundary_snapshots WHERE asset_id=? AND project=? AND target=?
            ORDER BY id DESC LIMIT 1""", key
        ).fetchone()
        if not row:
            return evidence("not_tested", "请在边界评估中关联该资产并保存观测结果")
        status = row["origin" if ref == ORIGIN else "xff"]
        state, note = {
            "origin_isolation_candidate": ("needs_authorization", "触及内部边界，需复核授权"),
            "origin_exposure_candidate": ("inferred", "源站疑似暴露，尚未确认"),
            "xff_spoofable": ("observed", "离线评估记录显示客户端地址出现偏差"),
            "not_spoofable": ("not_reproduced", "本次记录未显示客户端地址被改变"),
        }.get(status, ("not_tested", "边界评估缺少有效对照"))
        return evidence(state, note, f"boundary:{row['id']}", row["ts"])
    if ref == "baseline":
        row = db.execute(
            """SELECT id,ts,fail,warn,passed,layer FROM baseline_scans
            WHERE asset_id=? AND project=? AND target=? AND state='done' ORDER BY ts DESC,id DESC LIMIT 1""",
            key,
        ).fetchone()
        if not row or not any(row[k] for k in ("fail", "warn", "passed")):
            return missing
        state = "observed" if row["fail"] else "inferred" if row["warn"] else "not_reproduced"
        return evidence(state, f"{row['layer']} · 风险 {row['fail']}，警告 {row['warn']}，通过 {row['passed']}",
                        f"baseline:{row['id']}", row["ts"])
    if ref == "xff_log":
        row = db.execute(
            """SELECT id,ts,outcome FROM xff_evidence WHERE asset_id=? AND project=? AND target=?
            AND ts BETWEEN ? AND ? ORDER BY (outcome='review') DESC,ts DESC,id DESC LIMIT 1""",
            (*key, ts - 7 * 86400, ts),
        ).fetchone()
        if not row:
            return missing
        state, note = {
            "review": ("inferred", "发现待复核日志，无法单凭日志确认伪造"),
            "consistent": ("not_reproduced", "最近记录一致，窗口内无待复核日志"),
        }.get(row["outcome"], ("not_tested", "日志缺少对照"))
        return evidence(state, note, f"xff:{row['id']}", row["ts"])
    if ref in ("report/nuclei", "report/zap"):
        row = db.execute(
            """SELECT id,status,last_seen,reviewed_ts FROM scanner_findings
            WHERE asset_id=? AND project=? AND target=? AND engine=?
            ORDER BY (status='confirmed') DESC,(status='suspected') DESC,last_seen DESC,id DESC LIMIT 1""",
            (*key, ref.split("/")[1]),
        ).fetchone()
        if not row:
            return evidence("not_tested", "暂无对应的导入报告记录")
        state, note = ("inferred", "报告中有待复核发现")
        if row["status"] == "confirmed" and (row["reviewed_ts"] or 0) >= (row["last_seen"] or ts):
            state, note = "observed", "报告发现已经人工确认"
        elif row["status"] == "dismissed" and (row["reviewed_ts"] or 0) >= (row["last_seen"] or ts):
            state, note = "not_reproduced", "报告发现已排除"
        return evidence(state, note, f"scanner:{row['id']}", row["last_seen"])
    if ref == "retest":
        row = db.execute(
            """SELECT id,ts,outcome FROM retests WHERE asset_id=? AND project=? AND target=?
            ORDER BY ts DESC,id DESC LIMIT 1""", key
        ).fetchone()
        if not row:
            return missing
        outcome = row["outcome"]
        state = {"风险保留": "observed", "复发": "observed", "已修复": "not_reproduced",
                 "维持正常": "not_reproduced"}.get(outcome, "not_tested")
        return evidence(state, outcome, f"retest:{row['id']}", row["ts"])
    row = db.execute(
        """SELECT rowid AS eid,updated,status,trim(coalesce(evidence,''))<>'' AS documented
        FROM exposure WHERE asset_id=? AND project=? AND target=? AND ref=?
        ORDER BY (status='confirmed' AND trim(coalesce(evidence,''))<>'') DESC,
        (status IN ('confirmed','suspected')) DESC,updated DESC,eid DESC LIMIT 1""", (*key, ref)
    ).fetchone()
    if not row:
        return evidence("not_tested", "漏洞情报库中没有该资产的影响记录")
    state, note = ("inferred", "疑似受影响或缺少确认依据")
    if row["status"] == "confirmed" and row["documented"]:
        state, note = "observed", "已有附带证据的确认记录"
    elif row["status"] == "fixed":
        state, note = "not_reproduced", "影响记录已标记修复"
    return evidence(state, note, f"exposure:{row['eid']}", row["updated"])


def run(db, actor, data, skills):
    previous = None
    if "previous_id" in data:
        rid = data["previous_id"]
        if len(data) != 1 or type(rid) is not int or not 0 < rid < 2**63:
            raise ValueError("请指定一个有效回放编号")
        previous = detail(db, rid)
        if not previous:
            raise ValueError("找不到原回放记录")
        data = {"asset_id": previous["asset_id"], "steps": [s["ref"] for s in previous["steps"]]}
    if set(data) - {"asset_id", "chain_id", "steps"}:
        raise ValueError("仅支持资产编号、组合链编号或技能列表")
    key = scope(db, data.get("asset_id"))
    if previous and key[1:] != (previous["project"], previous["target"]):
        raise ValueError("原资产项目或目标已变更")
    refs = data.get("steps")
    if "chain_id" in data:
        if "steps" in data:
            raise ValueError("预设链不能覆盖步骤")
        chain = chain_engine.load_chain(data["chain_id"])
        check = chain_engine.validate_chain(chain)
        if not check["valid"]:
            raise ValueError("预设链定义无效")
        refs = check["refs"]
    else:
        chain = {"id": "custom", "title": "自定义组合", "evaluation": {"mode": "assessment"}}
    if (not isinstance(refs, list) or not 2 <= len(refs) <= 8
            or any(not isinstance(ref, str) or ref not in skills for ref in refs)
            or len(set(refs)) != len(refs)):
        raise ValueError("请选择 2 至 8 个不同的离线技能")
    if "chain_id" not in data:
        chain["steps"] = [{"ref": ref} for ref in refs]
        chain["title"] = " → ".join(skills[ref] for ref in refs)
    if previous:
        chain.update(id=previous["id"], title=previous["title"])
    ts = now()
    evidence = {ref: read_step(db, key, ref, ts) for ref in refs}
    result = chain_engine.evaluate_chain(chain, evidence)
    for item in result["steps"]:
        ref = item["ref"]
        item.update(label=skills[ref], ts=evidence[ref]["ts"])
    result.update(mode="offline", asset_id=key[0], project=key[1], target=key[2], actor=actor, ts=ts,
                  graph=chain_engine.graph(chain, result))
    if previous:
        result["previous_id"] = previous["run_id"]
        for step, old in zip(result["steps"], previous["steps"]):
            step["previous_state"] = old["state"]
    # Independent historical records are not proof of a reachable path.
    result["reachable_candidate"] = False
    result["sandbox_reproduction"] = "not_executed"
    result["blockers"] = [s["ref"] for s in result["steps"] if s["state"] != "observed"]
    if not result["blockers"]:
        result["statement"] = "各步均有风险记录，不能证明步骤间存在因果关系或已成功利用。"
    rid = db.execute(
        """INSERT INTO chain_replays(ts,actor,asset_id,project,target,title,conclusion,result)
        VALUES(?,?,?,?,?,?,?,?)""", (ts, actor, *key, chain["title"], result["conclusion"], dump(result))
    ).lastrowid
    audit(db, actor, f"离线组合回放 #{rid} · {key[0]} · {len(refs)} 步 · {result['conclusion']}")
    return dict(result, run_id=rid)


def history(db):
    return rows(db, """SELECT id,ts,actor,asset_id,project,target,title,conclusion
                       FROM chain_replays ORDER BY id DESC LIMIT 30""")


def detail(db, rid):
    if not 0 < rid < 2**63:
        return None
    row = db.execute("SELECT result FROM chain_replays WHERE id=?", (rid,)).fetchone()
    return dict(json.loads(row[0]), run_id=rid) if row else None
