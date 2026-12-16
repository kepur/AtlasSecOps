"""Offline comparison of scoped lab evidence. No task dispatch or network I/O."""
import json
import re

from atlasec.core import security
from atlasec.core.db import audit, dump, merged, now, rows
from atlasec.modules.web_audit import chain_engine, replay
from atlasec.scanners.cve_verifier import CVE_ID_RE, list_cves

CATEGORIES = {
    "sqli": "SQL 注入", "client_ip": "客户端 IP 信任", "xss": "XSS",
    "cdn_host": "CDN Host", "ssti": "模板注入", "lfi": "本地文件包含", "cmdi": "命令注入",
}
PAIRS = (("sqli", "client_ip"), ("xss", "cdn_host"), ("ssti", "sqli"),
         ("xss", "sqli"), ("ssti", "lfi"), ("client_ip", "cmdi"))
PRESETS = {"pair-" + "-".join(pair): list(pair) for pair in PAIRS}
TOKEN = re.compile(r"[a-zA-Z0-9_.:-]{1,96}")


def presets():
    return [dict(id=k, title=" + ".join(CATEGORIES[r] for r in refs), steps=refs)
            for k, refs in PRESETS.items()]


def authorized(db, auth_id, target):
    if not isinstance(auth_id, str) or not isinstance(target, str):
        raise ValueError("请选择隔离授权及目标")
    # Keep the caller's write transaction intact, including when reviewing.
    auth = db.execute("""SELECT * FROM authorizations WHERE id=? AND environment='lab'
                       AND revoked=0 AND expires_at>?""", (auth_id, now())).fetchone()
    if not auth or target.startswith("*.") or target not in json.loads(auth["targets"]):
        raise ValueError("请选择有效 lab 授权中明确登记的主机和端口")
    return auth["project"]


def definition(db, data):
    cid = data.get("chain_id")
    refs = data.get("steps")
    if cid is not None:
        if not isinstance(cid, str) or "steps" in data:
            raise ValueError("预设组合不允许覆盖步骤")
        if cid in PRESETS:
            refs = PRESETS[cid]
        else:
            chain = chain_engine.load_chain(cid)
            refs = [s["ref"] for s in chain["steps"]]
    if (not isinstance(refs, list) or not 1 <= len(refs) <= 8 or
            any(not isinstance(r, str) or len(r) > 80 for r in refs) or len(set(refs)) != len(refs)):
        raise ValueError("请选择 1 至 8 项不同的验证内容")
    labels = {**replay.SKILLS, **CATEGORIES}
    local = {c["id"] for c in list_cves()}
    for ref in refs:
        if CVE_ID_RE.fullmatch(ref):
            record = db.execute("SELECT withdrawn FROM intel WHERE ref=?", (ref,)).fetchone()
            if (record and record[0]) or (not record and ref not in local and cid is None):
                raise ValueError("请从情报库选择未撤回的 CVE")
            labels[ref] = ref
        elif ref not in labels:
            raise ValueError("不支持的证据类型 " + ref)
    if not cid and not any(CVE_ID_RE.fullmatch(r) for r in refs):
        raise ValueError("自定义组合至少选择一条 CVE")
    return [{"ref": ref, "label": labels[ref]} for ref in refs]


def detail(db, rid):
    if type(rid) is not int or not 0 < rid < 2**63:
        raise ValueError("验证编号无效")
    row = db.execute("SELECT * FROM lab_checks WHERE id=?", (rid,)).fetchone()
    if not row:
        raise ValueError("验证记录不存在")
    item = dict(row)
    item["snapshot"] = json.loads(item["snapshot"])
    item["review"] = json.loads(item["review"]) if item["review"] else None
    return item


def history(db):
    return rows(db, """SELECT id,ts,actor,project,target,title,state,reviewer,reviewed_ts,previous_id
        FROM lab_checks ORDER BY id DESC LIMIT 30""")


def note(value):
    if not isinstance(value, str) or not value.strip() or len(value) > 500:
        raise ValueError("请填写 1 至 500 字的脱敏摘要")
    return security.redact_text(value.strip())


def report_evidence(report, project, target, auth_id, refs):
    if not isinstance(report, dict) or set(report) != {"project", "target", "authorization_id", "report_id", "steps"}:
        raise ValueError("报告需包含项目、目标、授权编号、报告编号和逐项证据")
    if (report["project"], report["target"], report["authorization_id"]) != (project, target, auth_id):
        raise ValueError("报告与当前项目、目标或授权不一致")
    if not isinstance(report["report_id"], str) or not TOKEN.fullmatch(report["report_id"]):
        raise ValueError("报告编号格式错误")
    steps = report["steps"]
    if not isinstance(steps, list) or not 1 <= len(steps) <= len(refs):
        raise ValueError("报告步骤数量错误")
    result = {}
    for step in steps:
        if not isinstance(step, dict) or set(step) != {"ref", "state", "source", "note"}:
            raise ValueError("每项证据需包含 ref、state、source、note")
        ref, source = step["ref"], step["source"]
        if not isinstance(ref, str) or ref not in refs or ref in result:
            raise ValueError("报告步骤不属于当前组合或存在重复")
        if (step["state"] not in ("observed", "not_reproduced", "inferred")
                or not isinstance(source, str) or not TOKEN.fullmatch(source)):
            raise ValueError("仅接受已观测、未复现或推断，且须附有效证据编号")
        result[ref] = dict(state=step["state"], note=note(step["note"]), evidence_refs=[source])
    return result


def inventory_evidence(db, key, ref, ts):
    if ref == "client_ip":
        return replay.read_step(db, key, replay.FORWARDED, ts)
    if ref not in CATEGORIES:
        return replay.read_step(db, key, ref, ts)
    # Match the exact finding category, never infer from a related title or severity.
    row = db.execute("""SELECT id,last_seen,status,reviewed_ts,engine FROM scanner_findings
        WHERE asset_id=? AND project=? AND target=? AND category=? AND engine IN ('nuclei','zap')
        ORDER BY last_seen DESC,id DESC LIMIT 1""", (*key, CATEGORIES[ref])).fetchone()
    if not row:
        return dict(state="not_tested", evidence_refs=[], note="缺少此类别的报告或观测记录")
    state, summary = "inferred", "分类报告有待复核记录"
    if (row["reviewed_ts"] or 0) >= (row["last_seen"] or ts):
        if row["status"] == "confirmed":
            state, summary = "observed", "该分类报告已人工复核"
        elif row["status"] == "dismissed":
            state, summary = "not_reproduced", "该分类报告已排除"
    return dict(state=state, evidence_refs=[f"scanner:{row['id']}"], ts=row["last_seen"],
                note=f"{row['engine']} · {summary}")


def start(db, actor, data):
    if data.get("confirmed") is not True or set(data) - {
        "confirmed", "authorization_id", "target", "chain_id", "steps", "report", "previous_id"
    }:
        raise ValueError("请确认本次隔离证据核对，不允许指定验证结论")
    auth_id, target = data.get("authorization_id"), data.get("target")
    project = authorized(db, auth_id, target)
    steps = definition(db, data)
    refs = [s["ref"] for s in steps]
    previous_steps = {}
    if "previous_id" in data:
        prev = detail(db, data["previous_id"])
        if ((prev["project"], prev["target"]) != (project, target)
                or [s["ref"] for s in prev["snapshot"]["steps"]] != refs):
            raise ValueError("补充证据必须对应原项目、目标和步骤")
        if prev["authorization_id"] == auth_id and prev["state"] != "dismissed":
            previous_steps = {s["ref"]: s for s in prev["snapshot"]["steps"] if s.get("origin") == "report"}
    ts = now()
    report = data.get("report")
    imported = report_evidence(report, project, target, auth_id, refs) if "report" in data else {}
    assets = []
    for a in merged(db):
        if a.get("project") == project and a.get("env") == "lab":
            try:
                if security.normalize_target(a["target"]) == target:
                    assets.append(a)
            except (security.ScopeError, ValueError):
                continue
    for step in steps:
        ref = step["ref"]
        if ref in imported:
            step.update(imported[ref], origin="report", report_id=report["report_id"])
        elif ref in previous_steps:
            step.update(previous_steps[ref], carried_from=data["previous_id"])
        elif len(assets) == 1:
            asset = assets[0]
            step.update(inventory_evidence(db, (asset["id"], project, asset["target"]), ref, ts),
                        origin="inventory", asset_id=asset["id"])
        else:
            reason = "匹配多个 lab 资产" if assets else "未匹配到同项目的 lab 资产"
            step.update(state="not_tested", evidence_refs=[], note=reason + "，请补充隔离测试报告")
    state = "pending_review" if any(s["evidence_refs"] for s in steps) else "needs_evidence"
    snapshot = dict(steps=steps, chain_id=data.get("chain_id"), report_id=report["report_id"] if report else None,
                    mode="offline", auto_executed=False)
    title = " + ".join(s["label"] for s in steps)
    rid = db.execute("""INSERT INTO lab_checks(ts,actor,authorization_id,project,target,title,snapshot,state,previous_id)
        VALUES(?,?,?,?,?,?,?,?,?)""", (ts, actor, auth_id, project, target, title, dump(snapshot), state,
                                     data.get("previous_id"))).lastrowid
    audit(db, actor, f"隔离证据核对 #{rid} · {auth_id} · {state}")
    return detail(db, rid)


def review(db, actor, data):
    if set(data) != {"id", "decision", "confirmed_refs", "note"}:
        raise ValueError("请填写完整复核意见")
    item = detail(db, data["id"])
    if item["state"] != "pending_review":
        raise ValueError("该记录没有待复核证据或已经复核")
    decision, refs = data["decision"], data["confirmed_refs"]
    eligible = {s["ref"] for s in item["snapshot"]["steps"]
                if s["state"] == "observed" and s["evidence_refs"] and CVE_ID_RE.fullmatch(s["ref"])}
    if (decision not in ("reviewed", "dismissed", "returned") or not isinstance(refs, list)
            or any(not isinstance(r, str) or r not in eligible for r in refs)
            or len(set(refs)) != len(refs) or (refs and decision != "reviewed")):
        raise ValueError("只能确认有明确观测依据的 CVE，不能确认整个组合")
    if refs:
        authorized(db, item["authorization_id"], item["target"])
        if any(db.execute("SELECT 1 FROM intel WHERE ref=? AND withdrawn=1", (r,)).fetchone() for r in refs):
            raise ValueError("已撤回的 CVE 不能确认")
    result = dict(note=note(data["note"]), confirmed_refs=refs)
    db.execute("UPDATE lab_checks SET state=?,review=?,reviewer=?,reviewed_ts=? WHERE id=?",
               (decision, dump(result), actor, now(), item["id"]))
    audit(db, actor, f"隔离证据复核 #{item['id']} · {decision} · 确认 {len(refs)} 项")
    return detail(db, item["id"])
