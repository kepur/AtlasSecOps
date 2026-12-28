"""Authorized campaign orchestration (v3 §10 / A9).

A campaign binds an authorization ledger entry, a target whitelist, allowed
capabilities/engines and stop conditions before any active stage can start.
Out-of-scope targets are dropped and audited. Reports are immutable snapshots;
conclusions never exceed their evidence (no confirmed without evidence).
This module plans and records state only; actual probes are performed by
injected executors after the core gate allows them.
"""

from __future__ import annotations

import json

from atlasec.core import security
from atlasec.core.db import audit, dump, now

CAPABILITIES = ("recon", "fingerprint", "xff_boundary", "cdn_origin", "cve_detect", "web_audit", "api_lab")
CAPABILITY_ACTION = {
    "recon": ("recon", "L2"),
    "fingerprint": ("fingerprint", "L2"),
    "xff_boundary": ("passive", "L2"),
    "cdn_origin": ("passive", "L2"),
    "cve_detect": ("detect", "L2"),
    "web_audit": ("active_safe", "L2"),
    "api_lab": ("active_safe", "L2"),
}
STEP_STATES = ("queued", "running", "observed", "inferred", "confirmed", "not_tested", "needs_authorization", "skipped", "failed")
FINAL_STATES = ("observed", "inferred", "confirmed", "not_tested", "needs_authorization", "skipped", "failed")


class CampaignError(ValueError):
    pass


def _row(r, description):
    if isinstance(r, dict):
        return r
    cols = [c[0] if isinstance(c, (tuple, list)) else c for c in description]
    return dict(zip(cols, r))


def _campaign(db, campaign_id):
    r = db.execute("SELECT * FROM campaigns WHERE campaign_id=?", (campaign_id,)).fetchone()
    if not r:
        raise CampaignError("Campaign 不存在")
    item = _row(r, db.execute("SELECT * FROM campaigns LIMIT 0").description)
    for key in ("capabilities", "engines", "stop_conditions", "report"):
        item[key] = json.loads(item[key] or ("[]" if key in ("capabilities", "engines") else "{}"))
    return item


def _steps(db, campaign_id):
    rows = db.execute(
        "SELECT * FROM campaign_steps WHERE campaign_id=? ORDER BY seq,id", (campaign_id,)
    ).fetchall()
    cols = [c[0] for c in db.execute("SELECT * FROM campaign_steps LIMIT 0").description]
    out = []
    for r in rows:
        item = _row(r, cols)
        item["detail"] = json.loads(item["detail"] or "{}")
        item["allowed"] = bool(item["allowed"])
        out.append(item)
    return out


def _clean_list(value, allowed, label):
    if value is None:
        return []
    if not isinstance(value, list) or len(value) > 50:
        raise CampaignError(f"{label} 需为列表")
    out = []
    for item in value:
        if not isinstance(item, str) or item not in allowed:
            raise CampaignError(f"{label} 含不支持项")
        if item not in out:
            out.append(item)
    return out


def scope_filter(authorization, targets):
    """Drop targets outside the authorization whitelist; return (kept, dropped)."""
    kept, dropped = [], []
    auth_targets = authorization.get("targets") or []
    for target in targets or []:
        if not isinstance(target, str):
            dropped.append({"target": "", "reason": "invalid_target"})
            continue
        try:
            host = security.target_host(target)
        except security.ScopeError:
            dropped.append({"target": target[:120], "reason": "invalid_target"})
            continue
        if any(security._matches(t, host) for t in auth_targets):
            kept.append(target)
        else:
            dropped.append({"target": host[:120], "reason": "out_of_scope"})
    return kept, dropped


def _resolve_target(db, project, auth, raw_target):
    """Resolve the campaign target from the authorization ledger.

    Explicit hosts are kept. Without a target (or with "*") a project-scoped
    authorization covers the whole project: target "*" means every registered
    host of the project. Non-project authorizations fall back to their single
    concrete target, or the first project host covered by a wildcard.
    """
    text = str(raw_target or "").strip()
    if text and text != "*":
        try:
            return security.target_host(text)
        except security.ScopeError as exc:
            raise CampaignError(str(exc)) from exc
    if "*" in auth["targets"]:
        return "*"
    concrete = []
    for item in auth["targets"]:
        if str(item).startswith("*."):
            continue
        try:
            concrete.append(security.target_host(item))
        except security.ScopeError:
            continue
    if len(concrete) == 1:
        return concrete[0]
    for item in auth["targets"]:
        if item == "*":
            continue
        for host in sorted(security._project_hosts(db, project)):
            if security._matches(item, host):
                return host
    raise CampaignError("该授权不是项目级授权，无法自动确定 Campaign 目标；请登记项目级授权（整个项目）")


def create_campaign(db, actor, data):
    if not isinstance(data, dict):
        raise CampaignError("Campaign 参数必须是对象")
    project = str(data.get("project") or "").strip()
    authorization_id = str(data.get("authorization_id") or "").strip()
    if not project or len(project) > 100:
        raise CampaignError("缺少项目")
    if not authorization_id:
        raise CampaignError("Campaign 必须绑定 authorization_id")
    auth = security.get_authorization(db, authorization_id)
    if not auth:
        raise CampaignError("授权记录不存在")
    if auth["revoked"]:
        raise CampaignError("授权已撤销")
    if auth["expires_at"] <= now():
        raise CampaignError("授权已过期")
    if auth["project"] != project:
        raise CampaignError("授权不属于该项目")
    host = _resolve_target(db, project, auth, data.get("target"))
    if host != "*":
        if "*" in auth["targets"]:
            if host not in security._project_hosts(db, project):
                raise CampaignError("目标不在授权白名单内，不可创建主动 Campaign")
        elif not any(security._matches(t, host) for t in auth["targets"]):
            raise CampaignError("目标不在授权白名单内，不可创建主动 Campaign")
    capabilities = _clean_list(data.get("capabilities"), CAPABILITIES, "capabilities") or ["recon"]
    engines = _clean_list(data.get("engines"), ("zap", "nuclei", "wapiti", "nikto", "ffuf", "sqlmap", "openvas", "burp", "nessus", "metasploit", "beef"), "engines")
    stop = data.get("stop_conditions") or {}
    if not isinstance(stop, dict):
        raise CampaignError("停止条件必须是对象")
    clean_stop = {}
    for key in ("max_requests", "rate_per_minute", "max_depth", "waf_block_stop", "timeout_seconds"):
        if key in stop:
            value = stop[key]
            if key == "waf_block_stop":
                if type(value) is not bool:
                    raise CampaignError("waf_block_stop 必须是布尔值")
                clean_stop[key] = value
            elif type(value) is not int or not 0 < value <= 100000:
                raise CampaignError(f"停止条件 {key} 无效")
            else:
                clean_stop[key] = value
    asset_id = str(data.get("asset_id") or "")[:64]
    seq = db.execute("SELECT COUNT(*) FROM campaigns").fetchone()[0] + 1
    campaign_id = f"CMP-{seq:05d}"
    if db.execute("SELECT 1 FROM campaigns WHERE campaign_id=?", (campaign_id,)).fetchone():
        raise CampaignError("Campaign 编号冲突，请重试")
    db.execute(
        """INSERT INTO campaigns(campaign_id,project,asset_id,target,authorization_id,capabilities,engines,stop_conditions,state,created_by,created)
        VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
        (
            campaign_id,
            project,
            asset_id,
            host,
            authorization_id,
            dump(capabilities),
            dump(engines),
            dump(clean_stop),
            "planned",
            str(actor),
            now(),
        ),
    )
    for index, capability in enumerate(capabilities, 1):
        action, gate = CAPABILITY_ACTION[capability]
        decision = security.authorize_action(db, authorization_id, host, action, gate=gate)
        db.execute(
            "INSERT INTO campaign_steps(campaign_id,seq,capability,engine,state,allowed,reason,detail,ts) VALUES(?,?,?,?,?,?,?,?,?)",
            (
                campaign_id,
                index,
                capability,
                engines[index - 1] if index - 1 < len(engines) else "",
                "queued" if decision["allowed"] else "skipped",
                int(decision["allowed"]),
                decision["reason"],
                dump({"gate": gate, "action": action, "authorization": decision}),
                now(),
            ),
        )
    audit(db, actor, f"创建 Campaign {campaign_id}（{'整个项目' if host == '*' else host}，授权 {authorization_id}）")
    return get_campaign(db, campaign_id)


def get_campaign(db, campaign_id):
    item = _campaign(db, campaign_id)
    item["steps"] = _steps(db, campaign_id)
    return item


def list_campaigns(db, project="", limit=50):
    args = []
    where = ""
    if project:
        where = "WHERE project=?"
        args.append(project)
    args.append(min(max(int(limit), 1), 200))
    rows = db.execute(f"SELECT campaign_id FROM campaigns {where} ORDER BY id DESC LIMIT ?", args).fetchall()
    return [get_campaign(db, r[0]) for r in rows]


def start_campaign(db, actor, campaign_id):
    item = _campaign(db, campaign_id)
    if item["state"] != "planned":
        raise CampaignError("仅 planned 状态的 Campaign 可启动")
    auth = security.get_authorization(db, item["authorization_id"])
    if not auth or auth["revoked"] or auth["expires_at"] <= now():
        raise CampaignError("授权已失效，不可启动")
    decision = security.authorize_action(db, item["authorization_id"], item["target"], "recon", gate="L2")
    if not decision["allowed"]:
        raise CampaignError("门禁拒绝: " + decision["reason"])
    db.execute("UPDATE campaigns SET state='running',started=? WHERE campaign_id=?", (now(), campaign_id))
    audit(db, actor, f"启动 Campaign {campaign_id}")
    return get_campaign(db, campaign_id)


def stop_campaign(db, actor, campaign_id, reason=""):
    item = _campaign(db, campaign_id)
    if item["state"] in ("completed", "stopped"):
        raise CampaignError("Campaign 已结束")
    db.execute(
        "UPDATE campaigns SET state='stopped',finished=?,stopped_reason=? WHERE campaign_id=?",
        (now(), str(reason or "manual_stop")[:200], campaign_id),
    )
    audit(db, actor, f"停止 Campaign {campaign_id}")
    return get_campaign(db, campaign_id)


def complete_campaign(db, actor, campaign_id, step_results=None, tool_refs=None):
    """Record per-step verification states and freeze an immutable report snapshot."""
    item = _campaign(db, campaign_id)
    if item["state"] != "running":
        raise CampaignError("仅 running 状态的 Campaign 可完成")
    step_results = step_results or {}
    if not isinstance(step_results, dict):
        raise CampaignError("step_results 必须是对象")
    for step in _steps(db, campaign_id):
        supplied = step_results.get(step["capability"])
        if supplied is None:
            continue
        if not isinstance(supplied, dict):
            raise CampaignError("步骤结果必须是对象")
        state = supplied.get("state", "not_tested")
        if state not in FINAL_STATES:
            raise CampaignError("无效的步骤验证状态")
        detail = dict(step["detail"])
        detail["result"] = supplied.get("detail") if isinstance(supplied.get("detail"), dict) else {}
        detail["evidence_refs"] = [str(x) for x in (supplied.get("evidence_refs") or [])][:20]
        if state == "confirmed" and not [r for r in detail["evidence_refs"] if not r.startswith("inference:")]:
            state = "suspected" if False else "inferred"
        db.execute(
            "UPDATE campaign_steps SET state=?,detail=?,ts=? WHERE campaign_id=? AND capability=?",
            (state, dump(detail), now(), campaign_id, step["capability"]),
        )
    report = build_report(db, campaign_id, tool_refs=tool_refs)
    db.execute(
        "UPDATE campaigns SET state='completed',finished=?,report=? WHERE campaign_id=?",
        (now(), dump(report), campaign_id),
    )
    audit(db, actor, f"完成 Campaign {campaign_id} 并生成不可变报告")
    return get_campaign(db, campaign_id)


def build_report(db, campaign_id, tool_refs=None):
    item = _campaign(db, campaign_id)
    steps = _steps(db, campaign_id)
    auth = security.get_authorization(db, item["authorization_id"]) or {}
    covered = [s for s in steps if s["state"] in ("observed", "inferred", "confirmed")]
    untested = [s for s in steps if s["state"] in ("queued", "not_tested", "skipped", "failed", "needs_authorization")]
    conclusion = "not_tested"
    states = {s["state"] for s in steps}
    if steps and not untested:
        if "inferred" in states:
            conclusion = "inferred"
        elif states <= {"observed", "confirmed"}:
            conclusion = "observed"
    elif "observed" in states or "inferred" in states or "confirmed" in states:
        conclusion = "inferred"
    return {
        "campaign_id": campaign_id,
        "generated_at": now(),
        "immutable": True,
        "authorization": {
            "id": auth.get("id", ""),
            "project": auth.get("project", ""),
            "environment": auth.get("environment", ""),
            "targets": auth.get("targets", []),
            "written_ref": auth.get("written_ref", ""),
            "expires_at": auth.get("expires_at", 0),
        },
        "scope": {
            "target": item["target"],
            "project_wide": item["target"] == "*",
            "targets": sorted(security._project_hosts(db, item["project"]))
            if item["target"] == "*"
            else [item["target"]],
            "capabilities": item["capabilities"],
            "engines": item["engines"],
            "stop_conditions": item["stop_conditions"],
        },
        "steps": [
            {
                "capability": s["capability"],
                "engine": s["engine"],
                "state": s["state"],
                "allowed": s["allowed"],
                "reason": s["reason"],
                "evidence_refs": s["detail"].get("evidence_refs", []),
            }
            for s in steps
        ],
        "conclusion": conclusion,
        "coverage": {
            "total": len(steps),
            "covered": len(covered),
            "untested": [s["capability"] for s in untested],
        },
        "untested_items": [s["capability"] for s in untested],
        "tool_versions": tool_refs if isinstance(tool_refs, dict) else {},
        "disclaimer": "结论仅基于已记录证据；无证据不得升级为 confirmed，真实串联复现仅限 L3 靶场。",
    }


def review_campaign(db, campaign_id, reviewer, decision):
    if decision not in ("reviewed", "rejected"):
        raise CampaignError("复核结论无效")
    item = _campaign(db, campaign_id)
    if item["state"] != "completed":
        raise CampaignError("仅已完成 Campaign 可复核")
    db.execute(
        "UPDATE campaigns SET review_state=?,reviewed_by=?,reviewed_ts=? WHERE campaign_id=?",
        (decision, str(reviewer), now(), campaign_id),
    )
    audit(db, reviewer, f"复核 Campaign {campaign_id}: {decision}")
    return get_campaign(db, campaign_id)


def enforce_running(db, ts=None, actor="worker"):
    """Worker guard for running campaigns.

    Stops campaigns whose authorization was revoked/expired or whose
    timeout_seconds stop condition elapsed, and downgrades queued steps that no
    longer pass the gate to ``needs_authorization``. Never invents conclusions.
    """
    ts = int(ts or now())
    actions = []
    rows = db.execute("SELECT campaign_id FROM campaigns WHERE state='running'").fetchall()
    for row in rows:
        campaign_id = row[0]
        item = _campaign(db, campaign_id)
        auth = security.get_authorization(db, item["authorization_id"])
        reason = ""
        if not auth or auth["revoked"]:
            reason = "authorization_revoked"
        elif auth["expires_at"] <= ts:
            reason = "authorization_expired"
        else:
            timeout = int(item["stop_conditions"].get("timeout_seconds") or 0)
            if timeout and item.get("started") and ts - item["started"] >= timeout:
                reason = "timeout"
        if reason:
            db.execute(
                "UPDATE campaigns SET state='stopped',finished=?,stopped_reason=? WHERE campaign_id=?",
                (ts, reason, campaign_id),
            )
            audit(db, actor, f"Campaign {campaign_id} 自动停止: {reason}")
            actions.append({"campaign_id": campaign_id, "action": "stopped", "reason": reason})
            continue
        for step in _steps(db, campaign_id):
            if step["state"] != "queued":
                continue
            action, gate = CAPABILITY_ACTION[step["capability"]]
            decision = security.authorize_action(
                db, item["authorization_id"], item["target"], action, gate=gate
            )
            if decision["allowed"]:
                continue
            detail = dict(step["detail"])
            detail["worker_decision"] = decision
            db.execute(
                "UPDATE campaign_steps SET state='needs_authorization',reason=?,detail=?,ts=? WHERE id=?",
                (decision["reason"], dump(detail), ts, step["id"]),
            )
            actions.append(
                {
                    "campaign_id": campaign_id,
                    "action": "needs_authorization",
                    "capability": step["capability"],
                    "reason": decision["reason"],
                }
            )
    return actions
