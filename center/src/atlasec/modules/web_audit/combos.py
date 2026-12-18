"""One-click CVE / layered combination scans (v3 §5.4).

A *combo* composes several non-destructive detection probes (reusing the
hardened lab Prober) against one authorized asset, then judges reachability with
the assessment engine (chain_engine). It never exploits and never auto-confirms:

  * every per-step hit is funnelled into the shared review queue as a
    ``suspected`` candidate — 机器判定只产候选证据，人工复核后方可确认漏洞;
  * the combination conclusion is at most ``observed`` (可达候选，待人工复核),
    real串联复现 stays L3 sandbox-only and is never triggered here.

Runs are queued in ``combo_runs`` and executed by the worker, mirroring lab
runs, so the same stop / cooldown / rate-limit guarantees apply.
"""

from __future__ import annotations

import atlasec.modules.cdn_xff.catalog as cdn_nodes
import atlasec.modules.web_audit.lab as lab
import atlasec.scanners.importer as findings_queue
from atlasec.core import security
from atlasec.core.db import audit, config, database, dump, now
from atlasec.modules.assets import projects
from atlasec.modules.assets.projects import InputError
from atlasec.modules.web_audit import chain_engine
from atlasec.cve_poc.payloads import CVE_PROFILES

# --- catalog -------------------------------------------------------------

# Default injectable parameter per technique, and a benign seed value so the
# prober has something to mutate. Kept intentionally small and generic.
STEP_PARAM = {
    "sqli": "id",
    "xss": "q",
    "ssti": "template",
    "lfi": "file",
    "cmdi": "cmd",
}
PARAM_SEED = {"id": "1", "page": "1", "q": "test", "template": "test", "file": "index", "cmd": "test"}

# Map a declared combo step to the prober finding techniques / categories that
# count as evidence that this step is reachable.
STEP_TECHNIQUES = {
    "sqli": ("sqli_error", "sqli_boolean", "sqli_time"),
    "xss": ("xss_reflected",),
    "ssti": ("ssti",),
    "lfi": ("lfi",),
    "cmdi": ("cmdi_output", "cmdi_time"),
}
STEP_CATEGORIES = {
    "ip_spoof": ("IP 伪造头", "URI IP 伪造"),
    "uri_ip": ("URI IP 伪造",),
    "cdn_host": ("CDN 节点 Host", "CDN 虚拟 DNS 节点", "CDN 节点 IP 伪造"),
}
IP_STEP_TYPES = ("ip_spoof", "uri_ip", "cdn_host")

STEP_LABEL = {
    "sqli": "SQL 注入",
    "xss": "反射型 XSS",
    "ssti": "模板注入 (SSTI)",
    "lfi": "路径遍历 / LFI",
    "cmdi": "命令注入",
    "ip_spoof": "IP / XFF 伪造",
    "uri_ip": "URI IP 伪造",
    "cdn_host": "CDN 节点 Host 边界",
}

# Layered deep-scan combos, aligned to the 4-layer taxonomy. Each is one click.
LAYER_COMBOS = {
    "network": {
        "name": "网络与传输层 · IP/XFF/CDN 边界组合",
        "description": "组合 XFF 头、URI IP 参数与 CDN 节点 Host 伪造，研判源站 IP 信任边界",
        "layer": "network",
        "steps": [{"type": "ip_spoof"}, {"type": "cdn_host"}],
    },
    "platform": {
        "name": "系统与环境层 · 配置/环境文件暴露组合",
        "description": "组合路径遍历读取 /etc/passwd 与 /proc、.env 等环境配置暴露研判",
        "layer": "platform",
        "steps": [{"type": "lfi", "parameter": "file"}],
    },
    "runtime": {
        "name": "中间件与框架层 · 注入组合",
        "description": "组合 SQL 注入、模板注入与命令注入，覆盖框架层注入可达性",
        "layer": "runtime",
        "steps": [
            {"type": "sqli", "parameter": "id"},
            {"type": "ssti", "parameter": "template"},
            {"type": "cmdi", "parameter": "cmd"},
        ],
    },
    "web": {
        "name": "Web 应用与注入层 · 全注入组合",
        "description": "组合 SQL 注入、XSS、模板注入、路径遍历与命令注入的完整注入面研判",
        "layer": "web",
        "steps": [
            {"type": "sqli", "parameter": "id"},
            {"type": "xss", "parameter": "q"},
            {"type": "ssti", "parameter": "template"},
            {"type": "lfi", "parameter": "file"},
            {"type": "cmdi", "parameter": "cmd"},
        ],
    },
}


def _cve_combo(combo_id):
    profile = CVE_PROFILES.get(combo_id)
    if not profile:
        return None
    return {
        "id": combo_id,
        "kind": "cve",
        "name": profile.get("name", combo_id),
        "description": profile.get("description", ""),
        "steps": list(profile.get("steps") or []),
    }


def _layer_combo(layer):
    combo = LAYER_COMBOS.get(layer)
    if not combo:
        return None
    return {
        "id": layer,
        "kind": "layer",
        "name": combo["name"],
        "description": combo["description"],
        "layer": combo.get("layer", layer),
        "steps": list(combo.get("steps") or []),
    }


def resolve_combo(kind, combo_id):
    combo = _cve_combo(combo_id) if kind == "cve" else _layer_combo(combo_id)
    if not combo:
        raise InputError("组合不存在")
    return combo


def catalog():
    """All one-click combos, with a human-readable step list, for the UI."""

    def steps_of(combo):
        out = []
        for step in combo["steps"]:
            t = step.get("type", "")
            out.append({"type": t, "label": STEP_LABEL.get(t, t), "parameter": step.get("parameter", STEP_PARAM.get(t, ""))})
        return out

    cve = []
    for combo_id in CVE_PROFILES:
        combo = _cve_combo(combo_id)
        cve.append({"id": combo["id"], "name": combo["name"], "description": combo["description"], "steps": steps_of(combo)})
    layer = []
    for key in LAYER_COMBOS:
        combo = _layer_combo(key)
        layer.append({"id": combo["id"], "layer": combo["layer"], "name": combo["name"], "description": combo["description"], "steps": steps_of(combo)})
    return {"cve": cve, "layers": layer}


# --- asset / authorization resolution ------------------------------------

def _asset(db, asset_id):
    assets = config(db)[1]
    asset = assets.get(asset_id)
    if not asset or not asset.get("managed") or not asset.get("enabled") or not projects.allowed(db, asset_id, asset):
        raise InputError("资产不存在或未授权在线核查")
    target = asset.get("target") or ""
    if not target.startswith("https://"):
        raise InputError("组合扫描仅支持 https 托管资产")
    return asset


def _auto_authorization(db, project, target):
    """Project approval covers every domain on that project; a domain ledger row is optional."""
    from atlasec.scanners import cve_sweep

    return cve_sweep._auto_auth(db, project, target)


def _ephemeral_profile(combo, asset, asset_id):
    param_names, ip_enabled = [], False
    for step in combo["steps"]:
        t = step.get("type", "")
        if t in IP_STEP_TYPES:
            ip_enabled = True
            continue
        name = step.get("parameter") or STEP_PARAM.get(t)
        if name and lab.PARAM_NAME.fullmatch(name):
            param_names.append(name)
    param_names = list(dict.fromkeys(param_names))[: lab.MAX_PARAMS]
    query = {name: PARAM_SEED.get(name, "1") for name in param_names}
    profile = {
        "asset_id": asset_id,
        "project": asset.get("project", ""),
        "target": asset.get("target", ""),
        "name": combo["name"],
        "method": "GET",
        "path": "/",
        "query": query,
        "form": None,
        "json": None,
        "headers": {},
        "login": None,
        "ip": lab._ip_spec({"enabled": ip_enabled}),
        "params": lab._enumerate(query, None, None),
        "profile": f"combo:{combo['kind']}:{combo['id']}",
    }
    return profile


# --- queue ---------------------------------------------------------------

def submit(db, actor, b):
    if not isinstance(b, dict):
        raise InputError("请求格式无效")
    extra = set(b) - {"kind", "combo_id", "asset_id", "authorization_id", "confirmed"}
    if extra or b.get("confirmed") is not True:
        raise InputError("请确认仅在已获授权范围内执行组合扫描")
    kind = b.get("kind")
    if kind not in ("cve", "layer"):
        raise InputError("未知组合类型")
    combo = resolve_combo(kind, str(b.get("combo_id") or ""))
    asset_id = str(b.get("asset_id") or "")
    asset = _asset(db, asset_id)
    authorization_id = str(b.get("authorization_id") or "") or _auto_authorization(
        db, asset.get("project", ""), asset["target"]
    )
    if not authorization_id:
        raise InputError("该目标尚无有效授权，请先在「授权台账」登记书面授权后再执行组合扫描")
    decision = security.authorize_action(db, authorization_id, asset["target"], "active_safe", gate="L2")
    if not decision["allowed"]:
        raise InputError(f"授权门禁拒绝组合扫描：{decision['reason']}")
    profile = _ephemeral_profile(combo, asset, asset_id)
    planned = lab._planned(profile, "input") + (lab._planned(profile, "ip") if profile["ip"]["enabled"] else 0)
    if planned < 1 or planned > lab.MAX_PLANNED:
        raise InputError("组合扫描请求数量超出上限")
    if db.execute(
        "SELECT 1 FROM combo_runs WHERE state IN ('queued','running') OR ts>?",
        (now() - 30,),
    ).fetchone():
        raise InputError("已有组合扫描任务或尚在 30 秒冷却期")
    return _insert_combo_run(db, actor, kind, combo, asset_id, asset, authorization_id, planned)


def _insert_combo_run(db, actor, kind, combo, asset_id, asset, authorization_id, planned):
    run_id = db.execute(
        """INSERT INTO combo_runs(ts,actor,kind,combo_id,title,asset_id,project,target,
           authorization_id,gate,state,summary,planned,sent)
           VALUES(?,?,?,?,?,?,?,?,?,?,'queued','等待调度执行',?,0)""",
        (
            now(),
            actor,
            kind,
            combo["id"],
            combo["name"],
            asset_id,
            asset.get("project", ""),
            asset["target"],
            authorization_id,
            "L2",
            planned,
        ),
    ).lastrowid
    audit(db, actor, f"提交一键组合扫描 #{run_id} · {combo['name']} · {asset['target']}")
    return {"id": run_id, "planned": planned, "combo": combo["name"]}


def start_whitehat(db, actor, b):
    """Queue the layer-combo set for one project. Does not start CVE 全量 or the baseline."""
    if not isinstance(b, dict) or b.get("confirmed") is not True:
        raise InputError("请确认仅在已获授权范围内执行白帽交叉")
    project = str(b.get("project") or "").strip()
    if not project:
        raise InputError("必须指定项目")
    if db.execute(
        "SELECT 1 FROM combo_runs WHERE project=? AND state IN ('queued','running')",
        (project,),
    ).fetchone():
        raise InputError("该项目已有白帽交叉在排队或执行")
    _, assets = config(db)
    chosen = []
    for key, asset in (assets or {}).items():
        if not str(key).startswith("a-"):
            continue
        asset = asset or {}
        if asset.get("project") != project or not asset.get("managed") or not asset.get("enabled", True):
            continue
        if not projects.allowed(db, key, asset):
            continue
        if not str(asset.get("target") or "").startswith("https://"):
            continue
        chosen.append((key, asset))
    if not chosen:
        raise InputError("项目下没有已授权且已启用的 https 域名")
    queued = []
    for asset_id, asset in chosen:
        for layer in LAYER_COMBOS:
            combo = resolve_combo("layer", layer)
            authorization_id = _auto_authorization(db, project, asset["target"])
            if not authorization_id:
                continue
            decision = security.authorize_action(db, authorization_id, asset["target"], "active_safe", gate="L2")
            if not decision["allowed"]:
                continue
            profile = _ephemeral_profile(combo, asset, asset_id)
            planned = lab._planned(profile, "input") + (lab._planned(profile, "ip") if profile["ip"]["enabled"] else 0)
            if planned < 1 or planned > lab.MAX_PLANNED:
                continue
            row = _insert_combo_run(db, actor, "layer", combo, asset_id, asset, authorization_id, planned)
            queued.append(row)
    if not queued:
        raise InputError("白帽交叉没有可执行的组合，请先确认项目授权")
    return {"project": project, "queued": len(queued), "runs": queued}


def cancel(db, actor, run_id):
    cur = db.execute(
        "UPDATE combo_runs SET state='stopped',reason='用户已停止',finished=? WHERE id=? AND state IN ('queued','running')",
        (now(), int(run_id)),
    )
    if cur.rowcount:
        audit(db, actor, f"停止组合扫描 #{run_id}")
    return {"ok": bool(cur.rowcount), "id": int(run_id)}


def claim(db):
    db.execute(
        "UPDATE combo_runs SET state='stopped',reason='排队超时，未执行',finished=? WHERE state='queued' AND ts<?",
        (now(), now() - 6 * 3600),
    )
    db.execute(
        "UPDATE combo_runs SET state='stopped',reason='任务超时，未重试',finished=? WHERE state='running' AND started<?",
        (now(), now() - 1800),
    )
    task = db.execute(
        "SELECT * FROM combo_runs WHERE state='queued' ORDER BY id LIMIT 1"
    ).fetchone()
    if not task:
        return None
    db.execute(
        "UPDATE combo_runs SET state='running',started=?,summary='正在执行组合扫描' WHERE id=?",
        (now(), task["id"]),
    )
    claimed = dict(task)
    claimed["state"] = "running"
    return claimed


def history(db, project="", asset=""):
    where, params = "1", []
    if project:
        where += " AND project=?"
        params.append(project)
    if asset:
        where += " AND asset_id=?"
        params.append(asset)
    rows = db.execute(
        f"""SELECT id,ts,kind,combo_id,title,asset_id,project,target,state,summary,reason,
        conclusion,planned,sent,started,finished FROM combo_runs WHERE {where}
        ORDER BY id DESC LIMIT 40""",
        params,
    )
    return [dict(r) for r in rows]


def detail(db, run_id):
    row = db.execute("SELECT * FROM combo_runs WHERE id=?", (int(run_id),)).fetchone()
    if not row:
        raise InputError("组合扫描记录不存在")
    item = dict(row)
    try:
        import json

        item["result"] = json.loads(item.get("result") or "{}")
    except ValueError:
        item["result"] = {}
    return item


# --- execution -----------------------------------------------------------

def _step_state(step_type, findings):
    techniques = STEP_TECHNIQUES.get(step_type, ())
    categories = STEP_CATEGORIES.get(step_type, ())
    hits = [
        f
        for f in findings
        if (f.get("technique") in techniques) or (f.get("category") in categories)
    ]
    if any(f.get("state") == "risk" for f in hits):
        return "observed", hits
    if hits:
        return "observed", hits
    return "not_reproduced", []


def _synth_chain(combo):
    refs = []
    for idx, step in enumerate(combo["steps"], 1):
        refs.append({"ref": f"{step.get('type', 'step')}:{idx}", "kind": step.get("type", "")})
    return {
        "id": f"{combo['kind']}:{combo['id']}",
        "title": combo["name"],
        "steps": refs,
        "evaluation": {"mode": "assessment"},
    }


def execute(task):
    """Worker entry point: run the combo, funnel candidates, evaluate reachability."""
    run_id = task["id"]
    reason, state = "", "done"
    prober = None
    findings = []
    result = {}
    conclusion = "not_tested"
    try:
        with database() as db:
            asset = _asset(db, task["asset_id"])
            combo = resolve_combo(task["kind"], task["combo_id"])
            profile = _ephemeral_profile(combo, asset, task["asset_id"])
            db_nodes = cdn_nodes.active_for_profile(db, profile["project"])
            decision = security.authorize_action(
                db, task["authorization_id"], profile["target"], "active_safe", gate="L2"
            )
        if not decision["allowed"]:
            raise lab.ProbeStop(f"授权门禁拒绝：{decision['reason']}")

        def before():
            with database() as db:
                row = db.execute("SELECT state FROM combo_runs WHERE id=?", (run_id,)).fetchone()
                if not row or row[0] != "running":
                    raise lab.ProbeStop("任务已停止")

        def observe(item):
            step_names = "、".join(
                STEP_LABEL.get(s.get("type"), s.get("type", "")) for s in combo["steps"]
            )
            layer = {
                "network": "网络与传输",
                "platform": "系统与环境",
                "runtime": "中间件与框架",
                "web": "Web 应用",
            }.get(combo.get("layer") or "", combo.get("layer") or "")
            why = item.get("note") or "组合探测"
            note = " · ".join(
                part
                for part in (
                    f"组合「{combo['name']}」",
                    f"交叉层次 {layer}" if layer else "",
                    f"搭配步骤 {step_names}" if step_names else "",
                    f"本请求 {why}",
                )
                if part
            )
            exchange = dict(item.get("exchange") or {})
            exchange["purpose"] = {
                "combo_name": combo["name"],
                "combo_layers": layer,
                "combo_steps": step_names,
                "why": why,
                "lane": "combo",
            }
            logged = dict(item, note=note[:500], stage="combo", exchange=exchange)
            try:
                with database(True) as db:
                    from atlasec.modules.monitors import scan_log

                    scan_log.add(db, "combo", {"id": run_id, "asset_id": task["asset_id"]}, logged)
                    db.execute(
                        "UPDATE combo_runs SET sent=?,summary=? WHERE id=? AND state='running'",
                        (item["seq"], f"正在探测：{why}"[:160], run_id),
                    )
            except Exception:  # noqa: BLE001 - busy storage must not interrupt a run
                pass

        prober = lab.Prober(profile, before=before)
        prober.observer = observe
        prober.login()
        input_result = lab.probe_input(prober, profile)
        findings = list(input_result["findings"])
        if profile["ip"]["enabled"]:
            ip_result = lab.probe_ip(prober, profile, db_nodes=db_nodes)
            findings += list(ip_result["findings"])

        steps_out = []
        for idx, step in enumerate(combo["steps"], 1):
            step_type = step.get("type", "")
            step_state, hits = _step_state(step_type, findings)
            steps_out.append(
                {
                    "ref": f"{step_type}:{idx}",
                    "type": step_type,
                    "label": STEP_LABEL.get(step_type, step_type),
                    "parameter": step.get("parameter", STEP_PARAM.get(step_type, "")),
                    "state": step_state,
                    "evidence": [h.get("evidence", "") for h in hits][:3],
                }
            )
        chain = _synth_chain(combo)
        step_states = {
            s["ref"]: {
                "state": s["state"],
                "evidence_refs": [f"combo:{run_id}:{s['ref']}"] if s["state"] == "observed" else [],
            }
            for s in steps_out
        }
        evaluation = chain_engine.evaluate_chain(chain, step_states)
        conclusion = evaluation["conclusion"]
        result = {
            "combo": {"id": combo["id"], "kind": combo["kind"], "name": combo["name"], "description": combo["description"]},
            "steps": steps_out,
            "conclusion": conclusion,
            "statement": evaluation["statement"],
            "reachable_candidate": evaluation["reachable_candidate"],
            "graph": chain_engine.graph(chain, evaluation),
            "needs_review": True,
        }
    except lab.ProbeStop as exc:
        reason, state = str(exc), "stopped"
    except InputError as exc:
        reason, state = str(exc), "stopped"
    except Exception:  # noqa: BLE001 - never leak response bodies / stack traces
        reason, state = "连接、证书或响应异常，未重试", "error"

    sent = prober.sent if prober else 0
    risk = sum(1 for f in findings if f.get("state") == "risk")
    observed = sum(1 for s in result.get("steps", []) if s["state"] == "observed")
    summary = (
        f"已发送 {sent} 次请求 · 命中候选 {risk} · 可达环节 {observed}/{len(result.get('steps', []))} · 待人工复核"
        if state == "done"
        else (reason or "组合扫描未完成")
    )

    with database(True) as db:
        # Funnel every per-step hit into the shared review queue as a candidate.
        for f in findings:
            try:
                findings_queue.record_finding(
                    db,
                    engine="atlas-combo",
                    asset_id=task["asset_id"],
                    project=task.get("project", ""),
                    target=task.get("target", ""),
                    rule=f"combo:{task['combo_id']}:{f.get('technique', 'probe')}:{f.get('item', '')}",
                    name=f"[{task.get('title', '组合')}] {f.get('category', '')} · {f.get('item', '')}",
                    severity=f.get("state", "review"),
                    category=f.get("category", ""),
                    location=task.get("target", ""),
                    parameter=f.get("item", ""),
                    evidence=f.get("evidence", ""),
                    tags=[task.get("title", ""), f.get("category", "")],
                    actor=task.get("actor", "atlas-combo"),
                )
            except Exception:  # noqa: BLE001
                pass
        row = db.execute("SELECT state FROM combo_runs WHERE id=?", (run_id,)).fetchone()
        if row and row["state"] == "stopped":
            db.execute(
                "UPDATE combo_runs SET summary=?,sent=?,conclusion=?,result=?,finished=? WHERE id=?",
                (summary, sent, conclusion, dump(result), now(), run_id),
            )
        else:
            if reason and state == "done":
                state = "stopped"
            db.execute(
                "UPDATE combo_runs SET state=?,summary=?,reason=?,sent=?,conclusion=?,result=?,finished=? WHERE id=?",
                (state, summary, reason, sent, conclusion, dump(result), now(), run_id),
            )
        if state == "done":
            try:
                from atlasec.modules.exposure import alert_rules

                alert_rules.notify(
                    db, "combo", run_id, task.get("project", ""), task.get("target", "")
                )
            except Exception:  # noqa: BLE001 - alerting must not fail a finished combo
                pass
        if state == "done" and (risk or observed):
            from atlasec.modules.notify import notifications

            notifications.alert_candidate(
                db,
                source="cve-poc",
                project=task.get("project", ""),
                target=task.get("target", ""),
                category="cve-combo" if task.get("kind") == "cve" else "layer-combo",
                fingerprint=f"combo:{task['asset_id']}:{task['combo_id']}",
                summary=(
                    f"一键组合「{task.get('title', '')}」可达候选命中"
                    f"（命中候选 {risk}·可达环节 {observed}）· 待人工复核"
                ),
                severity="high",
            )
    return {"id": run_id, "state": state, "conclusion": conclusion, "sent": sent}
