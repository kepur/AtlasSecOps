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

import json

import atlasec.modules.cdn_xff.catalog as cdn_nodes
from atlasec.modules.cdn_xff import boundary as boundary_variants
import atlasec.modules.web_audit.lab as lab
import atlasec.scanners.importer as findings_queue
from atlasec.core import security
from atlasec.core.db import audit, config, database, dump, now
from atlasec.modules.assets import projects
from atlasec.modules.assets.projects import InputError
from atlasec.modules.web_audit import chain_engine, cross, identity_cross
from atlasec.modules.recon import collect as recon_collect
from atlasec.scanners import cve_probe
from atlasec.cve_poc.payloads import CVE_PROFILES, catalog as payload_catalog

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
    "boundary": "边界变体（Host / CDN 节点 / 内网 XFF）",
    "cve": "CVE 检测载荷",
    "identity": "主动双身份越权差分（边界变体上）",
    "recon": "横向信息侦察（首页 / JS / 链接 / 证书透明）",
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

# Boundary × payload cross-scan (phase 1). Baseline gate → boundary discovery
# (vhost dictionary / CDN node binding / internal XFF segments) → only variants
# judged a bypass get the injection payload replay on the SAME request.
CROSS_COMBOS = {
    "boundary": {
        "name": "边界 × 载荷交叉 · Host 字典 / CDN 节点 / 内网 XFF",
        "description": (
            "先探出 403/WAF 边界并生成主机头字典、CDN 节点绑定与内网段 XFF 变体，"
            "仅对绕过成功的变体在同一请求上升级注入/CVE 只读检测载荷；"
            "可选对绕过变体做低/高双身份主动越权差分。命中仅入复核队列"
        ),
        "steps": [
            {"type": "sqli", "parameter": "id"},
            {"type": "xss", "parameter": "q"},
            {"type": "ssti", "parameter": "template"},
            {"type": "lfi", "parameter": "file"},
            {"type": "cmdi", "parameter": "cmd"},
        ],
    }
}
CROSS_CVE_MAX_IDS = 2
CROSS_CVE_MAX_VARIANTS = 2

# Lateral-information recon track: passive/read-only leads, never a vulnerability.
RECON_COMBOS = {
    "surface": {
        "name": "横向信息收集 · 子域 / 端点 / 技术指纹",
        "description": (
            "只读采集首页标题与响应头技术线索、HTML/JS 端点与参数名、同站链接主机名，"
            "以及 crt.sh 证书透明同站子域；全部作为未审核候选，不自动纳入扫描范围"
        ),
        "steps": [{"type": "recon"}],
    }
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


def _cross_combo(combo_id):
    combo = CROSS_COMBOS.get(combo_id)
    if not combo:
        return None
    return {
        "id": combo_id,
        "kind": "cross",
        "name": combo["name"],
        "description": combo["description"],
        "steps": list(combo.get("steps") or []),
    }


def _recon_combo(combo_id):
    combo = RECON_COMBOS.get(combo_id)
    if not combo:
        return None
    return {
        "id": combo_id,
        "kind": "recon",
        "name": combo["name"],
        "description": combo["description"],
        "steps": list(combo.get("steps") or []),
    }


def resolve_combo(kind, combo_id):
    if kind == "cve":
        combo = _cve_combo(combo_id)
    elif kind == "layer":
        combo = _layer_combo(combo_id)
    elif kind == "cross":
        combo = _cross_combo(combo_id)
    elif kind == "recon":
        combo = _recon_combo(combo_id)
    else:
        combo = None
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
    cross_items = []
    for key in CROSS_COMBOS:
        combo = _cross_combo(key)
        cross_items.append(
            {"id": combo["id"], "name": combo["name"], "description": combo["description"], "steps": steps_of(combo)}
        )
    recon_items = []
    for key in RECON_COMBOS:
        combo = _recon_combo(key)
        recon_items.append(
            {"id": combo["id"], "name": combo["name"], "description": combo["description"], "steps": steps_of(combo)}
        )
    return {"cve": cve, "layers": layer, "cross": cross_items, "recon": recon_items}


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
    extra = set(b) - {
        "kind", "combo_id", "asset_id", "authorization_id", "confirmed",
        "cve_ids", "identity_test",
    }
    if extra or b.get("confirmed") is not True:
        raise InputError("请确认仅在已获授权范围内执行组合扫描")
    kind = b.get("kind")
    if kind not in ("cve", "layer", "cross", "recon"):
        raise InputError("未知组合类型")
    if kind != "cross" and "cve_ids" in b:
        raise InputError("仅边界交叉扫描支持 cve_ids")
    if kind != "cross" and b.get("identity_test") not in (None, {}, []):
        raise InputError("仅边界交叉扫描支持 identity_test")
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
    cve_ids = ""
    identity_cfg = ""
    if kind == "cross":
        raw_ids = b.get("cve_ids") or []
        if not isinstance(raw_ids, list) or len(raw_ids) > CROSS_CVE_MAX_IDS:
            raise InputError(f"交叉 CVE 载荷最多 {CROSS_CVE_MAX_IDS} 个")
        cleaned_ids = []
        for cve in raw_ids:
            cve = str(cve or "").strip()
            if cve in cleaned_ids:
                continue
            if not cve.startswith("CVE-") or len(cve) > 40:
                raise InputError("CVE 编号无效")
            try:
                approved = payload_catalog.payloads_for_cve(cve, approved_only=True)
            except Exception:  # noqa: BLE001
                approved = []
            if not approved:
                raise InputError(f"{cve} 没有已核准的只读检测载荷")
            cleaned_ids.append(cve)
        cve_ids = ",".join(cleaned_ids)
        try:
            validated_identity = identity_cross.validate_config(b.get("identity_test"))
        except identity_cross.IdentityConfigError as exc:
            raise InputError(f"双身份配置无效：{exc}") from exc
        identity_cfg = dump(validated_identity) if validated_identity else ""
        db_nodes = cdn_nodes.active_for_profile(db, asset.get("project", ""))
        planned = cross.plan_cross(
            profile, db_nodes, identity_config=validated_identity
        )
    elif kind == "recon":
        planned = recon_collect.PLAN_REQUESTS
    else:
        planned = lab._planned(profile, "input") + (lab._planned(profile, "ip") if profile["ip"]["enabled"] else 0)
    if planned < 1 or planned > lab.MAX_PLANNED:
        raise InputError("组合扫描请求数量超出上限")
    if db.execute(
        "SELECT 1 FROM combo_runs WHERE state IN ('queued','running') OR ts>?",
        (now() - 30,),
    ).fetchone():
        raise InputError("已有组合扫描任务或尚在 30 秒冷却期")
    return _insert_combo_run(
        db, actor, kind, combo, asset_id, asset, authorization_id,
        planned, cve_ids, identity_cfg,
    )


def _insert_combo_run(
    db, actor, kind, combo, asset_id, asset, authorization_id, planned,
    cve_ids="", identity_cfg="",
):
    run_id = db.execute(
        """INSERT INTO combo_runs(ts,actor,kind,combo_id,title,asset_id,project,target,
           authorization_id,gate,state,summary,planned,sent,cve_ids,identity_cfg)
           VALUES(?,?,?,?,?,?,?,?,?,?,'queued','等待调度执行',?,0,?,?)""",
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
            cve_ids,
            identity_cfg,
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
        authorization_id = _auto_authorization(db, project, asset["target"])
        for layer in LAYER_COMBOS:
            combo = resolve_combo("layer", layer)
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
        # Whitehat one-click must also include the boundary × payload cross track:
        # Host dictionary / CDN node binding / internal-segment XFF variants,
        # upgrading injection payloads only on variants that proved a bypass.
        if authorization_id:
            decision = security.authorize_action(
                db, authorization_id, asset["target"], "active_safe", gate="L2"
            )
            if decision["allowed"]:
                cross_combo = resolve_combo("cross", "boundary")
                profile = _ephemeral_profile(cross_combo, asset, asset_id)
                db_nodes = cdn_nodes.active_for_profile(db, project)
                planned = cross.plan_cross(profile, db_nodes)
                if 1 <= planned <= lab.MAX_PLANNED:
                    row = _insert_combo_run(
                        db, actor, "cross", cross_combo, asset_id, asset,
                        authorization_id, planned,
                    )
                    queued.append(row)
                recon_combo = resolve_combo("recon", "surface")
                row = _insert_combo_run(
                    db, actor, "recon", recon_combo, asset_id, asset,
                    authorization_id, recon_collect.PLAN_REQUESTS,
                )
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


_BOUNDARY_TECHNIQUES = {
    "boundary_vhost",
    "boundary_xff_internal",
    "boundary_node",
    "boundary_node_xff",
}


def _steps_from_findings(combo, findings):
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
    return steps_out


def _run_cross(task, run_id, combo, prober, profile, db_nodes):
    """Boundary × payload cross: discover bypass, then upgrade payload on SAME request."""
    cve_ids = [c for c in str(task.get("cve_ids") or "").split(",") if c]
    identity_config = None
    identity_cfg_raw = str(task.get("identity_cfg") or "").strip()
    if identity_cfg_raw:
        try:
            identity_config = json.loads(identity_cfg_raw)
        except (TypeError, ValueError):
            identity_config = None
    xres = cross.execute_cross(
        prober, profile, db_nodes, identity_config=identity_config
    )
    findings = list(xres["findings"])
    boundary = xres["boundary"]
    bypass = boundary.get("bypass_variants") or []
    identity = xres.get("identity") or {
        "state": "not_tested", "results": [], "candidates": [], "checked": 0
    }
    identity_candidates = list(identity.get("candidates") or [])
    cve_attempts = []
    cve_hits = {}
    for variant in bypass[:CROSS_CVE_MAX_VARIANTS]:
        for cve in cve_ids[:CROSS_CVE_MAX_IDS]:
            attempt = {
                "cve": cve,
                "variant": variant.get("label", ""),
                "state": "not_observed",
                "observed": 0,
            }
            try:
                with database(True) as db:
                    cres = cve_probe.execute(
                        db,
                        task.get("actor") or "atlas-combo",
                        {
                            "confirm": True,
                            "mode": "detect",
                            "cve_id": cve,
                            "target": profile["target"],
                            "authorization_id": task["authorization_id"],
                            "project": task.get("project", ""),
                            "asset_id": task["asset_id"],
                            "max_requests": 10,
                            "boundary": boundary_variants.to_cve_boundary(variant),
                            "log_kind": "combo",
                            "log_scan_id": run_id,
                            "log_combo": {
                                "name": combo["name"],
                                "steps": "边界变体 " + variant.get("label", ""),
                                "cve_ids": [cve],
                            },
                        },
                    )
                attempt["state"] = str(cres.get("state") or "not_observed")
                attempt["observed"] = int(cres.get("observed") or 0)
                attempt["run_id"] = cres.get("run_id")
                if attempt["observed"] > 0:
                    cve_hits.setdefault(cve, []).append(variant.get("label", ""))
                    findings.append(
                        {
                            "seq": 0,
                            "category": "边界 × CVE 只读检测",
                            "item": f"{cve} · {variant.get('label', '')}"[:120],
                            "state": "risk",
                            "evidence": (
                                f"边界绕过变体上 {cve} 已核准只读检测载荷命中 "
                                f"{attempt['observed']} 项签名（run #{attempt['run_id']}），待人工复核"
                            )[:300],
                            "technique": "cross_cve",
                            "cross": True,
                            "variant": variant.get("label", ""),
                            "boundary_kind": variant.get("kind", ""),
                            "bypass": True,
                        }
                    )
            except cve_probe.ProbeError as exc:
                attempt["state"] = "error"
                attempt["error"] = str(exc)[:120]
            except Exception:  # noqa: BLE001 - one CVE variant must not abort the run
                attempt["state"] = "error"
            cve_attempts.append(attempt)

    steps_out = [
        {
            "ref": "boundary:1",
            "type": "boundary",
            "label": STEP_LABEL["boundary"],
            "parameter": f"边界变体 {max(0, int(boundary.get('checked') or 1) - 1)} 个",
            "state": "observed" if bypass else "not_reproduced",
            "evidence": [
                v.get("label", "") for v in bypass[:4]
            ],
            "bypass_count": len(bypass),
        }
    ]
    for idx, step in enumerate(combo["steps"], 1):
        step_type = step.get("type", "")
        ref = f"{step_type}:{idx}"
        if bypass:
            step_state, hits = _step_state(step_type, findings)
        else:
            step_state, hits = "not_tested", []
        steps_out.append(
            {
                "ref": ref,
                "type": step_type,
                "label": STEP_LABEL.get(step_type, step_type),
                "parameter": step.get("parameter", STEP_PARAM.get(step_type, "")),
                "state": step_state,
                "evidence": [h.get("evidence", "") for h in hits][:3],
            }
        )
    for idx, cve in enumerate(cve_ids[:CROSS_CVE_MAX_IDS], 1):
        hits = cve_hits.get(cve, [])
        steps_out.append(
            {
                "ref": f"cve:{idx}",
                "type": "cve",
                "label": f"CVE {cve}",
                "parameter": "已核准只读检测载荷",
                "state": (
                    "observed"
                    if hits
                    else ("not_reproduced" if bypass else "not_tested")
                ),
                "evidence": hits[:3],
            }
        )
    if identity_config is not None:
        if identity_candidates:
            identity_state = "observed"
        elif bypass and identity.get("state") in ("not_reproduced", "observed"):
            identity_state = "not_reproduced"
        else:
            identity_state = "not_tested"
        identity_evidence = [
            item.get("statement", "") for item in identity_candidates[:3]
        ] or ([str(identity.get("reason") or "")] if identity.get("reason") else [])
        steps_out.append(
            {
                "ref": "identity:1",
                "type": "identity",
                "label": STEP_LABEL["identity"],
                "parameter": (
                    f"{identity.get('resources', 0)} 个资源 · "
                    f"{identity.get('variants', 0)} 个绕过变体"
                ),
                "state": identity_state,
                "evidence": [e for e in identity_evidence if e][:3],
                "candidate_count": len(identity_candidates),
            }
        )
    payload_hits = [
        f
        for f in findings
        if f.get("state") == "risk"
        and f.get("technique") not in _BOUNDARY_TECHNIQUES
        and f.get("technique") != "cross_identity"
    ]
    impact_hits = bool(payload_hits or identity_candidates)
    chain = {
        "id": f"cross:{combo['id']}",
        "title": combo["name"],
        "steps": [
            {"ref": "boundary:1", "kind": "boundary"},
            {"ref": "payload:1", "kind": "payload"},
        ],
        "evaluation": {"mode": "assessment"},
    }
    step_states = {
        "boundary:1": {
            "state": "observed" if bypass else "not_reproduced",
            "evidence_refs": [f"combo:{run_id}:boundary"] if bypass else [],
            "note": "、".join(v.get("label", "") for v in bypass[:3]),
        },
        "payload:1": {
            "state": (
                "observed" if impact_hits else ("not_reproduced" if bypass else "not_tested")
            ),
            "evidence_refs": [f"combo:{run_id}:payload"] if impact_hits else [],
            "note": (
                f"绕过变体上载荷命中候选 {len(payload_hits)} 项 · "
                f"双身份越权候选 {len(identity_candidates)} 项"
            ),
        },
    }
    evaluation = chain_engine.evaluate_chain(chain, step_states)
    result = {
        "combo": {
            "id": combo["id"],
            "kind": combo["kind"],
            "name": combo["name"],
            "description": combo["description"],
        },
        "steps": steps_out,
        "conclusion": evaluation["conclusion"],
        "statement": evaluation["statement"],
        "reachable_candidate": evaluation["reachable_candidate"],
        "graph": chain_engine.graph(chain, evaluation),
        "needs_review": True,
        "boundary": boundary,
        "variant_runs": xres["variant_runs"],
        "promoted_variants": [v.get("label", "") for v in bypass],
        "cve_ids": cve_ids[:CROSS_CVE_MAX_IDS],
        "cve_attempts": cve_attempts,
        "cve_hit_variants": cve_hits,
        "identity": identity,
    }
    return findings, result, evaluation["conclusion"]


def _run_recon(task, run_id, combo, prober, profile):
    """Lateral-information recon: leads only, never auto-expands authorization."""
    info = recon_collect.collect_surface(
        prober, profile["target"], ct_fetcher=recon_collect.ct_crt_sh
    )
    host = info["host"]
    counts = info["counts"]
    summary_text = recon_collect.summary_text(info)
    with database(True) as db:
        ts = now()
        for path in info["endpoints"]:
            sources = ",".join(info["endpoint_sources"].get(path) or [])
            db.execute(
                """INSERT INTO recon_routes(project,asset_id,target,path,level,kind,review_state,signature,source,actor,ts)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?)
                   ON CONFLICT(project,target,path) DO UPDATE SET asset_id=excluded.asset_id,
                   kind=excluded.kind,signature=excluded.signature,source=excluded.source,ts=excluded.ts""",
                (
                    task.get("project", ""),
                    task.get("asset_id", ""),
                    host,
                    path,
                    1,
                    "candidate_route",
                    "unreviewed",
                    dump({"host": host, "sources": sources.split(",") if sources else []}),
                    "recon:" + (sources or "html"),
                    task.get("actor", "atlas-combo"),
                    ts,
                ),
            )
        for item in info["related_hosts"]:
            db.execute(
                """INSERT INTO recon_hosts(project,asset_id,base,host,source,relation,state,evidence,first_seen,last_seen)
                   VALUES(?,?,?,?,?,?,'unreviewed',?,?,?)
                   ON CONFLICT(project,asset_id,host) DO UPDATE SET base=excluded.base,
                   source=excluded.source,relation=excluded.relation,evidence=excluded.evidence,
                   last_seen=excluded.last_seen""",
                (
                    task.get("project", ""),
                    task.get("asset_id", ""),
                    host,
                    item["host"],
                    ",".join(item.get("sources") or []),
                    item.get("relation", "same_site"),
                    "same-site candidate; unreviewed; not fetched",
                    ts,
                    ts,
                ),
            )
    findings = []
    has_leads = bool(
        counts.get("endpoints")
        or counts.get("related_hosts")
        or counts.get("tech")
        or counts.get("forms")
        or counts.get("js_files")
    )
    if has_leads:
        findings.append(
            {
                "seq": 0,
                "category": "横向信息",
                "item": f"{host} · 端点 {counts.get('endpoints', 0)} · 横向主机 {counts.get('related_hosts', 0)} · 技术 {counts.get('tech', 0)}",
                "state": "info",
                "evidence": security.redact_text(summary_text, 300),
                "technique": "recon_surface",
                "recon": True,
            }
        )
    root_status = info["root"]["status"]
    observed = root_status is not None and (
        has_leads or (isinstance(root_status, int) and 200 <= root_status < 400)
    )
    step = {
        "ref": "recon:1",
        "type": "recon",
        "label": STEP_LABEL["recon"],
        "parameter": "只读侦察，不扩面",
        "state": "observed" if observed else "not_tested",
        "evidence": [security.redact_text(summary_text, 300)] if observed else [],
        "counts": counts,
    }
    conclusion = "observed" if observed else "not_tested"
    result = {
        "combo": {
            "id": combo["id"],
            "kind": combo["kind"],
            "name": combo["name"],
            "description": combo["description"],
        },
        "steps": [step],
        "conclusion": conclusion,
        "statement": (
            "横向信息收集结果仅为候选线索，不代表漏洞；"
            "发现的同站主机与端点标记为未审核，不自动纳入授权或扫描范围。"
        ),
        "reachable_candidate": False,
        "needs_review": True,
        "info": info,
    }
    return findings, result, conclusion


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
            if task["kind"] == "cross":
                db_nodes = cross.official_edge_nodes(
                    db, profile["target"], task.get("asset_id", ""), limit=2
                ) + list(db_nodes)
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
        if task["kind"] == "cross":
            findings, result, conclusion = _run_cross(
                task, run_id, combo, prober, profile, db_nodes
            )
            steps_out = result.get("steps", [])
        elif task["kind"] == "recon":
            prober.max_body = recon_collect.MAX_BODY_BYTES
            findings, result, conclusion = _run_recon(
                task, run_id, combo, prober, profile
            )
            steps_out = result.get("steps", [])
        else:
            input_result = lab.probe_input(prober, profile)
            findings = list(input_result["findings"])
            if profile["ip"]["enabled"]:
                ip_result = lab.probe_ip(prober, profile, db_nodes=db_nodes)
                findings += list(ip_result["findings"])
            steps_out = _steps_from_findings(combo, findings)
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
    if state == "done" and task.get("kind") == "recon":
        counts = (result.get("info") or {}).get("counts") or {}
        summary = (
            f"已发送 {sent} 次请求 · 端点 {counts.get('endpoints', 0)}"
            f" · 横向主机 {counts.get('related_hosts', 0)}"
            f" · 技术线索 {counts.get('tech', 0)} · 待人工审核"
        )
    else:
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

            alert_category = {
                "cve": "cve-combo",
                "layer": "layer-combo",
                "cross": "boundary-cross",
                "recon": "recon-info",
            }.get(task.get("kind"), "layer-combo")
            if task.get("kind") == "recon":
                counts = (result.get("info") or {}).get("counts") or {}
                alert_summary = (
                    f"横向信息收集完成 · 端点 {counts.get('endpoints', 0)}"
                    f" · 横向主机 {counts.get('related_hosts', 0)}"
                    f" · 技术线索 {counts.get('tech', 0)} · 待人工审核"
                )
                alert_severity = "info"
            else:
                alert_summary = (
                    f"一键组合「{task.get('title', '')}」可达候选命中"
                    f"（命中候选 {risk}·可达环节 {observed}）· 待人工复核"
                )
                alert_severity = "high"
            notifications.alert_candidate(
                db,
                source="cve-poc",
                project=task.get("project", ""),
                target=task.get("target", ""),
                category=alert_category,
                fingerprint=f"combo:{task['asset_id']}:{task['combo_id']}",
                summary=alert_summary,
                severity=alert_severity,
            )
    return {"id": run_id, "state": state, "conclusion": conclusion, "sent": sent}
