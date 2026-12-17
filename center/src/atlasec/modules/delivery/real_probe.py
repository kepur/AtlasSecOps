"""Authorized real-network probe entry for CDN edges or business domains.

Wraps the existing active_probe safety rails (authorization ledger xff_probe L2,
explicit confirm=true, official CDN edge pool, GET only / no query / no redirect,
bounded rate, RFC 5737 injected values, stop on internal addresses) and records
every request in probe_runs / probe_requests so acceptance and reports can audit
real traffic. Tests inject a sender; no network is touched unless execute runs.
"""

import hashlib
import time
from urllib.parse import urlsplit

import atlasec.core.security as security
import atlasec.modules.cdn_xff.active_probe as active_probe
import atlasec.modules.cdn_xff.batch_verify as batch_verify
from atlasec.modules.assets.projects import InputError
from atlasec.modules.delivery.common import json_load
from atlasec.core.db import audit, clean, config, digest, dump, now, rows

MODES = ("cdn", "domain")
DOMAIN_MAX_REQUESTS = 20


class RealProbeError(ValueError):
    def __init__(self, message, decision=None):
        super().__init__(message)
        self.decision = decision


def _asset(db, project, asset_id):
    if not asset_id:
        return None
    _, assets = config(db)
    a = assets.get(asset_id)
    if not a:
        raise RealProbeError("资产不存在")
    if project and a.get("project") != project:
        raise RealProbeError("资产不属于所选项目")
    return a


def _resolve_auth(db, project, host, auth_id, asset):
    if auth_id:
        return auth_id, None
    if asset is not None:
        auth, _decision, reason = batch_verify._resolve_authorization(db, asset, "")
        if auth:
            return auth["id"], None
        raise RealProbeError("授权门禁拒绝：" + batch_verify.REASON_LABELS.get(reason, reason))
    raise RealProbeError("缺少授权编号 authorization_id")


def _gate(db, auth_id, target, asset=None):
    host = security.target_host(target)
    if asset is not None:
        auth, _decision, reason = batch_verify._resolve_authorization(db, asset, auth_id)
        if not auth:
            raise RealProbeError(
                "授权门禁拒绝：" + batch_verify.REASON_LABELS.get(reason, reason),
                {"reason": reason, "allowed": False},
            )
        auth_id = auth["id"]
    decision = security.authorize_action(db, auth_id, host, active_probe.ACTION)
    if not decision["allowed"]:
        raise RealProbeError("授权门禁拒绝：" + decision["reason"], decision=decision)
    return auth_id, decision, host


def _validate_plan(db, data):
    if not isinstance(data, dict):
        raise RealProbeError("请求体必须是对象")
    mode = data.get("mode", "cdn")
    if mode not in MODES:
        raise RealProbeError("模式需为 cdn（官方 CDN 节点）或 domain（业务域名）")
    project = clean(str(data.get("project") or ""), 100)
    asset_id = clean(str(data.get("asset_id") or data.get("id") or ""), 40)
    asset = _asset(db, project, asset_id)
    if asset is not None:
        project = project or asset.get("project", "")
    if not project:
        raise RealProbeError("缺少项目")
    target_value = str(data.get("target") or (asset or {}).get("target") or "")
    if not target_value:
        raise RealProbeError("缺少目标域名")
    try:
        target = security.normalize_target(target_value)
    except security.ScopeError as exc:
        raise RealProbeError(str(exc)) from exc
    auth_id, decision, host = _gate(
        db, str(data.get("authorization_id") or "").strip(), target, asset
    )
    try:
        scheme, port, path = active_probe._target_options(data, target)
        cases = active_probe._cases(data.get("headers"))
    except active_probe.ProbeError as exc:
        raise RealProbeError(str(exc)) from exc
    try:
        limit = int(data.get("limit") or (4 if mode == "cdn" else 1))
    except (TypeError, ValueError):
        raise RealProbeError("节点数量无效")
    if mode == "cdn":
        limit = max(1, min(limit, active_probe.MAX_NODES))
        stored_edges = data.get("edges") if isinstance(data.get("edges"), list) else []
        edge_ips = data.get("edge_ips")
        if not edge_ips and not data.get("vendors") and stored_edges:
            edge_ips = [
                e.get("ip") if isinstance(e, dict) else str(e)
                for e in stored_edges
                if (e.get("ip") if isinstance(e, dict) else str(e))
            ]
        try:
            edges = active_probe.select_edges(
                db,
                target,
                edge_ips=edge_ips,
                vendors=data.get("vendors"),
                asset_id=asset_id,
                limit=limit,
            )
        except active_probe.ProbeError as exc:
            raise RealProbeError(str(exc)) from exc
        if not edges:
            raise RealProbeError("未找到官方 CDN 地址池节点（需监控 DNS 解析或显式提供官方节点）")
    else:
        if security.is_private_host(host):
            raise RealProbeError("业务域名模式拒绝私网、回环或云元数据目标")
        if asset is None:
            raise RealProbeError("业务域名模式需选择已登记资产")
        edges = [
            {
                "ip": host,
                "ip_masked": security.mask_ip(host) if security._IPV4_RE.fullmatch(host) else host,
                "vendor": "business-domain",
                "network": "authorized-domain",
                "label": "业务域名直连",
                "source": "asset",
            }
        ]
    try:
        interval_ms = int(data.get("interval_ms", active_probe.DEFAULT_INTERVAL_MS) or 0)
    except (TypeError, ValueError):
        interval_ms = active_probe.DEFAULT_INTERVAL_MS
    interval_ms = max(0, min(interval_ms, active_probe.MAX_INTERVAL_MS))
    max_requests = len(edges) * len(cases)
    cap = active_probe.MAX_REQUESTS if mode == "cdn" else DOMAIN_MAX_REQUESTS
    max_requests = min(max_requests, cap)
    if data.get("max_requests"):
        try:
            max_requests = max(1, min(int(data["max_requests"]), cap))
        except (TypeError, ValueError):
            raise RealProbeError("请求上限无效")
    return {
        "mode": mode,
        "project": project,
        "asset_id": asset_id or "",
        "authorization_id": auth_id,
        "target": target,
        "host": host,
        "scheme": scheme,
        "port": port,
        "path": path,
        "method": "GET",
        "edges": edges,
        "cases": [
            {
                "header": c["header"],
                "value": c["value"],
                "injected_masked": security.mask_ip(c["injected"]),
            }
            for c in cases
        ],
        "headers": [c["header"] for c in cases],
        "limits": {
            "max_nodes": active_probe.MAX_NODES if mode == "cdn" else 1,
            "max_cases": len(active_probe.HEADER_CASES),
            "max_requests": max_requests,
            "interval_ms": interval_ms,
            "timeout_s": active_probe.TIMEOUT,
        },
        "stop_rules": list(active_probe.STOP_RULES),
        "gate": decision,
        "confirmRequired": True,
        "note": "计划仅描述将发送的请求；执行需显式 confirm=true 并在每次请求前重验授权。",
    }


def plan(db, actor, b):
    p = _validate_plan(db, b)
    ts = now()
    seed = dump([p["authorization_id"], p["target"], [e["ip"] for e in p["edges"]], p["headers"], ts])
    plan_id = "RPROBE-" + digest(seed)[:10]
    p["plan_id"] = plan_id
    rid = db.execute(
        """INSERT INTO probe_runs(ts,actor,project,kind,target,authorization_id,state,confirm,plan,summary,stop_reason,started,finished)
           VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)""",
        (ts, actor, p["project"], p["mode"], p["target"], p["authorization_id"], "planned", 0, dump(p), "{}", "", ts, 0),
    ).lastrowid
    audit(db, actor, f"生成真实探测计划 #{rid} {plan_id} · {p['mode']} · {p['host']} · {len(p['edges'])} 节点")
    return {"runId": rid, **p}


def _resolve_run(db, b):
    if b.get("run_id") or b.get("plan_id"):
        rid = b.get("run_id")
        if not rid and str(b.get("plan_id", "")).startswith("RPROBE-"):
            rid = None
        row = None
        if rid:
            try:
                row = db.execute("SELECT * FROM probe_runs WHERE id=?", (int(rid),)).fetchone()
            except (TypeError, ValueError):
                row = None
        if row is None and b.get("plan_id"):
            for candidate in db.execute(
                "SELECT * FROM probe_runs WHERE plan LIKE ? ORDER BY id DESC LIMIT 5",
                (f'%"plan_id": "{clean(str(b["plan_id"]), 40)}"%',),
            ):
                row = candidate
                break
        if row is None:
            raise RealProbeError("未找到探测计划")
        stored = json_load(row["plan"], {})
        merged = dict(stored)
        for key in ("confirm", "app_logs", "trusted_networks", "interval_ms", "max_requests", "headers"):
            if key in b:
                merged[key] = b[key]
        return row, merged
    if isinstance(b.get("plan"), dict):
        return None, b["plan"]
    return None, b


def execute(db, actor, b, sender=None, sleep=None):
    if not isinstance(b, dict):
        raise RealProbeError("请求体必须是对象")
    if b.get("confirm") is not True:
        raise RealProbeError("必须显式确认执行（confirm=true）")
    row, data = _resolve_run(db, b)
    if row is not None and row["state"] == "completed":
        raise RealProbeError("该探测计划已执行，请重新生成计划")
    checked = _validate_plan(db, {**data, "mode": data.get("mode", "cdn")})
    # Re-validate every edge for CDN mode and re-check the ledger right before sending.
    edges = []
    if checked["mode"] == "cdn":
        for edge in checked["edges"][: active_probe.MAX_NODES]:
            try:
                item = active_probe._validate_edge_ip(db, edge.get("ip") if isinstance(edge, dict) else edge)
            except active_probe.ProbeError as exc:
                raise RealProbeError(str(exc)) from exc
            edges.append({**edge, "ip": item["ip"]})
    else:
        edges = checked["edges"]
    if not edges:
        raise RealProbeError("计划缺少可用的探测目标")
    auth_id = checked["authorization_id"]
    target = checked["target"]
    host = checked["host"]
    scheme, port, path = checked["scheme"], checked["port"], checked["path"]
    cases = active_probe._cases(checked.get("headers"))
    interval_ms = checked["limits"]["interval_ms"]
    max_requests = checked["limits"]["max_requests"]
    sender = sender or active_probe.default_sender
    sleep = sleep or time.sleep
    app_logs = active_probe._app_log_map(b.get("app_logs") or data.get("app_logs"))
    ts = now()
    if row is None:
        rid = db.execute(
            """INSERT INTO probe_runs(ts,actor,project,kind,target,authorization_id,state,confirm,plan,summary,stop_reason,started,finished)
               VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (ts, actor, checked["project"], checked["mode"], target, auth_id, "running", 1, dump(checked), "{}", "", ts, 0),
        ).lastrowid
    else:
        rid = row["id"]
        db.execute(
            "UPDATE probe_runs SET state='running',confirm=1,started=? WHERE id=?", (ts, rid)
        )
    sent = reflected = app_matched = internal_hit = errors = 0
    stop = False
    stop_reason = ""
    confirmed = False
    observed = False
    inferred = False
    for edge in edges:
        if stop:
            break
        for case in cases:
            if stop or sent >= max_requests:
                break
            # Re-verify authorization before each request (revocation stops the rest).
            try:
                gate = security.authorize_action(db, auth_id, target, active_probe.ACTION)
            except Exception:  # noqa: BLE001
                gate = {"allowed": False, "reason": "authorization_error"}
            if not gate.get("allowed"):
                stop = True
                stop_reason = "authorization_revoked" if gate.get("reason") in ("authorization_revoked", "authorization_expired") else gate.get("reason", "authorization_denied")
                break
            if sent and interval_ms > 0:
                sleep(interval_ms / 1000.0)
            header_name = case["header"]
            request = {
                "edge_ip": edge["ip"],
                "host": host,
                "scheme": scheme,
                "port": port,
                "path": path,
                "headers": {header_name: case["value"]},
                "timeout": active_probe.TIMEOUT,
            }
            started = time.perf_counter()
            response = None
            error = ""
            try:
                response = sender(request)
            except Exception as exc:  # noqa: BLE001 - record failure, keep bounded batch
                error = type(exc).__name__
                errors += 1
            elapsed_ms = round((time.perf_counter() - started) * 1000, 2)
            sent += 1
            status = None
            headers = {}
            body_text = ""
            is_reflected = False
            internal = []
            decision = "error" if error else "no_reflection"
            evidence = {}
            if response is not None:
                status = int(response.get("status") or 0) or None
                headers = {str(k): str(v) for k, v in (response.get("headers") or {}).items()}
                body = response.get("body") or ""
                body_text = body.decode("utf-8", "replace") if isinstance(body, bytes) else str(body)
                internal = active_probe._internal_addresses(headers, body_text[:4096])
                injected = case["injected"]
                haystack = " ".join([body_text[:8192], *headers.values()])
                is_reflected = injected in haystack or (
                    header_name == "Forwarded" and "for=" + injected in haystack
                )
                if is_reflected:
                    reflected += 1
                if internal:
                    internal_hit += 1
                    stop = True
                    stop_reason = "internal_boundary_reached"
                    decision = "stopped"
                elif error:
                    decision = "error"
                elif app_logs.get(injected) == injected or app_logs.get(injected):
                    app_matched += 1
                    observed = True
                    decision = "observed"
                elif is_reflected:
                    inferred = True
                    decision = "inferred"
                evidence = {
                    "status": status,
                    "location": security.redact_text(headers.get("Location", ""), 160),
                    "bodyDigest": hashlib.sha256(body_text.encode()).hexdigest()[:16] if body_text else "",
                    "reflected": is_reflected,
                    "internalMasked": internal,
                    "appAdopted": bool(app_logs.get(injected)) if is_reflected else False,
                    "mode": checked["mode"],
                    "vendor": edge.get("vendor", ""),
                }
            db.execute(
                """INSERT INTO probe_requests(ts,run_id,project,asset_id,target,edge_ip,vendor,method,path,header_name,header_value,status,decision,body_hash,reflected,error,elapsed_ms,stop,evidence)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    now(),
                    rid,
                    checked["project"],
                    checked["asset_id"],
                    target,
                    security.mask_ip(edge["ip"]) if checked["mode"] == "cdn" else host,
                    edge.get("vendor", ""),
                    "GET",
                    path,
                    header_name,
                    case["value"],
                    status,
                    decision,
                    evidence.get("bodyDigest", ""),
                    1 if is_reflected else 0,
                    error,
                    elapsed_ms,
                    1 if internal else 0,
                    dump(evidence),
                ),
            )
            if internal:
                break
    if internal_hit:
        confirmed = False
        decision_label = "stopped_internal_boundary"
    elif observed:
        decision_label = "observed_adopted"
        confirmed = bool(
            any(
                (json_load(r["evidence"], {}).get("appAdopted") and r["reflected"])
                for r in db.execute(
                    "SELECT reflected,evidence FROM probe_requests WHERE run_id=?", (rid,)
                )
            )
        )
    elif inferred:
        decision_label = "inferred_reflection"
    elif errors and sent == errors:
        decision_label = "probe_failed"
    else:
        decision_label = "no_reflection"
    summary = {
        "mode": checked["mode"],
        "target": target,
        "host": host,
        "authorizationId": auth_id,
        "edges": [e.get("ip_masked") or security.mask_ip(e["ip"]) for e in edges],
        "requestsSent": sent,
        "reflected": reflected,
        "appLogMatched": app_matched,
        "errors": errors,
        "internalBoundaryHits": internal_hit,
        "confirmed": confirmed,
        "decision": decision_label,
        "stopReason": stop_reason,
        "stop": stop,
        "limits": checked["limits"],
        "confirmedSource": "app_log" if observed else "response_only" if inferred else "none",
        "countsAsRealChain": sent > 0,
    }
    db.execute(
        "UPDATE probe_runs SET state=?,confirm=1,plan=?,summary=?,stop_reason=?,finished=? WHERE id=?",
        ("stopped" if stop else "completed", dump(checked), dump(summary), stop_reason, now(), rid),
    )
    audit(
        db,
        actor,
        f"真实探测 #{rid} {checked['mode']} {host} · 发送 {sent} · 反射 {reflected} · 停止 {stop_reason or '无'}",
    )
    hit_severity = "critical" if confirmed else ("high" if (internal_hit or app_matched) else "")
    if hit_severity:
        from atlasec.modules.notify import notifications

        if confirmed:
            msg = f"真实链路确认 XFF/头部伪造被应用采纳（{host}）· 需紧急处置"
        elif internal_hit:
            msg = f"伪造请求到达内部边界（{host}）· 待人工复核"
        else:
            msg = f"应用日志观测到伪造头被采纳（{host}）· 待人工复核"
        notifications.alert_candidate(
            db,
            source="real-probe",
            project=checked["project"],
            target=target,
            category="xff-real",
            fingerprint=f"xff-real:{checked['mode']}:{host}",
            summary=msg,
            severity=hit_severity,
        )
    return {"runId": rid, "planId": checked.get("plan_id", ""), "state": "stopped" if stop else "completed", "summary": summary}


def runs(db, project="", limit=30):
    where, args = "WHERE 1", []
    if project:
        where += " AND project=?"
        args.append(project)
    out = []
    for r in db.execute(
        f"SELECT * FROM probe_runs {where} ORDER BY id DESC LIMIT ?", [*args, limit]
    ):
        item = dict(r)
        item["plan"] = json_load(item.get("plan"), {})
        item["summary"] = json_load(item.get("summary"), {})
        item["requestCount"] = db.execute(
            "SELECT COUNT(*) FROM probe_requests WHERE run_id=?", (item["id"],)
        ).fetchone()[0]
        out.append(item)
    return out


def run_detail(db, rid, project=""):
    row = db.execute("SELECT * FROM probe_runs WHERE id=?", (rid,)).fetchone()
    if not row:
        raise RealProbeError("探测运行不存在")
    item = dict(row)
    if project and item["project"] != project:
        raise RealProbeError("无权查看其他项目的探测记录")
    item["plan"] = json_load(item.get("plan"), {})
    item["summary"] = json_load(item.get("summary"), {})
    item["requests"] = [
        {**dict(r), "evidence": json_load(r["evidence"], {})}
        for r in db.execute(
            "SELECT * FROM probe_requests WHERE run_id=? ORDER BY id", (rid,)
        )
    ]
    return item
