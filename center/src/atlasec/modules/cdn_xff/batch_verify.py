"""IP-10: project-level batch real-CDN-chain anti-spoofing verification.

One authorized project run covers every domain of the project: authorization
matching, CNAME/canonical attribution, official CDN edge selection, Host/SNI
binding, forged forwarding headers and baseline comparison. Each domain ends in
one of four states:

- verified      real-chain probe executed and application evidence decided adoption
- insufficient  real-chain probe executed but evidence is missing / boundary stopped
- not_covered   authorized but no usable DNS/CNAME/CDN edge input
- skipped       no valid authorization, invalid target, or batch budget/limit

Passive DNS attribution, historical logs and offline replay are never counted as
real-chain verification; only an executed probe with requests sent sets
``counts_as_real_chain``.
"""

from __future__ import annotations

import time

from atlasec.core import security
from atlasec.core.db import audit, digest, get, merged, now, put
from atlasec.modules.cdn_xff import active_probe, pools

MAX_DOMAINS = 100
DEFAULT_DOMAIN_LIMIT = 50
DEFAULT_TOTAL_REQUESTS = 200
MAX_TOTAL_REQUESTS = 1000

STATUS_LABELS = {
    "verified": "已验证",
    "insufficient": "证据不足",
    "not_covered": "未覆盖",
    "skipped": "跳过",
}
REASON_LABELS = {
    "spoofable_confirmed": "应用采信伪造地址（应用日志比对一致）",
    "not_adopted": "应用未采信伪造地址（应用日志比对不一致）",
    "reflection_needs_app_log": "响应反射注入值，缺少应用日志确认",
    "no_app_evidence": "已通过真实 CDN 节点探测，缺少应用日志证据",
    "probe_failed": "探测请求均未得到有效响应",
    "internal_boundary_reached": "响应出现内部/私有地址，按边界纪律停止",
    "no_authorization": "项目无生效授权",
    "authorization_revoked": "授权已撤销",
    "authorization_expired": "授权已过期",
    "environment_mismatch": "资产环境与授权环境不一致",
    "target_out_of_scope": "域名不在授权范围",
    "invalid_target": "资产目标无法解析",
    "no_dns_observation": "缺少监控解析记录（DNS/CNAME）",
    "no_cdn_edge": "解析结果不在官方 CDN 地址池，无可用真实 CDN 节点",
    "batch_limit": "超出单批域名上限",
    "batch_request_budget": "超出单批请求预算",
    "dry_run_not_executed": "仅生成计划，未执行真实探测",
}
PASSIVE_SOURCES_NOT_COUNTED = ["dns_attribution", "historical_logs", "offline_replay"]


class BatchError(ValueError):
    pass


def _per_domain(source, key):
    if not key:
        return []
    if isinstance(source, dict):
        value = source.get(key)
        return value if isinstance(value, list) else []
    out = []
    for entry in source or []:
        if not isinstance(entry, dict):
            continue
        if str(entry.get("domain") or "") == key or str(entry.get("asset_id") or "") == key:
            out.append(entry)
    return out


def _vendor_hints(asset):
    canonical = str(asset.get("dnsCanonical") or "").strip().lower().rstrip(".")
    vendors = []
    for preset in pools.CDN_PRESETS:
        hint = str(preset.get("host_hint") or "").lower()
        if hint.startswith("*.") and canonical.endswith(hint[1:]):
            vendors.append(preset["vendor"])
    cdn_field = str(asset.get("cdn") or "").strip()
    if cdn_field in pools.PRESETS_BY_VENDOR and cdn_field not in vendors:
        vendors.append(cdn_field)
    return canonical, vendors


def _resolve_authorization(db, asset, auth_filter=""):
    """Return (auth, decision, reason). Mirrors review scope matching, fail-closed."""
    project = str(asset.get("project") or "")
    try:
        host = security.target_host(str(asset.get("target") or ""))
    except security.ScopeError:
        return None, None, "invalid_target"
    env = (asset.get("env") or "").strip().lower()
    env = {"prod": "production", "prd": "production", "stg": "staging"}.get(env, env)
    rows = db.execute(
        "SELECT id FROM authorizations WHERE project=? ORDER BY approved_at DESC,id", (project,)
    ).fetchall()
    if auth_filter:
        rows = [r for r in rows if r["id"] == auth_filter]
    if not rows:
        return None, None, "no_authorization"
    saw_revoked = saw_expired = saw_env = saw_target = False
    for row in rows:
        auth = security.get_authorization(db, row["id"])
        if not auth or not any(security._matches(t, host) for t in auth["targets"]):
            continue
        saw_target = True
        if auth["revoked"]:
            saw_revoked = True
            continue
        if auth["expires_at"] <= now():
            saw_expired = True
            continue
        if env and env != auth["environment"]:
            saw_env = True
            continue
        if not env and auth["environment"] == "lab":
            saw_env = True
            continue
        decision = security.authorize_action(db, auth["id"], host, active_probe.ACTION)
        if decision["allowed"]:
            return auth, decision, ""
    if saw_revoked:
        return None, None, "authorization_revoked"
    if saw_expired:
        return None, None, "authorization_expired"
    if saw_env:
        return None, None, "environment_mismatch"
    if saw_target:
        return None, None, "target_out_of_scope"
    return None, None, "target_out_of_scope"


def _access_decision(entries, injected_values, adopted, baseline_diff, executed, stopped):
    if stopped:
        return {
            "affected": None,
            "suspected": False,
            "signal": "not_assessed",
            "confidence": "unknown",
            "statement": "触及内部边界已停止，不评估访问决策影响",
            "control_failure_confirmed": False,
        }
    if not executed:
        return {
            "affected": None,
            "suspected": False,
            "signal": "not_assessed",
            "confidence": "unknown",
            "statement": "未执行真实链路探测，不评估访问决策影响",
            "control_failure_confirmed": False,
        }
    for entry in entries or []:
        if not isinstance(entry, dict):
            continue
        injected = str(entry.get("injected") or "").strip()
        if injected and injected not in injected_values:
            continue
        if adopted is not True:
            continue
        expected = str(entry.get("policy_expected") or "").strip().lower()
        decision = str(entry.get("decision") or "").strip().lower()
        if expected == "deny" and decision == "allow":
            return {
                "affected": True,
                "suspected": False,
                "signal": "confirmed_policy_failure",
                "confidence": "observed",
                "statement": "策略预期拒绝，但应用采用伪造地址后放行，确认对应控制失效；业务影响另行核对",
                "control_failure_confirmed": True,
                "policy_expected": expected,
                "decision": decision,
                "decision_source": str(entry.get("decision_source") or "")[:60],
            }
    if baseline_diff:
        return {
            "affected": None,
            "suspected": True,
            "signal": "response_difference",
            "confidence": "inferred",
            "statement": "伪造头请求与无注入基线响应不同，访问控制影响待确认，不单独定性为绕过",
            "control_failure_confirmed": False,
        }
    if adopted is True:
        return {
            "affected": None,
            "suspected": False,
            "signal": "unknown",
            "confidence": "unknown",
            "statement": "地址采用异常已证实，缺少授权决策证据，访问控制影响待确认",
            "control_failure_confirmed": False,
        }
    if adopted is False:
        return {
            "affected": False,
            "suspected": False,
            "signal": "no_adoption",
            "confidence": "inferred",
            "statement": "应用未采用注入地址，未观察到访问决策受影响",
            "control_failure_confirmed": False,
        }
    return {
        "affected": None,
        "suspected": False,
        "signal": "unknown",
        "confidence": "unknown",
        "statement": "证据不足，未评估访问决策影响",
        "control_failure_confirmed": False,
    }


def _baseline(sender, edge, host, scheme, port, path):
    response = sender(
        {
            "edge_ip": edge["ip"],
            "host": host,
            "scheme": scheme,
            "port": port,
            "path": path,
            "headers": {},
            "timeout": active_probe.TIMEOUT,
        }
    )
    status = int(response.get("status") or 0)
    headers = {str(k): str(v) for k, v in (response.get("headers") or {}).items()}
    body = response.get("body") or ""
    text = (
        body[:4096].decode("utf-8", "replace")
        if isinstance(body, bytes)
        else str(body)[:4096]
    )
    return {
        "status": status,
        "body_digest": digest(text)[:16],
        "location_masked": security.redact_text(
            headers.get("Location") or headers.get("location") or "", 160
        ),
    }


def _base_item(asset, host, status, reason, cname="", vendors=None):
    return {
        "asset_id": asset.get("id", ""),
        "domain": host,
        "project": asset.get("project", ""),
        "env": asset.get("env", ""),
        "status": status,
        "status_label": STATUS_LABELS[status],
        "reason": reason,
        "reason_label": REASON_LABELS.get(reason, reason),
        "cname": cname,
        "cname_matched": bool(vendors),
        "cdn_vendor": (vendors or [""])[0],
        "cdn_vendors": list(vendors or []),
        "edge_nodes": [],
        "host_binding": False,
        "verification_mode": "none",
        "counts_as_real_chain": False,
        "real_chain_probe_executed": False,
        "conclusion": "not_tested" if status != "skipped" else "skipped",
        "spoofable": None,
        "app_adopted": None,
        "access_decision": _access_decision([], set(), None, False, False, False),
        "requests_sent": 0,
        "reflected_count": 0,
        "app_log_matched": 0,
        "baseline": None,
        "baseline_diff": False,
        "stop": False,
        "stop_reason": "",
        "internal_addresses_masked": [],
        "evidence_ref": "",
        "plan_id": "",
        "notes": [],
    }


def verify_project(db, actor, data, sender=None, sleep=None):
    if not isinstance(data, dict):
        raise BatchError("请求体必须是对象")
    project = str(data.get("project") or "").strip()
    if not project:
        raise BatchError("缺少项目")
    dry_run = data.get("dry_run") is True
    if not dry_run and data.get("confirm") is not True:
        raise BatchError("必须显式确认执行（confirm=true）或指定 dry_run=true")
    cases = active_probe._cases(data.get("headers"))
    scheme, port, path = active_probe._target_options(data, "")
    try:
        edges_per_domain = int(data.get("edges_per_domain") or 1)
    except (TypeError, ValueError):
        raise BatchError("edges_per_domain 无效")
    edges_per_domain = max(1, min(edges_per_domain, active_probe.MAX_NODES))
    try:
        limit = int(data.get("limit") or DEFAULT_DOMAIN_LIMIT)
    except (TypeError, ValueError):
        raise BatchError("limit 无效")
    limit = max(1, min(limit, MAX_DOMAINS))
    try:
        budget = int(data.get("max_total_requests") or DEFAULT_TOTAL_REQUESTS)
    except (TypeError, ValueError):
        raise BatchError("max_total_requests 无效")
    budget = max(1, min(budget, MAX_TOTAL_REQUESTS))
    try:
        interval_ms = int(data.get("interval_ms", active_probe.DEFAULT_INTERVAL_MS) or 0)
    except (TypeError, ValueError):
        interval_ms = active_probe.DEFAULT_INTERVAL_MS
    interval_ms = max(0, min(interval_ms, active_probe.MAX_INTERVAL_MS))
    auth_filter = str(data.get("authorization_id") or "").strip()
    trusted_networks = data.get("trusted_networks") or []
    explicit_map = data.get("edge_ips") if isinstance(data.get("edge_ips"), dict) else {}
    sender = sender or active_probe.default_sender
    sleep = sleep or time.sleep

    assets = [a for a in merged(db) if a.get("project") == project]
    wanted = [str(x) for x in (data.get("asset_ids") or []) if str(x).strip()]
    if wanted:
        wanted_set = set(wanted)
        assets = [a for a in assets if a.get("id") in wanted_set]
    assets.sort(key=lambda a: (str(a.get("target") or ""), str(a.get("id") or "")))
    batch_id = "XFFB-" + digest(f"{project}|{now()}|{actor}|{len(assets)}")[:12]
    started = now()

    items = []
    requests_total = 0
    for index, asset in enumerate(assets):
        raw_target = str(asset.get("target") or "")
        try:
            host = security.target_host(raw_target)
        except security.ScopeError:
            host = raw_target[:120]
        cname, vendors = _vendor_hints(asset)
        if index >= limit:
            item = _base_item(asset, host, "skipped", "batch_limit", cname, vendors)
            item["evidence_ref"] = f"xff_batch:{batch_id}:{asset.get('id', '')}"
            items.append(item)
            continue
        auth, decision, reason = _resolve_authorization(db, asset, auth_filter)
        if not auth:
            item = _base_item(asset, host, "skipped", reason, cname, vendors)
            item["evidence_ref"] = f"xff_batch:{batch_id}:{asset.get('id', '')}"
            items.append(item)
            continue
        answers = [str(x).strip() for x in (asset.get("dnsAnswers") or []) if str(x).strip()]
        matched_answers = [a for a in answers if pools.locate(db, a)[0]]
        if not answers and not cname:
            item = _base_item(asset, host, "not_covered", "no_dns_observation", cname, vendors)
            item["evidence_ref"] = f"xff_batch:{batch_id}:{asset.get('id', '')}"
            items.append(item)
            continue
        explicit = explicit_map.get(host) or explicit_map.get(asset.get("id")) or []
        try:
            edges = active_probe.select_edges(
                db,
                host,
                edge_ips=explicit or matched_answers or None,
                vendors=vendors,
                asset_id=str(asset.get("id") or ""),
                limit=edges_per_domain,
            )
        except active_probe.ProbeError:
            item = _base_item(asset, host, "not_covered", "no_cdn_edge", cname, vendors)
            item["evidence_ref"] = f"xff_batch:{batch_id}:{asset.get('id', '')}"
            items.append(item)
            continue
        estimated = len(edges) * len(cases) + (0 if dry_run else 1)
        if not dry_run and requests_total + estimated > budget:
            item = _base_item(asset, host, "skipped", "batch_request_budget", cname, vendors)
            item["edge_nodes"] = [active_probe._edge_public(e) for e in edges]
            item["evidence_ref"] = f"xff_batch:{batch_id}:{asset.get('id', '')}"
            items.append(item)
            continue
        try:
            plan = active_probe.build_plan(
                db,
                actor,
                {
                    "authorization_id": auth["id"],
                    "target": host,
                    "scheme": scheme,
                    "port": port,
                    "path": path,
                    "edge_ips": [e["ip"] for e in edges],
                    "headers": [c["header"] for c in cases],
                    "asset_id": str(asset.get("id") or ""),
                    "interval_ms": interval_ms,
                },
            )
        except active_probe.ProbeError as exc:
            reason_code = "target_out_of_scope"
            if exc.decision and exc.decision.get("reason") in (
                "authorization_revoked",
                "authorization_expired",
                "target_out_of_scope",
                "missing_authorization",
            ):
                reason_code = (
                    "no_authorization"
                    if exc.decision["reason"] == "missing_authorization"
                    else exc.decision["reason"]
                )
            item = _base_item(asset, host, "skipped", reason_code, cname, vendors)
            item["evidence_ref"] = f"xff_batch:{batch_id}:{asset.get('id', '')}"
            items.append(item)
            continue
        if dry_run:
            item = _base_item(asset, host, "skipped", "dry_run_not_executed", cname, vendors)
            item["edge_nodes"] = [active_probe._edge_public(e) for e in edges]
            item["plan_id"] = plan["plan_id"]
            item["verification_mode"] = "none"
            item["notes"] = ["仅生成计划，未发送任何请求", "解析归属/历史日志/离线回放不计入真实链路验证"]
            item["evidence_ref"] = f"xff_batch:{batch_id}:{asset.get('id', '')}"
            items.append(item)
            continue

        domain_app_logs = _per_domain(data.get("app_logs"), host) or _per_domain(
            data.get("app_logs"), str(asset.get("id") or "")
        )
        domain_decisions = _per_domain(data.get("decision_evidence"), host) or _per_domain(
            data.get("decision_evidence"), str(asset.get("id") or "")
        )
        try:
            result = active_probe.execute_plan(
                db,
                actor,
                {
                    "plan": plan,
                    "confirm": True,
                    "app_logs": domain_app_logs,
                    "trusted_networks": trusted_networks,
                    "interval_ms": interval_ms,
                },
                sender=sender,
                sleep=sleep,
            )
        except active_probe.ProbeError as exc:
            reason_code = "probe_failed"
            if exc.decision and exc.decision.get("reason") in (
                "authorization_revoked",
                "authorization_expired",
                "target_out_of_scope",
                "missing_authorization",
            ):
                reason_code = exc.decision["reason"]
            item = _base_item(asset, host, "skipped", reason_code, cname, vendors)
            item["evidence_ref"] = f"xff_batch:{batch_id}:{asset.get('id', '')}"
            items.append(item)
            continue
        requests_total += int(result["requests_sent"] or 0)

        baseline = None
        baseline_diff = False
        if not result["stop"] and result["requests_sent"] > 0:
            if interval_ms > 0:
                sleep(interval_ms / 1000.0)
            try:
                baseline = _baseline(sender, edges[0], host, scheme, port, path)
                requests_total += 1
                statuses = {
                    int(r.get("status") or 0)
                    for r in result.get("results") or []
                    if r.get("status")
                }
                baseline_diff = bool(baseline["status"]) and any(
                    s and s != baseline["status"] for s in statuses
                )
            except Exception:
                baseline = {"status": None, "error": "baseline_failed"}

        evidence = (result.get("xff") or {}).get("evidence") or []
        kinds = [e.get("kind") for e in evidence if isinstance(e, dict)]
        adopted_true = any(k == "xff_spoofable" for k in kinds)
        adopted_false = any(k == "xff_rejected" for k in kinds)
        injected_values = {c["injected"] for c in cases}
        if result["stop"]:
            status, reason_code = "insufficient", "internal_boundary_reached"
            conclusion, adopted, spoofable = result["conclusion"], None, None
        elif adopted_true:
            status, reason_code = "verified", "spoofable_confirmed"
            conclusion, adopted, spoofable = "xff_spoofable", True, True
        elif adopted_false:
            status, reason_code = "verified", "not_adopted"
            conclusion, adopted, spoofable = "not_spoofable", False, False
        elif result["reflected_count"]:
            status, reason_code = "insufficient", "reflection_needs_app_log"
            conclusion, adopted, spoofable = "xff_reflection_candidate", None, None
        elif result["conclusion"] == "not_tested" or not any(
            r.get("status") for r in result.get("results") or []
        ):
            status, reason_code = "insufficient", "probe_failed"
            conclusion, adopted, spoofable = "not_tested", None, None
        else:
            status, reason_code = "insufficient", "no_app_evidence"
            conclusion, adopted, spoofable = result["conclusion"], None, None

        executed = bool(result["requests_sent"])
        item = _base_item(asset, host, status, reason_code, cname, vendors)
        item.update(
            {
                "edge_nodes": [active_probe._edge_public(e) for e in edges],
                "cdn_vendor": vendors[0] if vendors else edges[0].get("vendor", ""),
                "cdn_vendors": sorted({e["vendor"] for e in edges} | set(vendors)),
                "host_binding": executed,
                "verification_mode": "real_cdn_host_binding" if executed else "none",
                "counts_as_real_chain": executed,
                "real_chain_probe_executed": executed,
                "conclusion": conclusion,
                "spoofable": spoofable,
                "app_adopted": adopted,
                "access_decision": _access_decision(
                    domain_decisions,
                    injected_values,
                    adopted,
                    baseline_diff,
                    executed,
                    bool(result["stop"]),
                ),
                "requests_sent": int(result["requests_sent"] or 0)
                + (1 if baseline and baseline.get("status") else 0),
                "reflected_count": int(result["reflected_count"] or 0),
                "app_log_matched": int(result["app_log_matched"] or 0),
                "baseline": baseline,
                "baseline_diff": baseline_diff,
                "stop": bool(result["stop"]),
                "stop_reason": result.get("stop_reason", ""),
                "internal_addresses_masked": result.get("internal_addresses_masked", []),
                "plan_id": plan["plan_id"],
                "evidence_ref": f"xff_batch:{batch_id}:{asset.get('id', '')}",
                "results": result.get("results", [])[:20],
                "notes": [
                    "真实 CDN 节点 Host/SNI 绑定探测",
                    "解析归属/历史日志/离线回放不计入真实链路验证",
                ],
            }
        )
        items.append(item)

    counts = {key: sum(1 for item in items if item["status"] == key) for key in STATUS_LABELS}
    finished = now()
    result = {
        "batch_id": batch_id,
        "project": project,
        "actor": actor,
        "started_at": started,
        "finished_at": finished,
        "mode": "real_cdn_host_binding",
        "dry_run": dry_run,
        "limits": {
            "domains": limit,
            "edges_per_domain": edges_per_domain,
            "max_total_requests": budget,
            "interval_ms": interval_ms,
        },
        "summary": {
            "total": len(items),
            **counts,
            "spoofable_confirmed": sum(
                1 for item in items if item["reason"] == "spoofable_confirmed"
            ),
            "not_adopted": sum(1 for item in items if item["reason"] == "not_adopted"),
            "access_decision_confirmed": sum(
                1
                for item in items
                if (item.get("access_decision") or {}).get("control_failure_confirmed")
            ),
            "requests_sent": requests_total,
            "real_chain_verified": counts["verified"],
            "passive_only_excluded": sum(
                1 for item in items if not item.get("counts_as_real_chain")
            ),
        },
        "excluded_passive_sources": list(PASSIVE_SOURCES_NOT_COUNTED),
        "disclaimer": "仅描述授权范围内的真实 CDN 链路探测观测与推断；解析归属、历史日志和离线回放不计入真实链路验证；疑似暴露需所有者确认。",
        "items": items,
    }
    if not dry_run:
        latest = get(db, "xff_batch_latest", {}) or {}
        if not isinstance(latest, dict):
            latest = {}
        latest = {k: v for k, v in latest.items() if k != project}
        latest[project] = {
            **{k: v for k, v in result.items() if k != "items"},
            "items": [
                {**item, "results": (item.get("results") or [])[:10]} for item in items
            ],
        }
        # keep the most recent projects only
        ordered = sorted(
            latest.items(), key=lambda kv: (kv[1] or {}).get("finished_at") or 0, reverse=True
        )[:10]
        put(db, "xff_batch_latest", dict(ordered))
    audit(
        db,
        actor,
        f"XFF 批量真实链路核验 {project}（已验证 {counts['verified']} / 证据不足 {counts['insufficient']} / "
        f"未覆盖 {counts['not_covered']} / 跳过 {counts['skipped']}，发送 {requests_total} 次）",
    )
    return result


def latest_run(db, project=""):
    latest = get(db, "xff_batch_latest", {}) or {}
    if not isinstance(latest, dict):
        return None
    if project:
        return latest.get(project)
    runs = [v for v in latest.values() if isinstance(v, dict)]
    runs.sort(key=lambda r: r.get("finished_at") or 0, reverse=True)
    return runs[0] if runs else None
