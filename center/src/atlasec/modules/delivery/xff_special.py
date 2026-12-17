"""XFF / client-address special checks IP-01 .. IP-09 and homepage metric definitions.

Offline only: reads desensitized xff_evidence / access_traces / proxy_policies.
Never sends network traffic and never claims a fix before deployment verification.
"""

import json
from collections import Counter, defaultdict

import atlasec.modules.exposure.ip_audit as ip_audit
import atlasec.modules.waf_nginx.xff as xff
from atlasec.core.db import rows

CHECK_NAMES = {
    "IP-01": "可信代理边界",
    "IP-02": "地址链异常",
    "IP-03": "地址采用情况",
    "IP-04": "CDN、Real-IP 与 URI",
    "IP-05": "白名单、限流及授权",
    "IP-06": "请求链路核验",
    "IP-07": "外部扫描行为识别",
    "IP-08": "重复与冲突",
    "IP-09": "对照与复现",
}

FIELD_FLAG_MAP = (
    ("Nginx", "nginx"),
    ("网关", "gateway"),
    ("应用", "app"),
    ("Real-IP", "real_ip"),
    ("CDN", "cdn"),
    ("URI", "uri_ip"),
    ("XFF", "chain"),
    ("连接对端", "peer"),
)

PROTECTED_PREFIXES = (
    ("管理后台", ("/admin", "/manage", "/console", "/druid", "/actuator", "/jolokia")),
    ("登录认证", ("/login", "/signin", "/oauth", "/sso", "/auth", "/token")),
    ("接口", ("/api", "/graphql", "/v1", "/v2", "/v3")),
    ("配置与凭据", ("/.env", "/.git", "/.svn", "/.ssh", "/config", "/backup", "/.aws")),
    ("健康检查", ("/health", "/healthz", "/ping", "/readyz", "/livez", "/metrics")),
)

LAYER_ORDER = ("client", "cdn", "waf", "lb", "nginx", "gateway", "app")
LAYER_LABELS = {
    "client": "客户端",
    "cdn": "CDN",
    "waf": "WAF",
    "lb": "负载均衡",
    "nginx": "Nginx",
    "gateway": "网关",
    "app": "应用",
}


def _load(db, start, end, project="", asset="", env="", entry=""):
    where = "x.ts BETWEEN ? AND ?"
    args = [start, end]
    for col, val in (
        ("project", project),
        ("asset_id", asset),
        ("env", env),
        ("entry", entry),
    ):
        if val:
            where += f" AND x.{col}=?"
            args.append(val)
    records = []
    for r in db.execute(
        f"""SELECT x.id,x.ts,x.asset_id,x.project,x.target,x.env,x.entry,x.origin,x.rid,
        x.outcome,x.present,x.boundary,x.compared,x.status,x.detail,x.raw_meta,
        a.seen AS trace_seen,a.conflict AS trace_conflict,a.parts AS trace_parts,
        a.category AS trace_category
        FROM xff_evidence x
        LEFT JOIN access_traces a ON x.rid!='' AND x.rid=a.rid AND x.project=a.project
          AND x.asset_id=a.asset_id
          AND a.origin=CASE WHEN x.origin='edge' THEN 'collector' ELSE 'manual' END
          AND abs(x.ts-a.ts)<=120
        WHERE {where} ORDER BY x.ts DESC,x.id DESC LIMIT 20000""",
        args,
    ):
        item = dict(r)
        item["detail"] = json.loads(item.pop("detail") or "{}")
        item["meta"] = json.loads(item.pop("raw_meta") or "{}")
        item["parts"] = json.loads(item.pop("trace_parts") or "{}") if item.get("trace_parts") else {}
        records.append(item)
    return records


def _dedupe(records):
    """IP-08: dedupe by project, asset, origin, trusted record id and layer."""
    groups = {}
    unlinked = []
    for r in records:
        meta = r["meta"]
        ident = meta.get("ident") or r.get("rid") or ""
        if not ident:
            unlinked.append(r)
            continue
        layer = r["detail"].get("layer") or r["origin"]
        key = (r["project"], r["asset_id"], r["origin"], layer, ident)
        groups.setdefault(key, []).append(r)
    merged = []
    for key, items in groups.items():
        first = items[0]
        flags = []
        gaps = []
        for it in items:
            flags.extend(it["detail"].get("review") or [])
            gaps.extend(it["detail"].get("gaps") or [])
        outcomes = [it["outcome"] for it in items]
        outcome = "review" if "review" in outcomes else "unknown" if "unknown" in outcomes else "consistent"
        statuses = [it.get("status") for it in items if it.get("status") is not None]
        m = {
            "key": key,
            "ident": key[-1],
            "layer": key[3],
            "origin": first["origin"],
            "project": first["project"],
            "asset_id": first["asset_id"],
            "target": first["target"],
            "ts": max(it["ts"] for it in items),
            "rows": items,
            "detail": first["detail"],
            "meta": first["meta"],
            "parts": next((it["parts"] for it in items if it.get("parts")), {}),
            "traceSeen": any(bool(it.get("trace_seen")) for it in items),
            "traceConflict": any(bool(it.get("trace_conflict")) for it in items),
            "traceCategory": first.get("trace_category") or "",
            "present": any(it["present"] for it in items),
            "boundary": any(it["boundary"] for it in items),
            "compared": any(it["compared"] for it in items),
            "status": statuses[0] if statuses else None,
            "outcome": outcome,
            "flags": list(dict.fromkeys(flags)),
            "gaps": list(dict.fromkeys(gaps)),
            "controlFailure": first["detail"].get("controlFailure") or "",
            "duplicates": len(items) - 1,
        }
        merged.append(m)
    return merged, unlinked


def _rate(num, den):
    if not den:
        return None, "无样本"
    return round(num / den, 4), f"{num * 100 / den:.1f}%"


def _fact_bucket(fact):
    if not fact:
        return ""
    return fact.get("a") or fact.get("b") or fact.get("k") or ""


def _evaluate_record(rec, nets):
    meta = rec["meta"]
    if not meta:
        return None
    try:
        return xff.evaluate(meta, nets)
    except Exception:  # noqa: BLE001 - malformed legacy evidence must not break the report
        return None


def _combos(merged, unlinked, evaluations, nets):
    """Section 4.4 evidence combinations: expected display + forbidden conclusions."""
    out = {
        "loopback403": 0,
        "cacheHit200": 0,
        "appDenied403": 0,
        "adoptionNoDecision": 0,
        "controlConfirmed": 0,
        "legalChain": 0,
    }
    for rec in merged:
        ev = evaluations.get(id(rec)) or {}
        d = rec["detail"]
        meta = rec["meta"]
        status = rec.get("status")
        cache = (meta.get("cache") or d.get("cache") or "").lower()
        upstream = str(meta.get("upstream") or d.get("upstream") or "")
        app_seen = rec["traceSeen"] and not rec["traceConflict"]
        parts = rec.get("parts") or {}
        app_status = (parts.get("app") or {}).get("status")
        flags = rec["flags"]
        if (
            any("回环" in f for f in flags)
            and status == 403
            and (not upstream or upstream.strip() in ("", "-"))
            and not app_seen
        ):
            out["loopback403"] += 1
        if status == 200 and cache == "hit":
            out["cacheHit200"] += 1
        if upstream.strip() not in ("", "-") and app_status == 403:
            out["appDenied403"] += 1
        if ev.get("appState") == "不一致" and not (meta.get("auth") or d.get("authDecision")):
            out["adoptionNoDecision"] += 1
        if rec["controlFailure"] == "confirmed":
            out["controlConfirmed"] += 1
        if (
            ev.get("state") == "consistent"
            and ev.get("boundary")
            and ev.get("appState") == "一致"
            and (meta.get("auth") or "")
            and (meta.get("policyExpected") or "") == (meta.get("auth") or "")
        ):
            out["legalChain"] += 1
    return [
        {
            "id": "loopback403",
            "evidence": "回环值异常，未提供原始对端/有效策略/应用日志，本层 403，上游无状态记录",
            "display": "回环值异常，Nginx 记录值与链中异常值相同，本层 403，上游无状态记录，应用接收未知，待复核",
            "forbidden": ["已确认伪造成功", "已确定具体拦截组件", "全部请求未到后端"],
            "count": out["loopback403"],
        },
        {
            "id": "cacheHit200",
            "evidence": "同类记录本层为 200，明确命中 CDN 缓存",
            "display": "200、缓存响应，单列源站与应用证据",
            "forbidden": ["源站已放行", "已越权"],
            "count": out["cacheHit200"],
        },
        {
            "id": "appDenied403",
            "evidence": "上游有响应，同一可信编号的应用记录为 403",
            "display": "应用已接收并返回拒绝，业务执行另看审计证据",
            "forbidden": ["请求完全没有进入应用"],
            "count": out["appDenied403"],
        },
        {
            "id": "adoptionNoDecision",
            "evidence": "策略预期地址与应用取值不一致，授权决策缺失",
            "display": "地址采用异常已证实，访问控制影响待确认",
            "forbidden": ["已确认权限绕过"],
            "count": out["adoptionNoDecision"],
        },
        {
            "id": "controlConfirmed",
            "evidence": "策略明确应拒绝，可信决策记录证明错误地址造成放行",
            "display": "确认对应控制失效，列出策略、版本、位置和证据，独立记录业务影响",
            "forbidden": ["自动宣称系统被入侵", "关联无依据的 CVE"],
            "count": out["controlConfirmed"],
        },
        {
            "id": "legalChain",
            "evidence": "合法代理链含内部跳点，可信边界、应用地址及决策均符合预期",
            "display": "本次核验符合预期",
            "forbidden": ["仅因内部跳点存在而报高危"],
            "count": out["legalChain"],
        },
    ]


def report(db, start, end, project="", asset="", env="", entry="", page=1, size=60):
    records = _load(db, start, end, project, asset, env, entry)
    merged, unlinked = _dedupe(records)
    nets = list(ip_audit.configured(db))
    policies = rows(
        db,
        """SELECT id,project,env,entry,networks,version,active,actor,ts FROM proxy_policies
           WHERE active=1 AND (project='' OR project=?) AND (env='' OR env=?)
           ORDER BY id DESC LIMIT 20""",
        (project, env),
    )
    for p in policies:
        raw = str(p.get("networks") or "").strip()
        if raw.startswith("["):
            try:
                p["networks"] = json.loads(raw)
            except ValueError:
                p["networks"] = []
        else:
            p["networks"] = [x.strip() for x in raw.split(",") if x.strip()]
    evaluations = {}
    for rec in merged:
        ev = _evaluate_record(rec, nets)
        if ev:
            evaluations[id(rec)] = ev

    # --- Homepage metric definitions (linked unique requests; unlinked listed separately)
    linked = merged
    present = sum(1 for r in linked if r["present"])
    boundary = sum(1 for r in linked if r["present"] and r["boundary"])
    compared = sum(1 for r in linked if r["present"] and r["compared"])
    flagged = sum(1 for r in linked if r["outcome"] == "review")
    review200 = sum(1 for r in linked if r["outcome"] == "review" and r.get("status") == 200)
    received = sum(1 for r in linked if r["traceSeen"] and not r["traceConflict"])
    control_failed = sum(1 for r in linked if r["controlFailure"] == "confirmed")
    missing_peer = sum(1 for r in linked if r["detail"].get("missingPeer"))
    missing_policy = sum(1 for r in linked if r["detail"].get("missingPolicy"))
    missing_app = sum(1 for r in linked if r["detail"].get("missingApp"))
    boundary_rate, boundary_text = _rate(boundary, present)
    app_coverage, app_text = _rate(compared, present)
    unique_total = len(linked) + len(unlinked)
    last_ingest = max((r["ts"] for r in records), default=0)
    origins = sorted({r["origin"] for r in records})
    metrics = {
        "uniqueRequests": unique_total,
        "linkedRequests": len(linked),
        "unlinkedRequests": len(unlinked),
        "xffPresent": present,
        "boundaryDeterminable": boundary,
        "appComparable": compared,
        "abnormal": flagged,
        "abnormal200": review200,
        "appReceived": received,
        "controlFailed": control_failed,
        "boundaryRate": boundary_rate,
        "boundaryRateText": boundary_text,
        "appCoverage": app_coverage,
        "appCoverageText": app_text,
        "missingPeer": missing_peer,
        "missingPolicy": missing_policy,
        "missingApp": missing_app,
        "unlinked": len(unlinked),
        "lastIngest": last_ingest,
        "origins": origins,
        "policyConfigured": bool(policies),
        "policyCount": len(policies),
        "policyVersions": sorted({p["version"] for p in policies}),
        "noSample": present == 0,
        "noSampleText": "无样本：所选范围内没有带 XFF 的已去重请求" if present == 0 else "",
    }
    if not records:
        metrics.update(
            missingFields=["原始连接对端", "可信代理策略", "应用日志", "请求与响应日志"],
            dataSources=["手动导入（Elastic Discover / Nginx JSON）", "只读接入（client/edge/gateway/app）"],
            nextStep="在「项目与域名 → XFF 核验」导入脱敏日志，或配置长期只读接入后点击「立即核验」",
        )
    elif present == 0:
        metrics.update(
            missingFields=[f for f, ok in (("X-Forwarded-For 字段", False),) if not ok],
            nextStep="确认日志映射包含 XFF/转发链字段后重新导入",
        )

    checks = []
    checks.append(_ip01(metrics, policies))
    checks.append(_ip02(merged, unlinked, nets, evaluations))
    checks.append(_ip03(merged, evaluations))
    checks.append(_ip04(merged, evaluations))
    checks.append(_ip05(merged, evaluations))
    checks.append(_ip06(merged, unlinked))
    ip07 = _ip07(db, merged, unlinked, start, end)
    checks.append(ip07["check"])
    checks.append(_ip08(records, merged, unlinked))
    checks.append(_ip09(db, nets, policies, merged))

    items = []
    for rec in merged:
        ev = evaluations.get(id(rec)) or {}
        items.append(
            {
                "id": rec["rows"][0]["id"],
                "ts": rec["ts"],
                "asset_id": rec["asset_id"],
                "project": rec["project"],
                "target": rec["target"],
                "origin": rec["origin"],
                "layer": rec["layer"],
                "rid": rec["ident"],
                "outcome": rec["outcome"],
                "flags": rec["flags"],
                "gaps": rec["gaps"],
                "status": rec["status"],
                "method": rec["detail"].get("method", ""),
                "path": rec["detail"].get("path", ""),
                "shape": rec["detail"].get("shape", ""),
                "nginx": rec["detail"].get("nginx", ""),
                "gateway": rec["detail"].get("gateway", ""),
                "app": rec["detail"].get("app", ""),
                "expectedLayerState": "可判定" if ev.get("boundary") else "无法核实",
                "nginxState": "不一致"
                if "Nginx 取值与可信边界不一致" in rec["flags"]
                else "一致"
                if ev.get("boundary") and ev.get("expected") and rec["meta"].get("nginx")
                else "未知",
                "gatewayState": ev.get("gatewayState", "未知"),
                "appState": ev.get("appState", "未知"),
                "controlFailure": rec["controlFailure"],
                "conclusions": rec["detail"].get("conclusions") or {},
                "duplicates": rec["duplicates"],
                "conflict": rec["traceConflict"],
            }
        )
    items.sort(key=lambda x: (-x["ts"], -x["id"]))
    size = max(1, min(int(size), 200))
    pages = max(1, (len(items) + size - 1) // size)
    page = max(1, min(int(page), pages))
    return {
        "metrics": metrics,
        "checks": checks,
        "combos": _combos(merged, unlinked, evaluations, nets),
        "ip07": ip07["data"],
        "items": items[(page - 1) * size : page * size],
        "page": page,
        "pages": pages,
        "size": size,
        "filtered": len(items),
        "window": {"from": start, "to": end, "env": env, "entry": entry},
        "policies": [
            {k: p[k] for k in ("id", "project", "env", "entry", "version", "active", "actor", "ts")}
            for p in policies
        ],
        "unlinkedItems": [
            {
                "id": r["id"],
                "ts": r["ts"],
                "asset_id": r["asset_id"],
                "outcome": r["outcome"],
                "flags": r["detail"].get("review") or [],
                "note": "无可信请求编号，未混入跨层去重统计",
            }
            for r in unlinked[:20]
        ],
    }


def _check(code, status, summary, evidence, gaps=None):
    return {
        "code": code,
        "name": CHECK_NAMES[code],
        "status": status,
        "summary": summary,
        "evidence": evidence,
        "gaps": gaps or [],
    }


def _ip01(metrics, policies):
    total = metrics["linkedRequests"]
    gaps = []
    if metrics["missingPolicy"]:
        gaps.append(f"缺生效可信代理策略 {metrics['missingPolicy']} 条")
    if metrics["missingPeer"]:
        gaps.append(f"缺原始连接对端 {metrics['missingPeer']} 条")
    if metrics["missingApp"]:
        gaps.append(f"缺应用日志 {metrics['missingApp']} 条")
    if total == 0:
        return _check("IP-01", "no_sample", "无样本：尚未导入可核验的请求日志", {"total": 0}, ["缺请求日志"])
    if not policies or metrics["missingPolicy"] == total:
        return _check("IP-01", "unknown", "边界无法核实：缺少生效的可信代理策略", {**metrics, "policyConfigured": bool(policies)}, gaps)
    if metrics["boundaryDeterminable"] == 0:
        return _check("IP-01", "unknown", "边界无法核实：缺少原始对端或完整转发链", metrics, gaps)
    status = "warn" if gaps else "pass"
    return _check(
        "IP-01",
        status,
        f"可信边界可判定 {metrics['boundaryDeterminable']}/{metrics['xffPresent']}（{metrics['boundaryRateText']}）",
        metrics,
        gaps,
    )


def _ip02(merged, unlinked, nets, evaluations):
    categories = Counter()
    fields = Counter()
    legal_hops = 0
    abnormal_client = 0
    abnormal_rows = [r for r in merged if r["outcome"] == "review"]
    for rec in merged:
        for flag in rec["flags"]:
            for key, words in (
                ("回环", ("回环",)),
                ("私有", ("私有",)),
                ("链路本地", ("链路本地",)),
                ("保留地址", ("保留",)),
                ("格式异常", ("格式异常", "无效")),
                ("异常前缀", ("额外前缀",)),
                ("策略不一致", ("不一致", "非可信直连", "边界外")),
            ):
                if any(w in flag for w in words):
                    categories[key] += 1
            for label, fkey in FIELD_FLAG_MAP:
                if label in flag:
                    fields[fkey] += 1
        meta = rec["meta"]
        ev = evaluations.get(id(rec)) or {}
        if meta.get("hasChain"):
            hops = meta.get("chain") or []
            for hop in hops[:-1]:
                if hop and xff._trusted(hop, nets):
                    legal_hops += 1
            client = ev.get("expected")
            if client and client.get("k") in ("回环", "私有", "链路本地", "保留", "无效"):
                abnormal_client += 1
    total = len(merged) + len(unlinked)
    if total == 0:
        return _check("IP-02", "no_sample", "无样本：尚未导入地址链数据", {"total": 0})
    if not abnormal_rows:
        return _check(
            "IP-02",
            "pass" if any(r["boundary"] for r in merged) else "unknown",
            "未发现地址链异常"
            + (f"；已识别合法内部代理跳点 {legal_hops} 个" if legal_hops else ""),
            {
                "abnormalRequests": 0,
                "categories": {},
                "fields": {},
                "legalInternalHops": legal_hops,
                "abnormalClientValues": 0,
            },
        )
    top = "、".join(f"{k} {v}" for k, v in categories.most_common(4))
    return _check(
        "IP-02",
        "warn",
        f"发现 {len(abnormal_rows)} 个请求地址链异常：{top}",
        {
            "abnormalRequests": len(abnormal_rows),
            "categories": dict(categories),
            "fields": dict(fields),
            "legalInternalHops": legal_hops,
            "abnormalClientValues": abnormal_client,
        },
        [f"异常取值出现在字段：{', '.join(fields) or '未知'}"],
    )


def _ip03(merged, evaluations):
    states = {"nginx": Counter(), "gateway": Counter(), "app": Counter()}
    abnormal_fields = Counter()
    adopted = 0
    for rec in merged:
        ev = evaluations.get(id(rec)) or {}
        nginx_state = (
            "不一致"
            if "Nginx 取值与可信边界不一致" in rec["flags"]
            else "一致"
            if ev.get("boundary") and ev.get("expected") and rec["meta"].get("nginx")
            else "未知"
        )
        states["nginx"][nginx_state] += 1
        states["gateway"][ev.get("gatewayState", "未知")] += 1
        states["app"][ev.get("appState", "未知")] += 1
        if ev.get("appState") == "不一致":
            adopted += 1
        for label, fkey in FIELD_FLAG_MAP:
            if any(label in f for f in rec["flags"]):
                abnormal_fields[fkey] += 1
    total = len(merged)
    if total == 0:
        return _check("IP-03", "no_sample", "无样本：尚未导入地址采用数据", {"total": 0})
    inconsistent = sum(states[k]["不一致"] for k in states)
    status = "warn" if inconsistent else "pass" if states["app"]["一致"] > 0 else "unknown"
    return _check(
        "IP-03",
        status,
        f"地址采用逐层对照：Nginx 不一致 {states['nginx']['不一致']}，网关不一致 {states['gateway']['不一致']}，应用不一致 {states['app']['不一致']}",
        {
            "total": total,
            "layers": {k: dict(v) for k, v in states.items()},
            "abnormalFields": dict(abnormal_fields),
            "adoptedByDownstream": adopted,
        },
        ["异常值被下游采用"] if adopted else [],
    )


def _ip04(merged, evaluations):
    present = Counter()
    mismatch = Counter()
    decision_sources = Counter()
    business_only = 0
    for rec in merged:
        meta = rec["meta"]
        detail = rec["detail"]
        for key in ("cdn", "real_ip", "uri_ip", "app", "gateway"):
            if meta.get(key):
                present[key] += 1
        for flag in rec["flags"]:
            if "CDN 客户端地址" in flag:
                mismatch["cdn"] += 1
            elif "Real-IP" in flag:
                mismatch["real_ip"] += 1
            elif "URI 客户端地址" in flag:
                mismatch["uri_ip"] += 1
            elif "应用客户端地址" in flag:
                mismatch["app"] += 1
        ds = detail.get("decisionSource") or meta.get("decisionSource") or ""
        if ds:
            decision_sources[ds] += 1
        if mismatch and not ds:
            business_only += 1
    if not merged:
        return _check("IP-04", "no_sample", "无样本：尚未导入 CDN/Real-IP/URI 字段", {"total": 0})
    affecting = sorted(set(decision_sources) & {"cdn", "real_ip", "uri_ip", "app", "gateway", "nginx"})
    record_only = sorted({"cdn", "real_ip", "uri_ip", "business"} - set(affecting))
    status = "warn" if sum(mismatch.values()) else "pass" if any(present.values()) else "unknown"
    return _check(
        "IP-04",
        status,
        f"CDN/Real-IP/URI 独立核对：不一致 {sum(mismatch.values())} 处；业务地址与客户端地址不同不能单独定性",
        {
            "present": dict(present),
            "mismatch": dict(mismatch),
            "decisionSources": dict(decision_sources),
            "authorizationAffectingFields": affecting,
            "recordOnlyFields": record_only,
            "businessDiffWithoutDecision": business_only,
        },
    )


def _ip05(merged, evaluations):
    decisions = Counter()
    expected = Counter()
    sources = Counter()
    confirmed, suspected = [], []
    for rec in merged:
        meta = rec["meta"]
        detail = rec["detail"]
        auth = meta.get("auth") or detail.get("authDecision") or ""
        exp = meta.get("policyExpected") or detail.get("policyExpected") or ""
        ds = meta.get("decisionSource") or detail.get("decisionSource") or ""
        decisions[auth or "未提供"] += 1
        expected[exp or "未提供"] += 1
        sources[ds or "未提供"] += 1
        item = {
            "asset_id": rec["asset_id"],
            "target": rec["target"],
            "rid": rec["ident"],
            "policyId": detail.get("policyId", meta.get("policyId", 0)),
            "policyVersion": detail.get("policyVersion", meta.get("policyVersion", 0)),
            "policyScope": detail.get("policyScope", meta.get("policyScope", "")),
            "decisionSource": ds,
            "auth": auth,
            "policyExpected": exp,
            "status": rec.get("status"),
            "evidence": rec["flags"],
        }
        if rec["controlFailure"] == "confirmed":
            confirmed.append(item)
        elif rec["controlFailure"] == "suspected":
            suspected.append(item)
    if not merged:
        return _check("IP-05", "no_sample", "无样本：尚未导入授权决策记录", {"total": 0})
    if confirmed:
        status = "fail"
        summary = f"确认策略失效 {len(confirmed)} 条：错误地址改变了应有决策"
    elif suspected:
        status = "warn"
        summary = f"疑似受影响 {len(suspected)} 条：放行与策略预期拒绝冲突，待补齐决策证据"
    elif any(k != "未提供" for k in decisions):
        status = "pass"
        summary = "授权决策与策略预期未发现冲突"
    else:
        status = "unknown"
        summary = "未提供授权决策记录，无法判断白名单/限流影响"
    return _check(
        "IP-05",
        status,
        summary,
        {
            "decisions": dict(decisions),
            "policyExpected": dict(expected),
            "decisionSources": dict(sources),
            "confirmed": confirmed[:20],
            "confirmedCount": len(confirmed),
            "suspected": suspected[:20],
            "suspectedCount": len(suspected),
        },
        ["缺授权决策记录"] if status == "unknown" else [],
    )


def _ip06(merged, unlinked):
    chains = defaultdict(list)
    for rec in merged:
        chains[rec["ident"]].append(rec)
    complete = 0
    deepest_counts = Counter()
    response_layers = Counter()
    multi_attempts = 0
    gaps = Counter()
    items = []
    for ident, recs in chains.items():
        layers = {"client", "nginx"}
        parts = {}
        for r in recs:
            if r["origin"] == "edge":
                layers.add("cdn")
            for key in r.get("parts", {}):
                if key in ("edge",):
                    layers.add("cdn")
                elif key in ("gateway",):
                    layers.add("gateway")
                elif key in ("app",):
                    layers.add("app")
            if r.get("parts"):
                parts = r["parts"]
        upstream = str(recs[0]["meta"].get("upstream") or recs[0]["detail"].get("upstream") or "")
        attempts = [x for x in upstream.replace(":", ",").replace(" ", ",").split(",") if x and x != "-"]
        if len(attempts) > 1:
            multi_attempts += 1
        deepest = next((layer for layer in reversed(LAYER_ORDER) if layer in layers), "client")
        deepest_counts[deepest] += 1
        if "app" in layers:
            response_layer = "app"
        elif recs[0].get("status") is not None:
            response_layer = "nginx"
        elif attempts:
            response_layer = "upstream"
        else:
            response_layer = "none"
        response_layers[response_layer] += 1
        missing = [layer for layer in LAYER_ORDER[1:] if layer not in layers]
        if "app" not in layers:
            gaps["缺应用日志"] += 1
        for layer in missing:
            if layer not in ("app",):
                gaps[f"缺{LAYER_LABELS[layer]}"] += 1
        if "app" in layers and not recs[0]["traceConflict"]:
            complete += 1
        items.append(
            {
                "rid": ident,
                "layers": [layer for layer in LAYER_ORDER if layer in layers],
                "deepest": deepest,
                "responseLayer": response_layer,
                "upstreamAttempts": attempts,
                "response": "未获得 HTTP 响应" if recs[0].get("status") is None else f"{recs[0]['status']}",
                "gaps": missing,
                "conflict": any(r["traceConflict"] for r in recs),
            }
        )
    if not chains:
        return _check(
            "IP-06",
            "no_sample",
            f"无样本：无可信关联号记录（另列无编号 {len(unlinked)} 条）",
            {"linked": 0, "unlinked": len(unlinked)},
        )
    status = "warn" if (gaps or any(i["conflict"] for i in items)) else "pass"
    return _check(
        "IP-06",
        status,
        f"按可信编号对照 {len(chains)} 条链路，最深可证实到应用 {complete} 条；未关联编号单列 {len(unlinked)} 条",
        {
            "linked": len(chains),
            "unlinked": len(unlinked),
            "completeToApp": complete,
            "deepest": dict(deepest_counts),
            "responseLayers": dict(response_layers),
            "multiAttempt": multi_attempts,
            "gaps": dict(gaps),
            "items": items[:30],
        },
        list(gaps),
    )


def _classify_path(path):
    out = []
    low = (path or "").lower()
    for label, prefixes in PROTECTED_PREFIXES:
        if any(low.startswith(p) for p in prefixes):
            out.append(label)
    return out


def _ip07(db, merged, unlinked, start, end):
    # Asset names come from the current revision; tolerate missing rows.
    try:
        from atlasec.core.db import config

        _, cfg = config(db)
    except Exception:  # noqa: BLE001
        cfg = {}
    clusters = defaultdict(lambda: {"total": 0, "paths": set(), "methods": Counter(), "statuses": Counter(), "sources": set(), "abnormal": 0, "categories": set(), "health": 0, "assets": set()})
    for rec in list(merged) + [
        {
            "asset_id": r["asset_id"],
            "project": r["project"],
            "target": r["target"],
            "ts": r["ts"],
            "outcome": r["outcome"],
            "detail": r["detail"],
            "meta": r["meta"],
        }
        for r in unlinked
    ]:
        meta = rec["meta"] or {}
        ev = xff.evaluate(meta, []) if meta else {}
        client = ev.get("expected") or meta.get("peer") or (meta.get("chain") or [None])[-1]
        source = _fact_bucket(client) or "未知来源"
        bucket = rec["ts"] // 3600
        key = (rec["asset_id"], rec["project"], bucket, source)
        c = clusters[key]
        detail = rec["detail"]
        path = detail.get("path") or meta.get("path") or "/"
        c["total"] += 1
        c["paths"].add(path)
        c["methods"][(detail.get("method") or meta.get("method") or "GET").upper()] += 1
        status = rec.get("status", detail.get("status", meta.get("status")))
        c["statuses"][str(status) if status is not None else "无"] += 1
        c["sources"].add(source)
        c["assets"].add(rec["asset_id"])
        if rec["outcome"] == "review":
            c["abnormal"] += 1
        for cat in _classify_path(path):
            c["categories"].add(cat)
        if path.lower() in ("/health", "/healthz", "/ping", "/readyz", "/livez") or (
            (detail.get("method") or meta.get("method") or "").upper() == "HEAD"
        ):
            c["health"] += 1
    out = []
    for key, c in clusters.items():
        asset_id, project, bucket, source = key
        asset = cfg.get(asset_id, {})
        name = str(asset.get("name") or "") + str(asset.get("category") or "")
        cluster = {
            "asset_id": asset_id,
            "project": project,
            "target": asset.get("target") or "",
            "windowStart": bucket * 3600,
            "windowEnd": bucket * 3600 + 3600,
            "source": source,
            "total": c["total"],
            "distinctPaths": len(c["paths"]),
            "methods": dict(c["methods"]),
            "statuses": dict(c["statuses"]),
            "abnormal": c["abnormal"],
            "repeatRatio": round(c["total"] / max(1, len(c["paths"])), 2),
            "protectedCategories": sorted(c["categories"]),
            "healthCheck": c["health"] == c["total"],
            "registeredInspection": "巡检" in name,
            "sharedProxy": len(c["assets"]) > 1 or source.startswith(("10.", "172.", "192.168.")) is False and c["total"] > 50,
            "suspicious": len(c["paths"]) >= 20 and c["abnormal"] > 0,
        }
        out.append(cluster)
    out.sort(key=lambda x: (-x["total"], x["asset_id"]))
    data = {
        "clusters": out[:20],
        "totalClusters": len(out),
        "suspiciousClusters": sum(1 for x in out if x["suspicious"]),
        "note": "仅基于已有脱敏日志聚合；共享代理、健康检查和已登记巡检已单独标注",
    }
    if not out:
        check = _check("IP-07", "no_sample", "无样本：尚未导入外部扫描行为日志", {"clusters": 0})
    elif data["suspiciousClusters"]:
        check = _check(
            "IP-07",
            "warn",
            f"识别到 {data['suspiciousClusters']} 个疑似扫描聚合（共 {len(out)} 个来源时间窗聚合）",
            {k: data[k] for k in ("totalClusters", "suspiciousClusters")},
        )
    else:
        check = _check(
            "IP-07",
            "pass",
            f"已聚合 {len(out)} 个来源时间窗，未发现高路径数异常扫描",
            {k: data[k] for k in ("totalClusters", "suspiciousClusters")},
        )
    return {"check": check, "data": data}


def _ip08(records, merged, unlinked):
    conflict_groups = []
    fp_by_key = defaultdict(set)
    for r in records:
        meta = r["meta"]
        ident = meta.get("ident") or r.get("rid") or ""
        if not ident:
            continue
        layer = r["detail"].get("layer") or r["origin"]
        key = (r["project"], r["asset_id"], r["origin"], layer, ident)
        fp_by_key[key].add(str(meta.get("fp") or ""))
    for key, fps in fp_by_key.items():
        if len(fps) > 1:
            conflict_groups.append(
                {
                    "project": key[0],
                    "asset_id": key[1],
                    "origin": key[2],
                    "layer": key[3],
                    "ident": key[4],
                    "fingerprints": sorted(fps),
                    "outcome": "需复核",
                    "note": "同一请求同一层出现不同证据，已并列保留并降级到需复核",
                }
            )
    layers_by_ident = defaultdict(set)
    for r in records:
        ident = r["meta"].get("ident") or r.get("rid") or ""
        if ident:
            layers_by_ident[(r["project"], r["asset_id"], ident)].add(r["origin"])
    same_multi_layer = sum(1 for v in layers_by_ident.values() if len(v) > 1)
    raw = len(records)
    unique = len(merged) + len(unlinked)
    downgraded = sum(1 for m in merged if any(
        g["asset_id"] == m["asset_id"] and g["ident"] == m["ident"] and g["origin"] == m["origin"]
        for g in conflict_groups
    ))
    evidence = {
        "rawRows": raw,
        "uniqueRequests": unique,
        "duplicatesRemoved": max(0, raw - unique),
        "conflictGroups": conflict_groups[:30],
        "conflictCount": len(conflict_groups),
        "downgradedToReview": downgraded,
        "sameRequestDifferentLayer": same_multi_layer,
        "unlinked": len(unlinked),
    }
    if raw == 0:
        return _check("IP-08", "no_sample", "无样本：尚未导入日志", evidence)
    if conflict_groups:
        return _check(
            "IP-08",
            "warn",
            f"发现 {len(conflict_groups)} 组同编号冲突证据，已并列保留并降级为需复核",
            evidence,
        )
    return _check(
        "IP-08",
        "pass",
        f"按项目/资产/来源/编号/处理层去重：原始 {raw} 条 → 唯一 {unique} 条，重复 {max(0, raw - unique)} 条",
        evidence,
    )


def _ip09(db, nets, policies, merged):
    try:
        self_check = ip_audit.self_check()["cases"]
    except Exception:  # noqa: BLE001
        self_check = []
    samples = []
    by_label = {c["label"]: c for c in self_check}
    samples.append(
        {
            "name": "合法代理",
            "covered": "可信代理与应用取值一致" in by_label,
            "originalVerdict": by_label.get("可信代理与应用取值一致", {}).get("actual", ""),
            "recomputedVerdict": by_label.get("可信代理与应用取值一致", {}).get("actual", ""),
            "deployed": False,
        }
    )
    samples.append(
        {
            "name": "非可信来源",
            "covered": "非可信直连携带转发头" in by_label,
            "originalVerdict": by_label.get("非可信直连携带转发头", {}).get("actual", ""),
            "recomputedVerdict": by_label.get("非可信直连携带转发头", {}).get("actual", ""),
            "deployed": False,
        }
    )
    samples.append(
        {
            "name": "缺失链",
            "covered": "可信代理缺少转发链" in by_label,
            "originalVerdict": by_label.get("可信代理缺少转发链", {}).get("actual", ""),
            "recomputedVerdict": by_label.get("可信代理缺少转发链", {}).get("actual", ""),
            "deployed": False,
        }
    )
    conflict_covered = any(m["duplicates"] >= 0 for m in []) or any(
        "冲突" in f for m in merged for f in m["flags"]
    )
    run = db.execute(
        "SELECT * FROM xff_recompute_runs ORDER BY id DESC LIMIT 1"
    ).fetchone()
    recompute = None
    if run:
        recompute = {
            "id": run["id"],
            "ts": run["ts"],
            "total": run["total"],
            "updated": run["updated"],
            "unchanged": run["unchanged"],
            "requiresReimport": run["requires_reimport"],
        }
    samples.append(
        {
            "name": "地址冲突",
            "covered": conflict_covered or bool(run and run["total"]),
            "originalVerdict": "需复核" if conflict_covered else "未覆盖",
            "recomputedVerdict": "需复核" if conflict_covered else "未覆盖",
            "deployed": False,
        }
    )
    cache_meta = {
        "hasChain": True,
        "peer": {"k": "私有", "b": "10.0.0.0/24", "a": "cache-peer"},
        "chain": [{"k": "公网", "b": "8.8.8.0/24", "a": "cache-client"}],
        "nginx": {"k": "公网", "b": "8.8.8.0/24", "a": "cache-client"},
        "app": {"k": "公网", "b": "8.8.8.0/24", "a": "cache-client"},
        "status": 200,
        "cache": "hit",
        "upstream": "",
    }
    try:
        cache_eval = xff.evaluate(cache_meta, nets)
        cache_text = (cache_eval.get("conclusions") or {}).get("response", {}).get("text", "")
    except Exception:  # noqa: BLE001
        cache_text = ""
    samples.append(
        {
            "name": "缓存",
            "covered": bool(cache_text),
            "originalVerdict": cache_text,
            "recomputedVerdict": cache_text,
            "deployed": False,
        }
    )
    samples.append(
        {
            "name": "策略变更",
            "covered": bool(recompute),
            "originalVerdict": f"策略 {len(policies)} 个生效版本" if policies else "未配置策略",
            "recomputedVerdict": f"复算 {recompute['updated']}/{recompute['total']} 条，需重新导入 {recompute['requiresReimport']} 条"
            if recompute
            else "尚无策略变更复算记录",
            "deployed": False,
        }
    )
    covered = sum(1 for s in samples if s["covered"])
    evidence = {
        "samples": samples,
        "covered": covered,
        "total": len(samples),
        "recompute": recompute,
        "note": "保留原始判定与新策略复算结果；未经部署验证不得宣称线上已修复",
    }
    status = "pass" if covered == len(samples) else "warn" if covered else "unknown"
    return _check(
        "IP-09",
        status,
        f"离线策略样本对照覆盖 {covered}/{len(samples)} 项；未经部署验证不得宣称线上已修复",
        evidence,
        [f"未覆盖：{s['name']}" for s in samples if not s["covered"]],
    )
