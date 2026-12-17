"""Authorized active XFF / forwarding-header probe through official CDN edges (v3 §8).

This is the active companion to the passive observation evaluator: it batches GET
requests to edge addresses that are listed in an official CDN pool, binds the
target Host (and TLS SNI) on each request, injects forged forwarding headers, and
compares what comes back (reflection, status, Location, application logs).

Safety rails (fail-closed):
- Every plan and execution re-checks the authorization ledger (action xff_probe, L2);
  revoked/expired/out-of-scope authorizations are rejected before any request.
- Edge addresses must be public and belong to a known CDN pool / catalog.
- GET only, no query string, no redirects, bounded batch (nodes/cases/requests),
  rate-limited between requests.
- First sign of an internal/private address in response headers or body stops the
  whole batch immediately; evidence is masked and never claims internal access.
"""

from __future__ import annotations

import hashlib
import http.client
import ipaddress
import json
import re
import ssl
import time

from atlasec.core import probe_identity, security
from atlasec.core.db import audit, digest, now
from atlasec.modules.cdn_xff import pools, xff_spoof_probe

ACTION = "xff_probe"
MAX_NODES = 8
MAX_REQUESTS = 40
DEFAULT_NODES = 4
DEFAULT_INTERVAL_MS = 400
MAX_INTERVAL_MS = 5000
TIMEOUT = 6.0
MAX_BODY = 64 * 1024
PATH_RE = re.compile(r"^/[A-Za-z0-9_./~-]{0,160}$")
IPV4_RE = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")
IPV6_RE = re.compile(r"(?<![\w:])\[?[0-9a-fA-F]{0,4}(?::[0-9a-fA-F]{0,4}){2,7}\]?(?![\w:])")
_PRIVATE_NETS = tuple(
    ipaddress.ip_network(n)
    for n in (
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "100.64.0.0/10",
        "::1/128",
        "fc00::/7",
        "fe80::/10",
    )
)
# RFC 5737 / RFC 3849 documentation ranges used as injected probe values; they are
# non-global in ipaddress but are NOT internal-boundary evidence.
_DOC_NETS = tuple(
    ipaddress.ip_network(n)
    for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")
)

# Fixed, well-known spoofable client-identity headers. Each case injects a distinct
# RFC 5737 documentation address so reflection is unambiguous and never real.
HEADER_CASES = (
    ("X-Forwarded-For", "198.51.100.11", "198.51.100.11"),
    ("X-Real-IP", "198.51.100.12", "198.51.100.12"),
    ("CF-Connecting-IP", "198.51.100.13", "198.51.100.13"),
    ("True-Client-IP", "198.51.100.14", "198.51.100.14"),
    ("Forwarded", "for=198.51.100.15", "198.51.100.15"),
)
HEADER_MAP = {name.lower(): (name, value, injected) for name, value, injected in HEADER_CASES}

STOP_RULES = (
    "响应头或正文出现内网/回环/链路本地/云元数据地址时立即停止整批探测",
    "不跟随重定向，不探测内网端口，不将 CDN 节点作为进入内网的跳板",
    "无应用日志或明确反射证据时不判定为可伪造，结论不超过证据级别",
)


class ProbeError(ValueError):
    def __init__(self, message, decision=None):
        super().__init__(message)
        self.decision = decision


class _SNIHTTPSConnection(http.client.HTTPSConnection):
    """HTTPS to an edge IP while presenting the target hostname in SNI."""

    def __init__(self, host, port, sni_hostname, timeout, context):
        super().__init__(host, port, timeout=timeout, context=context)
        self._sni_hostname = sni_hostname

    def connect(self):
        http.client.HTTPConnection.connect(self)
        self.sock = self._context.wrap_socket(self.sock, server_hostname=self._sni_hostname)


def default_sender(request):
    """Connect to the edge IP directly, bind Host/SNI to the authorized target."""
    headers = dict(request.get("headers") or {})
    headers.update(probe_identity.headers(request["host"], extra={"Accept": "*/*"}))
    edge = request["edge_ip"]
    if request["scheme"] == "https":
        context = ssl.create_default_context()
        context.check_hostname = True
        context.verify_mode = ssl.CERT_REQUIRED
        conn = _SNIHTTPSConnection(
            edge, request["port"], request["host"], timeout=request["timeout"], context=context
        )
    else:
        conn = http.client.HTTPConnection(edge, request["port"], timeout=request["timeout"])
    try:
        conn.request("GET", request["path"], headers=headers)
        response = conn.getresponse()
        body = response.read(MAX_BODY + 1)[:MAX_BODY]
        return {
            "status": response.status,
            "headers": {k: v for k, v in response.getheaders()},
            "body": body,
        }
    finally:
        conn.close()


def _validate_edge_ip(db, value):
    try:
        ip = ipaddress.ip_address(str(value).strip().strip("[]"))
    except ValueError:
        raise ProbeError("CDN 节点地址无效")
    if not ip.is_global:
        raise ProbeError("CDN 节点必须为公网地址")
    vendor, network = pools.locate(db, str(ip))
    if not vendor:
        raise ProbeError("节点不在官方 CDN 地址池内，拒绝作为探测目标")
    return {
        "ip": str(ip),
        "vendor": vendor,
        "network": network,
        "label": pools.label(vendor),
        "ip_masked": security.mask_ip(str(ip)),
    }


def _sample_vendor_edges(db, vendor, seed, limit):
    out = []
    for net in pools.networks(db, vendor):
        if len(out) >= limit:
            break
        span = max(1, min(int(net.num_addresses) - 2, 1024))
        offset = 1 + int(hashlib.sha256(f"{seed}|{vendor}|{net}".encode()).hexdigest()[:8], 16) % span
        try:
            ip = ipaddress.ip_address(int(net.network_address) + offset)
        except ValueError:
            continue
        if ip in net and ip.is_global:
            out.append(
                {
                    "ip": str(ip),
                    "vendor": vendor,
                    "network": str(net),
                    "label": pools.label(vendor),
                    "ip_masked": security.mask_ip(str(ip)),
                }
            )
    return out


def select_edges(db, target, edge_ips=None, vendors=None, asset_id="", limit=DEFAULT_NODES):
    """Pick CDN edge nodes from explicit IPs, asset monitoring answers, or vendor pools."""
    limit = max(1, min(int(limit or DEFAULT_NODES), MAX_NODES))
    edges, seen = [], set()

    def add(value):
        item = _validate_edge_ip(db, value)
        if item["ip"] not in seen:
            seen.add(item["ip"])
            edges.append(item)

    explicit = [str(x).strip() for x in (edge_ips or []) if str(x).strip()]
    if explicit:
        for value in explicit[: limit * 2]:
            add(value)
            if len(edges) >= limit:
                break
        return edges

    if asset_id:
        row = db.execute("SELECT body FROM observations WHERE id=?", (str(asset_id),)).fetchone()
        body = {}
        if row:
            try:
                body = json.loads(row["body"])
            except (ValueError, TypeError):
                body = {}
        for answer in (body.get("dnsAnswers") or [])[: limit * 4]:
            if pools.locate(db, str(answer))[0]:
                add(answer)
            if len(edges) >= limit:
                break
        if edges:
            return edges

    vendor_names = [str(v).strip() for v in (vendors or []) if str(v).strip()]
    if not vendor_names and asset_id:
        vendor = pools.asset_vendor(db, str(asset_id))
        if vendor:
            vendor_names = [vendor]
    for vendor in vendor_names:
        if vendor not in pools.PRESETS_BY_VENDOR:
            raise ProbeError("未知 CDN 厂商：" + vendor[:40])
        for item in _sample_vendor_edges(db, vendor, target, limit - len(edges)):
            if item["ip"] not in seen:
                seen.add(item["ip"])
                edges.append(item)
        if len(edges) >= limit:
            break
    if not edges:
        raise ProbeError("缺少 CDN 节点：请提供官方地址池内的 edge_ips、关联资产解析或厂商")
    return edges[:limit]


def _cases(headers=None):
    if headers is None:
        return [dict(header=h, value=v, injected=i) for h, v, i in HEADER_CASES]
    chosen = []
    for raw in headers[: len(HEADER_CASES)]:
        name = str(raw).strip()
        found = HEADER_MAP.get(name.lower())
        if not found:
            raise ProbeError("不支持的探测头：" + name[:40])
        chosen.append(dict(header=found[0], value=found[1], injected=found[2]))
    if not chosen:
        raise ProbeError("探测头列表为空")
    return chosen


def _target_options(data, target):
    scheme = str(data.get("scheme") or "https").lower()
    if scheme not in ("http", "https"):
        raise ProbeError("仅支持 GET http/https")
    path = str(data.get("path") or "/")
    if not PATH_RE.match(path) or ".." in path or "?" in path or "#" in path:
        raise ProbeError("路径无效（仅允许站内简单路径，不允许查询串）")
    try:
        port = int(data.get("port") or (443 if scheme == "https" else 80))
    except (TypeError, ValueError):
        raise ProbeError("端口无效")
    if not 1 <= port <= 65535:
        raise ProbeError("端口无效")
    return scheme, port, path


def _gate(db, authorization_id, target):
    decision = security.authorize_action(db, authorization_id, target, ACTION)
    if not decision["allowed"]:
        raise ProbeError("门禁拒绝：" + decision["reason"], decision=decision)
    return decision


def build_plan(db, actor, data):
    if not isinstance(data, dict):
        raise ProbeError("请求体必须是对象")
    auth_id = str(data.get("authorization_id") or "").strip()
    if not auth_id:
        raise ProbeError("缺少授权编号")
    target = security.normalize_target(str(data.get("target") or ""))
    decision = _gate(db, auth_id, target)
    scheme, port, path = _target_options(data, target)
    limit = data.get("limit") or DEFAULT_NODES
    edges = select_edges(
        db,
        target,
        edge_ips=data.get("edge_ips"),
        vendors=data.get("vendors"),
        asset_id=str(data.get("asset_id") or ""),
        limit=limit,
    )
    cases = _cases(data.get("headers"))
    interval_ms = max(0, min(int(data.get("interval_ms", DEFAULT_INTERVAL_MS) or 0), MAX_INTERVAL_MS))
    plan = {
        "plan_id": "",
        "created_at": now(),
        "authorization_id": auth_id,
        "target": target,
        "host": security.target_host(target),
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
            "max_nodes": MAX_NODES,
            "max_cases": len(HEADER_CASES),
            "max_requests": min(len(edges) * len(cases), MAX_REQUESTS),
            "interval_ms": interval_ms,
            "timeout_s": TIMEOUT,
        },
        "stop_rules": list(STOP_RULES),
        "gate": decision,
        "dry_run": True,
        "note": "计划仅描述将发送的请求；执行需显式 confirm=true 并再次通过门禁校验。",
    }
    seed = json.dumps(
        {
            "auth": auth_id,
            "target": target,
            "edges": [e["ip"] for e in edges],
            "headers": plan["headers"],
            "ts": plan["created_at"],
        },
        sort_keys=True,
    )
    plan["plan_id"] = "XFFP-" + digest(seed)[:12]
    return plan


def _is_internal_ip(ip):
    if any(ip in net for net in _DOC_NETS):
        return False
    if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_unspecified or ip.is_multicast:
        return True
    return any(ip in net for net in _PRIVATE_NETS)


def _internal_addresses(headers, body_text):
    parts = []
    for key, value in (headers or {}).items():
        if str(key).lower() in (
            "location",
            "content-location",
            "refresh",
            "x-forwarded-for",
            "x-real-ip",
            "x-forwarded-host",
            "x-original-url",
            "x-rewrite-url",
        ):
            parts.append(str(value))
    parts.append(str(body_text or "")[:MAX_BODY])
    found = set()
    for text in parts:
        for token in IPV4_RE.findall(text) + IPV6_RE.findall(text):
            try:
                ip = ipaddress.ip_address(token.strip("[]"))
            except ValueError:
                continue
            if _is_internal_ip(ip):
                found.add(security.mask_ip(str(ip)))
    return sorted(found)


def _app_log_map(entries):
    mapping = {}
    for entry in (entries or [])[:200]:
        if not isinstance(entry, dict):
            continue
        injected = str(entry.get("injected") or "").strip()
        app_client = str(entry.get("app_client") or "").strip()
        if injected and app_client:
            mapping[injected] = app_client
    return mapping


def _validate_trusted(networks):
    result = []
    for value in (networks or [])[:100]:
        try:
            result.append(str(ipaddress.ip_network(str(value), strict=False)))
        except ValueError:
            raise ProbeError("可信代理网段无效")
    return result


def _edge_public(edge):
    return {
        "vendor": edge.get("vendor", ""),
        "network": edge.get("network", ""),
        "ip_masked": edge.get("ip_masked") or security.mask_ip(edge.get("ip", "")),
        "label": edge.get("label", ""),
    }


def execute_plan(db, actor, data, sender=None, sleep=None):
    if not isinstance(data, dict):
        raise ProbeError("请求体必须是对象")
    if data.get("confirm") is not True:
        raise ProbeError("必须显式确认执行（confirm=true）")
    plan = data.get("plan") if isinstance(data.get("plan"), dict) else data
    auth_id = str(plan.get("authorization_id") or "").strip()
    if not auth_id:
        raise ProbeError("计划缺少授权编号")
    target = security.normalize_target(str(plan.get("target") or ""))
    host = security.target_host(target)
    decision = _gate(db, auth_id, target)
    scheme, port, path = _target_options(plan, target)
    raw_edges = plan.get("edges") or []
    edge_values = []
    for item in raw_edges[: MAX_NODES * 2]:
        edge_values.append(item.get("ip") if isinstance(item, dict) else item)
    edges = []
    seen = set()
    for value in edge_values:
        if len(edges) >= MAX_NODES:
            break
        item = _validate_edge_ip(db, value)
        if item["ip"] not in seen:
            seen.add(item["ip"])
            edges.append(item)
    if not edges:
        raise ProbeError("计划缺少可用的 CDN 节点")
    cases = _cases(plan.get("headers"))
    trusted_networks = _validate_trusted(data.get("trusted_networks") or plan.get("trusted_networks"))
    app_logs = _app_log_map(data.get("app_logs"))
    limits = plan.get("limits") if isinstance(plan.get("limits"), dict) else {}
    try:
        interval_ms = int(data.get("interval_ms", limits.get("interval_ms", DEFAULT_INTERVAL_MS)) or 0)
    except (TypeError, ValueError):
        interval_ms = DEFAULT_INTERVAL_MS
    interval_ms = max(0, min(interval_ms, MAX_INTERVAL_MS))
    max_requests = min(len(edges) * len(cases), MAX_REQUESTS)
    sender = sender or default_sender
    sleep = sleep or time.sleep

    public_results = []
    raw_results = []
    requests_sent = 0
    stop = False
    stop_reason = ""
    internal_hits = []
    for edge in edges:
        if stop:
            break
        for case in cases:
            if requests_sent >= max_requests:
                break
            if requests_sent and interval_ms > 0:
                sleep(interval_ms / 1000.0)
            request = {
                "edge_ip": edge["ip"],
                "host": host,
                "scheme": scheme,
                "port": port,
                "path": path,
                "headers": {case["header"]: case["value"]},
                "timeout": TIMEOUT,
            }
            requests_sent += 1
            try:
                response = sender(request)
            except Exception as exc:  # transport errors are recorded, never raised
                public_results.append(
                    {
                        "edge": _edge_public(edge),
                        "header": case["header"],
                        "injected_masked": security.mask_ip(case["injected"]),
                        "status": None,
                        "error": type(exc).__name__,
                    }
                )
                continue
            status = int(response.get("status") or 0)
            headers = {str(k): str(v) for k, v in (response.get("headers") or {}).items()}
            body = response.get("body") or ""
            if isinstance(body, bytes):
                text = body[:MAX_BODY].decode("utf-8", "replace")
                body_length = len(body)
            else:
                text = str(body)[:MAX_BODY]
                body_length = len(text)
            combined = "\n".join(f"{k}: {v}" for k, v in headers.items()) + "\n" + text
            internal = _internal_addresses(headers, text)
            reflected = case["injected"] in combined
            item = {
                "edge": _edge_public(edge),
                "header": case["header"],
                "injected_masked": security.mask_ip(case["injected"]),
                "status": status,
                "reflected": reflected,
                "internal_hits": internal,
                "location_masked": security.redact_text(
                    headers.get("Location") or headers.get("location") or "", 160
                ),
                "server": security.redact_text(
                    headers.get("Server") or headers.get("server") or "", 60
                ),
                "body_digest": digest(text)[:16],
                "body_length": body_length,
            }
            public_results.append(item)
            raw_results.append(
                {
                    "edge_ip": edge["ip"],
                    "injected": case["injected"],
                    "reflected": reflected,
                    "status": status,
                    "internal": internal,
                }
            )
            if internal:
                internal_hits.extend(internal)
                stop = True
                stop_reason = "internal_boundary_reached"
                break
        if stop:
            break

    observations = []
    for item in raw_results:
        if not item["status"]:
            continue
        observations.append(
            {
                "peer": item["edge_ip"],
                "injected": item["injected"],
                "app_client": app_logs.get(item["injected"], ""),
            }
        )
    xff_eval = xff_spoof_probe.evaluate_forwarded_trust(trusted_networks, observations)
    reflected_count = sum(1 for item in raw_results if item["reflected"])
    app_log_matched = sum(1 for item in raw_results if app_logs.get(item["injected"]))
    if stop:
        conclusion = "needs_authorization"
        confidence = "observed"
        statement = "响应中出现内部/私有地址，按边界纪律立即停止；疑似暴露待所有者确认"
    elif xff_eval["conclusion"] == "xff_spoofable":
        conclusion = "xff_spoofable"
        confidence = "observed"
        statement = "伪造转发头被应用采信（应用日志比对一致），信任边界可能过宽"
    elif reflected_count:
        conclusion = "xff_reflection_candidate"
        confidence = "inferred"
        statement = "响应中反射了注入的伪造地址，疑似转发头被透传；需应用日志确认，未判定为可伪造"
    elif not observations:
        conclusion = "not_tested"
        confidence = "inferred"
        statement = "探测请求均未得到有效响应，未形成结论"
    elif xff_eval["conclusion"] == "not_spoofable":
        conclusion = "not_spoofable"
        confidence = "inferred"
        statement = "注入的转发头未改变应用客户端地址"
    else:
        conclusion = "needs_evidence"
        confidence = "inferred"
        statement = "已发送探测请求，缺少应用日志证据，未判定为可伪造"

    audit(
        db,
        actor,
        f"XFF 伪造探测 {host}（授权 {auth_id}，节点 {len(edges)}，发送 {requests_sent} 次，结论 {conclusion}）",
    )
    return {
        "plan_id": plan.get("plan_id") or "",
        "authorization_id": auth_id,
        "target": target,
        "host": host,
        "scheme": scheme,
        "port": port,
        "path": path,
        "method": "GET",
        "executed_at": now(),
        "gate": decision,
        "edges": [_edge_public(e) for e in edges],
        "requests_sent": requests_sent,
        "max_requests": max_requests,
        "interval_ms": interval_ms,
        "conclusion": conclusion,
        "confidence": confidence,
        "statement": statement,
        "stop": stop,
        "stop_reason": stop_reason,
        "internal_addresses_masked": sorted(set(internal_hits)),
        "reflected_count": reflected_count,
        "app_log_matched": app_log_matched,
        "xff": xff_eval,
        "results": public_results,
        "sanitized": True,
        "disclaimer": "仅描述授权范围内的探测观测与推断；疑似暴露需所有者确认，不构成入侵结论。",
    }
