"""Gate-aware execution of per-CVE detect payloads (L2 non-destructive).

``plan`` renders the probe payloads defined in ``cve_poc/<CVE>/payloads/`` for a
given CVE + authorization + target, and ``execute`` sends them under the same
rails as the other active probes:

* authorization ledger gate (L2 detect / L3 poc) re-checked before every request;
* explicit ``confirm=true`` required; bounded max requests and interval;
* requests always carry the unique ``atlasec-<token>`` safety marker;
* detect payloads stay read-only (GET/HEAD/OPTIONS or TLS ClientHello); poc-mode
  payloads carry the L3 gate and execute against authorized targets;
* results are clamped to ``observed`` (candidate) — never auto-confirmed;
* tests inject a ``sender``; no real network is touched unless ``execute`` runs
  with the default senders.
"""

from __future__ import annotations

import http.client
import ipaddress
import re
import socket
import ssl
import time
from urllib.parse import urlencode

from atlasec.core import security
from atlasec.core.db import audit, clean, dump, now
from atlasec.cve_poc.payloads import catalog
from atlasec.scanners import cve_verifier

ACTION = "detect"
GATE = "L2"
DEFAULT_MAX_REQUESTS = 10
MAX_MAX_REQUESTS = 50
DEFAULT_INTERVAL_MS = 500
MAX_INTERVAL_MS = 5000
DEFAULT_TIMEOUT = 5.0
MAX_BODY_BYTES = 65536
MAX_EVIDENCE = 240
_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_BOUNDARY_HOST_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)*"
    r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$"
)
_BOUNDARY_HEADER_RE = re.compile(r"^[A-Za-z0-9-]{1,40}$")
_BOUNDARY_RESERVED = {"host", "connection", "content-length", "transfer-encoding", "content-type"}
_BOUNDARY_MAX_HEADERS = 8


class ProbeError(ValueError):
    def __init__(self, message, decision=None):
        super().__init__(message)
        self.decision = decision


def plan(db, cve_id, authorization_id, target, mode="detect", token=None, waiver=False):
    """Return a gate-checked plan with rendered per-CVE probe payloads."""
    base = cve_verifier.verification_plan(cve_id, db, authorization_id, target, mode, waiver=waiver)
    token = token or catalog.new_token()
    rendered = []
    for item in base.get("payloads") or []:
        rendered.append(catalog.render_payload(item, token=token, target=target))
    base["payloads"] = rendered
    base["payload_count"] = len(rendered)
    base["token"] = token
    return base


def _limits(b):
    try:
        max_requests = int(b.get("max_requests") or DEFAULT_MAX_REQUESTS)
    except (TypeError, ValueError):
        raise ProbeError("max_requests 无效")
    max_requests = max(1, min(max_requests, MAX_MAX_REQUESTS))
    try:
        interval_ms = int(b.get("interval_ms") if b.get("interval_ms") is not None else DEFAULT_INTERVAL_MS)
    except (TypeError, ValueError):
        raise ProbeError("interval_ms 无效")
    interval_ms = max(0, min(interval_ms, MAX_INTERVAL_MS))
    return max_requests, interval_ms


def _is_public_ip(value):
    try:
        addr = ipaddress.ip_address(str(value))
    except ValueError:
        return False
    return bool(
        addr.is_global
        and not addr.is_multicast
        and not addr.is_reserved
        and not addr.is_loopback
        and not addr.is_link_local
        and not getattr(addr, "ipv4_mapped", None)
    )


def validate_boundary(raw):
    """Validate the optional boundary change set applied to the SAME probe request.

    Allowed: a virtual Host header, a public CDN node IP or public node host to
    connect to, and forged forwarding headers (e.g. X-Forwarded-For: 127.0.0.1).
    Private connect targets are rejected — forged header values never change the
    network destination. Returns None for an absent boundary.
    """
    if raw in (None, "", {}):
        return None
    if not isinstance(raw, dict):
        raise ProbeError("boundary 必须是对象")
    allowed = {
        "host", "connect_ip", "connect_host", "headers",
        "kind", "label", "segment", "xff_ip",
    }
    if set(raw) - allowed:
        raise ProbeError("boundary 含不支持的字段")
    host = str(raw.get("host") or "").strip().lower().rstrip(".")
    if host and (not _BOUNDARY_HOST_RE.fullmatch(host) or ".." in host):
        raise ProbeError("boundary host 无效")
    connect_ip = str(raw.get("connect_ip") or "").strip()
    if connect_ip:
        if not _is_public_ip(connect_ip):
            raise ProbeError("boundary connect_ip 必须为公网地址")
        connect_ip = str(ipaddress.ip_address(connect_ip))
    connect_host = str(raw.get("connect_host") or "").strip().lower().rstrip(".")
    if connect_host and (not _BOUNDARY_HOST_RE.fullmatch(connect_host) or ".." in connect_host):
        raise ProbeError("boundary connect_host 无效")
    headers_raw = raw.get("headers") or {}
    if not isinstance(headers_raw, dict) or len(headers_raw) > _BOUNDARY_MAX_HEADERS:
        raise ProbeError("boundary headers 无效")
    headers = {}
    for name, value in headers_raw.items():
        name = str(name)
        value = str(value)
        if (
            not _BOUNDARY_HEADER_RE.fullmatch(name)
            or name.lower() in _BOUNDARY_RESERVED
            or not value
            or len(value) > 512
            or re.search(r"[\r\n\x00]", value)
        ):
            raise ProbeError("boundary headers 无效")
        headers[name] = value
    if not (host or connect_ip or connect_host or headers):
        raise ProbeError("boundary 为空")
    return {
        "host": host,
        "connect_ip": connect_ip,
        "connect_host": connect_host,
        "headers": headers,
        "kind": str(raw.get("kind") or "")[:40],
        "label": str(raw.get("label") or "")[:160],
        "segment": str(raw.get("segment") or "")[:80],
        "xff_ip": str(raw.get("xff_ip") or "")[:64],
    }


def _request_for(payload, target_host, boundary=None):
    req = payload.get("request") or {}
    kind = payload.get("kind")
    try:
        timeout = float(req.get("timeout_seconds") or DEFAULT_TIMEOUT)
    except (TypeError, ValueError):
        timeout = DEFAULT_TIMEOUT
    timeout = max(0.5, min(timeout, float(catalog.MAX_TIMEOUT)))
    if kind == "tls_probe":
        try:
            port = int(req.get("port") or 443)
        except (TypeError, ValueError):
            port = 443
        return {
            "kind": "tls_probe",
            "method": "TLS_CLIENT_HELLO",
            "host": target_host,
            "port": port,
            "sni": str(req.get("sni") or target_host),
            "timeout": timeout,
            "marker": payload["marker"],
        }
    scheme = str(req.get("scheme") or "").lower()
    try:
        port = int(req.get("port") or 0)
    except (TypeError, ValueError):
        port = 0
    if scheme not in ("http", "https"):
        scheme = "http" if port == 80 else "https"
    if not port:
        port = 80 if scheme == "http" else 443
    path = str(req.get("path") or "/")
    query = req.get("query") if isinstance(req.get("query"), dict) else {}
    url = f"{scheme}://{target_host}:{port}{path}"
    if query:
        url += "?" + urlencode(query)
    return {
        "kind": "http_probe",
        "method": str(req.get("method") or "GET").upper(),
        "scheme": scheme,
        "host": target_host,
        "port": port,
        "path": path,
        "query": dict(query),
        "headers": {str(k): str(v) for k, v in (req.get("headers") or {}).items()},
        "body": str(req.get("body") or ""),
        "url": url,
        "timeout": timeout,
        "marker": payload["marker"],
    }


def _apply_boundary(request, target_host, boundary):
    """Return a copy of the request with the boundary change set applied."""
    if not boundary:
        return request
    out = dict(request)
    out["headers"] = dict(request.get("headers") or {})
    out["headers"].update(boundary.get("headers") or {})
    host = boundary.get("host") or ""
    connect_ip = boundary.get("connect_ip") or ""
    connect_host = boundary.get("connect_host") or ""
    if out.get("kind") == "tls_probe":
        out["sni"] = host or connect_host or target_host
        out["boundary_applied"] = True
        if connect_ip:
            out["host"] = connect_ip
        return out
    if host:
        out["host_header"] = host
        out["sni"] = host
    if connect_ip:
        out["host"] = connect_ip
    elif connect_host:
        out["host"] = connect_host
    out["boundary_applied"] = True
    return out


def _body_text(response):
    body = response.get("body") if isinstance(response, dict) else ""
    if isinstance(body, bytes):
        body = body[:MAX_BODY_BYTES].decode("utf-8", "replace")
    else:
        body = str(body or "")[:MAX_BODY_BYTES]
    return body


def _header(headers, name):
    for key, value in (headers or {}).items():
        if str(key).lower() == name.lower():
            return str(value)
    return ""


def _match_one(match, response, body_text, marker, depth=0):
    if not isinstance(match, dict) or not match:
        return False
    if depth > 6:
        return False
    if match.get("manual_review"):
        return False
    # Composite match nodes (used by translated Nuclei matchers):
    # {"all": [...]} requires every sub-match, {"any": [...]} requires one.
    if "all" in match or "any" in match:
        key = "all" if "all" in match else "any"
        groups = match.get(key)
        if not isinstance(groups, list) or not groups:
            return False
        results = [_match_one(g, response, body_text, marker, depth + 1) for g in groups]
        combined = all(results) if key == "all" else any(results)
        if not combined:
            return False
        if len(match) == 1:
            return True
        rest = {k: v for k, v in match.items() if k != key}
        return _match_one(rest, response, body_text, marker, depth + 1)
    checks = 0
    ignore_case = bool(match.get("ignore_case"))

    def _cmp(value):
        value = str(value)
        return value.lower() if ignore_case else value

    headers_text = "\n".join(f"{k}: {v}" for k, v in (response.get("headers") or {}).items())
    body_cmp = _cmp(body_text)
    headers_cmp = _cmp(headers_text)
    response_cmp = _cmp(body_text + "\n" + headers_text)
    if "status_in" in match:
        checks += 1
        try:
            if response.get("status") not in [int(s) for s in match["status_in"]]:
                return False
        except (TypeError, ValueError):
            return False
    if "not_status_in" in match:
        checks += 1
        try:
            if response.get("status") in [int(s) for s in match["not_status_in"]]:
                return False
        except (TypeError, ValueError):
            return False
    tls = response.get("tls") if isinstance(response.get("tls"), dict) else {}
    cipher = str(tls.get("cipher_suite") or response.get("cipher_suite") or "")
    for key in ("cipher_in", "any_cipher_in"):
        if key in match:
            checks += 1
            if cipher not in [str(c) for c in (match[key] or [])]:
                return False
    if "header_regex" in match:
        for hname, pattern in (match["header_regex"] or {}).items():
            checks += 1
            try:
                if not re.search(str(pattern), _header(response.get("headers"), hname), re.I):
                    return False
            except re.error:
                return False
    if "header_contains" in match:
        for hname, needle in (match["header_contains"] or {}).items():
            checks += 1
            if str(needle).lower() not in _header(response.get("headers"), hname).lower():
                return False
    if "header_contains_any" in match:
        for hname, needles in (match["header_contains_any"] or {}).items():
            checks += 1
            value = _header(response.get("headers"), hname)
            if ignore_case:
                value = value.lower()
            items = [str(n) for n in (needles if isinstance(needles, list) else [needles])]
            if not any((_cmp(n) if ignore_case else n) in value for n in items):
                return False
    if "header_contains_all" in match:
        for hname, needles in (match["header_contains_all"] or {}).items():
            checks += 1
            value = _header(response.get("headers"), hname)
            if ignore_case:
                value = value.lower()
            items = [str(n) for n in (needles if isinstance(needles, list) else [needles])]
            if not items or not all((_cmp(n) if ignore_case else n) in value for n in items):
                return False
    if "header_regex_any" in match:
        for hname, patterns in (match["header_regex_any"] or {}).items():
            checks += 1
            value = _header(response.get("headers"), hname)
            flags = re.I if ignore_case else 0
            try:
                if not any(re.search(str(p), value, flags) for p in (patterns if isinstance(patterns, list) else [patterns])):
                    return False
            except re.error:
                return False
    if "header_regex_all" in match:
        for hname, patterns in (match["header_regex_all"] or {}).items():
            checks += 1
            value = _header(response.get("headers"), hname)
            flags = re.I if ignore_case else 0
            items = patterns if isinstance(patterns, list) else [patterns]
            if not items:
                return False
            try:
                if not all(re.search(str(p), value, flags) for p in items):
                    return False
            except re.error:
                return False
    if "body_regex" in match:
        checks += 1
        flags = re.I | re.S if ignore_case else re.S
        try:
            if not re.search(str(match["body_regex"]), body_text, flags):
                return False
        except re.error:
            return False
    if "body_contains" in match:
        checks += 1
        needle = match["body_contains"]
        if isinstance(needle, list):
            if not any(_cmp(n) in body_cmp for n in needle):
                return False
        elif _cmp(needle) not in body_cmp:
            return False
    if "body_contains_all" in match:
        checks += 1
        needles = match["body_contains_all"]
        if not isinstance(needles, list) or not needles:
            return False
        if not all(_cmp(n) in body_cmp for n in needles):
            return False
    if "body_regex_any" in match:
        checks += 1
        flags = re.I | re.S if ignore_case else re.S
        try:
            if not any(re.search(str(p), body_text, flags) for p in (match["body_regex_any"] or [])):
                return False
        except re.error:
            return False
    if "body_regex_all" in match:
        checks += 1
        flags = re.I | re.S if ignore_case else re.S
        patterns = match["body_regex_all"] or []
        if not patterns:
            return False
        try:
            if not all(re.search(str(p), body_text, flags) for p in patterns):
                return False
        except re.error:
            return False
    if "headers_contains" in match:
        checks += 1
        needles = match["headers_contains"]
        if isinstance(needles, str):
            needles = [needles]
        if not any(_cmp(n) in headers_cmp for n in needles):
            return False
    if "headers_contains_all" in match:
        checks += 1
        needles = match["headers_contains_all"]
        if not isinstance(needles, list) or not needles or not all(_cmp(n) in headers_cmp for n in needles):
            return False
    if "headers_regex_any" in match:
        checks += 1
        flags = re.I if ignore_case else 0
        try:
            if not any(re.search(str(p), headers_text, flags) for p in (match["headers_regex_any"] or [])):
                return False
        except re.error:
            return False
    if "headers_regex_all" in match:
        checks += 1
        flags = re.I if ignore_case else 0
        patterns = match["headers_regex_all"] or []
        if not patterns:
            return False
        try:
            if not all(re.search(str(p), headers_text, flags) for p in patterns):
                return False
        except re.error:
            return False
    if "response_contains" in match:
        checks += 1
        needles = match["response_contains"]
        if isinstance(needles, str):
            needles = [needles]
        if not any(_cmp(n) in response_cmp for n in needles):
            return False
    if "response_contains_all" in match:
        checks += 1
        needles = match["response_contains_all"]
        if not isinstance(needles, list) or not needles or not all(_cmp(n) in response_cmp for n in needles):
            return False
    if "response_regex_any" in match:
        checks += 1
        flags = re.I | re.S if ignore_case else re.S
        try:
            if not any(re.search(str(p), body_text + "\n" + headers_text, flags) for p in (match["response_regex_any"] or [])):
                return False
        except re.error:
            return False
    if "response_regex_all" in match:
        checks += 1
        flags = re.I | re.S if ignore_case else re.S
        patterns = match["response_regex_all"] or []
        if not patterns:
            return False
        try:
            if not all(re.search(str(p), body_text + "\n" + headers_text, flags) for p in patterns):
                return False
        except re.error:
            return False
    if "marker_reflected" in match:
        checks += 1
        haystack = " ".join([body_text, *[str(v) for v in (response.get("headers") or {}).values()]])
        if (marker in haystack) != bool(match["marker_reflected"]):
            return False
    return checks > 0


def _evidence(template, response):
    tls = response.get("tls") if isinstance(response.get("tls"), dict) else {}
    values = {
        "cipher_suite": str(tls.get("cipher_suite") or ""),
        "protocol": str(tls.get("protocol") or ""),
        "status": "" if response.get("status") is None else str(response.get("status")),
        "server": _header(response.get("headers"), "Server")[:80],
    }
    text = str(template or "命中特征（仅观测候选）")
    for key, value in values.items():
        text = text.replace("{" + key + "}", value)
    text = _IP_RE.sub("[IP]", text)
    return text[:MAX_EVIDENCE]


def _match_requires_body(match, depth=0):
    """True when the matcher can only succeed by seeing something in the body."""
    if not isinstance(match, dict) or depth > 6:
        return False
    if "all" in match or "any" in match:
        key = "all" if "all" in match else "any"
        groups = match.get(key)
        if isinstance(groups, list) and any(_match_requires_body(g, depth + 1) for g in groups):
            return True
        rest = {k: v for k, v in match.items() if k != key}
        return bool(rest) and _match_requires_body(rest, depth + 1)
    return any(
        k in match
        for k in (
            "body_regex",
            "body_contains",
            "body_contains_all",
            "body_regex_any",
            "body_regex_all",
            "response_contains",
            "response_contains_all",
            "response_regex_any",
            "response_regex_all",
            "marker_reflected",
        )
    )


def match_signatures(signatures, response, marker):
    from atlasec.modules.exposure.baseline import application_not_found

    body_text = _body_text(response)
    wrapped_miss = application_not_found(body_text)
    matched = []
    for sig in signatures or []:
        if not isinstance(sig, dict):
            continue
        if not _match_one(sig.get("match"), response, body_text, marker):
            continue
        # HTTP 200 on this stack often means "I handled the URI" and the body
        # is a packaged 404. That is not a finding unless the payload itself
        # kept the evidence the signature is looking for.
        if wrapped_miss and not _match_requires_body(sig.get("match")):
            continue
        state = str(sig.get("state") or "observed")
        if state not in ("observed", "inferred"):
            state = "observed"
        matched.append(
            {
                "signature_id": str(sig.get("id") or "signature"),
                "state": state,
                "evidence": _evidence(sig.get("evidence"), response),
            }
        )
    return matched


def _assert_public_dns(host, port):
    """Boundary connect targets (CDN node IP/host) must resolve to public IPs only."""
    if _is_public_ip(host):
        return
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    if not infos or any(not _is_public_ip(info[4][0]) for info in infos):
        raise ValueError("解析地址超出允许范围")


def http_sender(request):
    """Default read-only HTTP sender (no redirects, bounded body)."""
    port = int(request["port"])
    timeout = float(request.get("timeout") or DEFAULT_TIMEOUT)
    connect = request.get("host") or ""
    if request.get("boundary_applied"):
        _assert_public_dns(connect, port)
    if request.get("scheme") == "https":
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        conn = http.client.HTTPSConnection(connect, port, timeout=timeout, context=ctx)
    else:
        conn = http.client.HTTPConnection(connect, port, timeout=timeout)
    path = request.get("path") or "/"
    query = request.get("query") or {}
    if query:
        path += "?" + urlencode(query)
    headers = dict(request.get("headers") or {})
    host_header = request["host"] if port in (80, 443) else f"{request['host']}:{port}"
    headers.setdefault("Host", request.get("host_header") or host_header)
    try:
        body = request.get("body") or None
        conn.request(request.get("method") or "GET", path, body=body, headers=headers)
        resp = conn.getresponse()
        data = resp.read(MAX_BODY_BYTES)
        return {"status": resp.status, "headers": {k: v for k, v in resp.getheaders()}, "body": data}
    finally:
        conn.close()


def tls_sender(request):
    """Default TLS ClientHello sender: handshake only, no application data."""
    timeout = float(request.get("timeout") or DEFAULT_TIMEOUT)
    port = int(request["port"])
    if request.get("boundary_applied"):
        _assert_public_dns(request.get("host") or "", port)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    for ciphers in ("ALL:@SECLEVEL=0", "DEFAULT:@SECLEVEL=0"):
        try:
            ctx.set_ciphers(ciphers)
            break
        except ssl.SSLError:
            continue
    with socket.create_connection((request["host"], port), timeout=timeout) as raw:
        with ctx.wrap_socket(raw, server_hostname=request.get("sni") or request["host"]) as tls:
            cipher = tls.cipher() or ("", "", 0)
            return {
                "status": 0,
                "headers": {},
                "body": "",
                "tls": {
                    "cipher_suite": cipher[0],
                    "protocol": tls.version() or cipher[1],
                    "bits": cipher[2],
                },
            }


def _default_sender(request):
    if request.get("kind") == "tls_probe":
        return tls_sender(request)
    return http_sender(request)


def payload_file(cve_id, payload):
    """Where the detect payload definition lives, so a request can be traced back."""
    source = str((payload or {}).get("source") or "")
    if source.startswith("file:"):
        return f"cve_poc/{cve_id}/payloads/{source.split(':', 1)[1]}"
    if source.startswith("synthesized:"):
        return f"cve_poc/{cve_id}/{source.split(':', 1)[1]}"
    return source


def describe_probe(cve_id, payload, combo=None):
    """Human line plus structured fields: why this request, which CVE, which payload file."""
    why = str((payload or {}).get("description") or "").strip() or "只读检测该 CVE 是否可达"
    location = payload_file(cve_id, payload)
    payload_id = str((payload or {}).get("id") or "")
    purpose = {
        "cve_id": cve_id,
        "why": why,
        "payload_id": payload_id,
        "payload_file": location,
    }
    head = []
    if isinstance(combo, dict) and combo:
        layers = str(combo.get("layers_label") or "").strip()
        members = [str(c) for c in (combo.get("cve_ids") or []) if c]
        name = str(combo.get("name") or "").strip()
        steps = str(combo.get("steps") or "").strip()
        purpose.update(combo_name=name, combo_layers=layers, combo_cves=members, combo_steps=steps)
        if name:
            head.append(f"组合「{name}」")
        if layers:
            head.append(f"交叉层次 {layers}")
        if members:
            head.append("搭配 " + "、".join(members))
        if steps:
            head.append(f"搭配步骤 {steps}")
        head.append(f"本请求 {cve_id}")
    else:
        head.append(cve_id)
    tail = [why]
    if payload_id:
        tail.append(f"载荷 {payload_id}")
    if location:
        tail.append(location)
    return " · ".join(head + tail)[:500], purpose


def _log_probe_request(db, b, asset_id, cve_id, method, path, payload, status, elapsed_ms, state, error):
    """Copy one CVE probe request into the shared scan log, tagged by lane."""
    kind = str(b.get("log_kind") or "")
    scan_id = int(b.get("log_scan_id") or 0)
    if kind not in ("whitehat", "cve_global", "combo") or not scan_id:
        return
    from atlasec.modules.monitors import scan_log

    combo = b.get("log_combo") if isinstance(b.get("log_combo"), dict) else None
    note, purpose = describe_probe(cve_id, payload, combo)
    marker = str((payload or {}).get("marker") or "")
    purpose.update(lane=kind, marker=marker)
    boundary = b.get("boundary")
    if isinstance(boundary, dict):
        purpose["boundary"] = {
            k: boundary.get(k, "")
            for k in ("kind", "label", "host", "connect_ip", "connect_host", "segment", "xff_ip")
        }
    seq = db.execute(
        "SELECT COALESCE(MAX(seq),0)+1 FROM scan_requests WHERE kind=? AND scan_id=?",
        (kind, scan_id),
    ).fetchone()[0]
    scan_log.add(
        db,
        kind,
        {"id": scan_id, "asset_id": asset_id},
        {
            "ts": now(),
            "seq": seq,
            "method": method or "GET",
            "path": path or "/",
            "stage": "combo" if kind == "combo" else "cve",
            "note": note,
            "status": status,
            "ms": elapsed_ms,
            "level": "fail" if state == "observed" else "",
            "verdict": state,
            "error": error or "",
            "exchange": {"cve_id": cve_id, "marker": marker, "lane": kind, "purpose": purpose},
        },
    )


def execute(db, actor, b, sender=None, sleep=None):
    """Send the per-CVE payloads (L2 detect, or L3 poc reproduction) for an authorized target."""
    if not isinstance(b, dict):
        raise ProbeError("请求体必须是对象")
    if b.get("confirm") is not True:
        raise ProbeError("必须显式确认执行（confirm=true）")
    mode = str(b.get("mode") or "detect").strip()
    if mode not in ("detect", "poc"):
        raise ProbeError("mode 仅支持 detect / poc")
    # 一键复合：a waived engagement passes the ledger gate (payloads stay read-only).
    waiver = b.get("waiver") is True
    cve_id = str(b.get("cve_id") or "").strip()
    auth_id = str(b.get("authorization_id") or "").strip()
    target = str(b.get("target") or "").strip()
    project = clean(str(b.get("project") or ""), 100)
    asset_id = clean(str(b.get("asset_id") or b.get("id") or ""), 40)
    try:
        planned = plan(db, cve_id, auth_id, target, mode, waiver=waiver)
    except ValueError as exc:
        raise ProbeError(str(exc)) from exc
    if not planned.get("allowed"):
        reasons = planned.get("reasons") or ["denied"]
        raise ProbeError("授权门禁拒绝：" + ",".join(str(r) for r in reasons), decision=planned)
    plan_gate = str(planned.get("gate") or GATE)
    plan_action = str(planned.get("action") or ACTION)
    try:
        host = security.target_host(target)
    except security.ScopeError as exc:
        raise ProbeError(str(exc)) from exc
    payloads = list(planned.get("payloads") or [])
    wanted = str(b.get("payload_id") or "").strip()
    if wanted:
        payloads = [p for p in payloads if p.get("id") == wanted]
        if not payloads:
            raise ProbeError("探测载荷不存在")
    if not payloads:
        raise ProbeError(f"该 CVE 没有可执行的 {mode} 载荷")
    max_requests, interval_ms = _limits(b)
    try:
        boundary = validate_boundary(b.get("boundary"))
    except ProbeError:
        raise
    sender = sender or _default_sender
    sleep = sleep or time.sleep
    token = planned.get("token") or catalog.new_token()
    ts = now()
    run_id = db.execute(
        """INSERT INTO cve_probe_runs(ts,actor,cve_id,project,asset_id,target,authorization_id,
           gate,mode,state,sent,observed,stop_reason,plan,summary,started,finished)
           VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
        (
            ts,
            actor,
            cve_id,
            project,
            asset_id,
            target,
            auth_id,
            plan_gate,
            mode,
            "running",
            0,
            0,
            "",
            dump(
                {
                    "cve": cve_id,
                    "target": target,
                    "gate": plan_gate,
                    "waiver": waiver,
                    "token": token,
                    "payload_ids": [p["id"] for p in payloads],
                }
            ),
            "{}",
            ts,
            0,
        ),
    ).lastrowid
    results = []
    sent = 0
    observed = 0
    errors = 0
    stop_reason = ""
    for payload in payloads:
        if sent >= max_requests:
            stop_reason = "max_requests"
            break
        if waiver:
            decision = {
                "allowed": True,
                "gate": plan_gate,
                "reason": "composite_waiver",
                "authorization_id": auth_id,
                "target": target,
            }
        else:
            decision = security.authorize_action(db, auth_id, target, plan_action, gate=plan_gate)
        if not decision.get("allowed"):
            stop_reason = str(decision.get("reason") or "authorization_denied")
            break
        if sent and interval_ms > 0:
            sleep(interval_ms / 1000.0)
        request = _apply_boundary(_request_for(payload, host), host, boundary)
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
        matched = []
        if response is not None:
            if isinstance(response, dict) and response.get("status") not in (None, ""):
                try:
                    status = int(response.get("status"))
                except (TypeError, ValueError):
                    status = None
            matched = match_signatures(payload.get("signatures"), response, payload["marker"])
        if error:
            state = "error"
        elif matched:
            state = "observed"
            observed += 1
        else:
            state = "not_observed"
        _log_probe_request(
            db,
            b,
            asset_id,
            cve_id,
            request.get("method", ""),
            request.get("path") or ("TLS" if request.get("kind") == "tls_probe" else "/"),
            payload,
            status,
            elapsed_ms,
            state,
            error,
        )
        db.execute(
            """INSERT INTO cve_probe_requests(ts,run_id,cve_id,payload_id,kind,method,target,path,
               marker,status,elapsed_ms,state,matched,error) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (
                now(),
                run_id,
                cve_id,
                payload["id"],
                payload.get("kind", ""),
                request.get("method", ""),
                host,
                request.get("path") or ("TLS" if request.get("kind") == "tls_probe" else "/"),
                payload["marker"],
                status,
                elapsed_ms,
                state,
                dump(matched),
                error,
            ),
        )
        results.append(
            {
                "payload_id": payload["id"],
                "kind": payload.get("kind", ""),
                "method": request.get("method", ""),
                "path": request.get("path") or "",
                "status": status,
                "elapsed_ms": elapsed_ms,
                "state": state,
                "matched": matched,
                "error": error,
            }
        )
    if observed:
        overall = "observed"
    elif stop_reason and not sent:
        overall = "stopped"
    elif sent and errors == sent:
        overall = "error"
    else:
        overall = "not_observed"
    summary = {
        "sent": sent,
        "observed": observed,
        "errors": errors,
        "state": overall,
        "stop_reason": stop_reason,
        "results": results,
    }
    db.execute(
        "UPDATE cve_probe_runs SET state=?,sent=?,observed=?,stop_reason=?,summary=?,finished=? WHERE id=?",
        (overall if not stop_reason else "stopped", sent, observed, stop_reason, dump(summary), now(), run_id),
    )
    db.execute(
        "INSERT INTO cve_verifications(cve_id,project,asset_id,target,mode,gate,allowed,reasons,state,actor,ts) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
        (cve_id, project, asset_id, target, "detect", GATE, 1, "[]", overall, actor, now()),
    )
    audit(db, actor, f"CVE 探测载荷 {cve_id}（{target}）：发送 {sent}，观测候选 {observed}，{overall}")
    if overall == "observed" and observed and not stop_reason:
        from atlasec.modules.notify import notifications

        notifications.alert_candidate(
            db,
            source="cve-poc",
            project=project,
            target=target,
            category="cve-probe",
            fingerprint=f"cve-probe:{asset_id or target}:{cve_id}",
            summary=f"CVE {cve_id} 探测观测到可达候选（{observed} 项）· 待人工复核",
            severity="high",
        )
    return {
        "run_id": run_id,
        "cve": cve_id,
        "target": target,
        "gate": GATE,
        "mode": "detect",
        "state": overall,
        "sent": sent,
        "observed": observed,
        "stop_reason": stop_reason,
        "token": token,
        "marker": f"atlasec-{token}",
        "results": results,
        "boundary": boundary,
    }


def _run_dict(row):
    if row is None:
        return None
    keys = (
        "id",
        "ts",
        "actor",
        "cve_id",
        "project",
        "asset_id",
        "target",
        "authorization_id",
        "gate",
        "mode",
        "state",
        "sent",
        "observed",
        "stop_reason",
        "summary",
        "started",
        "finished",
    )
    data = {k: row[k] for k in keys}
    try:
        import json

        data["summary"] = json.loads(data.get("summary") or "{}")
    except (TypeError, ValueError):
        data["summary"] = {}
    return data


def runs(db, cve_id="", limit=30):
    try:
        limit = max(1, min(int(limit or 30), 200))
    except (TypeError, ValueError):
        limit = 30
    if cve_id:
        rows = db.execute(
            "SELECT * FROM cve_probe_runs WHERE cve_id=? ORDER BY id DESC LIMIT ?", (cve_id, limit)
        ).fetchall()
    else:
        rows = db.execute("SELECT * FROM cve_probe_runs ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    return [_run_dict(r) for r in rows]


def run_detail(db, rid):
    row = db.execute("SELECT * FROM cve_probe_runs WHERE id=?", (rid,)).fetchone()
    if row is None:
        raise ProbeError("探测记录不存在")
    item = _run_dict(row)
    requests = db.execute(
        "SELECT id,ts,payload_id,kind,method,target,path,marker,status,elapsed_ms,state,matched,error FROM cve_probe_requests WHERE run_id=? ORDER BY id",
        (rid,),
    ).fetchall()
    items = []
    for r in requests:
        entry = dict(zip(("id", "ts", "payload_id", "kind", "method", "target", "path", "marker", "status", "elapsed_ms", "state", "matched", "error"), r))
        try:
            import json

            entry["matched"] = json.loads(entry.get("matched") or "[]")
        except (TypeError, ValueError):
            entry["matched"] = []
        items.append(entry)
    item["requests"] = items
    return item
