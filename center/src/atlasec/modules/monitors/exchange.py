"""Sanitized description of one HTTP exchange sent by this console.

The record keeps the request line, headers, connection, timing, and a short
preview of an HTTP 200 body so the operator can see what came back. Cookie
values, credentials, and query values are still removed.
"""

import http.client
import re
import socket
import ssl
import time

from atlasec.modules.cdn_xff.boundary import INTERNAL_XFF_PROBES

HIDDEN = "***"
MAX_HEADERS = 60
MAX_VALUE = 240
# RFC 5737 TEST-NET-3: built-in spoofing sentinels, never a real client address.
SENTINEL = re.compile(r"(?:for=)?203\.0\.113\.\d{1,3}")
# Fixed representative probe addresses from the boundary cross scan. Showing
# these exact values in the request header view is safe (they are our own
# synthetic constants, not real client data) and makes the forged XFF visible.
INTERNAL_PROBE_IPS = frozenset(ip for ip, _segment in INTERNAL_XFF_PROBES)

# Header values shown as received (after generic scrubbing). Every other header
# keeps its name and length only, because its value may identify a user or session.
PLAIN = set(
    """accept accept-encoding accept-language accept-ranges age allow alt-svc cache-control
    cdn-cache-control connection content-encoding content-language content-length content-range
    content-security-policy content-security-policy-report-only content-type date etag expect-ct
    expires host keep-alive last-modified link location nel origin-agent-cluster permissions-policy
    pragma proxy-connection referrer-policy refresh report-to retry-after server server-timing
    sourcemap strict-transport-security timing-allow-origin trailer transfer-encoding upgrade
    user-agent vary via warning www-authenticate x-aspnet-version x-aspnetmvc-version x-cache
    x-cache-hits x-cache-lookup x-cache-status x-content-type-options x-dns-prefetch-control
    x-download-options x-drupal-cache x-frame-options x-generator x-permitted-cross-domain-policies
    x-powered-by x-powered-cms x-proxy-cache x-redirect-by x-request-id x-robots-tag x-runtime
    x-served-by x-timer x-ua-compatible x-varnish x-xss-protection
    cf-ray cf-cache-status cf-mitigated eo-log-uuid eo-cache-status ali-swift-global-savetime
    x-swift-savetime x-swift-cachetime eagleid x-amz-cf-id x-amz-cf-pop fastly-debug-digest
    x-azure-ref x-ws-request-id x-nws-log-uuid""".split()
)
PLAIN_PREFIX = ("access-control-", "cross-origin-", "x-ratelimit-", "ratelimit")
COOKIE_ATTRS = {
    "path": "Path",
    "domain": "Domain",
    "max-age": "Max-Age",
    "expires": "Expires",
    "samesite": "SameSite",
    "priority": "Priority",
    "secure": "Secure",
    "httponly": "HttpOnly",
    "partitioned": "Partitioned",
}


def _text(value, size=MAX_VALUE):
    value = re.sub(r"[\x00-\x1f\x7f]", " ", str(value)).strip()
    return value if len(value) <= size else value[: size - 1] + "…"


def redact_path(path):
    """Keep the path and parameter names, hide parameter values and fragments."""
    path = str(path).split("#", 1)[0]
    base, mark, query = path.partition("?")
    if not mark:
        return _text(base, 300)
    pairs = []
    for pair in query.split("&")[:20]:
        name, eq, value = pair.partition("=")
        shown = value if SENTINEL.fullmatch(value) else HIDDEN
        pairs.append(_text(name, 60) + (eq and "=" + shown))
    return _text(base + "?" + "&".join(pairs), 400)


def scrub(value):
    value = _text(value, 2000)
    value = re.sub(r"(?i)(https?://)[^/\s@]*@", r"\1" + HIDDEN + "@", value)
    value = re.sub(r"(?i)'nonce-[^']*'", f"'nonce-{HIDDEN}'", value)
    value = re.sub(r"eyJ[\w-]{6,}\.[\w-]+(?:\.[\w-]*)?", HIDDEN, value)
    value = re.sub(r"([?&][^=&\s\"'<>;,]{1,60}=)[^&\s\"'<>;,]*", r"\1" + HIDDEN, value)
    value = re.sub(
        r"(?i)([A-Za-z0-9_.-]*(?:bearer|basic|token|password|passwd|secret|api[_-]?key|session(?:id)?))(\s*[=:]\s*|\s+)[^\s;,\"']{4,}",
        r"\1\2" + HIDDEN,
        value,
    )
    return _text(value)


def redact_cookie(value):
    """Name and protective attributes only; the value is never kept."""
    parts = [p.strip() for p in str(value).split(";")]
    name = _text(parts[0].partition("=")[0], 60) or "cookie"
    out = [f"{name}={HIDDEN}"]
    for part in parts[1:12]:
        key, eq, val = part.partition("=")
        label = COOKIE_ATTRS.get(key.strip().lower())
        if label:
            out.append(label + (eq and "=" + _text(val, 80)))
    return "; ".join(out)


def redact_header(name, value):
    low = str(name).lower()
    if low == "set-cookie":
        return redact_cookie(value)
    probe_value = str(value).strip()
    probe_ip = probe_value[4:] if probe_value.startswith("for=") else probe_value
    if SENTINEL.fullmatch(probe_value) or probe_ip in INTERNAL_PROBE_IPS:
        return str(value).strip()
    if low in PLAIN or low.startswith(PLAIN_PREFIX):
        return scrub(value)
    return f"已隐藏（{len(str(value))} 字符）"


def redact_headers(pairs):
    result = []
    for name, value in pairs:
        if len(result) >= MAX_HEADERS:
            result.append(["…", "其余响应头未记录"])
            break
        result.append([_text(name, 80), redact_header(name, value)])
    return result


def describe(exc):
    """Short operator-facing reason. Never echoes response content."""
    if isinstance(exc, ssl.SSLCertVerificationError):
        return {
            10: "证书已过期",
            18: "证书为自签名",
            19: "证书链包含自签名证书",
            20: "证书颁发者不受信任",
            62: "证书域名不匹配",
            64: "证书 IP 不匹配",
        }.get(exc.verify_code, "证书验证失败")
    if isinstance(exc, ssl.SSLError):
        return "TLS 握手失败"
    if isinstance(exc, socket.gaierror):
        return "DNS 解析失败"
    if isinstance(exc, TimeoutError):
        return "连接或读取超时"
    if isinstance(exc, ConnectionRefusedError):
        return "连接被拒绝"
    if isinstance(exc, (ConnectionResetError, BrokenPipeError, http.client.RemoteDisconnected)):
        return "连接被对端关闭"
    if isinstance(exc, http.client.HTTPException):
        return "响应不符合 HTTP 协议"
    if isinstance(exc, ValueError) and not isinstance(exc, UnicodeError):
        return _text(exc, 80)
    return "连接或协议异常"


def _certificate(cert):
    if not isinstance(cert, dict):
        return {}

    def names(field):
        flat = {}
        for group in cert.get(field) or ():
            for key, value in group:
                flat.setdefault(key, value)
        return _text(flat.get("organizationName") or flat.get("commonName") or "", 100)

    result = {"issuer": names("issuer"), "subject": names("subject")}
    for field, key in (("notBefore", "from"), ("notAfter", "until")):
        try:
            result[key] = int(ssl.cert_time_to_seconds(cert[field]))
        except (KeyError, TypeError, ValueError):
            continue
    return result


class Trace:
    """Collects one exchange as it happens. Safe to abandon at any point."""

    def __init__(self, method, path, scheme="https", host=""):
        self._begin = self._last = time.monotonic()
        self.data = {
            "method": method,
            "path": redact_path(path),
            "scheme": scheme,
            "host": _text(host, 255),
            "timing": {},
        }

    def lap(self, name):
        moment = time.monotonic()
        self.data["timing"][name] = round((moment - self._last) * 1000, 1)
        self._last = moment

    def connected(self, sock):
        self.lap("connect")
        peer = sock.getpeername()
        if isinstance(peer, tuple) and len(peer) >= 2:
            self.data["peer"] = {"ip": str(peer[0]), "port": peer[1]}

    def secured(self, sock):
        self.lap("tls")
        version, cipher = sock.version(), sock.cipher()
        info = {}
        if isinstance(version, str):
            info["version"] = version
        if isinstance(cipher, tuple) and cipher:
            info["cipher"] = str(cipher[0])
        info.update(_certificate(sock.getpeercert()))
        self.data["tls"] = info

    def request(self, headers, body=b""):
        # http.client adds Accept-Encoding and, for a body, Content-Length itself.
        names = {str(k).lower() for k in headers}
        sent = list(headers.items())
        if "accept-encoding" not in names:
            sent.append(("Accept-Encoding", "identity"))
        if body:
            sent.append(("Content-Length", len(body)))
        self.data["request"] = {
            "headers": redact_headers(sent),
            "bytes": len(body or b""),
        }
        self._last = time.monotonic()

    def response(self, resp):
        self.lap("ttfb")
        reason = getattr(resp, "reason", "")
        status = resp.status
        self.data["response"] = {
            "status": status if isinstance(status, int) else 0,
            "reason": _text(reason, 60) if isinstance(reason, str) else "",
            "http": {10: "1.0", 11: "1.1"}.get(resp.version)
            if isinstance(resp.version, int)
            else None,
            "headers": redact_headers(resp.getheaders()),
        }

    def body(self, size, limit, text=""):
        self.lap("download")
        preview = ""
        response = self.data.get("response") or {}
        if text and response.get("status") == 200:
            preview = scrub(text)[:1200]
        self.data["response"].update(bytes=size, truncated=size >= limit, preview=preview)

    def fail(self, exc):
        self.data["error"] = describe(exc)

    def finish(self):
        self.data["timing"]["total"] = round((time.monotonic() - self._begin) * 1000, 1)
        return self.data
