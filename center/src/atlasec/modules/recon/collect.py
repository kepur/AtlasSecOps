"""Authorized surface & lateral-information reconnaissance (L2, read-only).

Collects leads instead of claiming vulnerabilities:

* root page metadata: status, title, server / powered-by / CDN headers, tech hints
* endpoints and parameter names linked from the root HTML / inline scripts
* same-site JS files (bounded) → additional endpoint paths + related hostnames
* passive Certificate Transparency (crt.sh) names for the same site
* page links to other same-site hostnames (never fetched or auto-scanned)

Every discovered hostname and endpoint is an ``unreviewed`` candidate. This
module never expands the authorization scope: uncatalogued hosts are recorded,
not requested; only the authorized target host and its same-host static JS are
fetched. No authentication is used and no credentials are read or stored.
"""

from __future__ import annotations

import json
import re
from html.parser import HTMLParser
from urllib.parse import quote, urljoin, urlsplit

MAX_JS = 6
PLAN_REQUESTS = 1 + MAX_JS
MAX_BODY_BYTES = 512 * 1024
MAX_ENDPOINTS = 120
MAX_RELATED_HOSTS = 60
MAX_CT_NAMES = 100
MAX_FORMS = 30
MAX_FORM_PARAMS = 20
CT_TIMEOUT = 5
CT_MAX_BYTES = 1024 * 1024
CT_URL = "https://crt.sh/?q=%25.{domain}&output=json"
STATIC_EXT = (
    ".js", ".mjs", ".css", ".map", ".png", ".jpg", ".jpeg", ".gif", ".svg",
    ".ico", ".webp", ".woff", ".woff2", ".ttf", ".eot", ".mp4", ".mp3",
)
_SAFE_PATH = re.compile(r"^/[A-Za-z0-9_\-./~%{}:=]{1,180}$")
_QUOTED = re.compile(r"""["'`]([^"'`\s<>]{1,400})["'`]""")
_ABS_URL = re.compile(r"""https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{2,300}""")
_HOST_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)*"
    r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$"
)
_HEADERS_OF_INTEREST = (
    "server", "x-powered-by", "via", "cf-ray", "content-type",
    "x-generator", "x-aspnet-version",
)
_TECH_HINTS = (
    ("cloudflare", ("server", "cf-ray")),
    ("nginx", ("server", "x-powered-by")),
    ("apache", ("server",)),
    ("openresty", ("server",)),
    ("iis", ("server",)),
    ("tomcat", ("server",)),
    ("edgeone", ("server", "via")),
    ("akamai", ("server", "via")),
    ("fastly", ("server", "via")),
    ("cloudfront", ("server", "via")),
    ("php", ("x-powered-by",)),
    ("asp.net", ("x-powered-by", "x-aspnet-version")),
    ("python", ("x-powered-by", "server")),
    ("java", ("x-powered-by", "server")),
)


class _PageParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.title = ""
        self.generator = ""
        self.links = []
        self.scripts = []
        self.inline_scripts = []
        self.forms = []
        self._in_title = False
        self._in_script = False
        self._script_buf = []

    def handle_starttag(self, tag, attrs):
        data = {str(k).lower(): (v or "") for k, v in attrs}
        if tag == "title":
            self._in_title = True
        elif tag in ("a", "link") and data.get("href"):
            self.links.append(data["href"])
        elif tag == "script":
            if data.get("src"):
                self.scripts.append(data["src"])
            else:
                self._in_script = True
                self._script_buf = []
        elif tag == "form":
            self.forms.append(
                {
                    "action": data.get("action") or "",
                    "method": (data.get("method") or "get").lower()[:8],
                    "params": [],
                }
            )
        elif tag in ("input", "select", "textarea") and data.get("name"):
            if self.forms and len(self.forms[-1]["params"]) < MAX_FORM_PARAMS:
                self.forms[-1]["params"].append(data["name"][:60])
        elif tag == "meta" and str(data.get("name", "")).lower() == "generator":
            self.generator = (data.get("content") or "")[:160]

    def handle_data(self, data):
        if self._in_title:
            self.title += data
        if self._in_script:
            self._script_buf.append(data)

    def handle_endtag(self, tag):
        if tag == "title":
            self._in_title = False
        elif tag == "script" and self._in_script:
            self._in_script = False
            text = "".join(self._script_buf)
            if text.strip():
                self.inline_scripts.append(text[:MAX_BODY_BYTES])
            self._script_buf = []


def _valid_host(host):
    host = str(host or "").strip().lower().rstrip(".")
    if not host or not _HOST_RE.fullmatch(host) or ".." in host:
        return ""
    return host


def _root_domain(host):
    host = _valid_host(host)
    if not host:
        return ""
    labels = host.split(".")
    if len(labels) <= 2:
        return host
    # Conservative active-scan scope boundary: registrable-looking last two labels.
    return ".".join(labels[-2:])


def _same_site(host, site_root):
    host = _valid_host(host)
    if not host or not site_root:
        return False
    return host == site_root or host.endswith("." + site_root)


def normalize_endpoint(path):
    """Return a query-less, fragment-less safe relative path or ''."""
    value = str(path or "").strip()
    if not value:
        return ""
    value = value.split("#", 1)[0].split("?", 1)[0]
    if not value.startswith("/"):
        return ""
    if "//" in value or "/../" in value or "/./" in value or value.endswith("/.."):
        return ""
    if not _SAFE_PATH.fullmatch(value):
        return ""
    return value[:180]


def _endpoint_like(path):
    if not path or path == "/":
        return False
    low = path.lower()
    return not any(low.endswith(ext) for ext in STATIC_EXT)


def _scan_embedded(text, base_host, site_root, endpoints, endpoint_sources, hosts, source):
    """Extract absolute/relative endpoint-like strings from HTML/JS text."""
    if not text:
        return
    candidates = set(_QUOTED.findall(text)) | set(_ABS_URL.findall(text))
    base_url = f"https://{base_host}/"
    for raw in candidates:
        raw = raw.strip()
        if not raw or raw.startswith(("#", "javascript:", "mailto:", "tel:", "data:", "blob:")):
            continue
        if raw.startswith("/"):
            resolved = urlsplit(urljoin(base_url, raw))
        elif raw.startswith(("http://", "https://")):
            resolved = urlsplit(raw)
        else:
            continue
        if resolved.scheme not in ("http", "https"):
            continue
        host = _valid_host(resolved.hostname or "")
        if not host:
            continue
        if host == base_host:
            path = normalize_endpoint(resolved.path)
            if _endpoint_like(path) and len(endpoints) < MAX_ENDPOINTS:
                endpoints.add(path)
                endpoint_sources.setdefault(path, set()).add(source)
        elif _same_site(host, site_root) and host != base_host and len(hosts) < MAX_RELATED_HOSTS:
            hosts.setdefault(host, set()).add(source)


def analyze_html(html, base_url):
    """Pure HTML analysis: links, scripts, forms, endpoints, same-site hosts."""
    text = str(html or "")
    base = urlsplit(base_url if "://" in str(base_url) else "https://" + str(base_url))
    base_host = _valid_host(base.hostname or "")
    site_root = _root_domain(base_host)
    parser = _PageParser()
    try:
        parser.feed(text[:MAX_BODY_BYTES])
        parser.close()
    except Exception:  # noqa: BLE001 - malformed HTML still yields partial results
        pass
    endpoints, endpoint_sources, hosts = set(), {}, {}
    for value in parser.links + parser.scripts:
        _scan_embedded('"' + value + '"', base_host, site_root, endpoints, endpoint_sources, hosts, "html")
    for script in parser.inline_scripts:
        _scan_embedded(script, base_host, site_root, endpoints, endpoint_sources, hosts, "inline_js")
    forms = []
    for form in parser.forms[:MAX_FORMS]:
        action = form.get("action") or ""
        if action:
            _scan_embedded(
                '"' + action + '"', base_host, site_root,
                endpoints, endpoint_sources, hosts, "form",
            )
        forms.append(
            {
                "action": (urlsplit(urljoin(base_url, action)).path or "/")[:160],
                "method": form.get("method") or "get",
                "params": list(dict.fromkeys(form.get("params") or []))[:MAX_FORM_PARAMS],
            }
        )
    js_paths, seen_js = [], set()
    for raw in parser.scripts:
        resolved = urlsplit(urljoin(base_url, raw))
        if resolved.scheme not in ("http", "https"):
            continue
        if _valid_host(resolved.hostname or "") != base_host:
            continue
        path = normalize_endpoint(resolved.path)
        if path and path not in seen_js:
            seen_js.add(path)
            js_paths.append(path)
        if len(js_paths) >= MAX_JS:
            break
    title = re.sub(r"\s+", " ", parser.title).strip()[:160]
    return {
        "title": title,
        "generator": parser.generator,
        "endpoints": sorted(endpoints),
        "endpoint_sources": {k: sorted(v) for k, v in endpoint_sources.items()},
        "related_hosts": {
            host: sorted(srcs) for host, srcs in hosts.items() if host != base_host
        },
        "forms": forms,
        "js_paths": js_paths,
    }


def detect_tech(headers):
    lowered = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
    out, seen = [], set()
    for name, sources in _TECH_HINTS:
        for source in sources:
            value = lowered.get(source, "")
            if value and name in value.lower():
                if name not in seen:
                    seen.add(name)
                    out.append({"name": name, "evidence": f"{source}: {value[:100]}"})
                break
    return out


def ct_lookup(domain, fetcher=None):
    """Passive crt.sh lookup for same-site hostnames. Never resolves or probes them."""
    site_root = _root_domain(domain)
    if not site_root:
        return {"state": "not_tested", "source": "crt.sh", "domains": []}
    fetcher = fetcher or _default_ct_fetch
    url = CT_URL.format(domain=quote(site_root, safe="."))
    try:
        text = fetcher(url)
        if isinstance(text, bytes):
            text = text[:CT_MAX_BYTES].decode("utf-8", "replace")
        text = str(text or "")[:CT_MAX_BYTES]
        rows = json.loads(text or "[]")
        if not isinstance(rows, list):
            raise ValueError("ct_shape")
    except Exception as exc:  # noqa: BLE001 - passive lookup is optional enrichment
        return {
            "state": "not_available",
            "source": "crt.sh",
            "domains": [],
            "reason": type(exc).__name__,
        }
    names = set()
    for row in rows[:500]:
        if not isinstance(row, dict):
            continue
        for field in ("name_value", "common_name"):
            value = str(row.get(field) or "")
            for piece in value.splitlines():
                host = _valid_host(piece.strip().lower().lstrip("*."))
                if host and _same_site(host, site_root):
                    names.add(host)
                if len(names) >= MAX_CT_NAMES:
                    break
            if len(names) >= MAX_CT_NAMES:
                break
        if len(names) >= MAX_CT_NAMES:
            break
    return {
        "state": "observed",
        "source": "crt.sh",
        "domains": sorted(names)[:MAX_CT_NAMES],
    }


def _default_ct_fetch(url):
    import requests

    response = requests.get(
        url,
        timeout=CT_TIMEOUT,
        headers={"User-Agent": "AtlasSecOps-Recon/1.0 (+authorized surface recon)"},
    )
    response.raise_for_status()
    return response.text[:CT_MAX_BYTES]


def ct_crt_sh(url):
    """Default passive Certificate Transparency fetcher (injectable in tests)."""
    return _default_ct_fetch(url)


def collect_surface(prober, target, ct_fetcher=None, max_js=MAX_JS):
    """Run bounded read-only recon on the authorized target host.

    ``prober`` is the existing L2 ``lab.Prober`` (gate already checked by the
    caller) and lends its scan-log observer. ``ct_fetcher`` is injectable for
    tests; it only requests public Certificate Transparency data, never the
    discovered hostnames.
    """
    raw = str(target or "").strip()
    if "://" not in raw:
        raw = "https://" + raw
    parsed = urlsplit(raw)
    base_host = _valid_host(parsed.hostname or "")
    if not base_host or parsed.scheme not in ("http", "https"):
        raise ValueError("侦察目标无效")
    base_url = f"{parsed.scheme}://{parsed.netloc}/"
    site_root = _root_domain(base_host)

    root_spec = {
        "method": "GET", "path": "/", "query": {}, "form": None, "json": None,
        "headers": {}, "stage": "recon", "note": "横向侦察 · 首页/响应头/页面线索",
    }
    root = prober.send(root_spec)
    html = str(root.get("body") or "")
    page = analyze_html(html, base_url)
    endpoints = set(page["endpoints"])
    endpoint_sources = {k: set(v) for k, v in page["endpoint_sources"].items()}
    hosts = {k: set(v) for k, v in page["related_hosts"].items()}
    headers = {str(k).lower(): str(v)[:200] for k, v in (root.get("headers") or {}).items()}
    selected_headers = {
        name: headers[name][:160] for name in _HEADERS_OF_INTEREST if name in headers
    }
    tech = detect_tech(headers)
    if page.get("generator"):
        tech.append({"name": "meta-generator", "evidence": page["generator"][:100]})
    if page.get("title"):
        tech.append({"name": "title", "evidence": page["title"][:100]})

    js_files = []
    for js_path in page["js_paths"][: max(0, min(int(max_js), MAX_JS))]:
        js_spec = {
            "method": "GET", "path": js_path, "query": {}, "form": None, "json": None,
            "headers": {}, "stage": "recon", "note": f"横向侦察 · JS 端点提取 {js_path}",
        }
        try:
            js_resp = prober.send(js_spec)
        except Exception as exc:  # noqa: BLE001 - one failed static asset is not fatal
            if type(exc).__name__ == "ProbeStop":
                raise
            js_files.append({"path": js_path, "status": None, "bytes": 0, "endpoint_count": 0})
            continue
        js_body = str(js_resp.get("body") or "")
        before = len(endpoints)
        _scan_embedded(js_body, base_host, site_root, endpoints, endpoint_sources, hosts, "js")
        js_files.append(
            {
                "path": js_path,
                "status": js_resp.get("status"),
                "bytes": len(js_body),
                "endpoint_count": max(0, len(endpoints) - before),
            }
        )

    ct = ct_lookup(base_host, ct_fetcher) if ct_fetcher is not None else {
        "state": "not_tested", "source": "crt.sh", "domains": []
    }
    for name in ct.get("domains") or []:
        if name and name != base_host and len(hosts) < MAX_RELATED_HOSTS:
            hosts.setdefault(name, set()).add("ct")
    related_hosts = [
        {"host": host, "sources": sorted(sources), "relation": "same_site", "state": "unreviewed"}
        for host, sources in sorted(hosts.items())
        if host != base_host
    ][:MAX_RELATED_HOSTS]
    endpoint_sources = {
        path: sorted(srcs) for path, srcs in endpoint_sources.items() if path in endpoints
    }
    ordered_endpoints = sorted(endpoints)[:MAX_ENDPOINTS]
    info = {
        "host": base_host,
        "site_root": site_root,
        "root": {
            "status": root.get("status"),
            "length": len(html),
            "title": page.get("title", ""),
            "server": selected_headers.get("server", ""),
            "powered_by": selected_headers.get("x-powered-by", ""),
            "content_type": selected_headers.get("content-type", ""),
        },
        "headers": selected_headers,
        "tech": tech[:30],
        "endpoints": ordered_endpoints,
        "endpoint_sources": {p: endpoint_sources.get(p, []) for p in ordered_endpoints},
        "related_hosts": related_hosts,
        "forms": page["forms"][:MAX_FORMS],
        "js_files": js_files,
        "ct": ct,
        "counts": {
            "endpoints": len(ordered_endpoints),
            "related_hosts": len(related_hosts),
            "forms": len(page["forms"][:MAX_FORMS]),
            "js_files": len(js_files),
            "tech": len(tech[:30]),
            "ct_names": len(ct.get("domains") or []),
        },
        "limits": {
            "max_js": MAX_JS, "max_endpoints": MAX_ENDPOINTS,
            "max_related_hosts": MAX_RELATED_HOSTS, "read_only": True,
            "auto_expanded_scope": False,
        },
    }
    return info


def summary_text(info):
    counts = (info or {}).get("counts") or {}
    parts = [
        f"首页 HTTP {(info or {}).get('root', {}).get('status')}",
        f"技术线索 {counts.get('tech', 0)}",
        f"端点 {counts.get('endpoints', 0)}",
        f"横向候选主机 {counts.get('related_hosts', 0)}",
        f"JS {counts.get('js_files', 0)}",
        f"表单 {counts.get('forms', 0)}",
    ]
    tech_names = [str(t.get("name")) for t in (info or {}).get("tech") or [] if t.get("name")]
    if tech_names:
        parts.append("技术 " + "、".join(tech_names[:5]))
    examples = list((info or {}).get("endpoints") or [])[:4]
    if examples:
        parts.append("示例端点 " + "、".join(examples))
    host_examples = [h.get("host", "") for h in (info or {}).get("related_hosts") or []][:4]
    if host_examples:
        parts.append("示例主机 " + "、".join(host_examples))
    return " · ".join(parts)[:300]
