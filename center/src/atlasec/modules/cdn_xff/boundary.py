"""Boundary variants for the authorized boundary × payload cross-scan (L2, read-only).

Pure planning / verdict helpers — no DB, no network. A *boundary variant* is one
request-level change set (Host header / virtual-DNS node binding / forged
forwarding header) that is meant to be applied to the SAME request that carries
a detection payload (injection parameter or an approved CVE detect payload).

Only the common host-header labels and RFC1918/loopback probe addresses are
generated; no network is scanned, no host is resolved here. The caller
(web_audit.cross) re-checks the authorization gate and the public-address guard
before every send, and only marks a variant a bypass when the baseline was
blocked (401/403) and the variant flipped to 2xx/3xx, or when the injected
address was echoed by the response.
"""

from __future__ import annotations

import ipaddress
from urllib.parse import urlsplit

# Common virtual-host labels: generic, app, admin, api, static, infra, region.
# Order matters: the cap takes the most common labels first.
VHOST_LABELS = (
    ("www", "站点"),
    ("api", "API"),
    ("h5", "H5"),
    ("m", "移动端"),
    ("mobile", "移动端"),
    ("admin", "管理后台"),
    ("manage", "管理"),
    ("manager", "管理"),
    ("portal", "门户"),
    ("app", "应用"),
    ("web", "Web"),
    ("static", "静态资源"),
    ("assets", "资源"),
    ("cdn", "CDN"),
    ("img", "图片"),
    ("file", "文件"),
    ("upload", "上传"),
    ("download", "下载"),
    ("gateway", "网关"),
    ("gw", "网关"),
    ("api2", "API 备用"),
    ("open", "开放平台"),
    ("passport", "统一认证"),
    ("sso", "单点登录"),
    ("auth", "认证"),
    ("user", "用户中心"),
    ("vip", "会员"),
    ("pay", "支付"),
    ("oa", "OA"),
    ("erp", "ERP"),
    ("crm", "CRM"),
    ("console", "控制台"),
    ("ops", "运维"),
    ("monitor", "监控"),
    ("status", "状态"),
    ("docs", "文档"),
    ("help", "帮助"),
    ("support", "支持"),
    ("mail", "邮件"),
    ("blog", "博客"),
    ("shop", "商城"),
    ("mall", "商城"),
    ("live", "直播"),
    ("chat", "客服"),
    ("wiki", "维基"),
    ("vpn", "VPN"),
    ("ns", "DNS"),
    ("www2", "站点备用"),
    ("old", "旧版"),
    ("beta", "灰度"),
    ("pre", "预发"),
    ("staging", "预发"),
    ("stage", "预发"),
    ("test", "测试"),
    ("dev", "开发"),
    ("uat", "验收"),
    ("demo", "演示"),
    ("intranet", "内网"),
    ("internal", "内部"),
    ("git", "Git"),
    ("jenkins", "CI"),
    ("ci", "CI"),
    ("backup", "备份"),
    ("logs", "日志"),
    ("search", "搜索"),
    ("push", "推送"),
    ("msg", "消息"),
    ("cms", "内容"),
    ("partner", "合作伙伴"),
    ("edge", "边缘"),
    ("origin", "源站"),
    ("sandbox", "沙箱"),
)
_LABEL_SET = {label for label, _ in VHOST_LABELS}

# One or two representative addresses per private segment (never a full scan).
# The comment is the segment label exposed in reports.
INTERNAL_XFF_PROBES = (
    ("127.0.0.1", "loopback 127.0.0.0/8"),
    ("10.0.0.1", "RFC1918 10.0.0.0/8"),
    ("10.255.255.1", "RFC1918 10.0.0.0/8"),
    ("172.16.0.1", "RFC1918 172.16.0.0/12"),
    ("172.31.255.1", "RFC1918 172.16.0.0/12"),
    ("192.168.0.1", "RFC1918 192.168.0.0/16"),
    ("192.168.255.1", "RFC1918 192.168.0.0/16"),
)
# One representative per segment, used when a variant already varies another
# dimension (CDN node / secondary header) so the request budget stays bounded.
_SEGMENT_FIRST = {}
for _ip, _seg in INTERNAL_XFF_PROBES:
    _SEGMENT_FIRST.setdefault(_seg, _ip)
SEGMENT_PROBES = tuple((ip, seg) for seg, ip in _SEGMENT_FIRST.items())

PRIMARY_HEADERS = ("X-Forwarded-For", "X-Real-IP")
FORWARDING_HEADERS = (
    "X-Forwarded-For",
    "X-Real-IP",
    "CF-Connecting-IP",
    "True-Client-IP",
    "Fastly-Client-IP",
    "EO-Connecting-IP",
    "X-Azure-ClientIP",
)

MAX_VHOSTS = 64
MAX_NODES = 8
MAX_BYPASS_VARIANTS = 4
DEFAULT_MAX_VHOSTS = 32
DEFAULT_MAX_NODES = 2
DEFAULT_MAX_BYPASS_VARIANTS = 2

_HOST_RE_CHARS = set("abcdefghijklmnopqrstuvwxyz0123456789.-")


def _valid_host(value):
    value = str(value or "").strip().lower().rstrip(".")
    if not value or len(value) > 253 or ".." in value:
        return ""
    if any(ch not in _HOST_RE_CHARS for ch in value) or value.startswith(("-", ".")):
        return ""
    if value.endswith(("-", ".")):
        return ""
    return value


def base_host(target):
    """Hostname of the authorized target (URL or bare host)."""
    raw = str(target or "").strip()
    if "://" not in raw:
        raw = "https://" + raw
    try:
        host = urlsplit(raw).hostname or ""
    except ValueError:
        host = ""
    return _valid_host(host)


def vhost_root(host):
    """Root used to expand labels: strip a leading known label (www/api/...)."""
    host = _valid_host(host)
    labels = host.split(".")
    if len(labels) > 2 and labels[0] in _LABEL_SET:
        host = ".".join(labels[1:])
    return host


def vhost_hosts(host, max_vhosts=DEFAULT_MAX_VHOSTS):
    """Generate ``label.root`` hostnames in dictionary order, deduped, no base."""
    host = _valid_host(host)
    if not host:
        return []
    try:
        limit = max(1, min(int(max_vhosts), MAX_VHOSTS))
    except (TypeError, ValueError):
        limit = DEFAULT_MAX_VHOSTS
    root = vhost_root(host)
    out = []
    seen = {host}
    for label, title in VHOST_LABELS:
        candidate = f"{label}.{root}"
        if candidate in seen or len(candidate) > 253:
            continue
        seen.add(candidate)
        out.append({"host": candidate, "label": label, "title": title})
        if len(out) >= limit:
            break
    return out


def internal_xff_values():
    """Representative internal probe addresses with their segment labels."""
    return [{"ip": ip, "segment": seg} for ip, seg in INTERNAL_XFF_PROBES]


def _norm_node(node):
    node = node or {}
    host = _valid_host(node.get("host") or node.get("node_host") or "")
    raw_connect_ip = str(node.get("connect_ip") or "").strip()
    connect_ip = raw_connect_ip
    if connect_ip:
        try:
            parsed = ipaddress.ip_address(connect_ip)
            if not parsed.is_global or parsed.is_multicast or parsed.is_reserved or parsed.is_loopback:
                return None
            else:
                connect_ip = str(parsed)
        except ValueError:
            return None
    headers = node.get("headers") or ["X-Forwarded-For"]
    if isinstance(headers, str):
        headers = [h.strip() for h in headers.replace(",", " ").split() if h.strip()]
    first = next(
        (str(h) for h in headers if str(h) in FORWARDING_HEADERS),
        "X-Forwarded-For",
    )
    name = str(node.get("name") or host or connect_ip or "node")[:80]
    if not host and not connect_ip:
        return None
    return {
        "name": name,
        "host": host,
        "connect_ip": connect_ip,
        "connect_host": "" if connect_ip else host,
        "header": first,
    }


def _variant(kind, label, *, host="", connect_ip="", connect_host="", headers=None,
             segment="", xff_ip=""):
    return {
        "id": f"{kind}:{label}",
        "kind": kind,
        "label": label[:160],
        "host": host,
        "connect_ip": connect_ip,
        "connect_host": connect_host,
        "headers": dict(headers or {}),
        "segment": segment,
        "xff_ip": xff_ip,
    }


def generate_boundary_variants(
    target,
    nodes=None,
    *,
    max_vhosts=DEFAULT_MAX_VHOSTS,
    max_nodes=DEFAULT_MAX_NODES,
    include_vhost=True,
    include_internal=True,
):
    """Build the boundary variant set for one authorized target.

    Not a Cartesian product: this is only the *boundary discovery* set. A
    variant is later combined with payloads only after it proves a bypass.
    """
    host = base_host(target)
    if not host:
        return []
    variants = []
    seen = set()

    def add(item):
        key = (
            item["host"],
            item["connect_ip"],
            item["connect_host"],
            tuple(sorted(item["headers"].items())),
        )
        if key in seen:
            return
        seen.add(key)
        variants.append(item)

    if include_vhost:
        for row in vhost_hosts(host, max_vhosts):
            add(
                _variant(
                    "vhost",
                    f"Host {row['host']} ({row['title']})",
                    host=row["host"],
                )
            )
    if include_internal:
        for header in PRIMARY_HEADERS:
            for ip, segment in INTERNAL_XFF_PROBES:
                # X-Real-IP only needs one probe per segment.
                if header != "X-Forwarded-For" and ip not in {v for v, _ in SEGMENT_PROBES}:
                    continue
                add(
                    _variant(
                        "xff_internal",
                        f"{header}: {ip} ({segment})",
                        headers={header: ip},
                        segment=segment,
                        xff_ip=ip,
                    )
                )
        try:
            node_limit = max(0, min(int(max_nodes), MAX_NODES))
        except (TypeError, ValueError):
            node_limit = DEFAULT_MAX_NODES
        for raw in list(nodes or [])[:node_limit]:
            node = _norm_node(raw)
            if not node:
                continue
            common = dict(
                host=node["host"],
                connect_ip=node["connect_ip"],
                connect_host=node["connect_host"],
            )
            add(_variant("node", f"节点 {node['name']} · 仅绑定", **common))
            for ip, segment in SEGMENT_PROBES:
                add(
                    _variant(
                        "node_xff",
                        f"节点 {node['name']} · {node['header']}: {ip} ({segment})",
                        headers={node["header"]: ip},
                        segment=segment,
                        xff_ip=ip,
                        **common,
                    )
                )
    return variants


def apply_to_spec(spec, variant):
    """Apply a boundary variant to a lab.Prober request spec (same request)."""
    variant = variant or {}
    out = dict(spec)
    headers = dict(out.get("headers") or {})
    headers.update(variant.get("headers") or {})
    out["headers"] = headers
    if variant.get("host"):
        out["host"] = variant["host"]
    if variant.get("connect_ip"):
        out["connect_ip"] = variant["connect_ip"]
    if variant.get("connect_host"):
        out["connect_host"] = variant["connect_host"]
    return out


def to_cve_boundary(variant):
    """Transport fields for cve_probe.execute(boundary=...), plus trace labels."""
    variant = variant or {}
    return {
        "host": variant.get("host", ""),
        "connect_ip": variant.get("connect_ip", ""),
        "connect_host": variant.get("connect_host", ""),
        "headers": dict(variant.get("headers") or {}),
        "kind": variant.get("kind", ""),
        "label": variant.get("label", ""),
        "segment": variant.get("segment", ""),
        "xff_ip": variant.get("xff_ip", ""),
    }


def _reflects(response, needle):
    if not needle:
        return False
    if needle in str(response.get("body") or ""):
        return True
    return any(needle in str(v) for v in (response.get("headers") or {}).values())


def boundary_verdict(base, response, variant):
    """Judge ONE boundary variant against the baseline.

    Returns ``(state, evidence, bypass)``: state is "risk" | "review" | None and
    ``bypass`` is True only for a blocked→open flip or an echoed forged address.
    A variant that is 401/403 is normal blocking, never a finding.
    """
    variant = variant or {}
    status = response.get("status")
    if status is None:
        return None, "", False
    base_status = base.get("status")
    label = variant.get("label") or variant.get("kind") or "边界变体"
    ip = str(variant.get("xff_ip") or "")
    if ip and _reflects(response, ip):
        return (
            "risk",
            f"{label} · 响应回显伪造地址 {ip}，疑似信任边界/来源白名单被绕过",
            True,
        )
    if base_status in (401, 403) and 200 <= status < 400:
        return (
            "risk",
            f"{label} · 基线 HTTP {base_status} → 变体 HTTP {status}，疑似边界绕过",
            True,
        )
    if status in (401, 403):
        return None, "", False
    if status != base_status:
        return (
            "review",
            f"{label} · 响应状态 {base_status} → {status}，需人工确认",
            False,
        )
    base_len = len(str(base.get("body") or ""))
    resp_len = len(str(response.get("body") or ""))
    if abs(resp_len - base_len) >= 24:
        return (
            "review",
            f"{label} · 响应长度 {base_len} → {resp_len}，需人工确认",
            False,
        )
    return None, "", False
