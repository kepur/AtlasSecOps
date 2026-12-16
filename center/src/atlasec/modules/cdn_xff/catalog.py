"""Catalog of common CDN providers and admin-managed CDN edge nodes for trusted proxy onboarding and authorized lab virtual-DNS binding."""

import ipaddress
import json
import re

from atlasec.modules.monitors.checks import public_ip
from atlasec.modules.assets.projects import InputError
from atlasec.core.db import audit, clean, dump, now, rows

HOST_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)*"
    r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$"
)
HEADER_NAME = re.compile(r"^[A-Za-z0-9-]{1,40}$")

CDN_PRESETS = [
    {
        "vendor": "cloudflare",
        "label": "Cloudflare",
        "headers": ["CF-Connecting-IP", "CF-Connection-IP", "True-Client-IP"],
        "host_hint": "*.cdn.cloudflare.net",
        "cidrs": "173.245.48.0/20, 103.21.244.0/22, 103.22.200.0/22, 103.31.4.0/22, 141.101.64.0/18, 108.162.192.0/18, 190.93.240.0/20, 188.114.96.0/20, 197.234.240.0/22, 198.41.128.0/17, 162.158.0.0/15, 104.16.0.0/13, 104.24.0.0/14, 172.64.0.0/13, 131.0.72.0/22",
    },
    {
        "vendor": "edgeone",
        "label": "腾讯云 EdgeOne",
        "headers": ["EO-Connecting-IP", "EO-Client-IP", "X-Forwarded-For"],
        "host_hint": "*.eo.dnse.com",
        "cidrs": "",
    },
    {
        "vendor": "aliyun",
        "label": "阿里云 CDN / DCDN",
        "headers": ["Ali-CDN-Real-IP", "X-Forwarded-For"],
        "host_hint": "*.kunlun.com",
        "cidrs": "",
    },
    {
        "vendor": "akamai",
        "label": "Akamai",
        "headers": ["True-Client-IP", "X-Forwarded-For"],
        "host_hint": "*.edgesuite.net",
        "cidrs": "",
    },
    {
        "vendor": "fastly",
        "label": "Fastly",
        "headers": ["Fastly-Client-IP", "X-Forwarded-For"],
        "host_hint": "*.fastly.net",
        "cidrs": "23.235.32.0/20, 43.249.72.0/22, 103.244.50.0/24, 103.245.222.0/23, 103.245.224.0/24, 104.156.80.0/20, 140.248.64.0/18, 140.248.128.0/17, 146.75.0.0/17, 151.101.0.0/16, 157.52.64.0/18, 167.82.0.0/17, 167.82.128.0/20, 167.82.160.0/20, 167.82.224.0/20, 172.111.64.0/18, 185.31.16.0/22, 199.27.72.0/21, 199.232.0.0/16",
    },
    {
        "vendor": "cloudfront",
        "label": "AWS CloudFront",
        "headers": ["CloudFront-Viewer-Address", "X-Forwarded-For"],
        "host_hint": "*.cloudfront.net",
        "cidrs": "",
    },
    {
        "vendor": "imperva",
        "label": "Imperva",
        "headers": ["Incap-Client-IP", "X-Forwarded-For"],
        "host_hint": "*.impervadns.net",
        "cidrs": "",
    },
    {
        "vendor": "gcore",
        "label": "Gcore",
        "headers": ["X-Forwarded-For"],
        "host_hint": "*.gcdn.co",
        "cidrs": "",
    },
    {
        "vendor": "bunny",
        "label": "Bunny CDN",
        "headers": ["X-Real-IP", "X-Forwarded-For"],
        "host_hint": "*.b-cdn.net",
        "cidrs": "",
    },
    {
        "vendor": "cdn77",
        "label": "CDN77",
        "headers": ["X-Forwarded-For"],
        "host_hint": "*.cdn77.org",
        "cidrs": "",
    },
    {
        "vendor": "keycdn",
        "label": "KeyCDN",
        "headers": ["X-Forwarded-For"],
        "host_hint": "*.kxcdn.com",
        "cidrs": "",
    },
    {
        "vendor": "cachefly",
        "label": "CacheFly",
        "headers": ["X-Forwarded-For"],
        "host_hint": "*.cachefly.net",
        "cidrs": "",
    },
    {
        "vendor": "azure",
        "label": "Azure Front Door / CDN",
        "headers": ["X-Azure-ClientIP", "X-Azure-SocketIP"],
        "host_hint": "*.azurefd.net",
        "cidrs": "",
    },
    {
        "vendor": "huawei",
        "label": "华为云 CDN",
        "headers": ["Cdn-Src-Ip", "X-Forwarded-For"],
        "host_hint": "*.cdnhwc1.com",
        "cidrs": "",
    },
    {
        "vendor": "wangsu",
        "label": "网宿 CDN",
        "headers": ["Cdn-Src-Ip", "WS-Real-IP", "X-Forwarded-For"],
        "host_hint": "*.wscdns.com",
        "cidrs": "",
    },
]
PRESETS_BY_VENDOR = {p["vendor"]: p for p in CDN_PRESETS}


def _parse_headers(raw, vendor):
    preset = PRESETS_BY_VENDOR.get(vendor)
    if isinstance(raw, list):
        items = [str(x).strip() for x in raw if str(x).strip()]
    elif isinstance(raw, str):
        items = [s.strip() for s in re.split(r"[\s,，]+", raw) if s.strip()]
    else:
        items = []
    if not items and preset:
        items = list(preset["headers"])
    if not items:
        items = ["X-Forwarded-For"]
    if len(items) > 4 or any(not HEADER_NAME.fullmatch(h) for h in items):
        raise InputError("真实 IP 请求头格式无效（最多 4 个）")
    return list(dict.fromkeys(items))


def _validate_connect_ip(raw):
    val = (raw or "").strip()
    if not val:
        return ""
    try:
        ip_obj = ipaddress.ip_address(val)
    except ValueError as exc:
        raise InputError("虚拟 DNS 节点 IP 格式无效") from exc
    if not public_ip(ip_obj):
        raise InputError("节点 IP 须为合法公网地址，禁止填写内网/回环地址")
    return str(ip_obj)


def _validate_host(raw):
    val = (raw or "").strip().lower().rstrip(".")
    if not val:
        return ""
    if not HOST_RE.fullmatch(val):
        raise InputError("节点域名格式无效")
    return val


def _validate_cidrs(raw):
    val = (raw or "").strip()
    if not val:
        return ""
    parts = [s for s in re.split(r"[\s,，]+", val) if s]
    if len(parts) > 128:
        raise InputError("参考网段最多 128 个")
    out = []
    for p in parts:
        try:
            net = ipaddress.ip_network(p, strict=False)
        except ValueError as exc:
            raise InputError(f"参考网段无效：{p}") from exc
        if net.prefixlen == 0:
            raise InputError("禁止信任 0.0.0.0/0 或全网段")
        out.append(str(net))
    return ", ".join(dict.fromkeys(out))


def _decode(row):
    item = dict(row)
    try:
        item["headers"] = json.loads(item.get("headers") or "[]")
    except ValueError:
        item["headers"] = ["X-Forwarded-For"]
    item["enabled"] = bool(item.get("enabled", 1))
    preset = PRESETS_BY_VENDOR.get(item.get("vendor", ""))
    item["vendorLabel"] = preset["label"] if preset else "自定义 CDN"
    return item


def list_nodes(db, project="", enabled_only=False):
    where = "WHERE 1"
    args = []
    if project:
        where += " AND (project='' OR project=?)"
        args.append(project)
    if enabled_only:
        where += " AND enabled=1"
    data = rows(
        db,
        f"SELECT * FROM cdn_nodes {where} ORDER BY (project!='') DESC, id DESC LIMIT 100",
        args,
    )
    return [_decode(r) for r in data]


def active_for_profile(db, project=""):
    return list_nodes(db, project=project, enabled_only=True)[:8]


def save(db, actor, b):
    if b.get("delete"):
        nid = int(b["delete"])
        if not db.execute("DELETE FROM cdn_nodes WHERE id=?", (nid,)).rowcount:
            raise InputError("CDN 节点不存在")
        audit(db, actor, f"删除 CDN 节点 #{nid}")
        return {"ok": True, "deleted": nid}

    if b.get("toggle"):
        nid = int(b["toggle"])
        cur = db.execute("SELECT enabled, name FROM cdn_nodes WHERE id=?", (nid,)).fetchone()
        if not cur:
            raise InputError("CDN 节点不存在")
        nxt = 0 if cur["enabled"] else 1
        db.execute("UPDATE cdn_nodes SET enabled=? WHERE id=?", (nxt, nid))
        audit(db, actor, f"{'启用' if nxt else '停用'} CDN 节点 #{nid} ({cur['name']})")
        return {"ok": True, "id": nid, "enabled": bool(nxt)}

    vendor = clean(str(b.get("vendor") or "custom").lower(), 40) or "custom"
    preset = PRESETS_BY_VENDOR.get(vendor)
    name = clean(str(b.get("name") or (preset["label"] if preset else "")), 80)
    if not name:
        raise InputError("请填写 CDN 节点名称")
    project = clean(str(b.get("project") or ""), 100)
    connect_ip = _validate_connect_ip(b.get("connect_ip", ""))
    node_host = _validate_host(b.get("node_host", ""))
    if not connect_ip and not node_host:
        raise InputError("请至少填写「节点公网 IP（虚拟 DNS）」或「节点 CNAME/Host」之一")
    headers = _parse_headers(b.get("headers"), vendor)
    cidrs = _validate_cidrs(b.get("cidr_refs") or (preset["cidrs"] if preset and b.get("use_preset_cidrs") else ""))
    nid = db.execute(
        """INSERT INTO cdn_nodes(project,vendor,name,node_host,connect_ip,headers,cidr_refs,enabled,actor,ts)
           VALUES(?,?,?,?,?,?,?,1,?,?)""",
        (project, vendor, name, node_host, connect_ip, dump(headers), cidrs, actor, now()),
    ).lastrowid
    audit(db, actor, f"添加 CDN 节点 #{nid} · {name} ({connect_ip or node_host})")
    return {"ok": True, "id": nid}
