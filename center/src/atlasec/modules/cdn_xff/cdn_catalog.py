"""Official CDN network catalog validation (v3 §8 / A5).

Only vendor-official HTTPS sources are accepted. Records must carry fetch time,
digest and expiry. CDN ranges are used for provenance classification, never as
scanning jump hosts.
"""

from __future__ import annotations

import hashlib
import ipaddress
import re
import time
from urllib.parse import urlsplit

# Public, unauthenticated lists published by the vendors themselves. "v4" is the
# primary address; a vendor that splits the families adds "v6". One without "v4"
# has no open list.
OFFICIAL_SOURCES = {
    "cloudflare": {
        "v4": "https://www.cloudflare.com/ips-v4",
        "v6": "https://www.cloudflare.com/ips-v6",
        "hosts": ("www.cloudflare.com", "cloudflare.com"),
    },
    # api.edgeone.ai/ips was retired by the vendor on 2026-07-31 and now answers
    # 0.0.0.0/0, so there is no list to fetch. Hosts stay valid for imports.
    "edgeone": {
        "hosts": ("api.edgeone.ai", "edgeone.ai", "cloud.tencent.com"),
    },
    "akamai": {
        "v4": "https://techdocs.akamai.com/property-manager/pdfs/akamai_ipv4_CIDRs.txt",
        "v6": "https://techdocs.akamai.com/property-manager/pdfs/akamai_ipv6_CIDRs.txt",
        "hosts": ("techdocs.akamai.com", "akamai.com", "www.akamai.com"),
    },
    "fastly": {
        "v4": "https://api.fastly.com/public-ip-list",
        "hosts": ("api.fastly.com", "fastly.com"),
    },
    "cloudfront": {
        "v4": "https://d7uri8nf7uskq.cloudfront.net/tools/list-cloudfront-ips",
        "hosts": ("d7uri8nf7uskq.cloudfront.net", "ip-ranges.amazonaws.com"),
    },
    "imperva": {
        "v4": "https://my.imperva.com/api/integration/v1/ips",
        "hosts": ("my.imperva.com",),
    },
    "gcore": {
        "v4": "https://api.gcore.com/cdn/public-ip-list",
        "hosts": ("api.gcore.com",),
    },
    "bunny": {
        "v4": "https://api.bunny.net/system/edgeserverlist",
        "v6": "https://api.bunny.net/system/edgeserverlist/ipv6",
        "hosts": ("api.bunny.net", "bunnycdn.com"),
    },
    "cdn77": {
        "v4": "https://prefixlists.tools.cdn77.com/public_lmax_prefixes.json",
        "hosts": ("prefixlists.tools.cdn77.com",),
    },
    "keycdn": {
        "v4": "https://www.keycdn.com/shield-prefixes.json",
        "hosts": ("www.keycdn.com",),
    },
    "cachefly": {
        "v4": "https://cachefly.cachefly.net/ips/rproxy.txt",
        "hosts": ("cachefly.cachefly.net",),
    },
}
DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")


class CatalogError(ValueError):
    pass


def official_source(vendor, key="v4"):
    source = OFFICIAL_SOURCES.get(vendor)
    if not source or key not in source:
        raise CatalogError("未知 CDN 厂商或地址族")
    return source[key]


def source_urls(vendor):
    source = OFFICIAL_SOURCES.get(vendor) or {}
    return [source[key] for key in ("v4", "v6") if key in source]


def validate_source_url(vendor, url):
    source = OFFICIAL_SOURCES.get(vendor)
    if not source:
        raise CatalogError("未知 CDN 厂商")
    parsed = urlsplit(url or "")
    if parsed.scheme != "https" or parsed.hostname not in source["hosts"]:
        raise CatalogError("仅接受厂商官方 HTTPS 来源")
    if parsed.username or parsed.password or parsed.query:
        raise CatalogError("来源 URL 不得包含凭据或查询串")
    return url


def validate_cidrs(cidrs):
    if not isinstance(cidrs, list) or not cidrs:
        raise CatalogError("网段列表不能为空")
    out = []
    for value in cidrs:
        try:
            net = ipaddress.ip_network(str(value).strip(), strict=False)
        except ValueError as exc:
            raise CatalogError(f"无效网段: {value}") from exc
        if not net.is_global:
            raise CatalogError("CDN 公网目录不得包含私网/回环/保留网段")
        out.append(str(net))
    return sorted(set(out))


def build_catalog_record(vendor, source_url, cidrs, fetched_at=None, expires_at=None, digest=None):
    validate_source_url(vendor, source_url)
    ts = int(time.time()) if fetched_at is None else int(fetched_at)
    if expires_at is None:
        expires_at = ts + 7 * 86400
    if type(expires_at) is not int or expires_at <= ts:
        raise CatalogError("目录记录必须包含晚于抓取时间的失效时间")
    normalized = validate_cidrs(cidrs)
    computed = "sha256:" + hashlib.sha256("\n".join(normalized).encode()).hexdigest()
    if digest is not None and (not isinstance(digest, str) or not DIGEST_RE.match(digest)):
        raise CatalogError("摘要格式需为 sha256:<64 hex>")
    if digest is not None and digest != computed:
        raise CatalogError("摘要与网段内容不一致")
    return {
        "vendor": vendor,
        "source_url": source_url,
        "cidrs": normalized,
        "fetched_at": ts,
        "expires_at": expires_at,
        "digest": computed,
    }


def active_catalog(records, now_ts=None):
    ts = int(time.time()) if now_ts is None else int(now_ts)
    out = []
    for record in records or []:
        if not isinstance(record, dict):
            continue
        try:
            validated = build_catalog_record(
                record.get("vendor"),
                record.get("source_url"),
                record.get("cidrs"),
                record.get("fetched_at"),
                record.get("expires_at"),
                record.get("digest"),
            )
        except CatalogError:
            continue
        if validated["expires_at"] > ts and validated["fetched_at"] <= ts:
            out.append(validated)
    return out


def classify_ip(address, records, now_ts=None):
    try:
        ip = ipaddress.ip_address(str(address).strip("[]"))
    except ValueError:
        return {"kind": "invalid", "vendor": None, "source": "none"}
    for record in active_catalog(records, now_ts):
        for cidr in record["cidrs"]:
            if ip in ipaddress.ip_network(cidr):
                return {
                    "kind": "cdn_node",
                    "vendor": record["vendor"],
                    "source": record["source_url"],
                    "digest": record["digest"],
                }
    if not ip.is_global:
        return {"kind": "internal", "vendor": None, "source": "local"}
    return {"kind": "public_origin_or_other", "vendor": None, "source": "unlisted"}
