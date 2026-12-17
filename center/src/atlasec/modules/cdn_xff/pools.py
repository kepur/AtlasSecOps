"""CDN edge address pools, kept current from each vendor's own public list.

The vendors publish these lists without a token. A request carries nothing about
this installation: no domain, project or asset name leaves the worker. Pools say
which CDN a domain is behind and which peers are its edge; they are never scanned.
"""

import hashlib
import ipaddress
import json
import os

import requests

from atlasec.core.db import audit, database, dump, get, now, put, rows
from atlasec.modules.assets.projects import InputError
from atlasec.modules.cdn_xff.catalog import CDN_PRESETS, PRESETS_BY_VENDOR
from atlasec.modules.cdn_xff.cdn_catalog import source_urls, validate_source_url

INTERVAL = 43200
LEASE = 180
MAX_BYTES = 4 * 1024**2
MAX_NETWORKS = 6000
NO_FEED = {
    "edgeone": "官方公开接口已于 2026-07-31 停止服务，网段需在 EdgeOne 控制台「源站防护」中查看",
    "aliyun": "阿里云只在控制台或带 AccessKey 的 API 中提供回源网段",
    "huawei": "华为云需登录控制台或使用带鉴权的 API 查询节点 IP",
    "wangsu": "网宿需登录控制台或联系客户经理获取节点网段",
    "azure": "微软每周更换下载文件名，没有固定的公开地址",
}
_CACHE = {}


def enabled():
    return os.getenv("ATLAS_CDN_POOLS", "1") == "1"


def auto(db):
    return enabled() and get(db, "cdn_pools_auto", True) is True


def _strings(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for item in value.values():
            yield from _strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from _strings(item)


def parse(raw):
    """Vendors use different layouts, all of them plain text or JSON strings."""
    text = raw.decode("utf-8")
    try:
        words = list(_strings(json.loads(text)))
    except json.JSONDecodeError:
        words = text.split()
    found = set()
    for word in words:
        try:
            net = ipaddress.ip_network(word.strip(), strict=False)
        except ValueError:
            continue
        # A public list has no business naming private space or half the Internet.
        if net.is_global and not net.is_multicast and net.prefixlen >= (
            8 if net.version == 4 else 16
        ):
            found.add(net)
    return found


def _order(nets):
    return [
        str(n)
        for n in sorted(nets, key=lambda n: (n.version, int(n.network_address), n.prefixlen))
    ]


def download(url):
    with requests.Session() as session:
        session.trust_env = False
        with session.get(
            url,
            timeout=(6, 20),
            stream=True,
            allow_redirects=False,
            headers={
                "User-Agent": "Mozilla/5.0 (compatible; ip-range-sync)",
                "Accept-Encoding": "identity",
            },
        ) as response:
            if response.status_code != 200:
                raise InputError(f"官方接口返回 HTTP {response.status_code}")
            data = bytearray()
            for chunk in response.iter_content(65536):
                data.extend(chunk)
                if len(data) > MAX_BYTES:
                    raise InputError("官方接口返回内容过大")
            return bytes(data)


def fetch(vendor):
    found = set()
    for url in source_urls(vendor):
        part = parse(download(validate_source_url(vendor, url)))
        if not part:
            raise InputError("官方接口没有返回可识别的网段")
        found |= part
    if len(found) > MAX_NETWORKS:
        raise InputError("官方接口返回的网段数量异常")
    return _order(found)


def claim(db, ts):
    if not enabled():
        return None
    known = {r["vendor"]: r for r in rows(db, "SELECT * FROM cdn_pools")}
    follow = auto(db)
    for preset in CDN_PRESETS:
        vendor = preset["vendor"]
        if not source_urls(vendor):
            continue
        row = known.get(vendor) or {"pending": 0, "running": 0, "next": 0}
        if row["running"] > ts or not (row["pending"] or (follow and row["next"] <= ts)):
            continue
        db.execute("INSERT OR IGNORE INTO cdn_pools(vendor) VALUES(?)", (vendor,))
        db.execute("UPDATE cdn_pools SET running=? WHERE vendor=?", (ts + LEASE, vendor))
        return vendor
    return None


def store(db, vendor, cidrs, ts):
    row = db.execute("SELECT * FROM cdn_pools WHERE vendor=?", (vendor,)).fetchone()
    old = set(json.loads(row["cidrs"]))
    new = set(cidrs)
    # A truncated answer must not quietly shrink a pool that decides who is trusted.
    if len(new) * 2 < len(old) and not row["pending"]:
        raise InputError(
            f"网段从 {len(old)} 个骤减到 {len(new)} 个，已保留上次结果，确认无误可点「立即更新」"
        )
    digest = hashlib.sha256("\n".join(cidrs).encode()).hexdigest()
    changed = digest != row["digest"]
    db.execute(
        """UPDATE cdn_pools SET cidrs=?,v4=?,v6=?,digest=?,fetched=?,changed=?,added=?,removed=?,
        pending=0,running=0,next=?,errors=0,error='' WHERE vendor=?""",
        (
            dump(cidrs),
            sum(":" not in c for c in cidrs),
            sum(":" in c for c in cidrs),
            digest,
            ts,
            ts if changed else row["changed"],
            len(new - old) if changed else row["added"],
            len(old - new) if changed else row["removed"],
            ts + INTERVAL,
            vendor,
        ),
    )
    if changed:
        audit(
            db,
            "system",
            f"更新 {PRESETS_BY_VENDOR[vendor]['label']} 地址池：{len(cidrs)} 个网段"
            + (f"（新增 {len(new - old)}，移除 {len(old - new)}）" if old else ""),
        )


def run(vendor):
    problem = ""
    try:
        cidrs = fetch(vendor)
        with database(True) as db:
            store(db, vendor, cidrs, now())
        return
    except InputError as exc:
        problem = str(exc)
    except requests.RequestException:
        problem = "无法连接官方接口"
    except (UnicodeDecodeError, ValueError):
        problem = "官方接口返回的格式无法识别"
    # The last good pool stays in use whatever went wrong.
    with database(True) as db:
        errors = (
            db.execute("SELECT errors FROM cdn_pools WHERE vendor=?", (vendor,)).fetchone()[0]
            + 1
        )
        db.execute(
            "UPDATE cdn_pools SET pending=0,running=0,errors=?,error=?,next=? WHERE vendor=?",
            (errors, problem, now() + min(21600, 600 * 2 ** min(6, errors - 1)), vendor),
        )


def _pool(db, vendor):
    """(networks, fetched). The shipped snapshot only bridges the first fetch."""
    row = db.execute(
        "SELECT cidrs,digest,fetched FROM cdn_pools WHERE vendor=?", (vendor,)
    ).fetchone()
    if row and row["fetched"]:
        hit = _CACHE.get(vendor)
        if not hit or hit[0] != row["digest"]:
            hit = _CACHE[vendor] = (
                row["digest"],
                [ipaddress.ip_network(c) for c in json.loads(row["cidrs"])],
            )
        return hit[1], row["fetched"]
    shipped = (PRESETS_BY_VENDOR.get(vendor) or {}).get("cidrs", "")
    return [ipaddress.ip_network(c.strip()) for c in shipped.split(",") if c.strip()], 0


def networks(db, vendor):
    return list(_pool(db, vendor)[0])


def locate(db, value):
    """(vendor, network) owning an address, or ('', '') when no pool lists it."""
    try:
        ip = ipaddress.ip_address(str(value).strip())
    except ValueError:
        return "", ""
    ip = getattr(ip, "ipv4_mapped", None) or ip
    for preset in CDN_PRESETS:
        for net in _pool(db, preset["vendor"])[0]:
            if net.version == ip.version and ip in net:
                return preset["vendor"], str(net)
    return "", ""


def label(vendor):
    return (PRESETS_BY_VENDOR.get(vendor) or {}).get("label", "")


def asset_vendor(db, asset_id):
    """The CDN whose edge answered the latest check of this domain."""
    row = db.execute("SELECT body FROM observations WHERE id=?", (asset_id,)).fetchone()
    return json.loads(row[0]).get("cdn", "") if row else ""


def trusted(db, asset_id):
    """Edge networks of the CDN this domain really uses, unless an admin opted out."""
    vendor = asset_vendor(db, asset_id) if asset_id else ""
    if not vendor:
        return "", []
    row = db.execute("SELECT trust FROM cdn_pools WHERE vendor=?", (vendor,)).fetchone()
    if row and not row[0]:
        return "", []
    return vendor, networks(db, vendor)


def records(db):
    """Catalog records for the offline origin assessment."""
    return [
        {
            "vendor": r["vendor"],
            "source_url": source_urls(r["vendor"])[0],
            "cidrs": json.loads(r["cidrs"]),
            "fetched_at": r["fetched"],
            "expires_at": r["fetched"] + 30 * 86400,
        }
        for r in rows(db, "SELECT vendor,cidrs,fetched FROM cdn_pools WHERE fetched>0")
        if source_urls(r["vendor"])
    ]


def status(db, assets=()):
    known = {r["vendor"]: r for r in rows(db, "SELECT * FROM cdn_pools")}
    used = {}
    for a in assets:
        if a.get("cdn"):
            used.setdefault(a["cdn"], []).append(a["id"])
    items = []
    for preset in CDN_PRESETS:
        vendor = preset["vendor"]
        urls = source_urls(vendor)
        row = known.get(vendor) or {}
        shipped = [] if row.get("fetched") else networks(db, vendor)
        items.append(
            {
                "vendor": vendor,
                "label": preset["label"],
                "headers": preset["headers"],
                "hostHint": preset["host_hint"],
                "sources": urls,
                "note": "" if urls else NO_FEED.get(vendor, "厂商没有公开的地址池接口"),
                "v4": row.get("v4") or sum(n.version == 4 for n in shipped),
                "v6": row.get("v6") or sum(n.version == 6 for n in shipped),
                "shipped": bool(shipped),
                "trust": bool(row.get("trust", 1)),
                "pending": bool(row.get("pending") or row.get("running", 0) > now()),
                **{
                    k: row.get(k, 0)
                    for k in ("fetched", "changed", "added", "removed", "errors", "next")
                },
                "error": row.get("error", ""),
                "assets": used.get(vendor, []),
            }
        )
    return {"allowed": enabled(), "auto": auto(db), "interval": INTERVAL, "items": items}


def detail(db, vendor):
    preset = PRESETS_BY_VENDOR.get(vendor)
    if not preset:
        raise InputError("未知的 CDN 厂商")
    nets, fetched = _pool(db, vendor)
    return {
        "vendor": vendor,
        "label": preset["label"],
        "sources": source_urls(vendor),
        "fetched": fetched,
        "cidrs": [str(n) for n in nets],
    }


def lookup(db, value):
    try:
        ip = ipaddress.ip_address(str(value).strip())
    except ValueError as exc:
        raise InputError("请输入有效的 IP 地址") from exc
    vendor, net = locate(db, ip)
    return {"ip": str(ip), "vendor": vendor, "label": label(vendor), "network": net}


def configure(db, actor, b):
    if "refresh" in b:
        if not enabled():
            raise InputError("部署已关闭地址池同步（ATLAS_CDN_POOLS=0）")
        wanted = [
            p["vendor"]
            for p in CDN_PRESETS
            if source_urls(p["vendor"]) and b["refresh"] in ("all", p["vendor"])
        ]
        if not wanted:
            raise InputError("该厂商没有公开的地址池接口")
        for vendor in wanted:
            db.execute("INSERT OR IGNORE INTO cdn_pools(vendor) VALUES(?)", (vendor,))
            db.execute("UPDATE cdn_pools SET pending=1 WHERE vendor=?", (vendor,))
        audit(
            db,
            actor,
            "请求更新 CDN 地址池 · " + ("全部" if b["refresh"] == "all" else label(wanted[0])),
        )
    elif type(b.get("auto")) is bool:
        put(db, "cdn_pools_auto", b["auto"])
        audit(db, actor, "CDN 地址池自动更新 " + ("开启" if b["auto"] else "关闭"))
    elif b.get("vendor") in PRESETS_BY_VENDOR and type(b.get("trust")) is bool:
        vendor = b["vendor"]
        db.execute("INSERT OR IGNORE INTO cdn_pools(vendor) VALUES(?)", (vendor,))
        db.execute("UPDATE cdn_pools SET trust=? WHERE vendor=?", (int(b["trust"]), vendor))
        audit(
            db,
            actor,
            f"{label(vendor)} 地址池{'用于' if b['trust'] else '不再用于'}可信代理判断",
        )
    else:
        raise InputError("操作无效")
    return {"ok": True}
