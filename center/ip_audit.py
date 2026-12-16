"""Passive client identity consistency checks. Never send requests or retain raw addresses."""

import ipaddress
import os
import re

from checks import event, public_ip
from projects import InputError
from store import audit, digest, get, merged, now, put, rows

EXTRA = (
    ("real_ip", "Real-IP"),
    ("client_ip", "应用客户端地址"),
    ("cdn_client_ip", "CDN 客户端地址"),
    ("uri_client_ip", "URI 客户端地址"),
)
UNKNOWN = "未配置可信代理，无法判定"


def networks(value):
    if not isinstance(value, str) or len(value) > 8192:
        raise InputError("请填写可信代理网段")
    try:
        nets = list(
            dict.fromkeys(
                ipaddress.ip_network(s)
                for s in re.split(r"[\s,，]+", value.strip())
                if s
            )
        )
    except ValueError as e:
        raise InputError("可信代理列表包含无效的 IP 或 CIDR") from e
    if len(nets) > 128 or any(n.prefixlen == 0 for n in nets):
        raise InputError("最多 128 个代理网段，不能信任所有地址")
    return nets


def configured(db):
    return networks(get(db, "ip_proxies", os.getenv("TRUSTED_PROXIES", "")))


def configure(db, actor, b):
    if b.get("inherit") is True:
        networks(os.getenv("TRUSTED_PROXIES", ""))
        db.execute("DELETE FROM settings WHERE k='ip_proxies'")
    else:
        nets = networks(b.get("networks"))
        put(db, "ip_proxies", ",".join(map(str, nets)))
    audit(db, actor, "更新全局可信代理列表")
    return {"ok": True}


def address(value):
    if not isinstance(value, str) or "%" in value:
        raise ValueError()
    addr = ipaddress.ip_address(value.strip())
    return getattr(addr, "ipv4_mapped", None) or addr


def analyze(record, nets):
    try:
        peer = address(record.get("peer"))
    except ValueError as e:
        raise InputError("缺少有效的原始直连地址") from e
    if not nets:
        return "unknown", [UNKNOWN]
    chain = record.get("xff", "")
    if not isinstance(chain, str) or len(chain) > 2048 or chain.count(",") > 30:
        return "review", ["转发链长度异常"]

    def trusted(value):
        return any(value in n for n in nets)

    flags = []
    if trusted(peer):
        if not chain:
            return "review", ["可信代理缺少转发链"]
        try:
            hops = [address(s) for s in chain.split(",")]
        except ValueError:
            return "review", ["转发地址格式异常"]
        while hops and trusted(hops[-1]):
            hops.pop()
        if not hops:
            return "review", ["缺少可判定的客户端地址"]
        client = hops.pop()
        if hops:
            flags.append("可信边界外存在额外前缀")
    else:
        client = peer
        if chain or record.get("real_ip") or record.get("cdn_client_ip"):
            flags.append("非可信直连携带转发头")
    if not public_ip(client):
        flags.append("公网入口出现非公网客户端地址")
    for key, label in EXTRA:
        if not record.get(key):
            continue
        try:
            if address(record[key]) != client:
                flags.append(label + " 与可信链不一致")
        except ValueError:
            flags.append(label + " 格式异常")
    if flags:
        return "review", flags
    if not record.get("client_ip"):
        return "unknown", ["缺少应用客户端地址，无法核实最终取值"]
    return "consistent", []


def self_check():
    # Fixed classifier fixtures, not network requests. No configured endpoint involved.
    nets = networks("10.0.0.0/24")
    fixture = {"peer": "10.0.0.2", "xff": "8.8.8.8", "client_ip": "8.8.8.8"}
    cases = [
        ("可信代理与应用取值一致", {}, "consistent"),
        ("非可信直连携带转发头", {"peer": "8.8.8.8"}, "review"),
        ("可信代理缺少转发链", {"xff": ""}, "review"),
        ("转发链包含额外前缀", {"xff": "192.0.2.1, 8.8.8.8"}, "review"),
        ("应用地址不一致", {"client_ip": "192.0.2.4"}, "review"),
        ("URI 地址不一致", {"uri_client_ip": "192.0.2.4"}, "review"),
        ("CDN 地址不一致", {"cdn_client_ip": "192.0.2.4"}, "review"),
        ("Real-IP 地址不一致", {"real_ip": "192.0.2.4"}, "review"),
        ("缺少应用取值", {"client_ip": ""}, "unknown"),
        ("地址格式错误", {"xff": "invalid"}, "review"),
    ]
    result = []
    for label, change, expected in cases:
        actual, _ = analyze({**fixture, **change}, nets)
        result.append(
            {
                "label": label,
                "expected": expected,
                "actual": actual,
                "ok": actual == expected,
            }
        )
    return {"cases": result}


def collect(db, records, actor=None):
    if not isinstance(records, list) or not 1 <= len(records) <= 500:
        raise InputError("每次提交 1 至 500 条记录")
    nets = configured(db)
    assets = {a["id"]: a for a in merged(db)}
    events = []
    saved = 0
    origin = "manual" if actor else "edge"
    for record in records:
        if not isinstance(record, dict):
            raise InputError("日志格式无效")
        a = assets.get(record.get("asset_id"))
        if not a:
            raise InputError("请选择已登记的目标")
        ts = record.get("ts", now())
        if type(ts) != int or not now() - 604800 <= ts <= now():
            raise InputError("时间应在最近 7 天内")
        state, flags = analyze(record, nets)
        rid = record.get("request_id")
        if rid is not None:
            if not isinstance(rid, str) or not 1 <= len(rid) <= 128:
                raise InputError("日志编号格式错误")
            key = digest("\n".join((origin, a["id"], a["project"], rid)))
            if not db.execute(
                "INSERT OR IGNORE INTO ip_seen VALUES(?,?)", (key, ts)
            ).rowcount:
                continue
        summary = "、".join(flags) or "已提供的地址一致"
        db.execute(
            """INSERT INTO ip_checks(asset_id,project,target,origin,ts,outcome,summary,n,latest)
            VALUES(?,?,?,?,?,?,?,1,?) ON CONFLICT(asset_id,project,origin,ts,outcome,summary)
            DO UPDATE SET n=n+1,latest=max(latest,excluded.latest)""",
            (
                a["id"],
                a["project"],
                a["target"],
                origin,
                ts // 60 * 60,
                state,
                summary,
                ts,
            ),
        )
        saved += 1
        if not actor and state == "review":
            for flag in flags:
                events.append(event(a, "代理链", flag, a["id"] + flag, source="edge"))
    if actor:
        audit(db, actor, f"手工导入 IP 核验日志 {saved} 条")
    return events, saved


def report(db, start, end, project="", asset=""):
    where = "ts>=? AND ts<=?"
    args = [start // 60 * 60, end]
    for field, value in (("project", project), ("asset_id", asset)):
        if value:
            where += " AND " + field + "=?"
            args.append(value)
    stats = rows(
        db,
        f"SELECT origin,outcome,sum(n) n,max(latest) latest FROM ip_checks WHERE {where} GROUP BY origin,outcome",
        args,
    )
    items = rows(
        db,
        f"""SELECT project,target,origin,outcome,summary,sum(n) n,max(latest) latest
        FROM ip_checks WHERE {where} GROUP BY project,target,origin,outcome,summary
        ORDER BY latest DESC LIMIT 200""",
        args,
    )
    return {"stats": stats, "items": items}
