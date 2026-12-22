"""Offline evidence from existing edge logs. No outbound I/O.

Raw addresses are only used in memory during evaluation. Stored evidence keeps
address categories, masked network buckets and project-scoped aliases so that a
later trusted-proxy policy change can be recomputed offline without retaining
the original IP chain.
"""

import csv
import hashlib
import hmac
import io
import ipaddress
import json
import re
import secrets
from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit

from flask import Response

from atlasec.modules.monitors.checks import public_ip
from atlasec.modules.assets.projects import InputError
from atlasec.core.db import audit, clean, database, digest, dump, get, merged, now, put, rows

# Canonical field -> accepted source column names.
FIELD_MAP = {
    "ts": ("ts", "@timestamp"),
    "rid": ("request_id", "trace_id"),
    "domain": ("domain",),
    "project": ("project",),
    "asset_id": ("asset_id",),
    "env": ("env",),
    "entry": ("entry", "ingress", "site"),
    "peer": ("peer", "realip_remote_addr"),
    "xff": ("http_x_forwarded_for", "xff", "X-Forwarded-For", "x-forwarded-for"),
    "nginx": ("real_user_ip",),
    "app": ("client_ip",),
    "gateway": ("gateway_client_ip", "gateway_ip"),
    "real_ip": ("real_ip",),
    "cdn": ("cdn_client_ip",),
    "uri_ip": ("uri_client_ip",),
    "remote_addr": ("remote_addr",),
    "method": ("request_method", "method"),
    "uri": ("request_uri_clean", "request_uri", "uri"),
    "status": ("status",),
    "upstream": ("upstream_status",),
    "cache": ("cache", "cache_status"),
    "auth": ("auth_decision", "authorization_decision", "gateway_auth"),
    "policy_expected": ("policy_expected", "expected_action"),
    "decision_source": ("decision_source", "auth_source"),
    "business": ("business_result", "business_outcome"),
}
MAPPING_LABELS = {
    "ts": "时间",
    "rid": "请求编号",
    "domain": "域名",
    "project": "项目",
    "env": "环境",
    "entry": "入口",
    "peer": "原始连接对端",
    "xff": "XFF 转发链",
    "nginx": "Nginx 取值",
    "app": "应用取值",
    "gateway": "网关取值",
    "real_ip": "Real-IP",
    "cdn": "CDN 客户端地址",
    "uri_ip": "URI 地址",
    "method": "请求方法",
    "uri": "请求 URI",
    "status": "本层状态码",
    "upstream": "上游状态",
    "cache": "缓存结果",
    "auth": "授权决策",
    "policy_expected": "策略预期动作",
    "decision_source": "决策来源",
    "business": "业务结果",
}
CACHE_STATES = {"hit", "miss", "bypass", "unknown"}
AUTH_STATES = {"allow", "deny", "challenge", "observe"}
BUSINESS_STATES = {"executed", "blocked", "denied", "unknown"}
REIMPORT_NOTE = "旧记录缺少可复算的脱敏前缀，请重新导入带授权的原始日志；已保留原判定"
FP_FIELDS = (
    "peer",
    "chain",
    "nginx",
    "app",
    "gateway",
    "real_ip",
    "cdn",
    "uri_ip",
    "method",
    "path",
    "status",
    "upstream",
    "cache",
    "auth",
    "policyExpected",
    "decisionSource",
    "business",
)


def validate_mapping(mapping):
    if mapping in (None, ""):
        return {}
    if not isinstance(mapping, dict) or len(mapping) > len(FIELD_MAP):
        raise InputError("字段映射需为对象，且只能映射已支持的字段")
    result = {}
    for key, source in mapping.items():
        if key not in FIELD_MAP:
            raise InputError("字段映射包含未知字段：" + str(key))
        if not isinstance(source, str) or not re.fullmatch(
            r"[A-Za-z0-9_@.\-]{1,80}", source
        ):
            raise InputError("字段映射的来源列名无效")
        result[key] = source
    return result


def parse(text):
    if not isinstance(text, str) or not text.strip():
        raise InputError("请粘贴日志或选择文本文件")
    text = text.lstrip("\ufeff \r\n\t")
    try:
        if text.startswith(("[", "{")):
            try:
                obj = json.loads(text)
            except json.JSONDecodeError:
                if text.startswith("["):
                    raise InputError("JSON 数组格式无效") from None
                records = []
                for line in text.splitlines():
                    if line.strip():
                        try:
                            records.append(json.loads(line))
                        except json.JSONDecodeError:
                            records.append(None)
            else:
                if isinstance(obj, dict) and isinstance(obj.get("hits"), dict):
                    obj = obj["hits"].get("hits")
                records = obj if isinstance(obj, list) else [obj]
        else:
            reader = csv.DictReader(io.StringIO(text, newline=""), strict=True)
            names = reader.fieldnames or []
            if not names or len(set(names)) != len(names):
                raise InputError("CSV 缺少表头或列名重复")
            records = list(reader)
    except (csv.Error, RecursionError) as exc:
        raise InputError("日志结构无效") from exc
    if not 1 <= len(records) <= 5000:
        raise InputError("文件每次限 1–5000 条")
    return records


def _raw_data(raw):
    if not isinstance(raw, dict) or None in raw:
        raise InputError("日志行格式错误")
    data = dict(raw)
    for k in ("fields", "_source"):
        inner = raw.get(k, {})
        if not isinstance(inner, dict):
            raise InputError("Elastic 字段结构无效")
        data.update(inner)
    return data


def flatten(raw, mapping=None):
    mapping = validate_mapping(mapping)
    data = _raw_data(raw)

    def value(*names):
        for k in names:
            v = data.get(k)
            if isinstance(v, list):
                if not v:
                    continue
                if len(v) > 1:
                    raise InputError("同一字段存在多值，请先确认字段映射")
                v = v[0]
            if v is None:
                continue
            if type(v) not in (str, int, float):
                raise InputError("字段类型错误")
            v = str(v).strip()
            if v and v != "-":
                return v
        return ""

    def getter(name):
        if name in FIELD_MAP:
            if name in mapping:
                return value(mapping[name])
            return value(*FIELD_MAP[name])
        return value(name)

    def empty(name):
        """The column is there but holds no value, which differs from not being logged."""
        names = (mapping[name],) if name in mapping else FIELD_MAP[name]
        present = [data[k] for k in names if k in data]
        return bool(present) and all(v in ("", "-", ["-"], [""]) for v in present)

    getter.empty = empty
    return getter


def detect_mapping(record, mapping=None):
    """Return canonical field -> source column for the preview (no values)."""
    mapping = validate_mapping(mapping)
    data = _raw_data(record)
    found = {}
    for canonical, aliases in FIELD_MAP.items():
        candidates = (mapping[canonical],) if canonical in mapping else aliases
        for name in candidates:
            if name in data and data.get(name) not in (None, "", "-", []):
                found[canonical] = name
                break
    return found


def timestamp(raw, offset):
    if not raw:
        return now()
    if re.fullmatch(r"\d{10}|\d{13}", raw):
        return int(raw[:10])
    try:
        try:
            t = datetime.fromisoformat(raw)
        except ValueError:
            t = datetime.strptime(raw, "%b %d, %Y @ %H:%M:%S.%f")
        if t.tzinfo is None:
            if type(offset) != int or abs(offset) > 840:
                raise InputError("无时区时间需要指定 UTC 偏移分钟")
            t = t.replace(tzinfo=timezone(timedelta(minutes=offset)))
        return int(t.timestamp())
    except (ValueError, OverflowError, OSError) as exc:
        raise InputError(
            "时间需为 Unix 秒/毫秒或 ISO 时间，未带时区需指定偏移"
        ) from exc


def path_template(value):
    if not value:
        return ""
    # Only a fixed vocabulary of route labels survives. No arbitrary identifiers.
    path = re.split(r"[?#;]", value, 1)[0]
    if not path.startswith("/") or path.startswith("//"):
        return "已隐藏"
    if path == "/":
        return "/"
    labels = {
        "api",
        "v1",
        "v2",
        "v3",
        "auth",
        "login",
        "public",
        "users",
        "orders",
        "health",
        "assets",
        "static",
        "admin",
        "index.html",
        "index.php",
        "docs",
        "account",
        "status",
    }
    return "/" + "/".join(s if s in labels else "{…}" for s in path.split("/")[1:13])


def kind(ip):
    if ip.is_loopback:
        return "回环"
    if ip.is_link_local:
        return "链路本地"
    if ip.is_private:
        return "私有或保留"
    return "公网" if public_ip(ip) else "特殊地址"


def alias_key(db):
    """Per-install HMAC key for project-scoped stable address aliases."""
    key = get(db, "xff_alias_key", "")
    if not key:
        key = secrets.token_hex(32)
        put(db, "xff_alias_key", key)
    return key


def _bucket(ip):
    return ipaddress.ip_network(f"{ip}/{24 if ip.version == 4 else 48}", strict=False)


def _fact(ip, project, key):
    out = {"k": kind(ip), "b": str(_bucket(ip))}
    if key:
        out["a"] = hmac.new(
            key.encode(), (project + "\n" + str(ip)).encode(), hashlib.sha256
        ).hexdigest()[:16]
    else:
        out["a"] = digest(project + "\n" + str(ip))[:16]
    out["ip"] = ip
    return out


def _pub_fact(fact):
    if fact is None:
        return None
    out = {"k": fact["k"]}
    if "b" in fact:
        out["b"] = fact["b"]
    if "a" in fact:
        out["a"] = fact["a"]
    return out


def _public_meta(meta):
    out = {}
    for k, v in meta.items():
        if k in ("peer", "nginx", "app", "gateway", "real_ip", "cdn", "uri_ip", "remote"):
            out[k] = _pub_fact(v)
        elif k == "chain":
            out[k] = [_pub_fact(x) for x in (v or [])]
        else:
            out[k] = v
    return out


def _valid(fact):
    return bool(fact) and fact.get("k") != "无效"


def _same(a, b):
    if not _valid(a) or not _valid(b):
        return False
    if a.get("a") and b.get("a"):
        return a["a"] == b["a"]
    return a.get("ip") is not None and a.get("ip") == b.get("ip")


def _trusted(fact, nets):
    """True/False, or None when the masked bucket cannot decide the CIDR."""
    if not _valid(fact):
        return None
    ip = fact.get("ip")
    if ip is not None:
        return any(ip in n for n in nets)
    raw = fact.get("b")
    if not raw:
        return None
    try:
        bucket = ipaddress.ip_network(raw)
    except ValueError:
        return None
    unknown = False
    for n in nets:
        if n.version != bucket.version:
            continue
        if n.prefixlen <= bucket.prefixlen:
            if bucket.network_address in n:
                return True
        elif bucket.overlaps(n):
            unknown = True
    return None if unknown else False


def response_conclusion(status, cache):
    if status is None:
        return {"code": None, "text": "无本层响应记录"}
    if cache == "hit" and status == 200:
        return {"code": 200, "cache": "hit", "text": "200 · 缓存响应"}
    label = {
        200: "成功",
        403: "拒绝",
        404: "未找到",
        429: "限流",
        502: "网关错误",
        503: "不可用",
    }.get(status, "响应")
    return {"code": status, "cache": cache or "", "text": f"{status} {label}"}


def upstream_conclusion(raw):
    values = [x for x in re.split(r"[\s,:]+", raw or "") if x and x != "-"]
    return {
        "values": values,
        "text": "、".join(values) if values else "无上游状态记录",
    }


def auth_conclusion(auth, expected, source, control):
    text = {
        "allow": "放行",
        "deny": "拒绝",
        "challenge": "质询",
        "observe": "仅观察",
    }.get(auth, "未提供授权决策记录")
    if expected:
        text += " · 策略预期" + {"allow": "允许", "deny": "拒绝"}[expected]
    if control == "confirmed":
        text += " · 控制失效已确认"
    elif control == "suspected":
        text += " · 影响待确认"
    return {
        "decision": auth,
        "policyExpected": expected,
        "source": source,
        "control": control,
        "text": text,
    }


def business_conclusion(result):
    return {
        "result": result,
        "text": {
            "executed": "业务已执行",
            "blocked": "业务未执行",
            "denied": "业务被拒绝",
            "unknown": "未知",
        }.get(result, "未提供业务审计证据"),
    }


def app_conclusion(seen, conflict, status):
    if conflict:
        return {"value": "记录冲突", "status": status, "text": "跨层记录冲突，需复核"}
    if seen:
        return {
            "value": "已接收",
            "status": status,
            "text": "应用已接收" + (f"（{status}）" if status else ""),
        }
    return {"value": "未知", "status": None, "text": "未知（缺应用日志）"}


def evaluate(meta, nets):
    """Re-evaluate desensitized evidence under the given trusted-proxy networks."""
    flags = list(meta.get("format") or [])
    gaps = []
    hops = meta.get("chain") or []
    peer = meta.get("peer")
    nginx = meta.get("nginx")
    app = meta.get("app")
    gateway = meta.get("gateway")
    chain_present = bool(meta.get("hasChain"))
    valid_peer = _valid(peer)
    valid_app = _valid(app)
    if not chain_present:
        gaps.append("缺 XFF")
    if not valid_peer:
        gaps.append("缺有效原始对端")
    if not nets:
        gaps.append("未配置可信代理")
    if not valid_app:
        gaps.append("缺应用地址")
    if any(h and h.get("k") == "回环" for h in hops):
        flags.append("XFF 含回环地址")
    if nginx and nginx.get("k") == "回环":
        flags.append("Nginx 记录回环地址")
    if app and app.get("k") == "回环":
        flags.append("应用记录回环地址")
    if gateway and gateway.get("k") == "回环":
        flags.append("网关记录回环地址")
    indeterminate = False
    expected = None
    if valid_peer and nets:
        t_peer = _trusted(peer, nets)
        if t_peer is None:
            indeterminate = True
        early = None
        client_f = None
        if t_peer:
            if not chain_present:
                early = ["可信代理缺少转发链"]
            elif any(not _valid(h) for h in hops):
                early = ["转发地址格式异常"]
            else:
                remaining = list(hops)
                while remaining:
                    tt = _trusted(remaining[-1], nets)
                    if tt is None:
                        indeterminate = True
                    if tt:
                        remaining.pop()
                    else:
                        break
                if not remaining:
                    early = ["缺少可判定的客户端地址"]
                else:
                    client_f = remaining.pop()
                    if remaining:
                        flags.append("可信边界外存在额外前缀")
        else:
            client_f = peer
            if chain_present or meta.get("real_ip") or meta.get("cdn"):
                flags.append("非可信直连携带转发头")
        if early:
            flags.extend(early)
        else:
            if client_f.get("k") != "公网":
                flags.append("公网入口出现非公网客户端地址")
            for key, label in (
                ("real_ip", "Real-IP"),
                ("app", "应用客户端地址"),
                ("cdn", "CDN 客户端地址"),
                ("uri_ip", "URI 客户端地址"),
            ):
                f = meta.get(key)
                if not f:
                    continue
                if not _valid(f):
                    flags.append(label + " 格式异常")
                elif not _same(f, client_f):
                    flags.append(label + " 与可信链不一致")
    if valid_peer and nets and hops and all(_valid(h) for h in hops):
        for p in [peer, *reversed(hops)]:
            tt = _trusted(p, nets)
            if tt is None:
                indeterminate = True
                tt = False
            if not tt:
                expected = p
                break
    if expected and _valid(nginx) and not _same(nginx, expected):
        flags.append("Nginx 取值与可信边界不一致")
    if expected and _valid(gateway) and not _same(gateway, expected):
        flags.append("网关取值与可信边界不一致")
    if not expected and chain_present:
        gaps.append("边界无法核实")
    app_state = (
        "一致"
        if valid_app and expected and _same(app, expected)
        else "不一致"
        if valid_app and expected
        else "未知"
    )
    gateway_state = (
        "一致"
        if _valid(gateway) and expected and _same(gateway, expected)
        else "不一致"
        if _valid(gateway) and expected
        else "未知"
    )
    auth = meta.get("auth") or ""
    pexp = meta.get("policyExpected") or ""
    dsrc = meta.get("decisionSource") or ""
    control = ""
    if pexp == "deny" and auth == "allow":
        if dsrc and app_state == "不一致":
            control = "confirmed"
        else:
            control = "suspected"
        flags.append("授权决策放行与策略预期拒绝冲突")
    flags = list(dict.fromkeys(flags))
    gaps = list(dict.fromkeys(gaps))
    state = "review" if flags else "unknown" if gaps else "consistent"
    shape = " → ".join(h.get("k") if _valid(h) else "无效" for h in hops)
    first = bool(_valid(nginx) and hops and _valid(hops[0]) and _same(nginx, hops[0]))
    return {
        "flags": flags,
        "gaps": gaps,
        "state": state,
        "boundary": bool(expected),
        "compared": bool(valid_app and expected),
        "expected": expected,
        "appState": app_state,
        "gatewayState": gateway_state,
        "shape": shape,
        "nginxKind": nginx.get("k") if _valid(nginx) else "",
        "gatewayKind": gateway.get("k") if _valid(gateway) else "",
        "first": first,
        "missingPeer": not valid_peer,
        "missingPolicy": not nets,
        "missingApp": not valid_app,
        "controlFailure": control,
        "indeterminate": indeterminate,
        "conclusions": {
            "response": response_conclusion(meta.get("status"), meta.get("cache")),
            "upstream": upstream_conclusion(meta.get("upstream")),
            "app": {"value": "待关联", "status": None, "text": "待关联应用日志"},
            "auth": auth_conclusion(auth, pexp, dsrc, control),
            "business": business_conclusion(meta.get("business") or ""),
        },
    }


def inspect(v, asset, nets, offset=None, policy_meta=None, alias_key_value=""):
    from atlasec.modules.exposure.ip_audit import address

    host = v("domain")
    if (
        host
        and host.rstrip(".").lower()
        != (urlsplit(asset["target"]).hostname or "").rstrip(".").lower()
    ):
        raise InputError("域名与所选目标不一致")
    if v("project") and v("project") != asset["project"]:
        raise InputError("项目不一致")
    if v("asset_id") and v("asset_id") != asset["id"]:
        raise InputError("资产编号不一致")
    raw_time = v("ts")
    ts = timestamp(raw_time, offset)
    if not now() - 604800 <= ts <= now():
        raise InputError("时间超出最近 7 天")
    method = v("method").upper()
    if method and not re.fullmatch(r"[A-Z]{1,16}", method):
        raise InputError("方法无效")
    status = v("status")
    upstream = v("upstream")
    if status and not re.fullmatch(r"[1-5]\d\d", status):
        raise InputError("响应状态码无效")
    if upstream and (
        len(upstream) > 100
        or not re.fullmatch(r"(?:[1-5]\d\d|-)(?:\s*[,:]\s*(?:[1-5]\d\d|-))*", upstream)
    ):
        raise InputError("上游状态格式错误")
    chain = v("xff")
    peer = v("peer")
    observed = v("nginx")
    app = v("app")
    gateway = v("gateway")
    remote = v("remote_addr")
    if not any((chain, peer, observed, remote, app)):
        raise InputError("缺少可识别的代理日志字段")
    if len(chain) > 2048 or chain.count(",") > 30:
        raise InputError("转发链过长")
    cache = v("cache").lower()
    if cache and cache not in CACHE_STATES:
        raise InputError("缓存结果取值无效")
    auth = v("auth").lower()
    if auth and auth not in AUTH_STATES:
        raise InputError("授权决策取值无效")
    policy_expected = v("policy_expected").lower()
    if policy_expected and policy_expected not in ("allow", "deny"):
        raise InputError("策略预期动作取值无效")
    business = v("business").lower()
    if business and business not in BUSINESS_STATES:
        raise InputError("业务结果取值无效")
    decision_source = clean(v("decision_source"), 60) if v("decision_source") else ""
    env_val = clean(v("env") or asset.get("env", ""), 60)
    entry_val = clean(v("entry"), 100)
    flags = []

    def read_fact(raw, label):
        if not raw:
            return None
        try:
            ip = address(raw)
        except ValueError:
            flags.append(label + " 格式异常")
            return {"k": "无效"}
        return _fact(ip, asset["project"], alias_key_value)

    direct = read_fact(peer, "连接对端")
    hops = (
        [read_fact(x.strip() or "invalid", "XFF") for x in chain.split(",")]
        if chain
        else []
    )
    nginx_f = read_fact(observed, "Nginx 地址")
    app_f = read_fact(app, "应用地址")
    gateway_f = read_fact(gateway, "网关地址")
    real_ip_f = read_fact(v("real_ip"), "Real-IP")
    cdn_f = read_fact(v("cdn"), "CDN 地址")
    uri_f = read_fact(v("uri_ip"), "URI 地址")
    remote_f = read_fact(remote, "remote_addr")
    rid = v("rid")
    if rid and (
        not re.fullmatch(r"[\w.:-]{1,96}", rid, re.ASCII)
        or re.fullmatch(r"(?:\d+\.){3}\d+", rid)
    ):
        raise InputError("请求编号需为脱敏标识符")
    policy_digest = digest(dump(sorted(map(str, nets))))[:10]
    meta = {
        "v": 2,
        "project": asset["project"],
        "hasChain": bool(chain),
        "peer": direct,
        "chain": hops,
        "nginx": nginx_f,
        "app": app_f,
        "gateway": gateway_f,
        "real_ip": real_ip_f,
        "cdn": cdn_f,
        "uri_ip": uri_f,
        "remote": remote_f,
        "format": flags,
        "cache": cache,
        "auth": auth,
        "policyExpected": policy_expected,
        "decisionSource": decision_source,
        "business": business,
        "method": method,
        "path": path_template(v("uri")),
        "status": int(status) if status else None,
        "upstream": upstream,
        "timeInferred": not raw_time,
        "policy": policy_digest,
        "policyId": policy_meta["id"] if policy_meta else 0,
        "policyVersion": policy_meta["version"] if policy_meta else 0,
        "policyScope": policy_meta["scope"] if policy_meta else "global",
    }
    pub = _public_meta(meta)
    fp = digest(dump({k: pub.get(k) for k in FP_FIELDS}))[:16]
    meta["fp"] = pub["fp"] = fp
    ev = evaluate(meta, nets)
    info = {
        "method": method,
        "path": meta["path"],
        "status": meta["status"],
        "upstream": upstream,
        "upstreamEmpty": bool(not upstream and getattr(v, "empty", lambda _: False)("upstream")),
        "cache": cache,
        "shape": ev["shape"],
        "nginx": ev["nginxKind"],
        "gateway": ev["gatewayKind"],
        "first": ev["first"],
        "app": ev["appState"],
        "gatewayMatch": ev["gatewayState"],
        "authDecision": auth,
        "policyExpected": policy_expected,
        "decisionSource": decision_source,
        "businessResult": business,
        "gaps": ev["gaps"],
        "review": ev["flags"],
        "timeInferred": not raw_time,
        "policy": policy_digest,
        "policyVersion": policy_meta["version"] if policy_meta else 0,
        "policyId": policy_meta["id"] if policy_meta else 0,
        "policyScope": policy_meta["scope"] if policy_meta else "global",
        "policyScopeLabel": policy_meta.get("scopeLabel", "")
        if policy_meta
        else "全局设置",
        "policyConflict": bool(policy_meta.get("conflict")) if policy_meta else False,
        "env": env_val,
        "entry": entry_val,
        "missingPeer": ev["missingPeer"],
        "missingPolicy": ev["missingPolicy"],
        "missingApp": ev["missingApp"],
        "controlFailure": ev["controlFailure"],
        "conclusions": ev["conclusions"],
        "rawMeta": pub,
    }
    return (
        ts,
        rid,
        ev["state"],
        info,
        ev["boundary"],
        ev["compared"],
    )


def save(db, asset, origin, parsed):
    ts, rid, state, info, boundary, compared = parsed
    raw_meta = dump(info.pop("rawMeta", {}))
    db.execute(
        """INSERT INTO xff_evidence
        (asset_id,project,target,env,entry,ts,origin,rid,outcome,present,boundary,compared,status,recomputed_ts,raw_meta,detail)
        VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
        (
            asset["id"],
            asset["project"],
            asset["target"],
            info.get("env", ""),
            info.get("entry", ""),
            ts,
            origin,
            rid,
            state,
            int(bool(info["shape"])),
            int(boundary),
            int(compared),
            info["status"],
            0,
            raw_meta,
            dump(info),
        ),
    )


def scope(start, end, project, asset, env="", entry=""):
    where = "x.ts BETWEEN ? AND ?"
    args = [start, end]
    for k, val in (
        ("project", project),
        ("asset_id", asset),
        ("env", env),
        ("entry", entry),
    ):
        if val:
            where += f" AND x.{k}=?"
            args.append(val)
    return where, args


def _conflict_groups(db, where, args):
    groups = db.execute(
        f"""SELECT x.asset_id,x.project,x.origin,
        coalesce(json_extract(x.raw_meta,'$.ident'),x.rid) ident
        FROM xff_evidence x WHERE {where} AND coalesce(json_extract(x.raw_meta,'$.ident'),x.rid)!=''
        GROUP BY x.asset_id,x.project,x.origin,
        coalesce(json_extract(x.raw_meta,'$.ident'),x.rid)
        HAVING count(DISTINCT coalesce(json_extract(x.raw_meta,'$.fp'),''))>1""",
        args,
    )
    return {(r[0], r[1], r[2], r[3]) for r in groups}


def details(db, where, args, limit, offset=0):
    conflicts = _conflict_groups(db, where, args)
    items = db.execute(
        f"""SELECT x.id,x.ts,x.asset_id,x.project,x.target,x.env,x.entry,x.origin,x.outcome,
        x.detail,x.raw_meta,x.boundary,x.compared,x.recomputed_ts,
        a.seen,a.conflict,a.parts FROM (SELECT * FROM xff_evidence x WHERE {where}
        ORDER BY x.ts DESC,x.id DESC LIMIT ? OFFSET ?) x
        LEFT JOIN access_traces a ON x.rid!='' AND x.rid=a.rid AND x.project=a.project AND x.asset_id=a.asset_id
        AND a.origin=CASE WHEN x.origin='edge' THEN 'collector' ELSE 'manual' END
        AND abs(x.ts-a.ts)<=120 ORDER BY x.ts DESC,x.id DESC""",
        [*args, limit, offset],
    )
    for item in items:
        r = dict(item)
        meta = json.loads(r.pop("raw_meta") or "{}")
        raw_parts = r.pop("parts", None)
        parts = json.loads(raw_parts) if raw_parts else {}
        r.update(json.loads(r.pop("detail")))
        ident = meta.get("ident") or r.get("rid", "")
        r["evidenceConflict"] = bool(
            ident and (r["asset_id"], r["project"], r["origin"], ident) in conflicts
        )
        r["recomputable"] = meta.get("v") == 2 and bool(meta.get("peer") is not None or meta.get("hasChain"))
        app_status = (parts.get("app") or {}).get("status")
        edge_cache = (parts.get("edge") or {}).get("cache")
        conclusions = r.get("conclusions") or {}
        conclusions["app"] = app_conclusion(r.get("seen"), r.get("conflict"), app_status)
        if not conclusions.get("response"):
            conclusions["response"] = response_conclusion(r.get("status"), r.get("cache"))
        if not conclusions.get("upstream"):
            conclusions["upstream"] = upstream_conclusion(r.get("upstream"))
        if not conclusions.get("auth"):
            conclusions["auth"] = auth_conclusion(
                r.get("authDecision", ""),
                r.get("policyExpected", ""),
                r.get("decisionSource", ""),
                r.get("controlFailure", ""),
            )
        if not conclusions.get("business"):
            conclusions["business"] = business_conclusion(r.get("businessResult", ""))
        r["conclusions"] = conclusions
        if edge_cache and not r.get("cache"):
            r["cache"] = edge_cache
        yield r


def _filtered(where, args, filters):
    f = filters or {}
    sql, fargs = where, list(args)
    outcome = f.get("outcome", "")
    if outcome in ("review", "unknown", "consistent"):
        sql += " AND x.outcome=?"
        fargs.append(outcome)
    origin = f.get("origin", "")
    if origin in ("manual", "edge"):
        sql += " AND x.origin=?"
        fargs.append(origin)
    if str(f.get("unlinked", "")) == "1":
        sql += " AND x.rid=''"
    if str(f.get("conflict", "")) == "1":
        sql += """ AND (coalesce(json_extract(x.detail,'$.review'),'') LIKE '%同编号证据冲突%'
            OR EXISTS (
                SELECT 1 FROM xff_evidence x2
                WHERE x2.asset_id=x.asset_id AND x2.project=x.project AND x2.origin=x.origin
                  AND coalesce(json_extract(x2.raw_meta,'$.ident'),x2.rid)!=''
                  AND coalesce(json_extract(x2.raw_meta,'$.ident'),x2.rid)=coalesce(json_extract(x.raw_meta,'$.ident'),x.rid)
                GROUP BY x2.asset_id,x2.project,x2.origin,coalesce(json_extract(x2.raw_meta,'$.ident'),x2.rid)
                HAVING count(DISTINCT coalesce(json_extract(x2.raw_meta,'$.fp'),''))>1
            ))"""
    rid = f.get("rid", "")
    if isinstance(rid, str) and rid:
        sql += " AND x.rid=?"
        fargs.append(clean(rid, 96))
    return sql, fargs


def report(
    db, start, end, project, asset, limit=60, filters=None, page=1, size=None
):
    where, args = scope(start, end, project, asset)
    totals = rows(
        db,
        f"""SELECT count(*) total, count(CASE WHEN rid='' THEN 1 END) unlinked,
        coalesce(sum(present),0) present,coalesce(sum(boundary),0) boundary,coalesce(sum(compared),0) compared,
        count(CASE WHEN outcome='review' THEN 1 END) flagged,
        count(CASE WHEN outcome='review' AND status=200 THEN 1 END) review200,
        count(CASE WHEN json_extract(detail,'$.missingPeer')=1 THEN 1 END) missingPeer,
        count(CASE WHEN json_extract(detail,'$.missingPolicy')=1 THEN 1 END) missingPolicy,
        count(CASE WHEN json_extract(detail,'$.missingApp')=1 THEN 1 END) missingApp,
        count(CASE WHEN json_extract(detail,'$.controlFailure')='confirmed' THEN 1 END) controlFailed,
        count(CASE WHEN coalesce(json_extract(raw_meta,'$.v'),0)<2 THEN 1 END) legacy,
        max(x.ts) latest FROM xff_evidence x WHERE {where}""",
        args,
    )[0]
    totals["received"] = db.execute(
        f"""SELECT count(*) FROM xff_evidence x
        LEFT JOIN access_traces a ON x.rid!='' AND x.rid=a.rid AND x.project=a.project AND x.asset_id=a.asset_id
        AND a.origin=CASE WHEN x.origin='edge' THEN 'collector' ELSE 'manual' END AND abs(x.ts-a.ts)<=120
        WHERE {where} AND a.seen=1 AND a.conflict=0""",
        args,
    ).fetchone()[0]
    by_origin = rows(
        db,
        f"""SELECT origin,count(*) total,coalesce(sum(present),0) present,
        coalesce(sum(boundary),0) boundary,coalesce(sum(compared),0) compared,
        count(CASE WHEN outcome='review' THEN 1 END) flagged,
        count(CASE WHEN outcome='review' AND status=200 THEN 1 END) review200,
        count(CASE WHEN rid='' THEN 1 END) unlinked
        FROM xff_evidence x WHERE {where} GROUP BY origin""",
        args,
    )
    fwhere, fargs = _filtered(where, args, filters)
    filtered = db.execute(
        f"SELECT count(*) FROM xff_evidence x WHERE {fwhere}", fargs
    ).fetchone()[0]
    size = size or limit
    size = max(1, min(int(size), 200))
    pages = max(1, (filtered + size - 1) // size)
    page = max(1, min(int(page), pages))
    offset = (page - 1) * size
    result = {
        **totals,
        "byOrigin": by_origin,
        "items": list(details(db, fwhere, fargs, size, offset)),
        "filtered": filtered,
        "page": page,
        "pages": pages,
        "size": size,
        "filters": {
            k: str(v)
            for k, v in (filters or {}).items()
            if k in ("outcome", "origin", "unlinked", "conflict", "rid") and v
        },
    }
    if totals["unlinked"]:
        result["unlinkedItems"] = list(
            details(db, where + " AND x.rid=''", args, 5, 0)
        )
    else:
        result["unlinkedItems"] = []
    return result


def recompute(db, actor, project="", asset="", env="", entry="", hours=168):
    from atlasec.modules.exposure.ip_audit import resolve_policy

    if asset and not project:
        for a in merged(db):
            if a["id"] == asset:
                project = a.get("project", "")
                break
    end = now()
    start = end - int(hours) * 3600
    where, args = scope(start, end, project, asset, env, entry)
    rows_list = rows(
        db,
        f"""SELECT x.id,x.asset_id,x.project,x.env,x.entry,x.outcome,x.boundary,x.compared,x.status,
        x.recomputed_ts,x.raw_meta,x.detail FROM xff_evidence x WHERE {where}""",
        args,
    )
    updated = unchanged = requires_reimport = changed = 0
    ts_now = now()
    needs = []
    changed_ids = []
    policy_seen = set()
    policies = {}
    for row in rows_list:
        meta = json.loads(row["raw_meta"] or "{}")
        info = json.loads(row["detail"])
        if meta.get("v") != 2:
            requires_reimport += 1
            if len(needs) < 50:
                needs.append(row["id"])
            continue
        scope_key = (row["project"], row["env"], row["entry"], row["asset_id"])
        if scope_key not in policies:
            policies[scope_key] = resolve_policy(db, *scope_key)
        nets, pmeta = policies[scope_key]
        new_digest = digest(dump(sorted(map(str, nets))))[:10]
        policy_seen.add(
            (pmeta.get("id", 0), pmeta.get("version", 0), pmeta.get("scopeLabel", ""))
        )
        old_digest = info.get("policy", "")
        if old_digest == new_digest and not pmeta.get("conflict"):
            unchanged += 1
            continue
        ev = evaluate(meta, nets)
        if ev["indeterminate"]:
            requires_reimport += 1
            if len(needs) < 50:
                needs.append(row["id"])
            continue
        prior = info.get("prior")
        if not prior:
            prior = {
                "outcome": row["outcome"],
                "boundary": row["boundary"],
                "compared": row["compared"],
                "policy": old_digest,
                "policyVersion": info.get("policyVersion", 0),
                "policyId": info.get("policyId", 0),
                "policyScope": info.get("policyScope", ""),
                "policyScopeLabel": info.get("policyScopeLabel", ""),
                "review": info.get("review", []),
                "gaps": info.get("gaps", []),
                "app": info.get("app", "未知"),
                "captured": ts_now,
            }
        new_info = dict(info)
        for dst_k, src_k in (
            ("review", "flags"),
            ("gaps", "gaps"),
            ("app", "appState"),
            ("gatewayMatch", "gatewayState"),
            ("shape", "shape"),
            ("nginx", "nginxKind"),
            ("gateway", "gatewayKind"),
            ("first", "first"),
            ("missingPeer", "missingPeer"),
            ("missingPolicy", "missingPolicy"),
            ("missingApp", "missingApp"),
            ("controlFailure", "controlFailure"),
            ("conclusions", "conclusions"),
        ):
            new_info[dst_k] = ev[src_k]
        new_info["policy"] = new_digest
        new_info["policyVersion"] = pmeta.get("version", 0)
        new_info["policyId"] = pmeta.get("id", 0)
        new_info["policyScope"] = pmeta.get("scope", "global")
        new_info["policyScopeLabel"] = pmeta.get("scopeLabel", "")
        new_info["policyConflict"] = bool(pmeta.get("conflict"))
        new_info["offlineRecomputed"] = True
        new_info["recomputedAt"] = ts_now
        new_info["recomputeNote"] = (
            "离线复算：按 "
            + (pmeta.get("scopeLabel") or "全局设置")
            + " v"
            + str(pmeta.get("version", 0))
            + " 重算，仅使用脱敏证据；未经部署验证不代表线上已修复"
        )
        new_info["prior"] = prior
        verdict_changed = any(
            (
                ev["state"] != row["outcome"],
                int(ev["boundary"]) != row["boundary"],
                int(ev["compared"]) != row["compared"],
                ev["flags"] != info.get("review", []),
                ev["gaps"] != info.get("gaps", []),
                ev["appState"] != info.get("app", "未知"),
            )
        )
        db.execute(
            """UPDATE xff_evidence SET outcome=?,boundary=?,compared=?,status=?,recomputed_ts=?,detail=? WHERE id=?""",
            (
                ev["state"],
                int(ev["boundary"]),
                int(ev["compared"]),
                info.get("status"),
                ts_now,
                dump(new_info),
                row["id"],
            ),
        )
        updated += 1
        if verdict_changed:
            changed += 1
            if len(changed_ids) < 50:
                changed_ids.append(row["id"])
    summary = {
        "total": len(rows_list),
        "updated": updated,
        "changed": changed,
        "unchanged": unchanged,
        "requires_reimport": requires_reimport,
        "needs_reimport_ids": needs,
        "changed_ids": changed_ids,
        "policies": [
            {"id": pid, "version": ver, "scope": label}
            for pid, ver, label in sorted(policy_seen)
        ],
        "ts": ts_now,
        "offline": True,
    }
    db.execute(
        """INSERT INTO xff_recompute_runs
        (ts,actor,project,asset,env,entry,hours,total,updated,unchanged,requires_reimport,detail)
        VALUES(?,?,?,?,?,?,?,?,?,?,?,?)""",
        (
            ts_now,
            actor,
            project or "",
            asset or "",
            env or "",
            entry or "",
            int(hours),
            summary["total"],
            updated,
            unchanged,
            requires_reimport,
            dump(
                {
                    "changed": changed,
                    "changed_ids": changed_ids,
                    "needs_reimport_ids": needs,
                    "policies": summary["policies"],
                }
            ),
        ),
    )
    audit(
        db,
        actor,
        f"离线复算 XFF 证据 · 总计 {len(rows_list)} / 重算 {updated} / 判定变化 {changed} / 需重导 {requires_reimport} / 未变 {unchanged}",
    )
    return summary


def lines(start, end, project, asset):
    """Every matching record as one JSON line, read while it is written out."""
    where, args = scope(start, end, project, asset)

    def stream():
        with database() as db:
            for entry in details(db, where, args, -1):
                yield dump(entry) + "\n"

    return stream()


def export(start, end, project, asset):
    return Response(
        lines(start, end, project, asset),
        mimetype="application/x-ndjson",
        headers={"Content-Disposition": "attachment; filename=AtlasSecOps-XFF.jsonl"},
    )
