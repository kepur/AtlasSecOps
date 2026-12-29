"""Active IP-spoofing and input-injection verification for authorized sandbox routes only.

The engine is intentionally conservative: every target must be declared in a
private deployment file (`deploy/lab-probes.json`), belong to an approved
project asset, speak HTTPS to a public address, and be run serially at a low
rate. Findings are evidence candidates, not confirmed vulnerabilities.
"""

import copy
import http.client
import ipaddress
import json
import math
import os
import re
import socket
import sqlite3
import ssl
import time
from pathlib import Path
from urllib.parse import urlencode, urlsplit

import atlasec.modules.cdn_xff.catalog as cdn_nodes
from atlasec.modules.cdn_xff import boundary as boundary_variants
import atlasec.modules.assets.projects as projects
import atlasec.modules.assets.sources as sources
import atlasec.modules.monitors.scan_log as scan_log
import atlasec.scanners.importer as findings_queue
from atlasec.modules.monitors.checks import public_ip
from atlasec.modules.monitors.exchange import Trace, describe, redact_path
from atlasec.modules.assets.projects import InputError
from atlasec.core import probe_identity
from atlasec.core.db import ROOT, audit, config, database, digest, dump, now, rows

METHODS = ("GET", "POST", "PUT", "PATCH")
INTERVAL = 1.0
TIMEOUT = 5
MAX_BODY = 8192
MAX_PLANNED = 160
MAX_PARAMS = 8
SENTINEL = "203.0.113."
SAFE_PATH = re.compile(r"/[a-zA-Z0-9_./~-]{0,199}")
ENV_REF = re.compile(r"\$\{([A-Z][A-Z0-9_]{1,40})\}")
HOST_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)*"
    r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$"
)
PARAM_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]{0,40}$")
HEADER_NAME = re.compile(r"^[A-Za-z0-9-]{1,40}$")
RESERVED_HEADERS = {
    "host",
    "connection",
    "content-length",
    "transfer-encoding",
    "upgrade",
    "content-type",
}

# Common spoofable client-identity headers. A distinct documentation address
# (RFC 5737 TEST-NET-3) is used for each case so reflection is unambiguous.
IP_HEADERS = (
    ("xff", "X-Forwarded-For", "{ip}"),
    ("x-real-ip", "X-Real-IP", "{ip}"),
    ("cf-connecting-ip", "CF-Connecting-IP", "{ip}"),
    ("cf-connection-ip", "CF-Connection-IP", "{ip}"),
    ("true-client-ip", "True-Client-IP", "{ip}"),
    ("x-client-ip", "X-Client-IP", "{ip}"),
    ("client-ip", "Client-IP", "{ip}"),
    ("forwarded", "Forwarded", "for={ip}"),
    ("x-originating-ip", "X-Originating-IP", "{ip}"),
    ("x-cluster-client-ip", "X-Cluster-Client-IP", "{ip}"),
    ("fastly-client-ip", "Fastly-Client-IP", "{ip}"),
    ("eo-connecting-ip", "EO-Connecting-IP", "{ip}"),
    ("x-azure-clientip", "X-Azure-ClientIP", "{ip}"),
    ("x-forwarded", "X-Forwarded", "{ip}"),
    ("forwarded-for", "Forwarded-For", "{ip}"),
)
DEFAULT_URI_PARAMS = ("ip", "client_ip", "real_ip", "xff", "forwarded_for")

SQL_ERRORS = re.compile(
    r"(?i)(?:SQL syntax|mysql_|mysqli|ORA-[0-9]{4,5}|PostgreSQL[^\n]{0,40}ERROR|"
    r"SQLite3?::|sqlite_error|SQLSTATE\[[A-Za-z0-9]+\]|unclosed quotation mark|"
    r"quoted string not properly terminated|"
    r"You have an error in your SQL syntax|Warning:\s+mysqli|"
    r"System\.Data\.OleDb|Microsoft OLE DB|ODBC SQL Server Driver|"
    r"syntax error at or near|column [^\n]{1,40} does not exist)"
)
LFI_SIG = re.compile(r"root:(?:x|\*):0:0:")
XSS_MARKER = "atlasxss9359"
XSS_NEEDLE = "<svg/onload=atlasxss9359()>"
XSS_PAYLOAD = 'atlasxss9359"><svg/onload=atlasxss9359()>'
SSTI_PAYLOAD = "{{1337*7}}${1337*7}<%= 1337*7 %>"
SSTI_NEEDLE = "9359"
LFI_PAYLOAD = "../../../../../../../../etc/passwd"
CMDI_MARKER = "atlasCmd9359"
INJECTION_TESTS = 10


def cdn_headers(host):
    lower = host.lower()
    if "cloudflare" in lower or lower.startswith("cf-") or "cdn-cgi" in lower:
        return ("CF-Connecting-IP",)
    if "akamai" in lower or "edgesuite" in lower or "edgekey" in lower:
        return ("True-Client-IP",)
    if "fastly" in lower:
        return ("Fastly-Client-IP",)
    if "edgeone" in lower or lower.endswith(".eo.dnse.com"):
        return ("EO-Connecting-IP",)
    if "alicdn" in lower or "kunlun" in lower:
        return ("Ali-CDN-Real-IP",)
    if "azure" in lower:
        return ("X-Azure-ClientIP",)
    return ("X-Forwarded-For",)


def _scalar_map(raw, limit=32):
    if raw is None:
        return None
    if not isinstance(raw, dict) or len(raw) > limit:
        raise ValueError()
    result = {}
    for key, value in raw.items():
        if not isinstance(key, str) or not PARAM_NAME.fullmatch(key):
            raise ValueError()
        if isinstance(value, bool) or isinstance(value, (int, float)):
            if isinstance(value, float) and not math.isfinite(value):
                raise ValueError()
            result[key] = value
        elif isinstance(value, str) and len(value) <= 500:
            result[key] = value
        else:
            raise ValueError()
    if len(json.dumps(result).encode()) > 4096:
        raise ValueError()
    return result


def _json_body(raw, depth=0):
    if not isinstance(raw, dict) or len(raw) > 32:
        raise ValueError()
    result = {}
    for key, value in raw.items():
        if not isinstance(key, str) or not PARAM_NAME.fullmatch(key):
            raise ValueError()
        if isinstance(value, dict):
            if depth >= 4:
                raise ValueError()
            result[key] = _json_body(value, depth + 1)
        elif isinstance(value, bool) or isinstance(value, (int, float)):
            if isinstance(value, float) and not math.isfinite(value):
                raise ValueError()
            result[key] = value
        elif isinstance(value, str) and len(value) <= 500:
            result[key] = value
        else:
            raise ValueError()
    if depth == 0 and len(json.dumps(result).encode()) > 4096:
        raise ValueError()
    return result


def _headers(raw):
    if raw is None:
        return {}
    if not isinstance(raw, dict) or len(raw) > 12:
        raise ValueError()
    result = {}
    for key, value in raw.items():
        if (
            not isinstance(key, str)
            or not HEADER_NAME.fullmatch(key)
            or key.lower() in RESERVED_HEADERS
            or not isinstance(value, str)
            or len(value) > 1000
            or re.search(r"[\r\n\x00]", value)
        ):
            raise ValueError()
        result[key] = value
    return result


def _login(raw):
    if raw is None:
        return None
    if not isinstance(raw, dict) or not set(raw) <= {
        "method",
        "path",
        "form",
        "json",
        "headers",
    }:
        raise ValueError()
    method = raw.get("method", "POST")
    path = raw.get("path")
    if (
        method not in ("POST", "GET")
        or not isinstance(path, str)
        or not SAFE_PATH.fullmatch(path)
        or "//" in path
        or set(path.split("/")) & {".", ".."}
    ):
        raise ValueError()
    form = _scalar_map(raw.get("form"))
    body = _json_body(raw["json"]) if raw.get("json") is not None else None
    if form is not None and body is not None:
        raise ValueError()
    headers = _headers(raw.get("headers"))
    if not (form or body is not None or headers) or method == "GET" and (form or body is not None):
        raise ValueError()
    return {"method": method, "path": path, "form": form, "json": body, "headers": headers}


def _ip_spec(raw):
    if raw is None:
        raw = {}
    if not isinstance(raw, dict) or not set(raw) <= {
        "enabled",
        "uri_params",
        "cdn_hosts",
    }:
        raise ValueError()
    enabled = raw.get("enabled", True)
    if not isinstance(enabled, bool):
        raise ValueError()
    uri_params = raw.get("uri_params", list(DEFAULT_URI_PARAMS))
    if (
        not isinstance(uri_params, list)
        or len(uri_params) > 8
        or any(
            not isinstance(x, str) or not PARAM_NAME.fullmatch(x) for x in uri_params
        )
    ):
        raise ValueError()
    hosts = raw.get("cdn_hosts") or []
    if not isinstance(hosts, list) or len(hosts) > 4:
        raise ValueError()
    parsed = []
    for entry in hosts:
        if isinstance(entry, str):
            host, connect_ip, headers = entry, "", None
        elif isinstance(entry, dict) and set(entry) <= {"host", "connect_ip", "headers"}:
            host = entry.get("host") or ""
            connect_ip = entry.get("connect_ip") or ""
            headers = entry.get("headers")
        else:
            raise ValueError()
        if host and (not isinstance(host, str) or not HOST_RE.fullmatch(host)):
            raise ValueError()
        if connect_ip:
            connect_ip = cdn_nodes._validate_connect_ip(connect_ip)
        if not host and not connect_ip:
            raise ValueError()
        if headers is not None:
            if (
                not isinstance(headers, list)
                or not 1 <= len(headers) <= 2
                or any(
                    not isinstance(x, str) or not HEADER_NAME.fullmatch(x)
                    for x in headers
                )
            ):
                raise ValueError()
            headers = tuple(headers)
        parsed.append({
            "host": host,
            "connect_ip": connect_ip,
            "headers": headers or (cdn_headers(host) if host else ("X-Forwarded-For",)),
        })
    return {
        "enabled": enabled,
        "uri_params": list(dict.fromkeys(uri_params)),
        "cdn_hosts": parsed,
    }


def _enumerate(query, form, body):
    params = []

    def walk(location, prefix, value, path):
        for key, item in value.items():
            sub = path + [key]
            if isinstance(item, dict):
                walk(location, prefix + key + ".", item, sub)
            else:
                params.append((prefix + key, location, sub))

    for location, values, prefix in (
        ("query", query, "query."),
        ("form", form, "form."),
        ("json", body, "json."),
    ):
        if values:
            walk(location, prefix, values, [])
    return params


def _get_value(profile, location, path):
    node = profile[location]
    for key in path:
        node = node[key]
    return node


def _set_value(spec, location, path, value):
    if location in ("query", "form"):
        target = dict(spec[location])
        target[path[0]] = value
        spec[location] = target
        return spec
    target = copy.deepcopy(spec["json"])

    def assign(node, keys):
        if len(keys) == 1:
            node[keys[0]] = value
        else:
            assign(node[keys[0]], keys[1:])

    assign(target, path)
    spec["json"] = target
    return spec


def _base_spec(profile):
    return {
        "method": profile["method"],
        "path": profile["path"],
        "query": dict(profile["query"]),
        "form": dict(profile["form"]) if profile["form"] is not None else None,
        "json": copy.deepcopy(profile["json"]) if profile["json"] is not None else None,
        "headers": dict(profile["headers"]),
    }


def _merged_cdn_nodes(profile, db_nodes=None):
    merged_list = [dict(n, source="profile") for n in profile["ip"]["cdn_hosts"]]
    seen = {
        (n.get("connect_ip", ""), n.get("host", ""))
        for n in merged_list
    }
    for d in db_nodes or []:
        if not d.get("enabled", True):
            continue
        key = (d.get("connect_ip", ""), d.get("node_host", ""))
        if key in seen or (not key[0] and not key[1]):
            continue
        seen.add(key)
        merged_list.append(
            {
                "name": d.get("name") or d.get("vendorLabel") or d.get("vendor", "CDN"),
                "host": d.get("node_host", ""),
                "connect_ip": d.get("connect_ip", ""),
                "headers": tuple(d.get("headers") or ("X-Forwarded-For",)),
                "source": "db",
            }
        )
        if len(merged_list) >= 10:
            break
    return merged_list


def _planned(profile, kind, db_nodes=None):
    total = 1 if profile["login"] else 0
    if kind == "ip" and profile["ip"]["enabled"]:
        total += 1 + len(IP_HEADERS) + len(profile["ip"]["uri_params"])
        total += sum(1 + len(node["headers"]) for node in _merged_cdn_nodes(profile, db_nodes))
    if kind == "input" and profile["params"]:
        total += 1 + len(profile["params"]) * INJECTION_TESTS
    return total


def profiles(db):
    path = Path(os.getenv("ATLAS_LAB_PROBES") or ROOT / "deploy" / "lab-probes.json")
    if not path.exists():
        return []
    try:
        if (
            path.is_symlink()
            or not path.is_file()
            or path.stat().st_size > 262144
        ):
            raise ValueError()
        specs = json.loads(path.read_text())
        if not isinstance(specs, list) or len(specs) > 100:
            raise ValueError()
        assets = {
            (a["project"], a["target"]): key
            for key, a in config(db)[1].items()
            if a.get("managed") and a.get("enabled") and projects.allowed(db, key, a)
        }
        result = {}
        for spec in specs:
            if not isinstance(spec, dict) or spec.get("sandbox") is not True:
                raise ValueError()
            origin = projects.normalize(spec["domain"])
            name = spec.get("name", spec.get("path"))
            method = spec.get("method")
            route = spec.get("path")
            if (
                not origin.startswith("https://")
                or not isinstance(name, str)
                or not 1 <= len(name) <= 80
                or method not in METHODS
                or not isinstance(route, str)
                or not SAFE_PATH.fullmatch(route)
                or "//" in route
                or set(route.split("/")) & {".", ".."}
            ):
                raise ValueError()
            query = _scalar_map(spec.get("query")) or {}
            form = _scalar_map(spec.get("form"))
            body = _json_body(spec["json"]) if spec.get("json") is not None else None
            if form is not None and body is not None:
                raise ValueError()
            if method == "GET" and (form or body is not None):
                raise ValueError()
            headers = _headers(spec.get("headers"))
            login = _login(spec.get("login"))
            ip_spec = _ip_spec(spec.get("ip"))
            params = _enumerate(query, form, body)
            wanted = spec.get("params")
            if wanted is not None:
                if (
                    not isinstance(wanted, list)
                    or any(not isinstance(x, str) for x in wanted)
                    or any(x not in {p[0] for p in params} for x in wanted)
                ):
                    raise ValueError()
                params = [p for p in params if p[0] in set(wanted)]
            if len(params) > MAX_PARAMS:
                raise ValueError()
            project = spec.get("project")
            if not isinstance(project, str) or not project:
                raise ValueError()
            asset_id = assets.get((project, origin))
            if not asset_id:
                continue
            profile = {
                "asset_id": asset_id,
                "project": project,
                "target": origin,
                "name": name,
                "method": method,
                "path": route,
                "query": query,
                "form": form,
                "json": body,
                "headers": headers,
                "login": login,
                "ip": ip_spec,
                "params": params,
            }
            profile_id = digest(dump([spec, asset_id]))
            profile["profile"] = profile_id
            if max(_planned(profile, "ip"), _planned(profile, "input")) > MAX_PLANNED:
                raise ValueError()
            result[profile_id] = profile
        return list(result.values())
    except (
        ValueError,
        KeyError,
        OSError,
        TypeError,
        RecursionError,
        AttributeError,
    ) as exc:
        raise InputError("请核对部署目录的 lab-probes.json 格式") from exc


def public_profiles(db):
    all_nodes = cdn_nodes.list_nodes(db, enabled_only=True)
    result = []
    for p in profiles(db):
        scoped_nodes = [n for n in all_nodes if not n["project"] or n["project"] == p["project"]][:8]
        merged_cdn = _merged_cdn_nodes(p, scoped_nodes)
        result.append(
            {
                "profile": p["profile"],
                "asset_id": p["asset_id"],
                "project": p["project"],
                "target": p["target"],
                "name": p["name"],
                "method": p["method"],
                "path": p["path"],
                "paramCount": len(p["params"]),
                "paramNames": [item[0] for item in p["params"]],
                "ipEnabled": p["ip"]["enabled"],
                "uriParams": p["ip"]["uri_params"],
                "cdnHosts": [node.get("name") or node.get("host") or node.get("connect_ip") for node in merged_cdn],
                "virtualDnsCount": sum(1 for node in merged_cdn if node.get("connect_ip") or node.get("source") == "db"),
                "hasLogin": bool(p["login"]),
                "hasHeaders": bool(p["headers"]),
                "plannedIp": _planned(p, "ip", scoped_nodes) if p["ip"]["enabled"] else 0,
                "plannedInput": _planned(p, "input", scoped_nodes) if p["params"] else 0,
            }
        )
    return result


def resolve(db, key):
    if not sources.site_active(sources.settings(db)):
        raise InputError("当前模式已暂停独立检查")
    for p in profiles(db):
        if p["profile"] == key:
            return p
    raise InputError("验证配置未授权或已更新")


def submit(db, actor, b):
    if set(b) != {"profile", "kind", "confirmed"} or b.get("confirmed") is not True:
        raise InputError("请确认仅在已获授权的隔离测试环境中执行")
    kind = b.get("kind")
    if kind not in ("ip", "input"):
        raise InputError("未知验证类型")
    p = resolve(db, b.get("profile"))
    if kind == "ip" and not p["ip"]["enabled"]:
        raise InputError("该配置未启用 IP 伪造验证")
    if kind == "input" and not p["params"]:
        raise InputError("该配置没有可枚举的注入参数")
    db_nodes = cdn_nodes.active_for_profile(db, p["project"])
    planned = _planned(p, kind, db_nodes=db_nodes)
    if planned < 1 or planned > MAX_PLANNED:
        raise InputError("验证请求数量超出上限")
    if db.execute(
        "SELECT 1 FROM lab_runs WHERE state IN ('queued','running') OR ts>?",
        (now() - 30,),
    ).fetchone():
        raise InputError("已有任务或尚在 30 秒冷却期")
    run_id = db.execute(
        """INSERT INTO lab_runs(ts,actor,profile,asset_id,project,target,kind,state,summary,reason,planned,sent,findings,started,finished)
           VALUES(?,?,?,?,?,?,?,'queued','等待调度执行','',?,0,'[]',0,0)""",
        (
            now(),
            actor,
            p["profile"],
            p["asset_id"],
            p["project"],
            p["target"],
            kind,
            planned,
        ),
    ).lastrowid
    audit(db, actor, f"提交主动验证任务 #{run_id} · {p['project']} · {kind}")
    return {"id": run_id}


def cancel(db, actor, key):
    if not db.execute(
        "UPDATE lab_runs SET state='stopped',reason='手动停止' WHERE id=? AND state IN ('queued','running')",
        (key,),
    ).rowcount:
        raise InputError("任务已结束")
    audit(db, actor, f"停止主动验证任务 #{key}")
    return {"ok": True}


def claim(db):
    db.execute(
        "UPDATE lab_runs SET state='stopped',reason='排队超时，未执行',finished=? WHERE state='queued' AND ts<?",
        (now(), now() - 300),
    )
    db.execute(
        "UPDATE lab_runs SET state='stopped',reason='任务超时，未重试',finished=? WHERE state='running' AND started<?",
        (now(), now() - 300),
    )
    task = db.execute(
        "SELECT * FROM lab_runs WHERE state='queued' ORDER BY id LIMIT 1"
    ).fetchone()
    if task:
        db.execute(
            "UPDATE lab_runs SET state='running',started=?,summary='正在执行主动验证' WHERE id=?",
            (now(), task["id"]),
        )
        claimed = dict(task)
        claimed["state"] = "running"
        return claimed
    return None


def history(db, start, end, project="", asset=""):
    where = "ts BETWEEN ? AND ?"
    params = [start, end]
    for field, value in (("project", project), ("asset_id", asset)):
        if value:
            where += " AND " + field + "=?"
            params.append(value)
    items = rows(
        db,
        f"SELECT id,ts,actor,profile,asset_id,project,target,kind,state,summary,reason,planned,sent,findings,started,finished FROM lab_runs WHERE {where} ORDER BY id DESC LIMIT 100",
        params,
    )
    for item in items:
        try:
            item["findings"] = json.loads(item["findings"] or "[]")
        except ValueError:
            item["findings"] = []
        item.pop("actor", None)
    return items


class ProbeStop(ValueError):
    pass


def _resolve_public(hostname, port):
    addresses = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    if not addresses or not all(
        public_ip(ipaddress.ip_address(addr[4][0])) for addr in addresses
    ):
        raise ProbeStop("解析地址超出允许范围")
    return addresses[0]


class Prober:
    """Serial HTTP client with rate limit, session cookie and custom Host support."""

    def __init__(self, profile, interval=INTERVAL, before=None):
        u = urlsplit(profile["target"])
        self.profile = profile
        self.interval = interval
        self.before = before
        self.host = u.hostname
        self.port = u.port or 443
        self.scheme = u.scheme
        self.cookie = ""
        self.sent = 0
        self.seq = 0
        self.observer = None
        self.limit = MAX_PLANNED
        self.max_body = MAX_BODY
        self._addr_info = None

    def _env(self, value):
        if not isinstance(value, str):
            return value

        def replace(match):
            name = match.group(1)
            if name not in os.environ:
                raise ProbeStop("登录或认证配置引用的环境变量未设置")
            return os.environ[name]

        return ENV_REF.sub(replace, value)

    def _resolve_obj(self, value):
        if isinstance(value, dict):
            return {k: self._resolve_obj(v) for k, v in value.items()}
        if isinstance(value, list):
            return [self._resolve_obj(v) for v in value]
        return self._env(value)

    def _resolve_headers(self, raw):
        result = {}
        for key, value in raw.items():
            resolved = self._env(value)
            if re.search(r"[\r\n\x00]", resolved):
                raise ProbeStop("认证头格式异常")
            result[key] = resolved
        return result

    def raw_request(self, req):
        trace = Trace(
            req["method"],
            req["path"],
            self.scheme,
            req.get("host") or urlsplit(self.profile["target"]).netloc,
        )
        try:
            return self._exchange(req, trace)
        except Exception as exc:
            trace.fail(exc)
            exc.exchange = trace.finish()
            raise

    def _exchange(self, req, trace):
        connect_ip = req.get("connect_ip", "")
        connect_host = req.get("connect_host", "")
        if connect_ip:
            ip_obj = ipaddress.ip_address(connect_ip)
            if not public_ip(ip_obj):
                raise ProbeStop("解析地址超出允许范围")
            family = socket.AF_INET6 if ip_obj.version == 6 else socket.AF_INET
            typ, proto, addr = socket.SOCK_STREAM, 6, (connect_ip, self.port)
        elif connect_host:
            family, typ, proto, _, addr = _resolve_public(connect_host, self.port)
        else:
            if self._addr_info is None:
                self._addr_info = _resolve_public(self.host, self.port)
            family, typ, proto, _, addr = self._addr_info
        start = time.monotonic()
        with socket.socket(family, typ, proto) as sock:
            sock.settimeout(TIMEOUT)
            sock.connect(addr)
            trace.connected(sock)
            conn = http.client.HTTPConnection(self.host, self.port, timeout=TIMEOUT)
            if self.scheme == "https":
                conn.sock = ssl.create_default_context().wrap_socket(
                    sock, server_hostname=req.get("sni") or self.host
                )
                trace.secured(conn.sock)
            else:
                conn.sock = sock
            try:
                headers = dict(req["headers"])
                headers.setdefault(
                    "Host",
                    req.get("host")
                    or (
                        self.host
                        if self.port == 443
                        else f"{self.host}:{self.port}"
                    ),
                )
                conn.request(
                    req["method"],
                    req["path"],
                    body=req["body"] or None,
                    headers=headers,
                )
                trace.request(headers, req["body"])
                with conn.getresponse() as response:
                    trace.response(response)
                    raw = response.read(self.max_body)
                    trace.body(len(raw), self.max_body, raw.decode("utf-8", "replace"))
                    headers_out = {}
                    set_cookie = []
                    for k, v in response.getheaders():
                        lower = k.lower()
                        if lower == "set-cookie":
                            set_cookie.append(v)
                        else:
                            headers_out[lower] = (
                                headers_out[lower] + ", " + v
                                if lower in headers_out
                                else v
                            )
                    return {
                        "status": response.status,
                        "headers": headers_out,
                        "set_cookie": set_cookie,
                        "body": raw.decode("utf-8", errors="replace"),
                        "ms": round((time.monotonic() - start) * 1000, 1),
                        "exchange": trace.finish(),
                    }
            finally:
                conn.close()

    def send(self, spec):
        if self.sent and self.interval:
            time.sleep(self.interval)
        if self.before:
            self.before()
        if self.sent >= self.limit:
            raise ProbeStop("超过本次验证请求上限")
        headers = self._resolve_headers(spec.get("headers") or {})
        if self.cookie:
            headers["Cookie"] = (
                self.cookie + "; " + headers["Cookie"]
                if headers.get("Cookie")
                else self.cookie
            )
        query = spec.get("query") or {}
        path = spec["path"]
        if query:
            pairs = {
                key: self._env(value) if isinstance(value, str) else value
                for key, value in query.items()
            }
            path += "?" + urlencode(pairs)
        body = b""
        content_type = ""
        form = spec.get("form")
        body_json = spec.get("json")
        if form is not None:
            body = urlencode(
                {
                    key: str(self._env(value))
                    for key, value in form.items()
                }
            ).encode()
            content_type = "application/x-www-form-urlencoded"
        elif body_json is not None:
            body = json.dumps(
                self._resolve_obj(body_json),
                ensure_ascii=False,
                separators=(",", ":"),
            ).encode()
            content_type = "application/json"
        base_headers = probe_identity.headers(extra={"Accept": "*/*"})
        if content_type:
            base_headers["Content-Type"] = content_type
        base_headers.update(headers)
        req = {
            "method": spec.get("method", "GET"),
            "path": path,
            "headers": base_headers,
            "body": body,
            "host": spec.get("host"),
            "sni": spec.get("sni", ""),
            "connect_ip": spec.get("connect_ip", ""),
            "connect_host": spec.get("connect_host", ""),
        }
        self.seq += 1
        started = now()
        try:
            response = self.raw_request(req)
        except Exception as exc:
            self._observe(spec, req, started, getattr(exc, "exchange", None), error=exc)
            raise
        self.sent += 1
        self._observe(spec, req, started, response.get("exchange"), response)
        return response

    def _observe(self, spec, req, started, exchange, response=None, error=None):
        """Report what was sent. Values from the private profile are never passed on."""
        if not self.observer:
            return
        self.observer(
            {
                "seq": self.seq,
                "ts": started,
                "stage": spec.get("stage", "probe"),
                "method": req["method"],
                "path": redact_path(req["path"]),
                "note": spec.get("note", ""),
                "exchange": exchange,
                "status": response["status"] if response else None,
                "ms": response.get("ms") if response else None,
                "error": describe(error) if error else "",
            }
        )

    def login(self):
        spec = self.profile["login"]
        if spec is None:
            return
        response = self.send(
            {
                "method": spec["method"],
                "path": spec["path"],
                "query": {},
                "form": spec["form"],
                "json": spec["json"],
                "headers": spec["headers"],
                "stage": "login",
                "note": "建立测试登录态",
            }
        )
        if not 200 <= response["status"] < 400:
            raise ProbeStop(f"测试登录态建立失败（HTTP {response['status']}）")
        cookies = []
        for value in response.get("set_cookie") or []:
            pair = value.split(";", 1)[0].strip()
            if pair and "=" in pair and "\r" not in pair and "\n" not in pair:
                cookies.append(pair)
        self.cookie = "; ".join(cookies)


def _reflects(response, needle):
    if needle in response["body"]:
        return True
    return any(needle in str(value) for value in response["headers"].values())


def _ip_verdict(base, response, sentinel):
    if _reflects(response, sentinel):
        return "risk", f"响应回显伪造地址 {sentinel}"
    if base["status"] in (401, 403) and 200 <= response["status"] < 400:
        return (
            "risk",
            f"携带伪造标识后状态由 {base['status']} 变为 {response['status']}，疑似绕过访问限制",
        )
    if response["status"] in (401, 403):
        # 携带伪造标识后被拒绝（如 nginx 对非白名单 IP 统一返回 403）：
        # 说明伪造 IP 未被信任、访问策略拦截生效，属正常拦截，不作为候选证据。
        return None, ""
    if response["status"] != base["status"]:
        return (
            "review",
            f"响应状态 {base['status']} → {response['status']}，需人工确认",
        )
    if abs(len(response["body"]) - len(base["body"])) >= 24:
        return (
            "review",
            f"响应长度 {len(base['body'])} → {len(response['body'])}，需人工确认",
        )
    return None, ""


def _finding(category, item, state, evidence, technique, seq=0):
    return {
        "seq": seq,
        "category": category,
        "item": item[:120],
        "state": state,
        "evidence": evidence[:300],
        "technique": technique,
    }


def probe_ip(prober, profile, db_nodes=None):
    if not profile["ip"]["enabled"]:
        return {"findings": [], "checked": 0, "sent": prober.sent}
    base_spec = _base_spec(profile)
    base = prober.send(dict(base_spec, stage="base", note="基线请求，用于对照"))
    findings = []
    checked = 0
    header_limit = max(1, min(int(profile.get("ip_header_limit") or len(IP_HEADERS)), len(IP_HEADERS)))
    for index, (key, header, template) in enumerate(IP_HEADERS[:header_limit]):
        sentinel = f"{SENTINEL}{10 + index}"
        response = prober.send(
            dict(
                base_spec,
                headers={**base_spec["headers"], header: template.format(ip=sentinel)},
                stage="headers",
                note=f"伪造请求头 {header}: {template.format(ip=sentinel)}",
            )
        )
        checked += 1
        state, evidence = _ip_verdict(base, response, sentinel)
        if state:
            findings.append(
                _finding("IP 伪造头", header, state, evidence, key, prober.seq)
            )
    if profile["ip"]["enabled"]:
        for index, param in enumerate(profile["ip"]["uri_params"]):
            sentinel = f"{SENTINEL}{40 + index}"
            query = dict(base_spec["query"])
            query[param] = sentinel
            response = prober.send(
                dict(
                    base_spec,
                    query=query,
                    stage="uri",
                    note=f"伪造 URI 参数 {param}={sentinel}",
                )
            )
            checked += 1
            state, evidence = _ip_verdict(base, response, sentinel)
            if state:
                findings.append(
                    _finding(
                        "URI IP 伪造",
                        "URI 参数 " + param,
                        state,
                        evidence,
                        "uri_ip",
                        prober.seq,
                    )
                )
        for host_index, node in enumerate(_merged_cdn_nodes(profile, db_nodes)):
            is_virtual = bool(node.get("connect_ip") or node.get("source") == "db")
            if is_virtual:
                conn_opts = (
                    {"connect_ip": node["connect_ip"]}
                    if node.get("connect_ip")
                    else {"connect_host": node["host"]}
                )
                label = node.get("name") or node.get("host") or node.get("connect_ip")
                target_addr = node.get("connect_ip") or node.get("host")
                try:
                    node_base = prober.send(
                        dict(
                            base_spec,
                            stage="cdn",
                            note=f"虚拟 DNS 绑定节点 {label} ({target_addr})",
                            **conn_opts,
                        )
                    )
                    checked += 1
                except ProbeStop:
                    raise
                except Exception:  # noqa: BLE001
                    checked += 1
                    findings.append(
                        _finding(
                            "CDN 虚拟 DNS 节点",
                            f"{label} ({target_addr})",
                            "review",
                            "虚拟 DNS 节点连接或证书校验未通过，需人工核实节点路由",
                            "cdn_virtual_dns",
                            prober.seq,
                        )
                    )
                    continue
                if base["status"] in (401, 403) and 200 <= node_base["status"] < 400:
                    findings.append(
                        _finding(
                            "CDN 虚拟 DNS 节点",
                            f"{label} ({target_addr})",
                            "risk",
                            f"直连为 HTTP {base['status']}，虚拟 DNS 绑定节点后返回 {node_base['status']}，疑似可跳过 IP/回源访问控制",
                            "cdn_virtual_dns",
                            prober.seq,
                        )
                    )
                elif 200 <= node_base["status"] < 300:
                    findings.append(
                        _finding(
                            "CDN 虚拟 DNS 节点",
                            f"{label} ({target_addr})",
                            "review",
                            f"虚拟 DNS 绑定节点返回 HTTP {node_base['status']}，请核实回源/节点白名单隔离",
                            "cdn_virtual_dns",
                            prober.seq,
                        )
                    )
                elif node_base["status"] >= 500:
                    findings.append(
                        _finding(
                            "CDN 虚拟 DNS 节点",
                            f"{label} ({target_addr})",
                            "review",
                            f"虚拟 DNS 绑定节点返回 HTTP {node_base['status']}，需人工确认",
                            "cdn_virtual_dns",
                            prober.seq,
                        )
                    )
                for header_index, header in enumerate(node["headers"]):
                    sentinel = f"{SENTINEL}{50 + host_index * 4 + header_index}"
                    response = prober.send(
                        dict(
                            base_spec,
                            headers={**base_spec["headers"], header: sentinel},
                            stage="cdn",
                            note=f"节点 {label} · 伪造 {header}: {sentinel}",
                            **conn_opts,
                        )
                    )
                    checked += 1
                    state, evidence = _ip_verdict(node_base, response, sentinel)
                    if state:
                        findings.append(
                            _finding(
                                "CDN 节点 IP 伪造",
                                f"{label} · {header}",
                                state,
                                evidence,
                                "cdn_ip",
                                prober.seq,
                            )
                        )
                continue

            node_base = prober.send(
                dict(
                    base_spec,
                    host=node["host"],
                    stage="cdn",
                    note=f"使用节点 Host {node['host']}",
                )
            )
            checked += 1
            if 200 <= node_base["status"] < 300:
                findings.append(
                    _finding(
                        "CDN 节点 Host",
                        node["host"],
                        "risk",
                        f"使用节点 Host 收到 HTTP {node_base['status']}，疑似节点绑定可直接进入目标",
                        "cdn_host",
                        prober.seq,
                    )
                )
            elif 300 <= node_base["status"] < 400:
                findings.append(
                    _finding(
                        "CDN 节点 Host",
                        node["host"],
                        "review",
                        f"节点 Host 返回 HTTP {node_base['status']} 重定向，需人工确认",
                        "cdn_host",
                        prober.seq,
                    )
                )
            elif node_base["status"] >= 500:
                findings.append(
                    _finding(
                        "CDN 节点 Host",
                        node["host"],
                        "review",
                        f"节点 Host 返回 HTTP {node_base['status']}，需人工确认",
                        "cdn_host",
                        prober.seq,
                    )
                )
            for header_index, header in enumerate(node["headers"]):
                sentinel = f"{SENTINEL}{50 + host_index * 4 + header_index}"
                response = prober.send(
                    dict(
                        base_spec,
                        host=node["host"],
                        headers={**base_spec["headers"], header: sentinel},
                        stage="cdn",
                        note=f"节点 Host {node['host']} · 伪造 {header}: {sentinel}",
                    )
                )
                checked += 1
                state, evidence = _ip_verdict(node_base, response, sentinel)
                if state:
                    findings.append(
                        _finding(
                            "CDN 节点 IP 伪造",
                            node["host"] + " · " + header,
                            state,
                            evidence,
                            "cdn_ip",
                            prober.seq,
                        )
                    )
    return {"findings": findings, "checked": checked, "sent": prober.sent}


def _original(profile, location, path):
    value = _get_value(profile, location, path)
    return value if isinstance(value, str) else str(value)


def probe_input(prober, profile):
    """Run the read-only injection checks on the base target (no boundary)."""
    base_spec = _base_spec(profile)
    base = prober.send(dict(base_spec, stage="base", note="基线请求，用于对照"))
    core = _probe_input_with_base(prober, profile, base)
    return {"findings": core["findings"], "checked": core["checked"], "sent": prober.sent}


def _probe_input_with_base(prober, profile, base, variant=None):
    """Injection checks against an already-sent baseline, optionally on a boundary variant.

    The *same* request carries the boundary change (Host / node binding / forged
    forwarding header) and the injection parameter value. Findings keep their
    original technique so step mapping is unchanged, and are tagged ``cross``
    with the variant label for per-variant judgement.
    """
    base_spec = _base_spec(profile)
    if variant:
        base_spec = boundary_variants.apply_to_spec(base_spec, variant)
    label = str((variant or {}).get("label") or "")
    boundary_suffix = f" · 边界变体 {label}" if label else ""
    findings = []
    checked = 0
    for display, location, path in profile["params"]:
        original = _original(profile, location, path)

        def send_replacement(value, technique):
            spec = copy.deepcopy(base_spec)
            spec.update(stage="cross" if variant else "input", note=f"参数 {display} · {technique}{boundary_suffix}")
            _set_value(spec, location, path, value)
            return prober.send(spec)

        # Error-based SQL injection
        response = send_replacement(original + "'", "SQL 单引号报错")
        checked += 1
        if SQL_ERRORS.search(response["body"]) and not SQL_ERRORS.search(base["body"]):
            findings.append(
                _finding(
                    "SQL 注入",
                    display,
                    "risk",
                    f"注入单引号后出现数据库错误特征（HTTP {response['status']}）",
                    "sqli_error",
                    prober.seq,
                )
            )

        # Boolean-based blind SQL injection
        numeric = bool(re.fullmatch(r"-?\d+", original))
        if numeric:
            true_payload = f"{original} AND 1=1"
            false_payload = f"{original} AND 1=2"
        else:
            true_payload = f"{original}' AND '1'='1"
            false_payload = f"{original}' AND '1'='2"
        honest = send_replacement(true_payload, "SQL 布尔真条件")
        lying = send_replacement(false_payload, "SQL 布尔假条件")
        checked += 2
        if honest["status"] != lying["status"] or abs(
            len(honest["body"]) - len(lying["body"])
        ) >= 32:
            findings.append(
                _finding(
                    "SQL 注入",
                    display,
                    "risk",
                    f"布尔盲注真假条件响应不同（{honest['status']}/{len(honest['body'])} 与 {lying['status']}/{len(lying['body'])}）",
                    "sqli_boolean",
                    prober.seq,
                )
            )

        # Time-based blind SQL injection
        for suffix, engine in (
            ("' AND SLEEP(2)-- ", "mysql"),
            ("' AND pg_sleep(2)--", "postgres"),
        ):
            response = send_replacement(original + suffix, f"SQL 时间延迟（{engine}）")
            checked += 1
            delta = response["ms"] - base["ms"]
            if delta >= 1500:
                findings.append(
                    _finding(
                        "SQL 注入",
                        display,
                        "risk",
                        f"时间盲注延迟增加 {int(delta)} ms（{engine}，基线 {int(base['ms'])} ms）",
                        "sqli_time",
                        prober.seq,
                    )
                )

        # Reflected XSS
        response = send_replacement(XSS_PAYLOAD, "XSS 回显标记")
        checked += 1
        if XSS_NEEDLE in response["body"] and XSS_NEEDLE not in base["body"]:
            content_type = response["headers"].get("content-type", "").lower()
            strong = (
                not content_type
                or any(
                    kind in content_type
                    for kind in ("html", "xml", "javascript", "ecmascript")
                )
            )
            findings.append(
                _finding(
                    "XSS",
                    display,
                    "risk" if strong else "review",
                    "响应原样回显脚本标记"
                    + (f"（{content_type.split(';')[0]}）" if content_type else ""),
                    "xss_reflected",
                    prober.seq,
                )
            )

        # Server-side template injection
        response = send_replacement(SSTI_PAYLOAD, "模板表达式求值")
        checked += 1
        if SSTI_NEEDLE in response["body"] and SSTI_NEEDLE not in base["body"]:
            findings.append(
                _finding(
                    "模板注入",
                    display,
                    "risk",
                    "模板表达式被求值并输出 9359",
                    "ssti",
                    prober.seq,
                )
            )

        # Path traversal / local file inclusion
        response = send_replacement(LFI_PAYLOAD, "路径遍历")
        checked += 1
        if LFI_SIG.search(response["body"]) and not LFI_SIG.search(base["body"]):
            findings.append(
                _finding(
                    "路径遍历",
                    display,
                    "risk",
                    "响应包含 /etc/passwd 特征内容",
                    "lfi",
                    prober.seq,
                )
            )

        # Command injection: output marker and time delay
        response = send_replacement(
            original + f";echo {CMDI_MARKER};", "命令输出标记"
        )
        checked += 1
        if CMDI_MARKER in response["body"] and CMDI_MARKER not in base["body"]:
            findings.append(
                _finding(
                    "命令注入",
                    display,
                    "risk",
                    "命令输出标记出现在响应中",
                    "cmdi_output",
                    prober.seq,
                )
            )
        response = send_replacement(original + ";sleep 2;", "命令延迟")
        checked += 1
        delta = response["ms"] - base["ms"]
        if delta >= 1500:
            findings.append(
                _finding(
                    "命令注入",
                    display,
                    "risk",
                    f"命令延迟增加 {int(delta)} ms（基线 {int(base['ms'])} ms）",
                    "cmdi_time",
                    prober.seq,
                )
            )
    if variant:
        for item in findings:
            item["cross"] = True
            item["variant"] = label
            item["boundary_kind"] = variant.get("kind", "")
            item["item"] = (item.get("item", "") + boundary_suffix)[:120]
            item["evidence"] = (item.get("evidence", "") + boundary_suffix)[:300]
    return {"findings": findings, "checked": checked}


def run(task):
    findings = []
    reason = ""
    summary = ""
    sent = 0
    state = "done"
    prober = None
    try:
        with database() as db:
            profile = resolve(db, task["profile"])
            db_nodes = cdn_nodes.active_for_profile(db, profile["project"])

        def before():
            with database() as db:
                row = db.execute(
                    "SELECT state FROM lab_runs WHERE id=?", (task["id"],)
                ).fetchone()
                if not row or row[0] != "running":
                    raise ProbeStop("任务已停止")

        def observe(item):
            try:
                with database(True) as db:
                    scan_log.add(db, "lab", task, item)
                    db.execute(
                        "UPDATE lab_runs SET sent=?,summary=? WHERE id=? AND state='running'",
                        (item["seq"], f"正在执行：{item['note']}", task["id"]),
                    )
            except sqlite3.OperationalError:
                pass  # Busy storage must not interrupt an authorized run.

        prober = Prober(profile, before=before)
        prober.observer = observe
        prober.login()
        if task["kind"] == "ip":
            result = probe_ip(prober, profile, db_nodes=db_nodes)
        else:
            result = probe_input(prober, profile)
        findings = result["findings"]
        sent = result["sent"]
    except ProbeStop as exc:
        reason = str(exc)
        state = "stopped"
        sent = prober.sent if prober else 0
    except InputError as exc:
        reason = str(exc)
        state = "stopped"
        sent = prober.sent if prober else 0
    except Exception:  # noqa: BLE001 - never persist response bodies or exception details
        reason = "连接、证书或响应异常，未重试"
        state = "error"
        sent = prober.sent if prober else 0
    risk = sum(1 for item in findings if item["state"] == "risk")
    review = sum(1 for item in findings if item["state"] == "review")
    summary = f"已发送 {sent} 次请求 · 风险 {risk} · 待复核 {review}"
    if reason and not sent:
        summary = reason
    with database(True) as db:
        for item in findings:
            if item.get("seq"):
                db.execute(
                    "UPDATE scan_requests SET level=?,verdict=? WHERE kind='lab' AND scan_id=? AND seq=?",
                    (
                        "fail" if item["state"] == "risk" else "warn",
                        f"{item['category']}：{item['evidence']}"[:200],
                        task["id"],
                        item["seq"],
                    ),
                )
        # Funnel every probe hit into the shared review queue as a candidate
        # (status='suspected'). It is NOT a confirmed vulnerability until a human
        # reviews it — v3 §5「机器判定只产候选证据，人工复核后方可确认漏洞」.
        for item in findings:
            try:
                findings_queue.record_finding(
                    db,
                    engine="atlas-lab",
                    asset_id=task.get("asset_id", ""),
                    project=task.get("project", ""),
                    target=task.get("target", ""),
                    rule=f"{item.get('technique', 'probe')}:{item.get('item', '')}",
                    name=f"{item.get('category', '主动验证')} · {item.get('item', '')}",
                    severity=item.get("state", "review"),
                    category=item.get("category", ""),
                    location=task.get("target", ""),
                    parameter=item.get("item", ""),
                    evidence=item.get("evidence", ""),
                    tags=[item.get("category", "")],
                    actor=task.get("actor", "atlas-lab"),
                )
            except Exception:  # noqa: BLE001 - queue issues never fail an authorized run
                pass
        row = db.execute(
            "SELECT state FROM lab_runs WHERE id=?", (task["id"],)
        ).fetchone()
        if row and row["state"] == "stopped":
            db.execute(
                "UPDATE lab_runs SET summary=?,sent=?,findings=?,finished=? WHERE id=?",
                (summary, sent, dump(findings), now(), task["id"]),
            )
        else:
            if reason and state == "done":
                state = "stopped"
            db.execute(
                "UPDATE lab_runs SET state=?,summary=?,reason=?,sent=?,findings=?,finished=? WHERE id=?",
                (
                    state,
                    summary,
                    reason,
                    sent,
                    dump(findings),
                    now(),
                    task["id"],
                ),
            )
