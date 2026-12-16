"""Non-destructive baseline verification of sensitive paths, HTTP methods, and security headers."""

import http.client
import ipaddress
import json
import re
import socket
import ssl
from urllib.parse import urlsplit

import projects
import sources
from checks import event, public_ip
from notifications import enqueue
from projects import InputError
from store import audit, config, dump, now, rows

MAX_BODY = 4096
TIMEOUT = 4
NONEXISTENT_PATH = "/_atlas_baseline_404_probe_check"

SENSITIVE_PATHS = [
    ("监控与 API 文档", "/actuator", re.compile(r'"_links"|"status"\s*:', re.I)),
    ("监控与 API 文档", "/actuator/env", re.compile(r'"activeProfiles"|"propertySources"', re.I)),
    ("监控与 API 文档", "/druid/index.html", re.compile(r"Druid Stat|druid", re.I)),
    ("监控与 API 文档", "/jolokia", re.compile(r'"request"|"value"', re.I)),
    ("监控与 API 文档", "/swagger-ui.html", re.compile(r"swagger-ui|SwaggerUIBundle", re.I)),
    ("监控与 API 文档", "/v3/api-docs", re.compile(r'"openapi"\s*:|"paths"\s*:', re.I)),
    ("监控与 API 文档", "/doc.html", re.compile(r"knife4j|swagger", re.I)),
    ("版本控制泄露", "/.git/HEAD", re.compile(r"^(ref:\s*refs/|[0-9a-f]{40}\b)", re.M)),
    ("版本控制泄露", "/.svn/entries", re.compile(r"^(\d+|dir)\s*$", re.M)),
    ("环境与凭据配置", "/.env", re.compile(r"^[A-Z0-9_]{2,40}\s*=", re.M)),
    ("环境与凭据配置", "/.htaccess", re.compile(r"\b(RewriteEngine|AuthUserFile|Deny from)\b", re.I)),
    ("环境与凭据配置", "/.htpasswd", re.compile(r"^[a-zA-Z0-9_.-]+:\$", re.M)),
    ("环境与凭据配置", "/.ssh/id_rsa", re.compile(r"BEGIN (OPENSSH|RSA|EC) PRIVATE KEY")),
    ("环境与凭据配置", "/.aws/credentials", re.compile(r"\[default\]|aws_access_key_id", re.I)),
    ("Java 与应用配置", "/WEB-INF/web.xml", re.compile(r"<web-app\b", re.I)),
    ("Java 与应用配置", "/META-INF/MANIFEST.MF", re.compile(r"Manifest-Version:", re.I)),
    ("Java 与应用配置", "/application.yml", re.compile(r"^\s*(spring|server|datasource)\s*:", re.M)),
    ("Java 与应用配置", "/bootstrap.yml", re.compile(r"^\s*(spring|server|cloud)\s*:", re.M)),
    ("Java 与应用配置", "/nginx.conf", re.compile(r"\b(http|server|location)\s*\{")),
    ("备份与源码泄露", "/backup.sql", re.compile(r"(CREATE TABLE|INSERT INTO|MySQL dump|PostgreSQL database)", re.I)),
    ("备份与源码泄露", "/db.sql", re.compile(r"(CREATE TABLE|INSERT INTO|MySQL dump|PostgreSQL database)", re.I)),
    ("备份与源码泄露", "/.DS_Store", re.compile(r"^\x00\x00\x00\x01Bud1")),
]


def _resolve_public(hostname: str, port: int):
    addresses = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    if not addresses or not all(
        public_ip(ipaddress.ip_address(addr[4][0])) for addr in addresses
    ):
        raise ValueError("地址不在公网授权范围")
    return addresses[0]


def _single_request(addr_info, hostname: str, netloc: str, scheme: str, port: int, method: str, path: str):
    family, typ, proto, _, addr = addr_info
    with socket.socket(family, typ, proto) as sock:
        sock.settimeout(TIMEOUT)
        sock.connect(addr)
        conn = http.client.HTTPConnection(hostname, port, timeout=TIMEOUT)
        tls_ver = ""
        if scheme == "https":
            ctx = ssl.create_default_context()
            conn.sock = ctx.wrap_socket(sock, server_hostname=hostname)
            tls_ver = conn.sock.version() or ""
        else:
            conn.sock = sock
        try:
            conn.request(
                method,
                path,
                headers={"Host": netloc, "Connection": "close", "User-Agent": "AtlasSecOps-Baseline/1.0"},
            )
            with conn.getresponse() as resp:
                raw = resp.read(MAX_BODY)
                body = raw.decode("utf-8", errors="replace")
                hdrs = {k.lower(): v for k, v in resp.getheaders()}
                return resp.status, hdrs, body, tls_ver
        finally:
            conn.close()


def _check_headers(scheme: str, tls_ver: str, hdrs: dict[str, str]):
    items = []
    if scheme != "https":
        items.append(("协议与传输", "HTTPS 加密", "fail", scheme.upper(), "未启用 HTTPS，明文传输存在窃听与篡改风险"))
    elif tls_ver in ("TLSv1", "TLSv1.1", "SSLv3"):
        items.append(("协议与传输", "TLS 协议版本", "fail", tls_ver, "使用了已淘汰的弱 TLS 版本，建议仅开启 TLSv1.2 / TLSv1.3"))
    else:
        items.append(("协议与传输", "TLS 协议版本", "pass", tls_ver or "HTTPS", "传输协议安全"))

    hsts = hdrs.get("strict-transport-security", "")
    if scheme == "https":
        items.append((
            "安全响应头",
            "Strict-Transport-Security",
            "pass" if hsts else "warn",
            hsts[:80] if hsts else "缺失",
            "已配置 HSTS" if hsts else "建议配置 HSTS 防止协议降级",
        ))

    csp = hdrs.get("content-security-policy", "")
    items.append((
        "安全响应头",
        "Content-Security-Policy",
        "pass" if csp else "warn",
        "已设置" if csp else "缺失",
        "已配置 CSP 缓解 XSS 风险" if csp else "建议配置 CSP 限制脚本与帧加载来源",
    ))

    xcto = hdrs.get("x-content-type-options", "")
    items.append((
        "安全响应头",
        "X-Content-Type-Options",
        "pass" if xcto.lower() == "nosniff" else "warn",
        xcto or "缺失",
        "已开启 nosniff" if xcto.lower() == "nosniff" else "建议设置 nosniff 防止 MIME 类型嗅探",
    ))

    xfo = hdrs.get("x-frame-options", "")
    has_frame_ancestors = "frame-ancestors" in csp.lower()
    items.append((
        "安全响应头",
        "防点击劫持 (XFO / frame-ancestors)",
        "pass" if (xfo or has_frame_ancestors) else "warn",
        xfo or ("CSP frame-ancestors" if has_frame_ancestors else "缺失"),
        "已限制页面嵌套" if (xfo or has_frame_ancestors) else "建议设置 X-Frame-Options 或 CSP frame-ancestors",
    ))

    server_hdr = hdrs.get("server", "")
    powered = hdrs.get("x-powered-by", "")
    leaks = []
    if server_hdr and re.search(r"/\d+\.\d+", server_hdr):
        leaks.append(f"Server: {server_hdr}")
    if powered:
        leaks.append(f"X-Powered-By: {powered}")
    items.append((
        "信息泄露",
        "服务端版本号隐藏",
        "warn" if leaks else "pass",
        "; ".join(leaks) if leaks else (server_hdr or "已隐藏"),
        "建议关闭 server_tokens 并移除 X-Powered-By" if leaks else "未暴露精确版本",
    ))
    return items


def run_probe(target: str) -> dict:
    u = urlsplit(target)
    port = u.port or (443 if u.scheme == "https" else 80)
    try:
        addr_info = _resolve_public(u.hostname, port)
        status, hdrs, _, tls_ver = _single_request(
            addr_info, u.hostname, u.netloc, u.scheme, port, "GET", "/"
        )
    except (OSError, ValueError, ssl.SSLError, http.client.HTTPException) as exc:
        return {
            "state": "error",
            "summary": f"连接失败：{exc}",
            "passed": 0,
            "warn": 0,
            "fail": 0,
            "findings": [],
        }

    findings = []
    for cat, item, level, actual, detail in _check_headers(u.scheme, tls_ver, hdrs):
        findings.append(
            {"category": cat, "item": item, "level": level, "actual": actual, "detail": detail}
        )

    # Dangerous HTTP methods (TRACE / OPTIONS)
    try:
        tr_status, _, _, _ = _single_request(
            addr_info, u.hostname, u.netloc, u.scheme, port, "TRACE", "/"
        )
        if tr_status == 200:
            findings.append({
                "category": "危险 HTTP 方法",
                "item": "TRACE /",
                "level": "fail",
                "actual": f"HTTP {tr_status}",
                "detail": "启用了 TRACE 方法，建议在网关返回 403/405 禁用 TRACE/TRACK/CONNECT",
            })
        else:
            findings.append({
                "category": "危险 HTTP 方法",
                "item": "TRACE /",
                "level": "pass",
                "actual": f"HTTP {tr_status}",
                "detail": "TRACE 方法已被拒绝",
            })
    except (OSError, ssl.SSLError, http.client.HTTPException):
        findings.append({
            "category": "危险 HTTP 方法",
            "item": "TRACE /",
            "level": "pass",
            "actual": "连接关闭",
            "detail": "未响应 TRACE 请求",
        })

    try:
        opt_status, opt_hdrs, _, _ = _single_request(
            addr_info, u.hostname, u.netloc, u.scheme, port, "OPTIONS", "/"
        )
        allow = opt_hdrs.get("allow", "")
        risky_methods = [m for m in ("TRACE", "TRACK", "CONNECT", "PUT", "DELETE") if re.search(rf"\b{m}\b", allow, re.I)]
        findings.append({
            "category": "危险 HTTP 方法",
            "item": "OPTIONS Allow",
            "level": "warn" if risky_methods else "pass",
            "actual": f"HTTP {opt_status}" + (f" ({allow[:60]})" if allow else ""),
            "detail": f"Allow 暴露 {', '.join(risky_methods)}，请核实是否必要" if risky_methods else "未在 Allow 头暴露高危方法",
        })
    except (OSError, ssl.SSLError, http.client.HTTPException):
        pass

    # Detect SPA fallback on nonexistent path
    spa_fallback = False
    spa_sample = ""
    try:
        fb_status, fb_hdrs, fb_body, _ = _single_request(
            addr_info, u.hostname, u.netloc, u.scheme, port, "GET", NONEXISTENT_PATH
        )
        if fb_status == 200 and "html" in fb_hdrs.get("content-type", "").lower():
            spa_fallback = True
            spa_sample = fb_body[:256]
    except (OSError, ssl.SSLError, http.client.HTTPException):
        pass

    # Sensitive path exposure checks
    for cat, path, signature in SENSITIVE_PATHS:
        try:
            p_status, p_hdrs, p_body, _ = _single_request(
                addr_info, u.hostname, u.netloc, u.scheme, port, "GET", path
            )
        except (OSError, ssl.SSLError, http.client.HTTPException) as exc:
            findings.append({
                "category": cat,
                "item": path,
                "level": "warn",
                "actual": "连接异常",
                "detail": f"探测中断：{exc}",
            })
            continue

        ctype = p_hdrs.get("content-type", "").split(";")[0].lower()
        if p_status == 200:
            is_html = "html" in ctype or p_body.lstrip().lower().startswith(("<!doctype", "<html"))
            matched_sig = bool(signature.search(p_body))
            if matched_sig and (not is_html or path.endswith((".html", "/druid/index.html"))):
                findings.append({
                    "category": cat,
                    "item": path,
                    "level": "fail",
                    "actual": f"HTTP 200 ({ctype or 'unknown'})",
                    "detail": "命中敏感文件或管理接口特征，请立即在 Nginx/网关层配置 return 403 拦截",
                })
            elif spa_fallback and is_html and p_body[:256] == spa_sample:
                findings.append({
                    "category": cat,
                    "item": path,
                    "level": "warn",
                    "actual": "HTTP 200 (SPA 回退)",
                    "detail": "站点对不存在路径统一回退 HTML 200，建议在 Nginx 显式拦截该路径返回 403",
                })
            elif not is_html and len(p_body.strip()) > 0:
                findings.append({
                    "category": cat,
                    "item": path,
                    "level": "fail",
                    "actual": f"HTTP 200 ({ctype or 'raw'})",
                    "detail": "敏感路径返回非空 200 响应，存在信息泄露风险",
                })
            else:
                findings.append({
                    "category": cat,
                    "item": path,
                    "level": "warn",
                    "actual": f"HTTP 200 ({ctype or 'html'})",
                    "detail": "返回 HTTP 200 但未命中典型敏感正文，建议核实并显式返回 403/404",
                })
        else:
            findings.append({
                "category": cat,
                "item": path,
                "level": "pass",
                "actual": f"HTTP {p_status}",
                "detail": "已拦截或未开放",
            })

    passed = sum(1 for f in findings if f["level"] == "pass")
    warn = sum(1 for f in findings if f["level"] == "warn")
    fail = sum(1 for f in findings if f["level"] == "fail")
    summary = f"首页 HTTP {status} · 通过 {passed} / 警告 {warn} / 风险 {fail}"
    return {
        "state": "done",
        "summary": summary,
        "passed": passed,
        "warn": warn,
        "fail": fail,
        "findings": findings,
    }


def enqueue_scan(db, actor: str, asset_id: str) -> dict:
    _, assets = config(db)
    a = assets.get(asset_id)
    if not a or not a.get("managed") or not a.get("enabled"):
        raise InputError("请选择已启用的项目域名")
    if not projects.allowed(db, asset_id, a):
        raise InputError("该域名尚未获管理员授权，请先在「项目与域名」中勾选授权")
    if not projects.web_enabled():
        raise InputError("当前部署未开启站点检查（ATLAS_SITE_CHECKS=1）")
    if not sources.site_active(sources.settings(db)):
        raise InputError("当前数据源模式已暂停本地检查")
    if db.execute(
        "SELECT 1 FROM baseline_scans WHERE asset_id=? AND state IN ('queued','running')",
        (asset_id,),
    ).fetchone():
        raise InputError("该域名已有基线核查正在运行")
    if db.execute(
        "SELECT 1 FROM baseline_scans WHERE asset_id=? AND ts>?",
        (asset_id, now() - 10),
    ).fetchone():
        raise InputError("操作过于频繁，请 10 秒后再试")
    sid = db.execute(
        """INSERT INTO baseline_scans(ts,asset_id,project,target,actor,state,summary,passed,warn,fail,findings)
           VALUES(?,?,?,?,?,'queued','等待调度执行',0,0,0,'[]')""",
        (now(), asset_id, a["project"], a["target"], actor),
    ).lastrowid
    audit(db, actor, f"提交基线暴露面核查 #{sid} {a['target']}")
    return {"id": sid, "state": "queued"}


def claim(db):
    row = db.execute(
        "SELECT * FROM baseline_scans WHERE state='queued' ORDER BY id LIMIT 1"
    ).fetchone()
    if not row:
        return None
    db.execute("UPDATE baseline_scans SET state='running', summary='正在执行基线核查' WHERE id=?", (row["id"],))
    return dict(row)


def finish(db, scan: dict, result: dict):
    db.execute(
        """UPDATE baseline_scans SET ts=?, state=?, summary=?, passed=?, warn=?, fail=?, findings=? WHERE id=?""",
        (
            now(),
            result["state"],
            result["summary"],
            result["passed"],
            result["warn"],
            result["fail"],
            dump(result["findings"]),
            scan["id"],
        ),
    )
    if result["fail"] > 0:
        bad_items = [f"{f['item']}({f['actual']})" for f in result["findings"] if f["level"] == "fail"]
        _, assets = config(db)
        asset = assets.get(scan["asset_id"], {"project": scan["project"], "target": scan["target"]})
        ev = event(
            asset,
            "暴露面基线",
            f"基线核查发现 {result['fail']} 项风险：" + "、".join(bad_items[:6]),
            f"baseline/{scan['asset_id']}",
            "firing",
            "baseline",
        )
        ev["severity"] = "critical"
        enqueue(db, [ev])
    elif result["state"] == "done":
        _, assets = config(db)
        asset = assets.get(scan["asset_id"], {"project": scan["project"], "target": scan["target"]})
        # Resolve previous baseline firing event if any
        prev = db.execute(
            "SELECT status FROM events WHERE fingerprint=? ORDER BY id DESC LIMIT 1",
            (event(asset, "暴露面基线", "", f"baseline/{scan['asset_id']}", "resolved", "baseline")["fingerprint"],),
        ).fetchone()
        if prev and prev["status"] == "firing":
            enqueue(
                db,
                [
                    event(
                        asset,
                        "暴露面基线",
                        "敏感路径与危险方法基线核查已恢复正常",
                        f"baseline/{scan['asset_id']}",
                        "resolved",
                        "baseline",
                    )
                ],
            )


def history(db, project: str = "", asset_id: str = "", limit: int = 20):
    where = "WHERE 1"
    args = []
    if project:
        where += " AND project=?"
        args.append(project)
    if asset_id:
        where += " AND asset_id=?"
        args.append(asset_id)
    data = rows(
        db,
        f"SELECT * FROM baseline_scans {where} ORDER BY id DESC LIMIT ?",
        [*args, limit],
    )
    for item in data:
        item["findings"] = json.loads(item["findings"] or "[]")
    return data
