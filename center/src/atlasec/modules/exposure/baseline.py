"""Non-destructive layered baseline verification of sensitive paths, HTTP methods, and security headers."""

import http.client
import ipaddress
import json
import re
import socket
import sqlite3
import ssl
import time
from urllib.parse import urlsplit

from atlasec import VERSION
from atlasec.core import probe_identity
import atlasec.modules.cdn_xff.catalog as cdn_nodes
import atlasec.modules.cdn_xff.pools as cdn_pools
import atlasec.modules.exposure.ip_audit as ip_audit
import atlasec.modules.assets.projects as projects
import atlasec.modules.assets.sources as sources
import atlasec.modules.monitors.scan_log as scan_log
from atlasec.modules.monitors.checks import event, public_ip
from atlasec.modules.monitors.exchange import Trace, describe
from atlasec.modules.notify.notifications import enqueue
from atlasec.modules.assets.projects import InputError
from atlasec.core.db import audit, config, database, dump, now, rows

MAX_BODY = 4096
TIMEOUT = 4
NONEXISTENT_PATH = "/_atlas_baseline_404_probe_check"
MAX_BATCH = 50
REQUEST_ERRORS = (OSError, ssl.SSLError, http.client.HTTPException)
SEVERITY = {"": 0, "pass": 1, "warn": 2, "fail": 3}

LAYER_LABELS = {
    "all": "全维度全局扫描",
    "network": "L3/L4 网络与传输层",
    "platform": "L5 系统、容器与环境层",
    "k8s": "Kubernetes / 容器专项",
    "runtime": "L6 中间件、语言与框架层",
    "web": "L7 Web 应用与防护层",
    "cdn": "CDN 与 IP 伪造边界核查",
}

CDN_SIGNAL_HEADERS = (
    ("cf-ray", "Cloudflare"),
    ("eo-log-uuid", "腾讯云 EdgeOne"),
    ("ali-swift-global-savetime", "阿里云 CDN"),
    ("x-amz-cf-id", "AWS CloudFront"),
    ("fastly-debug-digest", "Fastly"),
    ("x-azure-ref", "Azure Front Door / CDN"),
    ("x-ws-request-id", "网宿 CDN"),
)

SENSITIVE_PATHS = [
    # L5 系统、容器与环境层
    ("platform", "env", "环境与凭据配置", "/.env", re.compile(r"^[A-Z0-9_]{2,40}\s*=", re.M)),
    ("platform", "env", "环境与凭据配置", "/.htaccess", re.compile(r"\b(RewriteEngine|AuthUserFile|Deny from)\b", re.I)),
    ("platform", "env", "环境与凭据配置", "/.htpasswd", re.compile(r"^[a-zA-Z0-9_.-]+:\$", re.M)),
    ("platform", "env", "环境与凭据配置", "/.ssh/id_rsa", re.compile(r"BEGIN (OPENSSH|RSA|EC) PRIVATE KEY")),
    ("platform", "env", "环境与凭据配置", "/.aws/credentials", re.compile(r"\[default\]|aws_access_key_id", re.I)),
    ("platform", "k8s", "容器与编排凭据", "/.kube/config", re.compile(r"\b(apiVersion|clusters|kubeconfig|contexts)\b", re.I)),
    ("platform", "container", "容器与编排凭据", "/.docker/config.json", re.compile(r'"auths"\s*:', re.I)),
    ("platform", "k8s", "Kubernetes / 指标暴露", "/metrics", re.compile(r"^#\s*(?:HELP|TYPE)\s+[a-zA-Z0-9_:]+", re.M)),
    ("platform", "k8s", "Kubernetes API / 版本信息", "/version", re.compile(r'"gitVersion"\s*:|"goVersion"\s*:', re.I)),
    ("platform", "container", "容器编排定义泄露", "/docker-compose.yml", re.compile(r"^\s*services\s*:", re.M)),
    ("platform", "container", "容器构建脚本泄露", "/Dockerfile", re.compile(r"^\s*FROM\s+[^\s]+", re.M)),
    # L6 中间件与服务器层
    ("runtime", "nginx", "Web 服务器配置", "/nginx.conf", re.compile(r"\b(http|server|location)\s*\{")),
    ("runtime", "java", "Java / Spring 端点", "/actuator", re.compile(r'"_links"|"status"\s*:', re.I)),
    ("runtime", "java", "Java / Spring 端点", "/actuator/env", re.compile(r'"activeProfiles"|"propertySources"', re.I)),
    ("runtime", "java", "Java / Spring 端点", "/actuator/heapdump", re.compile(r"JAVA PROFILE|HPROF|heap dump", re.I)),
    ("runtime", "java", "Java / Spring 端点", "/actuator/threaddump", re.compile(r"Full thread dump|java\.lang\.Thread\.State", re.I)),
    ("runtime", "java", "Java / Spring 端点", "/druid/index.html", re.compile(r"Druid Stat|druid", re.I)),
    ("runtime", "java", "Java / Spring 端点", "/jolokia", re.compile(r'"request"|"value"', re.I)),
    ("runtime", "java", "Java / Spring 配置", "/WEB-INF/web.xml", re.compile(r"<web-app\b", re.I)),
    ("runtime", "java", "Java / Spring 配置", "/META-INF/MANIFEST.MF", re.compile(r"Manifest-Version:", re.I)),
    ("runtime", "java", "Java / Spring 配置", "/application.yml", re.compile(r"^\s*(spring|server|datasource)\s*:", re.M)),
    ("runtime", "java", "Java / Spring 配置", "/bootstrap.yml", re.compile(r"^\s*(spring|server|cloud)\s*:", re.M)),
    ("runtime", "plugin", "API 文档与组件", "/swagger-ui.html", re.compile(r"swagger-ui|SwaggerUIBundle", re.I)),
    ("runtime", "plugin", "API 文档与组件", "/v3/api-docs", re.compile(r'"openapi"\s*:|"paths"\s*:', re.I)),
    ("runtime", "plugin", "API 文档与组件", "/doc.html", re.compile(r"knife4j|swagger", re.I)),
    ("runtime", "frontend", "前端依赖 / 构建暴露", "/package.json", re.compile(r'"(dependencies|devDependencies)"\s*:\s*\{', re.I)),
    ("runtime", "frontend", "Vite 开发服务暴露", "/@vite/client", re.compile(r"createHotContext|@vite/env|import\.meta\.hot", re.I)),
    ("runtime", "php", "调试组件泄露", "/phpinfo.php", re.compile(r"PHP Version|phpinfo\(\)", re.I)),
    ("runtime", "php", "PHP 依赖与框架配置", "/composer.json", re.compile(r'"(require|require-dev)"\s*:\s*\{', re.I)),
    ("runtime", "php", "PHP 已装组件清单", "/vendor/composer/installed.json", re.compile(r'"packages"\s*:\s*\[', re.I)),
    ("runtime", "php", "Laravel Ignition 调试接口", "/_ignition/health-check", re.compile(r'"can_execute_commands"\s*:', re.I)),
    ("runtime", "python", "Python 依赖清单", "/requirements.txt", re.compile(r"^[a-zA-Z0-9_.-]+(\[[a-zA-Z0-9_,]+\])?\s*(==|>=|<=|~=)\s*[0-9]", re.M)),
    ("runtime", "python", "OpenAPI / FastAPI 接口清单", "/openapi.json", re.compile(r'"openapi"\s*:\s*"[0-9.]+"', re.I)),
    ("runtime", "python", "Werkzeug / Flask 调试台", "/console", re.compile(r"Werkzeug.*Console|EVALEX", re.I | re.S)),
    # L7 Web 应用与注入防护层
    ("web", "download", "非法下载 / 版本库", "/.git/HEAD", re.compile(r"^(ref:\s*refs/|[0-9a-f]{40}\b)", re.M)),
    ("web", "download", "非法下载 / 版本库", "/.svn/entries", re.compile(r"^(\d+|dir)\s*$", re.M)),
    ("web", "download", "非法下载 / 备份泄露", "/backup.sql", re.compile(r"(CREATE TABLE|INSERT INTO|MySQL dump|PostgreSQL database)", re.I)),
    ("web", "download", "非法下载 / 备份泄露", "/db.sql", re.compile(r"(CREATE TABLE|INSERT INTO|MySQL dump|PostgreSQL database)", re.I)),
    ("web", "download", "非法下载 / 备份泄露", "/.DS_Store", re.compile(r"^\x00\x00\x00\x01Bud1")),
]


def _resolve_public(hostname: str, port: int):
    addresses = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    if not addresses or not all(
        public_ip(ipaddress.ip_address(addr[4][0])) for addr in addresses
    ):
        raise ValueError("地址不在公网授权范围")
    return addresses[0]


class Reply(tuple):
    """(status, headers, body, tls) plus the sanitized exchange it came from."""

    exchange = None


def _single_request(addr_info, hostname: str, netloc: str, scheme: str, port: int, method: str, path: str, extra_headers=None):
    trace = Trace(method, path, scheme, netloc)
    try:
        reply = Reply(_send(trace, addr_info, hostname, netloc, scheme, port, method, path, extra_headers))
    except Exception as exc:
        trace.fail(exc)
        exc.exchange = trace.finish()
        raise
    reply.exchange = trace.finish()
    return reply


def _send(trace, addr_info, hostname, netloc, scheme, port, method, path, extra_headers=None):
    family, typ, proto, _, addr = addr_info
    with socket.socket(family, typ, proto) as sock:
        sock.settimeout(TIMEOUT)
        sock.connect(addr)
        trace.connected(sock)
        conn = http.client.HTTPConnection(hostname, port, timeout=TIMEOUT)
        tls_ver = ""
        if scheme == "https":
            ctx = ssl.create_default_context()
            conn.sock = ctx.wrap_socket(sock, server_hostname=hostname)
            tls_ver = conn.sock.version() or ""
            trace.secured(conn.sock)
        else:
            conn.sock = sock
        try:
            headers = probe_identity.headers(netloc, extra=extra_headers)
            conn.request(method, path, headers=headers)
            trace.request(headers)
            with conn.getresponse() as resp:
                trace.response(resp)
                raw = resp.read(MAX_BODY)
                body = raw.decode("utf-8", errors="replace")
                trace.body(len(raw), MAX_BODY, body)
                hdrs = {k.lower(): v for k, v in resp.getheaders()}
                return resp.status, hdrs, body, tls_ver
        finally:
            conn.close()


class ScanStopped(Exception):
    """The operator stopped the scan, or its record is gone."""


class Observer:
    """Tracks stages and requests of one probe. The base class keeps them in memory."""

    def __init__(self):
        self.seq = 0
        self.pending = []
        self.current = None
        self.findings = []
        self.progress = {"total": 0, "done": 0, "errors": 0, "stages": []}

    def plan(self, stages):
        self.progress["stages"] = [
            {"key": key, "label": label, "total": total, "done": 0} for key, label, total in stages
        ]
        self._totals()

    def _stage(self, key):
        for s in self.progress["stages"]:
            if s["key"] == key:
                return s
        # 计划外的探测（如 XFF 差分重试）不在预排阶段里：用一次性桶承接，既不崩溃，
        # 也不进 stages 列表、不计入进度条；请求本身仍会记录到明细。
        return {"key": key, "label": "附加探测", "total": 0, "done": 0, "ad_hoc": True}

    def _totals(self):
        for field in ("total", "done"):
            self.progress[field] = sum(s[field] for s in self.progress["stages"])

    def skip(self, key):
        """A planned stage turned out to have nothing to request."""
        stage = self._stage(key)
        stage["total"] = stage["done"]
        self._totals()

    def before(self, stage, method, path, note):
        self.seq += 1
        self.current = {
            "seq": self.seq, "ts": now(), "stage": stage, "method": method, "path": path, "note": note,
        }
        self.progress.update(stage=stage, step=f"{method} {path}", note=note)
        self.save()

    def after(self, exchange=None, status=None, error=""):
        stage = self._stage(self.current["stage"])
        stage["done"] += 1
        self.progress["errors"] += bool(error)
        self._totals()
        self.current.update(exchange=exchange, status=status, error=error)
        self.pending.append(self.current)

    def found(self, finding):
        """Link a verdict to the request that produced it."""
        self.findings.append(finding)
        request = self.current
        if not request:
            return
        finding["seq"] = request["seq"]
        if SEVERITY[finding["level"]] > SEVERITY[request.get("level", "")]:
            request["level"] = finding["level"]
            request["verdict"] = f"{finding['item']}：{finding['actual']}"[:200]

    def save(self):
        self.pending.clear()


class ScanObserver(Observer):
    """Persists progress after every request and honours a stop from the console."""

    def __init__(self, scan):
        super().__init__()
        self.scan = scan
        self.progress.update(queued=scan.get("ts", 0), started=now(), version=VERSION)

    def save(self, closing=False):
        count = {level: sum(f["level"] == level for f in self.findings) for level in ("pass", "warn", "fail")}
        try:
            with database(True) as db:
                row = db.execute(
                    "SELECT state FROM baseline_scans WHERE id=?", (self.scan["id"],)
                ).fetchone()
                if not row:
                    raise ScanStopped()
                for item in self.pending:
                    scan_log.add(db, "baseline", self.scan, item)
                db.execute(
                    "UPDATE baseline_scans SET progress=?,passed=?,warn=?,fail=?,findings=? WHERE id=?",
                    (
                        dump({**self.progress, "updated": now()}),
                        count["pass"],
                        count["warn"],
                        count["fail"],
                        dump(self.findings),
                        self.scan["id"],
                    ),
                )
        except sqlite3.OperationalError:
            return  # Storage is busy: keep the records and retry with the next request.
        self.pending.clear()
        if row["state"] != "running" and not closing:
            raise ScanStopped()


def _check_headers(scheme: str, tls_ver: str, hdrs: dict[str, str], wanted: set[str]):
    items = []
    if "network" in wanted or "cdn" in wanted:
        if scheme != "https":
            items.append(("network", "tls", "协议与传输", "HTTPS 加密", "fail", scheme.upper(), "未启用 HTTPS，明文传输存在窃听与篡改风险"))
        elif tls_ver in ("TLSv1", "TLSv1.1", "SSLv3"):
            items.append(("network", "tls", "协议与传输", "TLS 协议版本", "fail", tls_ver, "使用了已淘汰的弱 TLS 版本，建议仅开启 TLSv1.2 / TLSv1.3"))
        else:
            items.append(("network", "tls", "协议与传输", "TLS 协议版本", "pass", tls_ver or "HTTPS", "传输协议安全"))

        detected = [label for hdr, label in CDN_SIGNAL_HEADERS if hdr in hdrs]
        via = hdrs.get("via", "")
        xcache = hdrs.get("x-cache", "")
        edge_detail = "、".join(detected) if detected else (f"Via/Cache ({(via or xcache)[:60]})" if (via or xcache) else "未识别公开 CDN 头")
        items.append((
            "network",
            "cdn",
            "CDN 与边缘边界",
            "CDN 边缘响应识别",
            "pass" if (detected or via or xcache) else "warn",
            edge_detail,
            "已识别前置 CDN/缓存层，需同步在 Nginx 配置 set_real_ip_from 信任代理网段" if (detected or via or xcache) else "未检测到常见 CDN 边缘响应头，若站点直连源站请确认防绕过与回源白名单",
        ))

    server_hdr = hdrs.get("server", "")
    powered = hdrs.get("x-powered-by", "")
    if "platform" in wanted or "runtime" in wanted or "cdn" in wanted:
        leaks = []
        if server_hdr and re.search(r"/\d+\.\d+", server_hdr):
            leaks.append(f"Server: {server_hdr}")
        if powered:
            leaks.append(f"X-Powered-By: {powered}")
        items.append((
            "runtime" if "runtime" in wanted else ("network" if "cdn" in wanted else "platform"),
            "info_leak",
            "信息泄露",
            "服务端版本号隐藏",
            "warn" if leaks else "pass",
            "; ".join(leaks) if leaks else (server_hdr or "已隐藏"),
            "建议关闭 server_tokens 并移除 X-Powered-By" if leaks else "未暴露精确版本",
        ))

    if "web" in wanted or "cdn" in wanted:
        acao = hdrs.get("access-control-allow-origin", "").strip()
        acac = hdrs.get("access-control-allow-credentials", "").strip().lower()
        if acao == "*" and acac == "true":
            # 浏览器规范：ACAO 为通配符 * 时会拒绝向发起方暴露带凭据的跨域响应，
            # 该组合属于配置异常而非可利用漏洞，不定级为风险(fail)，仅告警收敛。
            # 真正可利用的是「任意 Origin 被反射 + 携带凭据」，由 _cors_reflection_probe 主动核验。
            items.append(("web", "access", "跨域访问边界", "CORS 策略 (ACAO / ACAC)", "warn", f"{acao} + credentials=true", "通配符 Origin 与 credentials=true 组合不规范（浏览器会拦截带凭据的通配响应，无法读取敏感数据），建议改为可信 Origin 白名单"))
        elif acao == "*":
            items.append(("web", "access", "跨域访问边界", "CORS 策略 (ACAO)", "warn", acao, "CORS 允许任意来源访问，如非纯公开静态资源建议收敛白名单"))

        set_cookie = hdrs.get("set-cookie", "")
        if set_cookie:
            sc_low = set_cookie.lower()
            missing_flags = [
                flag
                for flag, pat in (("HttpOnly", "httponly"), ("Secure", "secure"))
                if pat not in sc_low and (flag != "Secure" or scheme == "https")
            ]
            if missing_flags:
                items.append(("web", "access", "会话安全基线", "Set-Cookie 安全属性", "warn", "缺少 " + "/".join(missing_flags), "建议为敏感会话 Cookie 配置 HttpOnly 与 Secure（HTTPS）"))

    if "web" in wanted:
        hsts = hdrs.get("strict-transport-security", "")
        if scheme == "https":
            items.append((
                "web",
                "http_proto",
                "安全响应头",
                "Strict-Transport-Security",
                "pass" if hsts else "warn",
                hsts[:80] if hsts else "缺失",
                "已配置 HSTS" if hsts else "建议配置 HSTS 防止协议降级",
            ))

        csp = hdrs.get("content-security-policy", "")
        csp_lower = csp.lower()
        csp_unsafe = bool(csp and ("'unsafe-eval'" in csp_lower or "'unsafe-inline'" in csp_lower))
        items.append((
            "web",
            "xss",
            "安全响应头",
            "Content-Security-Policy (XSS 缓解)",
            "pass" if (csp and not csp_unsafe) else "warn",
            "含 unsafe-eval/inline" if csp_unsafe else ("已设置" if csp else "缺失"),
            (
                "CSP 包含 'unsafe-eval' 或 'unsafe-inline'，会削弱对 Vue/React 模板执行与 XSS 的防护"
                if csp_unsafe
                else ("已配置 CSP 缓解 XSS 风险" if csp else "建议配置 CSP 限制脚本与帧加载来源")
            ),
        ))

        xcto = hdrs.get("x-content-type-options", "")
        items.append((
            "web",
            "info_leak",
            "安全响应头",
            "X-Content-Type-Options",
            "pass" if xcto.lower() == "nosniff" else "warn",
            xcto or "缺失",
            "已开启 nosniff" if xcto.lower() == "nosniff" else "建议设置 nosniff 防止 MIME 类型嗅探",
        ))

        xfo = hdrs.get("x-frame-options", "")
        has_frame_ancestors = "frame-ancestors" in csp.lower()
        items.append((
            "web",
            "access",
            "安全响应头",
            "防点击劫持 (XFO / frame-ancestors)",
            "pass" if (xfo or has_frame_ancestors) else "warn",
            xfo or ("CSP frame-ancestors" if has_frame_ancestors else "缺失"),
            "已限制页面嵌套" if (xfo or has_frame_ancestors) else "建议设置 X-Frame-Options 或 CSP frame-ancestors",
        ))
    return items


DEBUG_SIGNATURES = [
    ("runtime", "python", "框架调试模式", "Django Debug 页面", re.compile(r"You're seeing this error because you have\s+<code>DEBUG\s*=\s*True</code>|Django Version:", re.I)),
    ("runtime", "python", "框架调试模式", "Flask / Werkzeug 堆栈", re.compile(r"Werkzeug Powered Traceback|Traceback \(most recent call last\):", re.I)),
    ("runtime", "php", "框架调试模式", "PHP / Laravel / ThinkPHP 调试堆栈", re.compile(r"Whoops, looks like something went wrong|ThinkPHP[^\n<]{0,40}Exception|Fatal error:[^\n<]{0,120}on line \d+", re.I)),
    ("runtime", "nodejs", "框架调试模式", "Node.js / Express / SSR 堆栈", re.compile(r"at (?:Object|Module|Function)\.<anonymous>.*node_modules/", re.I | re.S)),
    ("runtime", "java", "框架调试模式", "Java / Spring / Tomcat 报错页", re.compile(r"Whitelabel Error Page|Apache Tomcat/[0-9.]+ - Error report", re.I)),
]


def _extract_local_js(body: str) -> str:
    for m in re.finditer(r'<script[^>]+src=["\']([^"\']+\.js)(?:\?[^"\']*)?["\']', body or "", re.I):
        src = m.group(1).strip()
        if not src or src.startswith(("http://", "https://", "//")):
            continue
        return src if src.startswith("/") else "/" + src
    return ""


def _inspect_home_html(body: str, wanted: set[str]):
    items = []
    if not body:
        return items
    if "runtime" in wanted:
        if re.search(r'/@vite/client\b|/__webpack_hmr\b', body, re.I):
            items.append(("runtime", "frontend", "前端构建基线", "开发热更新脚本引用", "fail", "命中 HMR/@vite/client", "首页引用 Vite/Webpack 开发热更新脚本，生产环境应关闭 dev-server 并构建静态产物"))
        if re.search(r'vue(?:\.runtime)?\.global\.js|__VUE_PROD_DEVTOOLS__\s*[:=]\s*true', body, re.I):
            items.append(("runtime", "frontend", "前端框架基线", "Vue 开发构建 / DevTools", "warn", "非 prod 构建或开启 DevTools", "检测到未压缩 Vue 构建或 DevTools 开启迹象，建议发布 .prod.js 并关闭生产 DevTools"))
        if re.search(r'sourceMappingURL\s*=\s*[^\s<"\']+\.map', body, re.I):
            items.append(("runtime", "frontend", "前端源码暴露", "HTML 内联 sourceMappingURL", "warn", "存在 .map 引用", "检测到源码映射引用，请确认网关已拦截 *.map 并移除构建产物中的 sourceMap"))
        m_ssr = re.search(r'(?:__NEXT_DATA__|__NUXT__)[^{<\n]{0,30}\{.{1,2000}', body, re.I | re.S)
        if m_ssr and re.search(r'"(?:api_?key|secret|private_?key|access_?token|password)"\s*:', m_ssr.group(0), re.I):
            items.append(("runtime", "frontend", "SSR 状态暴露", "Nuxt / Next 初始状态敏感键", "warn", "包含敏感字段名", "检测到 __NUXT__/__NEXT_DATA__ 序列化敏感键名，请核查服务端状态脱敏与最小化输出"))
    if "web" in wanted:
        ext_no_sri = [
            m.group(0)
            for m in re.finditer(r'<script\b[^>]+src=["\']https?://[^"\']+["\'][^>]*>', body, re.I)
            if not re.search(r'\bintegrity\s*=', m.group(0), re.I)
        ]
        if ext_no_sri:
            items.append(("web", "xss", "前端安全基线", "第三方脚本 SRI 校验", "warn", f"{len(ext_no_sri)} 个外链缺少 integrity", "存在未配置 Subresource Integrity(integrity) 的外链脚本，建议补充哈希防 CDN 篡改"))
    return items


def _inspect_debug_trace(path: str, body: str, wanted: set[str], seen: set[str]):
    items = []
    if not body or "runtime" not in wanted:
        return items
    for flayer, ftag, cat, label, sig in DEBUG_SIGNATURES:
        if label in seen:
            continue
        if sig.search(body):
            seen.add(label)
            items.append({
                "layer": flayer,
                "tag": ftag,
                "category": cat,
                "item": f"{label} ({path})",
                "level": "fail",
                "actual": "响应包含调试堆栈特征",
                "detail": "命中语言/框架调试报错页面，生产环境必须关闭 DEBUG 模式并统一返回脱敏错误页",
            })
    return items


def _targets(layer: str, wanted: set[str]):
    if layer == "k8s":
        return [p for p in SENSITIVE_PATHS if p[1] in ("k8s", "container")]
    if layer == "cdn":
        return []
    return [p for p in SENSITIVE_PATHS if p[0] in wanted]


def _stages(layer: str, wanted: set[str], paths) -> list:
    stages = [("home", "首页与响应头", 1)]
    if "runtime" in wanted:
        stages.append(("sourcemap", "前端源码映射", 1))
    if "web" in wanted:
        stages.append(("methods", "危险 HTTP 方法", 2))
    if "web" in wanted or "cdn" in wanted:
        stages.append(("cors", "跨域 Origin 反射", 1))
    if paths:
        stages.append(("fallback", "不存在路径对照", 1))
        for key in dict.fromkeys(p[0] for p in paths):
            label = LAYER_LABELS["k8s" if layer == "k8s" else key]
            stages.append((f"paths:{key}", f"{label}路径", sum(p[0] == key for p in paths)))
    return stages


def _totals(findings) -> dict:
    return {
        "passed": sum(1 for f in findings if f["level"] == "pass"),
        "warn": sum(1 for f in findings if f["level"] == "warn"),
        "fail": sum(1 for f in findings if f["level"] == "fail"),
        "findings": findings,
    }


# 可解析为 SBOM 组件清单的敏感路径（命中即就地解析版本，不保留响应体）
_SBOM_MANIFEST_PATHS = frozenset(
    {"/composer.json", "/package.json", "/requirements.txt", "/vendor/composer/installed.json"}
)

# XFF 内网注入差分探测：默认受限（401/403）的端点，注入内网段伪造来源 IP 后若变 2xx，
# 说明网关/应用信任客户端可伪造的 X-Forwarded-For 等来源 IP 头 → 信任边界被绕过（越权）。
# 授权白帽：只读 GET、不跟随重定向、不深入内网、命中即报并停。
_XFF_SPOOF_HEADERS = ("X-Forwarded-For", "X-Real-IP", "CF-Connecting-IP", "True-Client-IP", "X-Client-IP")
_XFF_PROBE_IPS = ("127.0.0.1", "10.0.0.1", "169.254.169.254")
_XFF_DENIED = {401, 403}
_XFF_MAX_PATHS = 6  # 每次扫描最多对多少个被拒路径做 XFF 差分，控制请求量


_APP_NOT_FOUND = re.compile(
    r'"statusCode"\s*:\s*"NOT_FOUND"'
    r'|"statusCodeValue"\s*:\s*404\b'
    r'|"error"\s*:\s*"Not Found"'
    r'|"status"\s*:\s*404\b',
    re.I,
)


def application_not_found(body: str) -> bool:
    """True when the body is the app's own 'not found' envelope, even if HTTP is 200."""
    return bool(body and _APP_NOT_FOUND.search(body))


def _same_default_body(body: str, control: str) -> bool:
    """True when this path returns the same payload as a path that does not exist."""
    left = (body or "").strip()
    right = (control or "").strip()
    if len(left) < 8 or len(right) < 8:
        return False
    return left[:256] == right[:256]


# 这些路径泄露时，正文本身就是 JSON 文件。其余路径若只回程序自己的 JSON，没有渗透。
_JSON_FILE_PATHS = frozenset({
    "/package.json",
    "/composer.json",
    "/vendor/composer/installed.json",
    "/openapi.json",
    "/v3/api-docs",
    "/_ignition/health-check",
    "/actuator",
    "/actuator/env",
    "/.docker/config.json",
    "/version",
    "/jolokia",
})


def _strip_echo(text, path):
    """Drop the requested path out of the body so an echoed URI cannot satisfy a signature.

    The filename is removed only as its own token, so /version does not eat gitVersion.
    """
    if not text or not path:
        return text or ""
    name = path.rsplit("/", 1)[-1]
    parts = [re.escape(path)]
    bare = path.lstrip("/")
    if bare and bare != name:
        parts.append(re.escape(bare))
    if len(name) >= 4:
        parts.append(r"(?<![A-Za-z0-9_])" + re.escape(name) + r"(?![A-Za-z0-9_])")
    return re.sub("|".join(parts), "", text, flags=re.I)


def _json_shape(text, path=""):
    """Structure of a JSON body, with the requested path collapsed so echoes compare equal."""
    raw = (text or "").strip()
    if not raw or raw[0] not in "{[":
        return None
    try:
        data = json.loads(raw)
    except (ValueError, TypeError):
        return None

    def walk(node):
        if isinstance(node, dict):
            return tuple(sorted((str(k), walk(v)) for k, v in node.items()))
        if isinstance(node, list):
            return ("list", walk(node[0]) if node else None)
        if isinstance(node, str):
            if path and (path in node or path.lstrip("/") in node):
                return "echo"
            return "str"
        if node is None or isinstance(node, (bool, int, float)):
            return type(node).__name__
        return "other"

    return walk(data)


def judge_exposed_body(body, content_type, signature, path, control_body=""):
    """Score an HTTP 200 by how far the body actually is the sensitive file.

    This gateway answers every URI with HTTP 200 and its own JSON. That is not
    penetration. A risk requires the body to keep the file this path would leak
    (Vite client source, package.json dependencies, phpinfo page, OpenAPI
    document), not merely status 200 or the path echoed inside the app JSON.
    """
    text = body or ""
    ctype = (content_type or "").split(";")[0].lower()
    is_html = "html" in ctype or text.lstrip().lower().startswith(("<!doctype", "<html"))
    is_json = "json" in ctype or (not is_html and text.lstrip()[:1] in "{[")
    shown = f"HTTP 200 ({ctype or 'unknown'})"
    nbytes = len(text.encode("utf-8", "replace"))
    if application_not_found(text) or _same_default_body(text, control_body):
        return (
            "pass",
            "HTTP 200（应用默认正文）",
            "和应用处理未知路径的方式一样，正文没有保留敏感内容，不记为风险",
        )
    stripped = _strip_echo(text, path)
    if _same_default_body(stripped, _strip_echo(control_body or "", NONEXISTENT_PATH)):
        return (
            "pass",
            "HTTP 200（与未知路径同一份正文）",
            "去掉路径回显后，和未知路径的返回一样，没有拿到目标文件",
        )
    shape = _json_shape(text, path)
    if shape is not None and shape == _json_shape(control_body or "", NONEXISTENT_PATH):
        return (
            "pass",
            "HTTP 200（应用 JSON 信封）",
            "和未知路径是同一套 JSON 结构，只是把请求路径填进去，没有渗透到目标文件",
        )
    matched = bool(signature.search(stripped))
    # 这个网关对每个地址都回一段很短的 JSON。没有文件特征、且不超过 200 字节，就是那句默认返回。
    if is_json and nbytes <= 200 and not matched:
        return (
            "pass",
            f"HTTP 200（默认 JSON，{nbytes} 字节）",
            "正文不超过 200 字节，是程序默认返回的 JSON 句式，不记为风险",
        )
    if is_json and path not in _JSON_FILE_PATHS:
        return (
            "pass",
            "HTTP 200（应用 JSON，不是该文件）",
            "这个路径的真实内容应是页面、脚本或纯文本，后端返回的仍是程序 JSON，没有渗透",
        )
    if matched and (not is_html or path.endswith((".html", "/druid/index.html")) or path == "/console"):
        return ("fail", shown, "正文保留了该路径应有的敏感内容，记为已渗透")
    if is_json:
        return ("pass", shown, "HTTP 200 的 JSON 没有该文件应有的结构，不记为渗透")
    if text.strip():
        return ("warn", shown, "HTTP 200 但正文没有该路径的敏感特征，不记为高危")
    return ("pass", shown, "HTTP 200 但正文为空，没有渗透")


def _xff_bypass_probe(fetch, path):
    """对默认 401/403 的路径注入内网段伪造 IP 差分探测；变 2xx 且正文不是默认 404 才算绕过。

    返回 {ip, status, headers(被信任的头)} 或 None。命中后逐头定位，便于运维精确修复。
    """
    for ip in _XFF_PROBE_IPS:
        combo = {h: ip for h in _XFF_SPOOF_HEADERS}
        try:
            status, _, body, _ = fetch("xff-bypass", "GET", path, f"XFF 内网注入差分 {ip}", extra_headers=combo)
        except REQUEST_ERRORS:
            continue
        if 200 <= status < 300 and not application_not_found(body):
            trusted = []
            for h in _XFF_SPOOF_HEADERS:
                try:
                    one = fetch("xff-bypass", "GET", path, f"XFF 头定位 {h}", extra_headers={h: ip})
                    if 200 <= one[0] < 300 and not application_not_found(one[2]):
                        trusted.append(h)
                except REQUEST_ERRORS:
                    continue
            return {"ip": ip, "status": status, "headers": trusted or list(_XFF_SPOOF_HEADERS)}
    return None


_CORS_PROBE_ORIGIN = "https://atlassec-cors-probe.example"


def _cors_reflection_probe(fetch):
    """主动核验服务端是否把任意请求 Origin 反射进 Access-Control-Allow-Origin。

    仅凭 ACAO:* 不构成可利用漏洞：浏览器拒绝向发起方暴露带凭据的通配跨域响应。
    真正高危的是「任意 Origin 被动态反射 + 允许携带凭据」——此时恶意站点可带着
    受害者的登录态跨域读取敏感响应。该探测发送一个不可信 Origin 的只读 GET，依据
    服务端是否原样回显来二次定级，避免把配置不规范直接误报为严重漏洞。
    """
    try:
        _s, hdrs, _b, _t = fetch(
            "cors", "GET", "/", "跨域任意 Origin 反射探测",
            extra_headers={"Origin": _CORS_PROBE_ORIGIN},
        )
    except REQUEST_ERRORS:
        return []
    acao = hdrs.get("access-control-allow-origin", "").strip()
    acac = hdrs.get("access-control-allow-credentials", "").strip().lower()
    if acao != _CORS_PROBE_ORIGIN:
        return []
    if acac == "true":
        return [{
            "layer": "web", "tag": "access", "category": "跨域访问边界",
            "item": "CORS 动态 Origin 反射 (反射 + credentials)",
            "level": "fail",
            "actual": f"反射 {_CORS_PROBE_ORIGIN} + credentials=true",
            "detail": "服务端将任意请求 Origin 反射到 Access-Control-Allow-Origin 且允许携带凭据，恶意站点可跨域读取已登录用户的敏感响应，请改为可信 Origin 白名单",
        }]
    return [{
        "layer": "web", "tag": "access", "category": "跨域访问边界",
        "item": "CORS 动态 Origin 反射 (反射)",
        "level": "warn",
        "actual": f"反射 {_CORS_PROBE_ORIGIN}",
        "detail": "服务端反射任意请求 Origin 但未允许携带凭据，暂不能读取登录态数据，仍建议收敛为可信 Origin 白名单",
    }]


def run_probe(target: str, layer: str = "all", observer: Observer | None = None) -> dict:
    observer = observer or Observer()
    label = LAYER_LABELS.get(layer, LAYER_LABELS["all"])
    try:
        return _run_probe(target, layer, observer)
    except ScanStopped:
        done, total = observer.progress["done"], observer.progress["total"]
        return {
            "state": "stopped",
            "summary": f"[{label}] 已手动停止，完成 {done}/{total} 个请求",
            **_totals(observer.findings),
        }


def _run_probe(target: str, layer: str, observer: Observer) -> dict:
    if layer not in LAYER_LABELS:
        layer = "all"
    if layer == "all":
        wanted = {"network", "platform", "runtime", "web", "cdn"}
    elif layer == "k8s":
        wanted = {"k8s"}
    else:
        wanted = {layer}
    u = urlsplit(target)
    port = u.port or (443 if u.scheme == "https" else 80)
    target_paths = _targets(layer, wanted)
    observer.plan(_stages(layer, wanted, target_paths))

    def fetch(stage, method, path, note, extra_headers=None):
        observer.before(stage, method, path, note)
        try:
            reply = _single_request(addr_info, u.hostname, u.netloc, u.scheme, port, method, path, extra_headers)
        except REQUEST_ERRORS as exc:
            observer.after(getattr(exc, "exchange", None), error=describe(exc))
            raise
        observer.after(getattr(reply, "exchange", None), status=reply[0])
        return reply

    started = time.monotonic()
    try:
        addr_info = _resolve_public(u.hostname, port)
        resolved = round((time.monotonic() - started) * 1000, 1)
        home = fetch("home", "GET", "/", "首页、TLS 与安全响应头")
        status, hdrs, home_body, tls_ver = home
        if getattr(home, "exchange", None):
            home.exchange["timing"]["dns"] = resolved
    except (*REQUEST_ERRORS, ValueError) as exc:
        return {
            "state": "error",
            "summary": f"[{LAYER_LABELS[layer]}] 连接失败：{describe(exc)}",
            "passed": 0,
            "warn": 0,
            "fail": 0,
            "findings": [],
        }

    class Findings(list):
        def append(self, finding):
            super().append(finding)
            observer.found(finding)

        def extend(self, items):
            for finding in items:
                self.append(finding)

    findings = Findings()
    seen_traces = set()
    # SBOM 自动发现：扫描中就地捕获组件清单正文与版本头，done 时解析为组件（不落原始 body）
    sbom_manifests = []
    sbom_headers = {"server": hdrs.get("server", ""), "powered": hdrs.get("x-powered-by", "")}
    if "network" in wanted:
        findings.append({
            "layer": "network",
            "tag": "port",
            "category": "网络与端口",
            "item": f"公网解析与端口 {port}",
            "level": "pass",
            "actual": addr_info[4][0],
            "detail": "DNS 指向合法公网地址且标准端口连通",
        })

    for flayer, ftag, cat, item, level, actual, detail in _check_headers(u.scheme, tls_ver, hdrs, wanted):
        findings.append(
            {"layer": flayer, "tag": ftag, "category": cat, "item": item, "level": level, "actual": actual, "detail": detail}
        )
    if "web" in wanted or "cdn" in wanted:
        findings.extend(_cors_reflection_probe(fetch))
    for flayer, ftag, cat, item, level, actual, detail in _inspect_home_html(home_body, wanted):
        findings.append(
            {"layer": flayer, "tag": ftag, "category": cat, "item": item, "level": level, "actual": actual, "detail": detail}
        )
    findings.extend(_inspect_debug_trace("/", home_body, wanted, seen_traces))

    local_js = _extract_local_js(home_body) if "runtime" in wanted else ""
    if local_js:
        map_path = local_js + ".map"
        try:
            m_status, m_hdrs, m_body, _ = fetch("sourcemap", "GET", map_path, "首屏 JS 源码映射是否可下载")
            if m_status == 200 and re.search(r'"version"\s*:\s*3\b', m_body) and '"sources"' in m_body and '"mappings"' in m_body:
                findings.append({
                    "layer": "runtime",
                    "tag": "frontend",
                    "category": "前端源码暴露",
                    "item": map_path,
                    "level": "fail",
                    "actual": f"HTTP {m_status} (SourceMap v3)",
                    "detail": "前端 .js.map 源码映射可公开下载，可在构建中禁用 sourceMap 或在网关拦截 *.map",
                })
            elif m_status >= 400:
                findings.append({
                    "layer": "runtime",
                    "tag": "frontend",
                    "category": "前端源码暴露",
                    "item": map_path,
                    "level": "pass",
                    "actual": f"HTTP {m_status}",
                    "detail": "首屏 JS 源码映射未暴露",
                })
        except REQUEST_ERRORS:
            pass
    elif "runtime" in wanted:
        observer.skip("sourcemap")

    # Dangerous HTTP methods (L7 web layer)
    if "web" in wanted:
        try:
            tr_status, _, _, _ = fetch("methods", "TRACE", "/", "TRACE 方法是否被拒绝")
            if tr_status == 200:
                findings.append({
                    "layer": "web",
                    "tag": "http_proto",
                    "category": "HTTP 协议违背 / 危险方法",
                    "item": "TRACE /",
                    "level": "fail",
                    "actual": f"HTTP {tr_status}",
                    "detail": "启用了 TRACE 方法，建议在网关返回 403/405 禁用 TRACE/TRACK/CONNECT",
                })
            else:
                findings.append({
                    "layer": "web",
                    "tag": "http_proto",
                    "category": "HTTP 协议违背 / 危险方法",
                    "item": "TRACE /",
                    "level": "pass",
                    "actual": f"HTTP {tr_status}",
                    "detail": "TRACE 方法已被拒绝",
                })
        except REQUEST_ERRORS:
            findings.append({
                "layer": "web",
                "tag": "http_proto",
                "category": "HTTP 协议违背 / 危险方法",
                "item": "TRACE /",
                "level": "pass",
                "actual": "连接关闭",
                "detail": "未响应 TRACE 请求",
            })

        try:
            opt_status, opt_hdrs, _, _ = fetch("methods", "OPTIONS", "/", "Allow 头是否暴露高危方法")
            allow = opt_hdrs.get("allow", "")
            risky_methods = [m for m in ("TRACE", "TRACK", "CONNECT", "PUT", "DELETE") if re.search(rf"\b{m}\b", allow, re.I)]
            findings.append({
                "layer": "web",
                "tag": "http_proto",
                "category": "HTTP 协议违背 / 危险方法",
                "item": "OPTIONS Allow",
                "level": "warn" if risky_methods else "pass",
                "actual": f"HTTP {opt_status}" + (f" ({allow[:60]})" if allow else ""),
                "detail": f"Allow 暴露 {', '.join(risky_methods)}，请核实是否必要" if risky_methods else "未在 Allow 头暴露高危方法",
            })
        except REQUEST_ERRORS:
            pass

    # Sensitive path exposure checks for selected layers
    if target_paths:
        control_body = ""
        xff_checks = 0  # 本次扫描已做的 XFF 差分次数（限 _XFF_MAX_PATHS）
        try:
            fb_status, fb_hdrs, fb_body, _ = fetch(
                "fallback", "GET", NONEXISTENT_PATH, "对照：识别应用默认正文"
            )
            if fb_status == 200:
                control_body = fb_body or ""
            findings.extend(_inspect_debug_trace(NONEXISTENT_PATH, fb_body, wanted, seen_traces))
        except REQUEST_ERRORS:
            pass

        for flayer, ftag, cat, path, signature in target_paths:
            try:
                p_status, p_hdrs, p_body, _ = fetch(f"paths:{flayer}", "GET", path, cat)
            except REQUEST_ERRORS as exc:
                findings.append({
                    "layer": flayer,
                    "tag": ftag,
                    "category": cat,
                    "item": path,
                    "level": "warn",
                    "actual": "连接异常",
                    "detail": f"探测中断：{describe(exc)}",
                })
                continue

            ctype = p_hdrs.get("content-type", "").split(";")[0].lower()
            if p_status == 200:
                is_html = "html" in ctype or p_body.lstrip().lower().startswith(("<!doctype", "<html"))
                if path in _SBOM_MANIFEST_PATHS and not is_html and p_body.strip():
                    sbom_manifests.append({"path": path, "body": p_body[:200000]})
                level, actual, detail = judge_exposed_body(
                    p_body, p_hdrs.get("content-type", ""), signature, path, control_body
                )
                findings.append({
                    "layer": flayer,
                    "tag": ftag,
                    "category": cat,
                    "item": path,
                    "level": level,
                    "actual": actual,
                    "detail": detail,
                })
            else:
                xff_hit = None
                if p_status in _XFF_DENIED and xff_checks < _XFF_MAX_PATHS:
                    xff_checks += 1
                    xff_hit = _xff_bypass_probe(fetch, path)
                if xff_hit:
                    findings.append({
                        "layer": flayer,
                        "tag": "xff-bypass",
                        "category": "IP 伪造信任越权",
                        "item": path,
                        "level": "fail",
                        "actual": f"默认 {p_status} → 注入内网 XFF {xff_hit['ip']} 后 {xff_hit['status']}",
                        "detail": (
                            f"注入伪造来源 IP（{'、'.join(xff_hit['headers'])} = {xff_hit['ip']}）使该默认 {p_status} "
                            f"的端点返回 {xff_hit['status']}。网关/应用信任客户端可伪造的来源 IP 头，存在越权绕过。"
                            "请只信任可信代理链、在边缘剥离并重写外部 X-Forwarded-For / X-Real-IP 等头。"
                        ),
                        "baseline_status": p_status,
                        "xff_ip": xff_hit["ip"],
                        "xff_headers": xff_hit["headers"],
                    })
                else:
                    findings.append({
                        "layer": flayer,
                        "tag": ftag,
                        "category": cat,
                        "item": path,
                        "level": "pass",
                        "actual": f"HTTP {p_status}",
                        "detail": "已拦截或未开放",
                    })

    totals = _totals(list(findings))
    components = []
    try:
        from atlasec.modules.intel_sbom import sbom

        components = sbom.components_from_scan(sbom_manifests, sbom_headers)
    except Exception:  # noqa: BLE001 - 组件解析不得影响基线结果
        components = []
    return {
        "state": "done",
        "summary": f"[{LAYER_LABELS[layer]}] 首页 HTTP {status} · 通过 {totals['passed']} / 警告 {totals['warn']} / 风险 {totals['fail']}",
        "components": components,
        **totals,
    }


def execute(scan: dict) -> dict:
    """Worker entry point: probe with live progress, then flush the last request."""
    observer = ScanObserver(scan)
    try:
        return run_probe(scan["target"], scan.get("layer", "all"), observer)
    finally:
        observer.progress.update(step="", note="正在汇总结果")
        try:
            observer.save(closing=True)
        except (ScanStopped, sqlite3.Error):
            pass


def enqueue_scan(db, actor: str, asset_id: str, layer: str = "all") -> dict:
    if layer not in LAYER_LABELS:
        raise InputError("请选择有效的安全层级")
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
        (asset_id, now() - 5),
    ).fetchone():
        raise InputError("操作过于频繁，请 5 秒后再试")
    sid = db.execute(
        """INSERT INTO baseline_scans(ts,asset_id,project,target,actor,layer,state,summary,passed,warn,fail,findings)
           VALUES(?,?,?,?,?,?,'queued',?,0,0,0,'[]')""",
        (now(), asset_id, a["project"], a["target"], actor, layer, f"[{LAYER_LABELS[layer]}] 等待调度执行"),
    ).lastrowid
    audit(db, actor, f"提交{LAYER_LABELS[layer]} #{sid} {a['target']}")
    return {"id": sid, "state": "queued", "layer": layer}


def enqueue_many(db, actor: str, ids, layer: str = "all") -> dict:
    """Queue several domains and report each refusal instead of hiding it."""
    if (
        not isinstance(ids, list)
        or not 1 <= len(ids) <= MAX_BATCH
        or not all(isinstance(x, str) for x in ids)
    ):
        raise InputError(f"请选择 1–{MAX_BATCH} 个项目域名")
    accepted, rejected = [], []
    for key in dict.fromkeys(ids):
        try:
            accepted.append({"asset_id": key, **enqueue_scan(db, actor, key, layer)})
        except InputError as exc:
            rejected.append({"asset_id": key, "error": str(exc)})
    if not accepted:
        raise InputError(rejected[0]["error"])
    return {"accepted": accepted, "rejected": rejected}


def cancel(db, actor: str, key: int) -> dict:
    row = db.execute("SELECT * FROM baseline_scans WHERE id=?", (key,)).fetchone()
    if not row or row["state"] not in ("queued", "running"):
        raise InputError("任务已结束")
    progress = json.loads(row["progress"] or "{}")
    progress.update(finished=now(), step="", note="")
    label = LAYER_LABELS.get(row["layer"], "基线核查")
    done = f"，完成 {progress.get('done', 0)}/{progress.get('total', 0)} 个请求" if row["state"] == "running" else "，未发送请求"
    db.execute(
        "UPDATE baseline_scans SET state='stopped',ts=?,summary=?,progress=? WHERE id=?",
        (now(), f"[{label}] 已手动停止{done}", dump(progress), key),
    )
    audit(db, actor, f"停止{label} #{key} {row['target']}")
    return {"ok": True}


def clear_history(db, actor: str, project: str = "", asset_id: str = "") -> dict:
    """Delete finished baseline scans and their request rows. Leave queued or running scans."""
    project = str(project or "").strip()
    asset_id = str(asset_id or "").strip()
    if not project and not asset_id:
        raise InputError("请指定项目或目标")
    where = "state NOT IN ('queued','running')"
    args = []
    if project:
        where += " AND project=?"
        args.append(project)
    if asset_id:
        where += " AND asset_id=?"
        args.append(asset_id)
    found = db.execute(
        f"SELECT id, asset_id, project, target FROM baseline_scans WHERE {where}",
        args,
    ).fetchall()
    ids = [row["id"] for row in found]
    if not ids:
        return {"deleted": 0, "requests": 0}
    requests = 0
    for start in range(0, len(ids), 400):
        chunk = ids[start : start + 400]
        marks = ",".join("?" * len(chunk))
        requests += db.execute(
            f"DELETE FROM scan_requests WHERE kind='baseline' AND scan_id IN ({marks})",
            chunk,
        ).rowcount
        db.execute(f"DELETE FROM baseline_scans WHERE id IN ({marks})", chunk)
    seen = set()
    for row in found:
        if row["asset_id"] in seen:
            continue
        seen.add(row["asset_id"])
        enqueue(
            db,
            [
                dict(
                    event(
                        {"project": row["project"], "target": row["target"], "env": ""},
                        "暴露面基线",
                        "历史基线扫描记录已清除，不代表问题已修复",
                        f"baseline/{row['asset_id']}",
                        "resolved",
                        "baseline",
                    ),
                    lifecycle="closed",
                )
            ],
        )
    scope = asset_id or project
    audit(db, actor, f"清除历史扫描记录 {scope} · {len(ids)} 次")
    return {"deleted": len(ids), "requests": requests}


def recover(db) -> int:
    """A scan cannot survive its worker. Close leftovers so the domain is usable again."""
    stale = db.execute("SELECT id,layer,progress FROM baseline_scans WHERE state='running'").fetchall()
    for row in stale:
        progress = json.loads(row["progress"] or "{}")
        progress.update(finished=now(), step="", note="")
        label = LAYER_LABELS.get(row["layer"], "基线核查")
        db.execute(
            "UPDATE baseline_scans SET state='error',ts=?,summary=?,progress=? WHERE id=?",
            (now(), f"[{label}] 调度器重启，扫描中断，请重新发起", dump(progress), row["id"]),
        )
    return len(stale)


def claim(db):
    row = db.execute(
        "SELECT * FROM baseline_scans WHERE state='queued' ORDER BY id LIMIT 1"
    ).fetchone()
    if not row:
        return None
    label = LAYER_LABELS.get(row["layer"], "基线核查")
    db.execute(
        "UPDATE baseline_scans SET state='running', summary=?, progress=? WHERE id=?",
        (
            f"[{label}] 正在执行核查",
            dump({"queued": row["ts"], "started": now(), "note": "正在解析域名并建立连接"}),
            row["id"],
        ),
    )
    return dict(row)


def _cdn_ip_audit_findings(db, scan: dict):
    items = []
    project = scan.get("project", "")
    asset_id = scan.get("asset_id", "")
    _, assets = config(db)
    env_val = (assets.get(asset_id) or {}).get("env", "")
    vendor = cdn_pools.asset_vendor(db, asset_id)
    nets, pmeta = ip_audit.resolve_policy(db, project, env_val, "", asset_id)
    if nets:
        items.append({
            "layer": "network",
            "tag": "cdn",
            "category": "CDN 与 IP 伪造边界",
            "item": "可信代理策略边界",
            "level": "pass",
            "actual": f"{len(nets)} 个网段 ({pmeta.get('scopeLabel', '全局')})",
            "detail": "已有可信代理/CDN 网段边界，可隔离非可信来源的 XFF/真实 IP 头",
        })
    else:
        items.append({
            "layer": "network",
            "tag": "cdn",
            "category": "CDN 与 IP 伪造边界",
            "item": "可信代理策略边界",
            "level": "warn",
            "actual": "未配置可信网段",
            "detail": "未识别到已收录的 CDN，也没有配置可信代理，无法分辨外部伪造的 XFF / Real-IP 头。如经过自建网关或其他代理，请在「接口与防伪造 → 可信代理」填写其网段",
        })

    if vendor:
        name = cdn_pools.label(vendor)
        headers = "、".join(cdn_nodes.PRESETS_BY_VENDOR[vendor]["headers"])
        actual, detail = name, f"连接地址属于 {name} 官方地址池，网段自动更新；应用应只信任来自该地址池的 {headers}"
    else:
        custom = cdn_nodes.active_for_profile(db, project)
        actual = f"{len(custom)} 个指定节点" if custom else "直连或未收录的 CDN"
        detail = "连接地址不在已收录的 CDN 官方地址池内。若确实使用了 CDN，请核对是否绕过 CDN 直接解析到源站"
    items.append({
        "layer": "network",
        "tag": "cdn",
        "category": "CDN 与 IP 伪造边界",
        "item": "CDN 接入识别",
        "level": "pass",
        "actual": actual,
        "detail": detail,
    })

    since = now() - 7 * 86400
    stats = db.execute(
        """SELECT count(*) total,
                  sum(outcome='review') flagged,
                  sum(outcome='review' AND status=200) review200
           FROM xff_evidence WHERE asset_id=? AND ts>=?""",
        (asset_id, since),
    ).fetchone()
    total = int(stats["total"] or 0)
    flagged = int(stats["flagged"] or 0)
    review200 = int(stats["review200"] or 0)
    if review200 > 0:
        items.append({
            "layer": "network",
            "tag": "cdn",
            "category": "CDN 与 IP 伪造边界",
            "item": "IP 伪造放行日志核验 (7 天)",
            "level": "fail",
            "actual": f"异常放行 200 共 {review200} 条 / 共 {total} 条",
            "detail": "存在携带回环或不可信 XFF 仍返回 HTTP 200 的记录，请立即核查 Nginx ip.map 与 set_real_ip_from 规则",
        })
    elif flagged > 0:
        items.append({
            "layer": "network",
            "tag": "cdn",
            "category": "CDN 与 IP 伪造边界",
            "item": "IP 伪造日志核验 (7 天)",
            "level": "warn",
            "actual": f"待复核 {flagged} 条 / 共 {total} 条",
            "detail": "最近 7 天 XFF 日志存在异常链或不一致待复核记录",
        })
    elif total > 0:
        items.append({
            "layer": "network",
            "tag": "cdn",
            "category": "CDN 与 IP 伪造边界",
            "item": "IP 伪造日志核验 (7 天)",
            "level": "pass",
            "actual": f"{total} 条日志均正常",
            "detail": "最近 7 天转发日志未检出伪造 IP 放行风险",
        })
    else:
        items.append({
            "layer": "network",
            "tag": "cdn",
            "category": "CDN 与 IP 伪造边界",
            "item": "IP 伪造日志核验 (7 天)",
            "level": "warn",
            "actual": "暂未接入转发日志",
            "detail": "已完成线上响应与代理策略边界检查；如需验证应用实际 IP 取值是否被跳过，可导入 Nginx/Elastic 日志",
        })
    return items


def finish(db, scan: dict, result: dict):
    row = db.execute("SELECT state,progress FROM baseline_scans WHERE id=?", (scan["id"],)).fetchone()
    if not row:
        return
    progress = json.loads(row["progress"] or "{}")
    progress.update(finished=progress.get("finished") or now(), step="", note="")
    if row["state"] == "stopped":
        # The operator's stop wins. Keep what was verified, raise or clear no alert.
        result = dict(result, state="stopped")
        if not result["summary"].startswith(f"[{LAYER_LABELS.get(scan.get('layer', 'all'), '')}] 已手动停止"):
            result["summary"] = f"[{LAYER_LABELS.get(scan.get('layer', 'all'), '基线核查')}] 已手动停止"
    if result.get("state") == "done" and scan.get("layer") in ("all", "cdn"):
        extra = _cdn_ip_audit_findings(db, scan)
        result["findings"] = list(result.get("findings") or []) + extra
        result["passed"] = sum(1 for f in result["findings"] if f["level"] == "pass")
        result["warn"] = sum(1 for f in result["findings"] if f["level"] == "warn")
        result["fail"] = sum(1 for f in result["findings"] if f["level"] == "fail")
        label = LAYER_LABELS.get(scan.get("layer", "all"), "基线核查")
        result["summary"] = f"[{label}] 通过 {result['passed']} / 警告 {result['warn']} / 风险 {result['fail']}"
    db.execute(
        """UPDATE baseline_scans SET ts=?, state=?, summary=?, passed=?, warn=?, fail=?, findings=?, progress=? WHERE id=?""",
        (
            now(),
            result["state"],
            result["summary"],
            result["passed"],
            result["warn"],
            result["fail"],
            dump(result["findings"]),
            dump(progress),
            scan["id"],
        ),
    )
    if result["state"] == "stopped":
        return
    if result.get("state") == "done" and result.get("components"):
        # SBOM 自动发现：把扫描指纹出的组件入库、匹配情报、写 suspected 候选 + 告警（§6 人工复核）
        try:
            from atlasec.modules.intel_sbom import sbom

            sbom.discover(db, scan.get("project", ""), scan["asset_id"], result["components"])
        except sqlite3.Error:
            pass
    _alert_xff_bypass(db, scan, result)
    if result.get("state") == "done":
        try:
            from atlasec.modules.exposure import alert_rules

            alert_rules.notify(db, "baseline", scan["id"], scan.get("project", ""), scan.get("target", ""))
        except Exception:  # noqa: BLE001 - alerting must not fail a finished scan
            pass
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
    elif result["state"] == "done" and scan.get("layer", "all") == "all":
        # A single-layer scan cannot show that findings of other layers are gone.
        _, assets = config(db)
        asset = assets.get(scan["asset_id"], {"project": scan["project"], "target": scan["target"]})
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


def _alert_xff_bypass(db, scan, result):
    """对 XFF 内网注入越权命中单独发高危告警，措辞直给运维可处置。"""
    hits = [f for f in result.get("findings", []) if f.get("tag") == "xff-bypass"]
    if not hits:
        return
    _, assets = config(db)
    asset = assets.get(scan["asset_id"], {"project": scan.get("project", ""), "target": scan.get("target", "")})
    for f in hits[:5]:
        ev = event(
            asset,
            "XFF 伪造越权",
            f"探测「{scan.get('project') or ''}」期间：{scan.get('target', '')}{f['item']} 默认 {f.get('baseline_status')}，"
            f"注入内网 XFF {f.get('xff_ip')} 后变为可访问（2xx）。被信任的头：{'、'.join(f.get('xff_headers') or [])}。"
            "应用/网关信任客户端伪造来源 IP，存在越权绕过，请运维紧急修复 IP 伪造信任策略"
            "（在边缘剥离并重写外部 X-Forwarded-For / X-Real-IP 等头）。",
            f"xff-bypass/{scan['asset_id']}/{f['item']}",
            "firing",
            "baseline",
        )
        ev["severity"] = "critical"
        enqueue(db, [ev])


def calm_small_json(db, scan_id, findings):
    """A stored HTTP 200 under 200 bytes is the app's default JSON sentence, not a leak.

    Older scans marked every such path as a risk. The request row still has the
    length, so the report can stop showing those until the next scan.
    """
    if not findings or not scan_id:
        return findings
    sizes = {}
    for row in rows(
        db,
        "SELECT seq, status, detail FROM scan_requests WHERE kind='baseline' AND scan_id=?",
        (scan_id,),
    ):
        try:
            exchange = json.loads(row["detail"] or "{}")
        except (TypeError, ValueError):
            exchange = {}
        response = exchange.get("response") if isinstance(exchange, dict) else {}
        if not isinstance(response, dict):
            response = {}
        nbytes = response.get("bytes")
        ctype = ""
        for name, value in response.get("headers") or []:
            if str(name).lower() == "content-type":
                ctype = str(value)
                break
        sizes[row["seq"]] = (
            row["status"],
            nbytes if isinstance(nbytes, int) else None,
            "json" in ctype.lower(),
            bool(response.get("preview")),
        )
    for finding in findings:
        if not isinstance(finding, dict) or finding.get("level") not in ("fail", "warn"):
            continue
        if not str(finding.get("item") or "").startswith("/"):
            continue
        status, nbytes, is_json, kept = sizes.get(finding.get("seq"), (None, None, False, False))
        # A saved preview means this scan already judged the body. Only old rows, which
        # kept the length but not the text, are rewritten.
        if kept:
            continue
        if status == 200 and is_json and isinstance(nbytes, int) and nbytes <= 200:
            finding["level"] = "pass"
            finding["actual"] = f"HTTP 200（默认 JSON，{nbytes} 字节）"
            finding["detail"] = "正文不超过 200 字节，是程序默认返回的 JSON 句式，不记为风险"
    return findings


def _risk_items(raw, cap=60):
    """Fail/warn findings only, trimmed for a project report."""
    try:
        findings = json.loads(raw or "[]")
    except (TypeError, json.JSONDecodeError):
        findings = []
    if not isinstance(findings, list):
        findings = []
    risks = []
    more = 0
    for finding in findings:
        if not isinstance(finding, dict) or finding.get("level") not in ("fail", "warn"):
            continue
        if len(risks) >= cap:
            more += 1
            continue
        risks.append(
            {
                "level": finding.get("level"),
                "layer": finding.get("layer") or "",
                "category": finding.get("category") or "",
                "item": finding.get("item") or "",
                "actual": str(finding.get("actual") or "")[:120],
                "seq": finding.get("seq") or 0,
            }
        )
    return risks, more


def project_index(db):
    """One row per project: how many targets are high, medium, or clean."""
    latest = rows(
        db,
        """SELECT b.project,b.ts,b.passed,b.warn,b.fail
           FROM baseline_scans b
           JOIN (
               SELECT asset_id, MAX(id) id FROM baseline_scans
               WHERE state='done' GROUP BY asset_id
           ) latest ON b.id=latest.id""",
    )
    running = {
        (row["project"] or "未分组"): row["n"]
        for row in rows(
            db,
            """SELECT project, COUNT(*) n FROM baseline_scans
               WHERE state IN ('queued','running') GROUP BY project""",
        )
    }
    boards = {}
    for item in latest:
        name = item["project"] or "未分组"
        board = boards.setdefault(
            name,
            {
                "project": name,
                "scanned": 0,
                "high": 0,
                "medium": 0,
                "clean": 0,
                "fail": 0,
                "warn": 0,
                "passed": 0,
                "latest": 0,
                "running": running.get(name, 0),
            },
        )
        fail, warn = item["fail"] or 0, item["warn"] or 0
        board["scanned"] += 1
        board["fail"] += fail
        board["warn"] += warn
        board["passed"] += item["passed"] or 0
        board["latest"] = max(board["latest"], item["ts"] or 0)
        if fail:
            board["high"] += 1
        elif warn:
            board["medium"] += 1
        else:
            board["clean"] += 1
    for name, count in running.items():
        boards.setdefault(
            name,
            {
                "project": name,
                "scanned": 0,
                "high": 0,
                "medium": 0,
                "clean": 0,
                "fail": 0,
                "warn": 0,
                "passed": 0,
                "latest": 0,
                "running": count,
            },
        )
    return sorted(boards.values(), key=lambda board: (-(board["latest"] or 0), board["project"]))


def project_report(db, project: str):
    """Latest finished scan of every target in one project, with the risks named."""
    done = rows(
        db,
        """SELECT b.id,b.asset_id,b.project,b.target,b.ts,b.layer,b.summary,b.passed,b.warn,b.fail,b.findings
           FROM baseline_scans b
           JOIN (
               SELECT asset_id, MAX(id) id FROM baseline_scans
               WHERE state='done' AND project=? GROUP BY asset_id
           ) latest ON b.id=latest.id""",
        (project,),
    )
    targets = []
    for item in done:
        try:
            stored = json.loads(item.get("findings") or "[]")
        except (TypeError, ValueError):
            stored = []
        if not isinstance(stored, list):
            stored = []
        calm_small_json(db, item["id"], stored)
        item["passed"] = sum(1 for f in stored if isinstance(f, dict) and f.get("level") == "pass")
        item["warn"] = sum(1 for f in stored if isinstance(f, dict) and f.get("level") == "warn")
        item["fail"] = sum(1 for f in stored if isinstance(f, dict) and f.get("level") == "fail")
        risks, more = _risk_items(json.dumps(stored, ensure_ascii=False))
        item.pop("findings", None)
        item["risks"] = risks
        item["risks_more"] = more
        item["layerLabel"] = LAYER_LABELS.get(item.get("layer") or "all", "全四层基线核查")
        targets.append(item)
    targets.sort(key=lambda row: (-(row["fail"] or 0), -(row["warn"] or 0), row["target"] or ""))
    attempts = rows(
        db,
        """SELECT b.asset_id,b.target,b.state,b.ts,b.summary
           FROM baseline_scans b
           JOIN (
               SELECT asset_id, MAX(id) id FROM baseline_scans
               WHERE project=? GROUP BY asset_id
           ) latest ON b.id=latest.id""",
        (project,),
    )
    return {"project": project, "targets": targets, "attempts": attempts}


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
        f"""SELECT b.*,(SELECT count(*) FROM scan_requests r WHERE r.kind='baseline' AND r.scan_id=b.id) requests
        FROM baseline_scans b {where} ORDER BY id DESC LIMIT ?""",
        [*args, limit],
    )
    for item in data:
        try:
            item["findings"] = json.loads(item["findings"] or "[]")
        except (TypeError, ValueError):
            item["findings"] = []
        if isinstance(item["findings"], list):
            calm_small_json(db, item["id"], item["findings"])
            item["passed"] = sum(1 for f in item["findings"] if isinstance(f, dict) and f.get("level") == "pass")
            item["warn"] = sum(1 for f in item["findings"] if isinstance(f, dict) and f.get("level") == "warn")
            item["fail"] = sum(1 for f in item["findings"] if isinstance(f, dict) and f.get("level") == "fail")
        item["progress"] = json.loads(item["progress"] or "{}")
        item["layerLabel"] = LAYER_LABELS.get(item.get("layer", "all"), "全四层基线核查")
    return data
