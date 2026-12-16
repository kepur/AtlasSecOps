"""Offline static security auditor for Nginx configs and ip.map rules."""

import json
import re

from atlasec.modules.assets.projects import InputError
from atlasec.core.db import audit, clean, dump, now, rows

SAMPLE_CONF = """# 示例：Nginx 安全防护与 ip.map（可直接修改或粘贴你自己的配置）
server_tokens off;
merge_slashes on;

set_real_ip_from 10.0.0.0/8;
real_ip_header X-Forwarded-For;
real_ip_recursive on;

map $http_cf_connecting_ip $real_ip {
    default "";
    ""      $http_eo_client_ip;
    ~.+     $http_cf_connecting_ip;
}

if ($uri ~* "/(actuator|jolokia|druid|swagger-ui|swagger-resources|api-docs|doc\\.html)(/|;|$)") {
    return 403;
}
if ($uri ~* "/[.](git|svn|hg|bzr)(/|;|$)") {
    return 403;
}
if ($uri ~* "/[.](env|htaccess|htpasswd|npmrc|netrc|ssh|aws|docker|kube)([./;]|$)") {
    return 403;
}
if ($uri ~* "/(WEB-INF|META-INF)(/|;|$)") {
    return 403;
}
if ($uri ~* "/(application(-[^/;]+)?[.]ya?ml|bootstrap(-[^/;]+)?[.]ya?ml|web[.]xml|nginx[.]conf)(/|;|$)") {
    return 403;
}
if ($uri ~* "[.](sql|bak|backup|old|swp|pem|key|p12|pfx|jks|tfstate)(/|;|$)") {
    return 403;
}
if ($request_method ~* "^(TRACE|TRACK|CONNECT)$") {
    return 403;
}
"""


def _strip_comments(text: str) -> str:
    return "\n".join(re.sub(r"#.*$", "", line) for line in text.splitlines())


def analyze(text: str, label: str = "nginx.conf") -> dict:
    if not isinstance(text, str) or not text.strip():
        raise InputError("请粘贴 Nginx 配置或 ip.map 内容")
    if len(text) > 262144:
        raise InputError("配置内容不能超过 256 KB")
    name = clean(label or "nginx.conf", 80) or "nginx.conf"
    code = _strip_comments(text)
    findings = []

    def add(cat: str, item: str, level: str, detail: str, fix: str = ""):
        findings.append(
            {"category": cat, "item": item, "level": level, "detail": detail, "fix": fix}
        )

    # 1. IP spoofing & real_ip / ip.map checks
    trust_headers = re.findall(
        r"\$http_(cf_connecting_ip|eo_client_ip|x_forwarded_for|x_real_ip|true_client_ip|x_client_ip)",
        code,
        re.I,
    )
    real_ip_from = re.findall(r"\bset_real_ip_from\s+([^\s;]+)\s*;", code)
    has_remote_addr_gate = bool(re.search(r"(\$remote_addr|geo\s+\$remote_addr|real_ip_header)", code))
    has_wildcard_realip = any(x in ("0.0.0.0/0", "::/0", "all") for x in real_ip_from)

    if trust_headers:
        uniq = ", ".join(sorted(set(h.lower() for h in trust_headers)))
        if has_wildcard_realip:
            add(
                "IP 伪造风险",
                "set_real_ip_from 范围过宽",
                "fail",
                f"配置了 set_real_ip_from 0.0.0.0/0 / all 并读取请求头 ({uniq})，任意客户端均可伪造源 IP。",
                "将 set_real_ip_from 限定为实际 CDN / 内网反代网段。",
            )
        elif not real_ip_from and not re.search(r"geo\s+\$remote_addr", code):
            add(
                "IP 伪造风险",
                "无条件信任 CDN / 代理请求头",
                "fail",
                f"检测到直接读取客户端请求头 ({uniq})，但未配置 set_real_ip_from 或 $remote_addr 白名单；若源站可被绕过 CDN 直连，攻击者可直接伪造这些请求头。",
                "使用 ngx_http_realip_module 配置 set_real_ip_from <CDN/代理网段> + real_ip_recursive on;，并在安全组封锁非 CDN 回源。",
            )
        else:
            add(
                "IP 伪造风险",
                "可信代理范围限定",
                "pass",
                f"已配置 set_real_ip_from（{len(real_ip_from)} 条）或 $remote_addr 边界控制。",
            )

    if real_ip_from and not re.search(r"\breal_ip_recursive\s+on\s*;", code):
        add(
            "IP 伪造风险",
            "real_ip_recursive 未开启",
            "warn",
            "使用 set_real_ip_from 时未开启 real_ip_recursive on;，多级代理场景下可能误信外层伪造的 XFF 前缀。",
            "添加：real_ip_recursive on;",
        )

    if re.search(r"reject_fake_private|127\b|192\\?\.168", code):
        missing = []
        if not re.search(r"100\\?\.", code):
            missing.append("100.64.0.0/10(CGNAT)")
        if not re.search(r"169\\?\.254", code):
            missing.append("169.254.0.0/16(云元数据/链路本地)")
        if not re.search(r"::1|fc00|fe80", code, re.I):
            missing.append("IPv6 内网(::1, fc00::/7, fe80::/10)")
        if missing:
            add(
                "IP 伪造风险",
                "内网/保留地址过滤覆盖度",
                "warn",
                "私有 XFF 过滤正则未覆盖：" + "、".join(missing) + "；且仅校验首个 IP 时容易遗漏多跳中间伪造地址。",
                "建议补充上述保留网段，并优先使用 real_ip_recursive on 从右向左剥离可信代理。",
            )
        else:
            add("IP 伪造风险", "内网/保留地址过滤覆盖度", "pass", "已覆盖常见 IPv4/IPv6 保留地址。")

    if re.search(r"(\$request_uri|\$arg_).*ip", code, re.I):
        add(
            "IP 伪造风险",
            "URI / 参数中的 IP 变量",
            "warn",
            "检测到从 URI/查询参数引用 IP 相关字段，切勿将 URI 参数作为可信客户端身份或访问控制依据。",
            "客户端 IP 应仅取自可信边界剥离后的 $remote_addr / realip 结果。",
        )

    if not trust_headers and not real_ip_from and not has_remote_addr_gate:
        add(
            "IP 伪造风险",
            "代理头规则",
            "pass",
            "未发现不安全的客户端伪造 IP 头映射。",
        )

    # 2. Sensitive path rules
    is_only_ipmap = not re.search(r"\b(server\s*\{|location\b|\$uri\b|\$request_method\b)", code)
    if not is_only_ipmap:
        path_checks = [
            ("监控与 API 文档拦截", r"(actuator|druid|swagger|api-docs|doc)", "建议拦截 /(actuator|jolokia|druid|swagger-ui|api-docs|doc\\.html)"),
            ("版本控制目录拦截", r"(\.git|\\\.git|\[.\]git|git\|svn)", "建议拦截 /\\.(git|svn|hg|bzr)"),
            ("环境与敏感配置拦截", r"(\.env|\\\.env|\[.\]env|env\||nginx\\?\.conf|application)", "建议拦截 /\\.(env|htaccess|htpasswd|ssh|aws|kube) 及 application.yml / nginx.conf"),
            ("Java 内部目录拦截", r"(WEB-INF|META-INF)", "建议拦截 /(WEB-INF|META-INF)"),
            ("敏感备份与私钥拦截", r"(sql\|bak|bak\|backup|pem\|key|tfstate)", "建议拦截 \\.(sql|bak|backup|old|swp|pem|key|p12|pfx|jks|tfstate)"),
        ]
        for title, pat, fix in path_checks:
            if re.search(pat, code, re.I):
                add("敏感路径防护", title, "pass", "已配置对应的路径拦截规则。")
            else:
                add("敏感路径防护", title, "warn", f"当前配置片段未检测到 {title}。", fix)

        if re.search(r"\$uri\s+~\s+[\"']", code) and not re.search(r"\$uri\s+~\*\s+", code):
            add(
                "敏感路径防护",
                "正则大小写匹配 (~ vs ~*)",
                "warn",
                "使用了区分大小写的 '~' 匹配 $uri，可能被大小写变形绕过（如 /.ENV 或 /WEB-inf）。",
                "将 '~' 改为不区分大小写的 '~*'。",
            )
        if re.search(r"\bmerge_slashes\s+off\s*;", code):
            add(
                "敏感路径防护",
                "路径斜杠规范化 (merge_slashes)",
                "fail",
                "检测到 merge_slashes off;，双斜杠 //actuator 等路径可能绕过前缀正则拦截。",
                "保持默认或显式设置 merge_slashes on;。",
            )

        # 3. Dangerous HTTP methods & server_tokens
        if re.search(r"\$request_method.*(TRACE|TRACK|CONNECT)", code, re.I):
            add("危险方法与指纹", "危险 HTTP 方法拦截", "pass", "已拦截 TRACE / TRACK / CONNECT 方法。")
        else:
            add(
                "危险方法与指纹",
                "危险 HTTP 方法拦截",
                "warn",
                "未检测到对 TRACE / TRACK / CONNECT 方法的拦截规则。",
                '添加：if ($request_method ~* "^(TRACE|TRACK|CONNECT)$") { return 403; }',
            )

        if re.search(r"\bserver_tokens\s+off\s*;", code):
            add("危险方法与指纹", "server_tokens 隐藏版本", "pass", "已配置 server_tokens off;。")
        else:
            add(
                "危险方法与指纹",
                "server_tokens 隐藏版本",
                "warn",
                "未配置 server_tokens off;，响应头可能暴露 Nginx 精确版本号。",
                "在 http/server 块添加：server_tokens off;",
            )

        # 4. TLS & Security Headers (when server/ssl block is present)
        if re.search(r"\b(ssl_certificate|ssl_protocols|listen\s+[^;]*443)\b", code):
            proto_m = re.search(r"\bssl_protocols\s+([^;]+);", code)
            if proto_m and re.search(r"\b(SSLv[23]|TLSv1(?:\.1)?)\b(?!\.\d)", proto_m.group(1)):
                add(
                    "TLS 与安全头",
                    "TLS 协议版本",
                    "fail",
                    f"ssl_protocols 包含不安全旧协议：{proto_m.group(1)}",
                    "修改为：ssl_protocols TLSv1.2 TLSv1.3;",
                )
            elif proto_m:
                add("TLS 与安全头", "TLS 协议版本", "pass", f"ssl_protocols 安全：{proto_m.group(1)}")
            else:
                add("TLS 与安全头", "TLS 协议版本", "warn", "启用了 HTTPS 但未显式限定 ssl_protocols。", "添加：ssl_protocols TLSv1.2 TLSv1.3;")

        if re.search(r"\bserver\s*\{", code):
            for hdr, desc in (
                ("Strict-Transport-Security", "HSTS 响应头"),
                ("X-Content-Type-Options", "X-Content-Type-Options nosniff"),
                ("X-Frame-Options|frame-ancestors", "防点击劫持头"),
            ):
                if re.search(hdr, code, re.I):
                    add("TLS 与安全头", desc, "pass", f"已配置 {desc}。")
                else:
                    add("TLS 与安全头", desc, "warn", f"server 块未检测到 {desc}。", "使用 add_header ... always; 统一补充安全头。")

    passed = sum(1 for f in findings if f["level"] == "pass")
    warn = sum(1 for f in findings if f["level"] == "warn")
    fail = sum(1 for f in findings if f["level"] == "fail")
    score = max(0, 100 - fail * 25 - warn * 6)
    return {
        "label": name,
        "score": score,
        "passed": passed,
        "warn": warn,
        "fail": fail,
        "findings": findings,
    }


def save_audit(db, actor: str, text: str, label: str = "nginx.conf") -> dict:
    res = analyze(text, label)
    aid = db.execute(
        """INSERT INTO nginx_audits(ts,actor,label,score,fail,warn,passed,findings)
           VALUES(?,?,?,?,?,?,?,?)""",
        (
            now(),
            actor,
            res["label"],
            res["score"],
            res["fail"],
            res["warn"],
            res["passed"],
            dump(res["findings"]),
        ),
    ).lastrowid
    audit(db, actor, f"Nginx 配置静态审计 #{aid} {res['label']} · {res['score']}分")
    return dict(res, id=aid, ts=now(), actor=actor)


def history(db, limit: int = 20):
    data = rows(db, "SELECT * FROM nginx_audits ORDER BY id DESC LIMIT ?", (limit,))
    for item in data:
        item["findings"] = json.loads(item["findings"] or "[]")
    return data
