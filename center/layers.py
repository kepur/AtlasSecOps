"""Label advisory metadata and imported inventory evidence. No endpoint discovery."""

import re

LAYERS = [
    (
        "network",
        "网络与端口",
        {
            "dns": "DNS",
            "port": "TCP / 端口",
            "tls": "TLS / 证书",
            "cdn": "CDN / 代理链",
        },
    ),
    (
        "platform",
        "系统与容器",
        {
            "os": "操作系统",
            "k8s": "Kubernetes",
            "container": "容器运行时",
            "env": "环境配置 / .env",
        },
    ),
    (
        "runtime",
        "中间件与框架",
        {
            "nginx": "Nginx",
            "java": "Java / Spring",
            "server": "Web 服务器",
            "data": "数据库 / 缓存",
        },
    ),
    (
        "web",
        "Web 与 API",
        {"xss": "XSS", "sqli": "SQL 注入", "access": "访问控制", "api": "API 安全"},
    ),
]
PATTERNS = {
    k: re.compile(pattern, re.IGNORECASE)
    for k, pattern in {
        "dns": r"\b(dns|dnssec|bind 9)\b|域名解析",
        "port": r"\b(tcp|udp|port|openssh)\b|端口",
        "tls": r"\b(tls|ssl|openssl|x\.509|certificate)\b|证书",
        "cdn": r"\b(cdn|xff|x-forwarded-for|reverse proxy|cloudflare)\b|代理链",
        "os": r"\b(linux|kernel|windows|debian|ubuntu|red hat|macos|freebsd)\b|操作系统|内核",
        "k8s": r"\b(k8s|kubernetes|kubelet|kube-apiserver|ingress-nginx)\b",
        "container": r"\b(containerd|runc|docker|container|cri-o|podman)\b|容器",
        "env": r"\.env\b|environment variable|环境变量|环境配置",
        "nginx": r"\b(nginx|openresty)\b",
        "java": r"\b(java|jdk|jre|jvm|openjdk|tomcat|spring|struts|log4j|jetty|jakarta)\b",
        "server": r"\b(httpd|apache http server|iis|caddy|tomcat|jetty)\b",
        "data": r"\b(mysql|postgresql|mariadb|redis|mongodb|memcached|sqlite)\b",
        "xss": r"\bxss\b|cross[- ]site scripting|跨站脚本|CWE-79\b",
        "sqli": r"\bsqli\b|sql[- ]?injection|SQL\s*注入|CWE-89\b",
        "access": r"access control|authorization|authentication|privilege escalation|访问控制|越权|身份验证",
        "api": r"\b(api|graphql|restful|oauth|jwt)\b|接口安全",
    }.items()
}
TAGS = {k: v for _, _, tags in LAYERS for k, v in tags.items()}


def classify(db, ref):
    info = db.execute(
        "SELECT title,kev_title,nvd_title FROM intel WHERE ref=?", (ref,)
    ).fetchone()
    if not info:
        return
    text = " ".join(s for s in info if s)
    text += " " + " ".join(
        r[0]
        for r in db.execute(
            "SELECT DISTINCT component FROM exposure WHERE ref=?", (ref,)
        )
    )
    tags = [k for k, p in PATTERNS.items() if p.search(text)]
    db.execute("DELETE FROM intel_tags WHERE ref=? AND manual=0", (ref,))
    db.executemany(
        "INSERT OR IGNORE INTO intel_tags VALUES(?,?,0)", [(ref, t) for t in tags]
    )


def save_tags(db, ref, tags):
    if not isinstance(tags, list) or any(
        not isinstance(k, str) or k not in TAGS for k in tags
    ):
        raise ValueError("无效的情报分类")
    db.execute("DELETE FROM intel_tags WHERE ref=? AND manual=1", (ref,))
    db.executemany(
        "INSERT OR REPLACE INTO intel_tags VALUES(?,?,1)", [(ref, t) for t in set(tags)]
    )
    classify(db, ref)


def labels(db, items):
    for item in items:
        data = list(
            db.execute(
                "SELECT tag,manual FROM intel_tags WHERE ref=? ORDER BY tag",
                (item["ref"],),
            )
        )
        item["tags"] = [k for k, _ in data]
        item["manualTags"] = [k for k, m in data if m]
    return items


def scope(db, project="", asset=""):
    terms, params = [], []
    if project:
        terms.append("e.project=?")
        params.append(project)
    if asset:
        terms.append("e.asset_id=?")
        params.append(asset)
    where = " WHERE " + " AND ".join(terms) if terms else ""
    result = db.execute(
        """SELECT coalesce(t.tag,'other'),count(*),
      sum(e.status IN ('suspected','confirmed','mitigated')),max(e.updated),sum(e.status='unknown')
      FROM exposure e LEFT JOIN intel_tags t USING(ref)"""
        + where
        + " GROUP BY t.tag",
        params,
    )
    return [
        {
            "tag": tag,
            "label": TAGS.get(tag, "未分类"),
            "assessed": n,
            "active": active,
            "latest": ts,
            "unknown": unknown,
        }
        for tag, n, active, ts, unknown in result
    ]
