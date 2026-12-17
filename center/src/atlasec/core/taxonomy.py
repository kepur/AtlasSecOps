"""OSI-aligned 4-layer security taxonomy for vulnerability intelligence and baseline checks."""

import re

LAYERS = [
    (
        "network",
        "L3/L4 · 网络与传输层",
        {
            "dns": "DNS 解析",
            "port": "TCP / 系统端口",
            "tls": "TLS / 证书协议",
            "cdn": "CDN / 代理链与 IP",
        },
    ),
    (
        "platform",
        "L5 · 系统、容器与环境层",
        {
            "os": "操作系统 / 内核",
            "k8s": "Kubernetes",
            "container": "容器运行时",
            "env": "环境配置 / .env",
        },
    ),
    (
        "runtime",
        "L6 · 中间件、语言与框架层",
        {
            "nginx": "Nginx / OpenResty",
            "webserver": "Web 服务器漏洞",
            "java": "Java / Spring",
            "php": "PHP / Laravel / ThinkPHP",
            "python": "Python / Django / Flask",
            "nodejs": "Node.js / Express / SSR",
            "frontend": "前端框架 (Vue / React)",
            "go_dotnet": "Go / .NET / Ruby",
            "plugin": "Web 插件 / 组件",
            "data": "数据库 / 缓存",
        },
    ),
    (
        "web",
        "L7 · Web 应用与注入层",
        {
            "sqli": "SQL 注入攻击",
            "xss": "跨站攻击 (XSS)",
            "ssti": "模板注入 (SSTI / CSTI)",
            "cmdi": "命令注入 / RCE",
            "deser": "反序列化 / 原型链污染",
            "ssrf": "SSRF / 服务端请求伪造",
            "traversal": "路径穿越攻击",
            "rfi": "远程 / 本地文件包含",
            "download": "非法下载 / 备份泄露",
            "info_leak": "服务器信息泄露",
            "http_proto": "HTTP 协议违背",
            "access": "访问控制 / 越权",
            "api": "API / GraphQL / JWT",
        },
    ),
]

PATTERNS = {
    k: re.compile(pattern, re.IGNORECASE)
    for k, pattern in {
        "dns": r"\b(dns|dnssec|bind 9)\b|域名解析",
        "port": r"\b(tcp|udp|port|openssh|ssh|rdp|smb|ftp|telnet)\b|端口",
        "tls": r"\b(tls|ssl|openssl|x\.509|certificate)\b|证书",
        "cdn": r"\b(cdn|xff|x-forwarded-for|reverse proxy|cloudflare|real_ip)\b|代理链|IP\s*伪造",
        "os": r"\b(linux|kernel|windows|debian|ubuntu|red hat|macos|freebsd|centos|alpine)\b|操作系统|内核",
        "k8s": r"\b(k8s|kubernetes|kubelet|kube-apiserver|ingress-nginx|helm|etcd)\b",
        "container": r"\b(containerd|runc|docker|container|cri-o|podman)\b|容器",
        "env": r"\.env\b|environment variable|dotenv|环境变量|环境配置",
        "nginx": r"\b(nginx|openresty)\b",
        "webserver": r"\b(httpd|apache http server|iis|caddy|tomcat|jetty|lighttpd|weblogic|websphere|web server)\b|Web\s*服务器",
        "java": r"\b(java|jdk|jre|jvm|openjdk|tomcat|spring|struts|log4j|jetty|jakarta|shiro|fastjson|druid)\b",
        "php": r"\b(php|php-fpm|laravel|thinkphp|symfony|yii|cakephp|codeigniter|composer|twig|blade|phpinfo|phar)\b",
        "python": r"\b(python|django|flask|fastapi|tornado|jinja2|werkzeug|uvicorn|gunicorn|starlette|celery|pypi|aiohttp)\b",
        "nodejs": r"\b(node\.js|nodejs|express|nestjs|koa|fastify|npm|yarn|pnpm|pm2)\b",
        "frontend": r"\b(vue|vue\.js|vuejs|vue3|vue-router|pinia|nuxt|vitejs|vite|react|nextjs|next\.js|angular|webpack|svelte|sourcemap|source-map)\b|前端框架|源码映射",
        "go_dotnet": r"\b(golang|gin-gonic|asp\.net|dotnet|\.net|kestrel|ruby on rails|rails|rack)\b",
        "plugin": r"\b(wordpress|plugin|drupal|joomla|swagger|knife4j|phpmyadmin|grafana|jenkins)\b|插件|组件",
        "data": r"\b(mysql|postgresql|mariadb|redis|mongodb|memcached|sqlite|elasticsearch|kafka)\b",
        "sqli": r"\bsqli\b|sql[- ]?injection|SQL\s*注入|CWE-89\b",
        "xss": r"\bxss\b|cross[- ]site scripting|跨站脚本|跨站攻击|CWE-79\b",
        "cmdi": r"\b(rce|command injection|os command|remote code execution|code execution)\b|命令注入|远程代码执行|CWE-78\b",
        "traversal": r"\b(path traversal|directory traversal|dot-dot-slash)\b|路径穿越|目录遍历|CWE-22\b",
        "ssti": r"\b(ssti|csti|template injection|jinja2|thymeleaf|freemarker|velocity)\b|模板注入|CWE-1336\b",
        "deser": r"\b(deserializ\w*|unserialize|prototype pollution|__proto__|constructor\.prototype|pickle|yaml\.load|phar|fastjson|shiro)\b|反序列化|原型链污染|CWE-502\b|CWE-1321\b",
        "ssrf": r"\b(ssrf|server[- ]?side request forgery)\b|服务端请求伪造|CWE-918\b",
        "rfi": r"\b(rfi|lfi|remote file inclusion|local file inclusion|file inclusion)\b|文件包含|CWE-98\b",
        "download": r"\b(arbitrary file download|backup exposure|source code disclosure|\.sql\b|\.bak\b)\b|非法下载|备份泄露",
        "info_leak": r"\b(information disclosure|sensitive data exposure|server version|stack trace|directory listing|actuator)\b|信息泄露|信息暴露|CWE-200\b",
        "http_proto": r"\b(http request smuggling|crlf|http response splitting|trace method|protocol violation)\b|HTTP\s*协议|请求走私|CWE-444\b",
        "access": r"access control|authorization|authentication|privilege escalation|idor|ssrf|csrf|访问控制|越权|身份验证",
        "api": r"\b(api|graphql|restful|oauth|jwt|openapi)\b|接口安全",
    }.items()
}

TAGS = {k: v for _, _, tags in LAYERS for k, v in tags.items()}
LAYER_BY_TAG = {k: layer for layer, _, tags in LAYERS for k in tags}
LAYER_NAMES = {layer: title for layer, title, _ in LAYERS}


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


def tag_counts(db, project=""):
    where = ""
    args = []
    if project:
        where = "JOIN exposure e USING(ref) WHERE e.project=?"
        args.append(project)
    by_tag = {
        tag: n
        for tag, n in db.execute(
            f"SELECT t.tag, COUNT(DISTINCT t.ref) FROM intel_tags t {where} GROUP BY t.tag",
            args,
        )
    }
    by_layer = {}
    for layer, _, tags in LAYERS:
        placeholders = ",".join("?" for _ in tags)
        if project:
            cnt = db.execute(
                f"SELECT COUNT(DISTINCT t.ref) FROM intel_tags t JOIN exposure e USING(ref) WHERE e.project=? AND t.tag IN ({placeholders})",
                [project, *tags.keys()],
            ).fetchone()[0]
        else:
            cnt = db.execute(
                f"SELECT COUNT(DISTINCT ref) FROM intel_tags WHERE tag IN ({placeholders})",
                list(tags.keys()),
            ).fetchone()[0]
        by_layer[layer] = cnt
    return {"tags": by_tag, "layers": by_layer}


def layer_coverage(db, summary_rows, draft_cves=(), project=""):
    """Per-layer intel / payload / project-match summary for the scan page.

    ``summary_rows`` maps CVE id -> catalog.summary() row (needs ``approved``).
    ``draft_cves`` is the set of CVE ids with a pending import draft.

    Each layer reports, regardless of ``project``:
      ``library``       -- CVEs in the intel library classified into this layer
                           (the whole catalogued universe, usually hundreds).
      ``approved_cves`` / ``payloads`` -- of those, how many have an approved
                           (human-reviewed) detect payload, and how many payloads
                           -- this is probe-ready volume, gated by section 5.2.
      ``drafts``        -- CVEs in this layer awaiting import review.
    And, when ``project`` is given (else 0), scoped to that project's SBOM:
      ``matched``       -- CVEs in this layer matched to the project's assets
                           (exposure table); ``requests`` estimates probe volume
                           as approved-payloads x matched-assets. Both are 0 until
                           SBOM/exposure data exists for the project.
    """
    draft_cves = set(draft_cves)
    ref_layers = {}
    for ref, tag in db.execute("SELECT ref, tag FROM intel_tags"):
        layer = LAYER_BY_TAG.get(tag)
        if layer:
            ref_layers.setdefault(ref, set()).add(layer)
    exp_assets = {}
    if project:
        for ref, asset_id in db.execute(
            "SELECT ref, asset_id FROM exposure WHERE project=?", (project,)
        ):
            exp_assets.setdefault(ref, set()).add(asset_id)
    out = []
    for layer, name, _ in LAYERS:
        lib_refs = [r for r, ls in ref_layers.items() if layer in ls]
        matched = approved_cves = payloads = requests = drafts = 0
        for ref in lib_refs:
            if ref in draft_cves:
                drafts += 1
            assets = len(exp_assets.get(ref, ()))
            if assets:
                matched += 1
            approved = (summary_rows.get(ref) or {}).get("approved", 0) or 0
            if approved > 0:
                approved_cves += 1
                payloads += approved
                requests += approved * assets
        out.append(
            {
                "layer": layer,
                "name": name,
                "library": len(lib_refs),
                "matched": matched,
                "approved_cves": approved_cves,
                "payloads": payloads,
                "requests": requests,
                "drafts": drafts,
            }
        )
    return out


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
