"""Import Nuclei / OWASP ZAP findings as sanitized, reviewable evidence.

Parsers intentionally keep only a small allowlist of fields. Raw requests,
responses, curl commands, attack strings and credentials are never persisted.
"""

import html
import json
import re
from urllib.parse import urlsplit

import atlasec.modules.assets.projects as projects
from atlasec.modules.assets.projects import InputError
from atlasec.core.db import audit, config, digest, dump, merged, now, rows

ENGINES = ("nuclei", "zap")
STATUSES = ("suspected", "confirmed", "dismissed")
TAGS = (
    ("SQL 注入", r"\bsqli\b|sql[- ]?injection|SQL\s*注入|cwe[- ]?89\b"),
    ("XSS", r"\bxss\b|cross[- ]?site[- ]?script|跨站脚本|cwe[- ]?79\b"),
    ("命令注入", r"command[- ]?injection|\bcmdi\b|\brce\b|remote code|代码执行|命令执行"),
    ("模板注入", r"\bssti\b|\bcsti\b|template[- ]?injection|模板注入"),
    ("反序列化/原型链", r"deserializ\w*|prototype[- ]?pollution|__proto__|unserialize|pickle|fastjson|shiro|反序列化|原型链"),
    ("路径遍历", r"\blfi\b|path[- ]?traversal|directory[- ]?traversal|local file|路径遍历|目录遍历"),
    ("SSRF", r"\bssrf\b|server[- ]?side request"),
    ("XXE", r"\bxxe\b|xml external entity"),
    ("开放重定向", r"open[- ]?redirect|开放重定向"),
    ("弱口令", r"default[- ]?login|weak password|弱口令|默认口令"),
    ("前端/SourceMap", r"source[- ]?map|\.map\b|webpack|vite|__nuxt__|__next_data__|vue|react|sri"),
    ("调试模式暴露", r"phpinfo|werkzeug|ignition|laravel[- ]?debug|django[- ]?debug|actuator|druid|swagger"),
    ("信息暴露", r"exposure|disclosure|敏感信息|信息泄露|备份文件"),
    ("配置错误", r"misconfig|配置错误|安全响应头"),
)
NUCLEI_SEVERITY = {
    "critical": "critical",
    "high": "critical",
    "medium": "warning",
    "low": "warning",
    "info": "info",
    "unknown": "info",
}
ZAP_SEVERITY = {
    "3": "critical",
    "2": "warning",
    "1": "info",
    "0": "info",
    "high": "critical",
    "medium": "warning",
    "low": "info",
    "informational": "info",
}
HTML_TAG = re.compile(r"<[^>]+>")
CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
HOST_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


def _text(value, limit=800):
    if value is None:
        return ""
    if not isinstance(value, (str, int, float)):
        value = json.dumps(value, ensure_ascii=False)
    value = CONTROL.sub(" ", str(value))
    value = HTML_TAG.sub(" ", html.unescape(value))
    value = re.sub(r"\s+", " ", value).strip()
    return value[:limit]


def _severity(engine, raw):
    key = str(raw or "").strip().lower()
    table = NUCLEI_SEVERITY if engine == "nuclei" else ZAP_SEVERITY
    if engine == "zap" and key.isdigit():
        return table.get(key, "info")
    for token in ("critical", "high", "medium", "low", "informational", "info"):
        if key.startswith(token):
            return table.get(token, "info")
    return table.get(key, "info")


def _category(tags, name, description):
    text = " ".join(
        [str(t) for t in tags] + [str(name or ""), str(description or "")]
    )
    for label, pattern in TAGS:
        if re.search(pattern, text, re.IGNORECASE):
            return label
    return "其他"


def _host(value):
    if not isinstance(value, str) or len(value) > 2048:
        return ""
    candidate = value.strip()
    if "://" not in candidate:
        candidate = "https://" + candidate
    try:
        parsed = urlsplit(candidate)
        host = (parsed.hostname or "").rstrip(".").lower()
    except ValueError:
        return ""
    if (
        not host
        or len(host) > 253
        or parsed.username
        or parsed.password
        or not all(HOST_LABEL.fullmatch(label) for label in host.split("."))
    ):
        return ""
    return host


def sanitize_url(value):
    """Keep only scheme, host and path. Query, fragment and credentials are dropped."""
    if not isinstance(value, str) or len(value) > 2048:
        return ""
    candidate = value.strip()
    if "://" not in candidate:
        candidate = "https://" + candidate
    try:
        parsed = urlsplit(candidate)
        host = _host(parsed.hostname or "")
        if not host or parsed.scheme not in ("http", "https"):
            return ""
        port = parsed.port
        netloc = host if port in (None, 80, 443) else f"{host}:{port}"
        path = parsed.path or "/"
        if len(path) > 400 or CONTROL.search(path):
            path = "/"
        return f"{parsed.scheme}://{netloc}{path}"[:500]
    except (ValueError, TypeError):
        return ""


def _tags(value):
    if isinstance(value, list):
        items = value
    elif isinstance(value, str):
        items = re.split(r"[,;\s]+", value)
    else:
        items = []
    result = []
    for item in items:
        text = _text(item, 40).lower()
        if text and text not in result:
            result.append(text)
        if len(result) >= 30:
            break
    return result


def _nuclei_records(content):
    if isinstance(content, str):
        text = content.strip()
        if not text:
            raise InputError("扫描结果为空")
        parsed = None
        try:
            parsed = json.loads(text)
        except ValueError:
            if text.startswith("["):
                raise InputError("Nuclei JSON 格式错误")
        if parsed is not None:
            items = parsed if isinstance(parsed, list) else [parsed]
        else:
            items = []
            for line in text.splitlines():
                if not line.strip():
                    continue
                try:
                    items.append(json.loads(line))
                except ValueError as exc:
                    raise InputError("Nuclei JSONL 格式错误") from exc
    elif isinstance(content, list):
        items = content
    elif isinstance(content, dict):
        items = [content]
    else:
        raise InputError("请提供 Nuclei JSONL 输出")
    if len(items) > 500:
        raise InputError("每次最多导入 500 条扫描结果")
    records = []
    for item in items:
        if not isinstance(item, dict):
            raise InputError("Nuclei 记录格式错误")
        rule = _text(
            item.get("template-id")
            or item.get("templateID")
            or item.get("template")
            or item.get("rule"),
            120,
        )
        info = item.get("info") if isinstance(item.get("info"), dict) else {}
        name = _text(info.get("name") or item.get("name") or rule, 160)
        if not rule and not name:
            continue
        raw_severity = _text(info.get("severity") or item.get("severity") or "info", 40)
        tags = _tags(info.get("tags"))
        description = _text(
            info.get("description") or info.get("remediation") or item.get("description"),
            800,
        )
        matched = item.get("matched-at") or item.get("matched") or item.get("host") or item.get("url")
        host = _host(matched)
        location = sanitize_url(matched) if host else ""
        parameter = _text(
            item.get("parameter") or item.get("param") or item.get("matcher-name"), 80
        )
        records.append(
            {
                "engine": "nuclei",
                "rule": rule or name,
                "name": name or rule,
                "severity": _severity("nuclei", raw_severity),
                "raw_severity": raw_severity,
                "category": _category(tags, name, description),
                "host": host,
                "location": location,
                "parameter": parameter,
                "evidence": description,
                "tags": tags,
            }
        )
    return records


def _zap_records(content):
    if isinstance(content, str):
        try:
            content = json.loads(content)
        except ValueError as exc:
            raise InputError("ZAP JSON 格式错误") from exc
    if not isinstance(content, dict):
        raise InputError("请提供 ZAP JSON 报告")
    sites = content.get("site")
    if sites is None:
        sites = [content]
    if not isinstance(sites, list) or len(sites) > 500:
        raise InputError("ZAP 报告格式错误")
    records = []
    for site in sites:
        if not isinstance(site, dict):
            raise InputError("ZAP 站点格式错误")
        alerts = site.get("alerts")
        if not isinstance(alerts, list):
            continue
        if len(alerts) > 500:
            raise InputError("每次最多导入 500 条扫描结果")
        for alert in alerts:
            if not isinstance(alert, dict):
                raise InputError("ZAP 告警格式错误")
            rule = _text(
                alert.get("pluginid")
                or alert.get("pluginId")
                or alert.get("alertRef")
                or alert.get("alert"),
                120,
            )
            name = _text(alert.get("alert") or alert.get("name") or rule, 160)
            raw_severity = _text(
                alert.get("riskdesc")
                or alert.get("risk")
                or alert.get("riskcode")
                or "0",
                40,
            )
            severity_key = (
                alert.get("riskcode")
                if alert.get("riskcode") is not None
                else raw_severity
            )
            description = _text(
                alert.get("desc")
                or alert.get("description")
                or alert.get("solution")
                or "",
                800,
            )
            instances = alert.get("instances")
            if not isinstance(instances, list) or not instances:
                instances = [alert]
            for instance in instances:
                if not isinstance(instance, dict):
                    continue
                target = (
                    instance.get("uri")
                    or instance.get("url")
                    or alert.get("url")
                    or alert.get("uri")
                    or site.get("@name")
                )
                host = _host(target)
                if not host:
                    continue
                evidence = _text(
                    instance.get("evidence") or description, 800
                )
                records.append(
                    {
                        "engine": "zap",
                        "rule": rule or name,
                        "name": name or rule,
                        "severity": _severity("zap", severity_key),
                        "raw_severity": raw_severity,
                        "category": _category(
                            [alert.get("tags"), alert.get("cweid"), alert.get("wascid")],
                            name,
                            description,
                        ),
                        "host": host,
                        "location": sanitize_url(target),
                        "parameter": _text(
                            instance.get("param") or alert.get("param"), 80
                        ),
                        "evidence": evidence,
                        "tags": [
                            t
                            for t in (
                                _text(alert.get("cweid"), 20),
                                _text(alert.get("wascid"), 20),
                                _text(alert.get("confidence"), 40),
                            )
                            if t
                        ],
                    }
                )
                if len(records) > 500:
                    raise InputError("每次最多导入 500 条扫描结果")
    return records


def parse(engine, content):
    if engine == "nuclei":
        return _nuclei_records(content)
    if engine == "zap":
        return _zap_records(content)
    raise InputError("仅支持 nuclei 或 zap 结果")


def ingest(db, actor, engine, content):
    records = parse(engine, content)
    _, assets = config(db)
    authorized = {
        a["id"]
        for a in merged(db)
        if a.get("managed")
        and a.get("enabled")
        and projects.allowed(db, a["id"], a)
    }
    by_host = {}
    for key in sorted(assets):
        asset = assets[key]
        if key not in authorized:
            continue
        host = _host(asset.get("target") or "")
        if host:
            by_host.setdefault(host, []).append((key, asset))
    accepted = updated = ignored = 0
    ts = now()
    for record in records:
        matches = by_host.get(record["host"]) or []
        if not matches:
            ignored += 1
            continue
        key, asset = matches[0]
        fingerprint = digest(
            dump(
                [
                    engine,
                    key,
                    record["rule"],
                    record["location"],
                    record["parameter"],
                ]
            )
        )
        existing = db.execute(
            "SELECT id FROM scanner_findings WHERE fingerprint=?", (fingerprint,)
        ).fetchone()
        if existing:
            db.execute(
                """UPDATE scanner_findings SET last_seen=?,name=?,severity=?,raw_severity=?,category=?,evidence=?,tags=?
                   WHERE id=?""",
                (
                    ts,
                    record["name"],
                    record["severity"],
                    record["raw_severity"],
                    record["category"],
                    record["evidence"],
                    dump(record["tags"]),
                    existing["id"],
                ),
            )
            updated += 1
        else:
            db.execute(
                """INSERT INTO scanner_findings(ts,engine,asset_id,project,target,fingerprint,rule,name,severity,raw_severity,category,location,parameter,evidence,tags,status,first_seen,last_seen,actor,reviewed_by,reviewed_ts)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,'suspected',?,?,?,'',0)""",
                (
                    ts,
                    engine,
                    key,
                    asset.get("project", ""),
                    asset.get("target", ""),
                    fingerprint,
                    record["rule"],
                    record["name"],
                    record["severity"],
                    record["raw_severity"],
                    record["category"],
                    record["location"],
                    record["parameter"],
                    record["evidence"],
                    dump(record["tags"]),
                    ts,
                    ts,
                    actor,
                ),
            )
            accepted += 1
    audit(
        db,
        actor,
        f"导入 {engine} 扫描结果：新增 {accepted}，更新 {updated}，忽略 {ignored}",
    )
    return {
        "engine": engine,
        "accepted": accepted,
        "updated": updated,
        "ignored": ignored,
        "total": len(records),
    }


def history(db, project="", asset=""):
    where = "1"
    params = []
    for field, value in (("project", project), ("asset_id", asset)):
        if value:
            where += " AND " + field + "=?"
            params.append(value)
    items = rows(
        db,
        f"""SELECT id,engine,asset_id,project,target,rule,name,severity,raw_severity,category,
        location,parameter,evidence,tags,status,first_seen,last_seen,reviewed_by,reviewed_ts
        FROM scanner_findings WHERE {where} ORDER BY last_seen DESC, id DESC LIMIT 200""",
        params,
    )
    for item in items:
        try:
            item["tags"] = json.loads(item["tags"] or "[]")
        except ValueError:
            item["tags"] = []
    return items


def review(db, actor, finding_id, status):
    if status not in STATUSES:
        raise InputError("无效的复核状态")
    if not isinstance(finding_id, int) or not db.execute(
        "SELECT 1 FROM scanner_findings WHERE id=?", (finding_id,)
    ).fetchone():
        raise InputError("扫描结果不存在")
    db.execute(
        "UPDATE scanner_findings SET status=?,reviewed_by=?,reviewed_ts=? WHERE id=?",
        (status, actor, now(), finding_id),
    )
    audit(db, actor, f"复核扫描结果 #{finding_id} → {status}")
    return {"ok": True, "id": finding_id, "status": status}


# Internal evidence sources (active probes, CVE combos, layered deep scans) feed
# the SAME review queue as imported scanners. v3 §5 principle: 任何机器判定都只是
# 候选证据（status='suspected'），必须经人工复核才可转为 confirmed（确认漏洞）。
INTERNAL_ENGINES = ("atlas-lab", "atlas-combo", "atlas-layer", "atlas-baseline")
INTERNAL_SEVERITY = {"risk": "critical", "review": "warning", "info": "info"}


def record_finding(
    db,
    engine,
    asset_id,
    project,
    target,
    rule,
    name,
    severity="warning",
    category="",
    location="",
    parameter="",
    evidence="",
    tags=None,
    raw_severity="",
    actor="atlas-probe",
):
    """Upsert one machine-produced finding as a reviewable candidate.

    Never flips an already-reviewed finding back to 'suspected': a human verdict
    (confirmed / dismissed) is sticky, only evidence/last_seen refresh on re-hit.
    Returns the finding id and whether it was newly created.
    """
    if engine not in INTERNAL_ENGINES and engine not in ENGINES:
        raise InputError("无效的证据来源")
    severity = INTERNAL_SEVERITY.get(severity, severity)
    if severity not in ("critical", "warning", "info"):
        severity = "warning"
    ts = now()
    fingerprint = digest(dump([engine, asset_id, rule, location, parameter]))
    row = db.execute(
        "SELECT id,status FROM scanner_findings WHERE fingerprint=?", (fingerprint,)
    ).fetchone()
    if row:
        db.execute(
            """UPDATE scanner_findings SET last_seen=?,name=?,severity=?,raw_severity=?,
               category=?,evidence=?,tags=? WHERE id=?""",
            (
                ts,
                _text(name, 200),
                severity,
                _text(raw_severity or severity, 40),
                _text(category, 80),
                _text(evidence, 800),
                dump(list(tags or [])),
                row["id"],
            ),
        )
        return {"id": row["id"], "created": False, "status": row["status"]}
    cur = db.execute(
        """INSERT INTO scanner_findings(ts,engine,asset_id,project,target,fingerprint,rule,name,
           severity,raw_severity,category,location,parameter,evidence,tags,status,first_seen,
           last_seen,actor,reviewed_by,reviewed_ts)
           VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,'suspected',?,?,?,'',0)""",
        (
            ts,
            engine,
            asset_id,
            project,
            target,
            fingerprint,
            _text(rule, 120),
            _text(name, 200),
            severity,
            _text(raw_severity or severity, 40),
            _text(category, 80),
            _text(location, 200),
            _text(parameter, 120),
            _text(evidence, 800),
            dump(list(tags or [])),
            ts,
            ts,
            actor,
        ),
    )
    return {"id": cur.lastrowid, "created": True, "status": "suspected"}


def review_summary(db, project="", asset=""):
    """Counts for the 漏洞复核 queue: candidates pending vs. confirmed vs. dismissed."""
    where = "1"
    params = []
    for field, value in (("project", project), ("asset_id", asset)):
        if value:
            where += " AND " + field + "=?"
            params.append(value)
    counts = {"suspected": 0, "confirmed": 0, "dismissed": 0}
    for status, n in db.execute(
        f"SELECT status,COUNT(*) FROM scanner_findings WHERE {where} GROUP BY status",
        params,
    ):
        counts[status] = n
    counts["total"] = sum(counts.values())
    return counts
