"""Project-first domain enrollment. Only admins can approve a specific public origin."""

import ipaddress
import os
import re
from urllib.parse import urlsplit

from atlasec.core.db import asset_id, audit, clean, config, dump, health_path, now, rows, validate_asset


class InputError(ValueError):
    pass


def project_names(db, assets):
    result = {
        p["name"]: p
        for p in rows(
            db,
            "SELECT name,interval,created FROM projects ORDER BY created DESC,rowid DESC",
        )
    }
    for a in assets:
        name = a.get("project")
        if name:
            result.setdefault(name, {"name": name, "interval": 300, "created": None})
    return list(result.values())


def project_counts(db):
    """Projects with their number of targets, counted by SQLite.

    The home page only needs these numbers. No asset, observation or sample is loaded.
    """
    counts = {
        r[0]: dict(targets=r[1], total=r[2])
        for r in db.execute(
            """WITH conf AS (SELECT j.key AS id, j.value AS body
                 FROM (SELECT body FROM revisions ORDER BY id DESC LIMIT 1) r, json_each(r.body) j),
               scope AS (
                 SELECT json_extract(body,'$.project') AS project, json_extract(body,'$.enabled') AS enabled
                 FROM conf WHERE id LIKE 'a-%'
                 UNION ALL
                 SELECT COALESCE(json_extract(c.body,'$.project'),json_extract(o.body,'$.project')),
                        COALESCE(json_extract(c.body,'$.enabled'),json_extract(o.body,'$.enabled'))
                 FROM observations o LEFT JOIN conf c ON c.id=o.id WHERE o.id NOT LIKE 'a-%')
               SELECT COALESCE(project,''),SUM(COALESCE(enabled,1)!=0),COUNT(*) FROM scope GROUP BY 1"""
        )
    }
    names = project_names(db, [dict(project=name) for name in counts])
    none = dict(targets=0, total=0)
    return [dict(p, **counts.get(p["name"], none)) for p in names], counts.get("", none)["targets"]


def title(raw):
    if (
        not isinstance(raw, str)
        or not raw.strip()
        or len(raw.strip()) > 100
        or clean(raw, 100) != raw.strip()
    ):
        raise InputError("项目名称需为 1 至 100 个普通字符")
    return raw.strip()


def normalize(value):
    if not value or re.search(r"[\s@?#\\%]", value):
        raise ValueError()
    parsed = urlsplit(value if "://" in value else "https://" + value)
    host = (parsed.hostname or "").rstrip(".").encode("idna").decode("ascii").lower()
    if (
        parsed.scheme not in ("https", "http")
        or parsed.path not in ("", "/")
        or parsed.netloc.endswith(":")
        or parsed.port not in (None, 443 if parsed.scheme == "https" else 80)
        or len(host) > 253
        or "." not in host
        or host.endswith((".local", ".internal", ".localhost", ".lan"))
        or not re.search(r"\.[a-z][a-z0-9-]*$", host)
        or not all(
            re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
            for label in host.split(".")
        )
    ):
        raise ValueError()
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return parsed.scheme + "://" + host + "/"
    raise ValueError()


def parse_domains(text, note):
    if not isinstance(text, str) or not isinstance(note, str) or len(note) > 100:
        raise InputError("请输入域名，备注不超过 100 个字符")
    lines = [(i, s.strip()) for i, s in enumerate(text.splitlines(), 1) if s.strip()]
    if not 1 <= len(lines) <= 500:
        raise InputError("每次可导入 1–500 行域名")
    result = {}
    errors = []
    for i, line in lines:
        parts = re.split(r"[\s,，]+", line, maxsplit=1)
        try:
            target = normalize(parts[0])
            memo = parts[1].strip() if len(parts) == 2 else note.strip()
            if len(memo) > 100:
                raise ValueError()
            result.setdefault(target, clean(memo, 100))
        except (ValueError, UnicodeError):
            errors.append(str(i))
    if errors:
        raise InputError(
            "第 "
            + "、".join(errors[:12])
            + " 行无效。请填写完整域名，不带路径、参数或非标准端口，备注不超过 100 字。本次未保存。"
        )
    return result, len(lines) - len(result)


def commit(db, actor, assets, message):
    if len(assets) > 3000:
        raise InputError("超过本机 3000 条配置上限")
    rev = db.execute(
        "INSERT INTO revisions(ts,actor,body) VALUES(?,?,?)",
        (now(), actor, dump(assets)),
    ).lastrowid
    audit(db, actor, f"v{rev} · {message}")
    return rev


def project(db, actor, b):
    name = title(b.get("project"))
    interval = b.get("interval", 300)
    if interval not in (60, 300, 900, 1800, 3600, 21600, 86400):
        raise InputError("请选择有效周期")
    rev, assets = config(db)
    exists = db.execute("SELECT 1 FROM projects WHERE name=?", (name,)).fetchone()
    if exists and not b.get("edit"):
        raise InputError("该项目已存在，请直接选择")
    db.execute(
        """INSERT INTO projects VALUES(?,?,?,?) ON CONFLICT(name)
       DO UPDATE SET interval=excluded.interval""",
        (name, interval, now(), actor),
    )
    changed = False
    for a in assets.values():
        if a.get("managed") and a["project"] == name and a["interval"] != interval:
            a["interval"] = interval
            changed = True
    if changed:
        rev = commit(db, actor, assets, "调整项目检查周期 " + name)
    else:
        audit(db, actor, ("设置" if exists else "创建") + "项目 " + name)
    return {"project": name, "revision": rev}


def health_url(asset):
    return asset["target"].rstrip("/") + health_path(asset.get("health_path", "/"))


def grant_matches(grant, asset):
    try:
        return bool(grant and grant == (asset["project"], health_url(asset)))
    except (KeyError, ValueError, AttributeError):
        return False


def grants(db):
    return {key: (project, target) for key, project, target in
            db.execute("SELECT asset_id,project,target FROM site_grants")}


def allowed(db, key, a):
    row = db.execute("SELECT project,target FROM site_grants WHERE asset_id=?", (key,)).fetchone()
    return grant_matches(tuple(row) if row else None, a)


def web_enabled():
    return os.getenv("ATLAS_SITE_CHECKS") == "1"


def enroll(db, actor, admin, b):
    name = title(b.get("project"))
    if "authorize" in b and type(b["authorize"]) is not bool:
        raise InputError("授权选项必须为布尔值")
    if b.get("authorize") is True and not admin:
        raise InputError("仅管理员可授权定期检查")
    rev, assets = config(db)
    if b.get("revision") != rev:
        raise InputError("资产已更新，请刷新后重新提交")
    p = db.execute("SELECT interval FROM projects WHERE name=?", (name,)).fetchone()
    if not p:
        known = any(a.get("project") == name for a in assets.values())
        if not known and not b.get("create"):
            known = any(
                r[0] == name
                for r in db.execute(
                    "SELECT json_extract(body,'$.project') FROM observations WHERE id LIKE 'p-%'"
                )
            )
            if not known:
                raise InputError("请先新建或选择项目")
        db.execute("INSERT INTO projects VALUES(?,?,?,?)", (name, 300, now(), actor))
    existing = {}
    for key, a in assets.items():
        if not key.startswith("a-") or a["project"] != name:
            continue
        try:
            existing[normalize(a["target"])] = key
        except ValueError:
            continue
    key = b.get("id")
    skipped = 0
    try:
        path = health_path(b.get("health_path", "/"))
    except ValueError as exc:
        raise InputError(str(exc)) from exc
    if "ids" in b:
        ids = b["ids"]
        if (
            not admin
            or not isinstance(b.get("authorize"), bool)
            or not isinstance(ids, list)
            or not 1 <= len(ids) <= 500
            or any(
                not isinstance(k, str)
                or not assets.get(k, {}).get("managed")
                or assets[k]["project"] != name
                for k in ids
            )
        ):
            raise InputError("请选择同一项目中 1 至 500 个域名，由管理员确认")
        changed = set(ids)
    elif key:
        a = assets.get(key)
        if not a or not a.get("managed") or a["project"] != name:
            raise InputError("该域名不属于所选项目")
        note = b.get("note", a.get("name", ""))
        if not isinstance(note, str) or len(note) > 100:
            raise InputError("备注不超过 100 个字符")
        a["name"] = clean(note, 100)
        changed = {key}
    else:
        targets, skipped = parse_domains(b.get("domains"), b.get("note", ""))
        changed = set()
        for target, note in targets.items():
            if target in existing:
                skipped += 1
                continue
            a = validate_asset(
                {
                    "target": target,
                    "health_path": path,
                    "name": note,
                    "kind": "http",
                    "project": name,
                    "category": "域名监控",
                    "interval": p[0] if p else 300,
                },
                managed=True,
            )
            k = asset_id(a)
            assets[k] = a
            changed.add(k)
        if not changed:
            raise InputError("所选项目已包含这些域名，未重复添加")
    authorize = b.get("authorize")
    if (key or "ids" in b) and "health_path" in b:
        for k in changed:
            a = assets[k]
            if path == a.get("health_path", "/"):
                continue
            if allowed(db, k, a):
                if not admin:
                    raise InputError("已授权域名的健康检查路径需由管理员修改")
                if authorize is None:
                    authorize = True
            a["health_path"] = path
            db.execute("DELETE FROM observations WHERE id=?", (k,))
            db.execute("UPDATE request_log SET closed=-1 WHERE asset_id=? AND closed=0", (k,))
            # Two failures on different endpoints must not combine into a new incident.
            db.execute("UPDATE conditions SET n=0 WHERE id IN (?,?)", (k + "/availability", k + "/baseline"))
    if admin and authorize is not None:
        for k in changed:
            a = assets[k]
            if authorize:
                db.execute(
                    "INSERT OR REPLACE INTO site_grants VALUES(?,?,?,?,?)",
                    (k, name, health_url(a), actor, now()),
                )
            else:
                db.execute("DELETE FROM site_grants WHERE asset_id=?", (k,))
                db.execute("DELETE FROM observations WHERE id=?", (k,))
                db.execute("DELETE FROM conditions WHERE id LIKE ?", (k + "/%",))
    count = len(changed)
    message = (
        "修改域名" if key or "ids" in b else "导入域名"
    ) + f" · {name} · {count} 条"
    if admin and authorize is not None:
        message += " · " + ("授权健康检查" if authorize else "仅登记")
    if "health_path" in b:
        message += f" · 健康检查 {path}"
    rev = commit(db, actor, assets, message)
    return {
        "project": name,
        "count": count,
        "ids": sorted(changed),
        "skipped": skipped,
        "revision": rev,
    }
