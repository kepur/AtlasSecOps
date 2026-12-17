"""SBOM / software inventory management and explainable CVE matching (AT-07)."""

import json
import re

from atlasec.modules.assets.projects import InputError
from atlasec.core.db import audit, clean, merged, now, rows

VER_RE = re.compile(r"(\d+(?:\.\d+){1,4})")
RANGE_PART_RE = re.compile(r"(<=|>=|<|>|==|=)\s*(\d+(?:\.\d+){1,4})")
ECOSYSTEM_ALIASES = {
    "npm": ("npm", "nodejs", "node", "js", "frontend", "vue", "react"),
    "pypi": ("pypi", "python", "pip"),
    "packagist": ("packagist", "composer", "php"),
    "maven": ("maven", "java", "gradle"),
    "golang": ("golang", "go"),
}
PRODUCT_ALIASES = {
    "@vue/runtime-core": ("@vue/runtime-core", "vue", "vue3", "vue.js"),
    "@vue/compiler-sfc": ("@vue/compiler-sfc", "vue", "vue3", "vue.js"),
    "vue": ("vue", "vue3", "vue.js"),
    "laravel/framework": ("laravel/framework", "laravel"),
    "topthink/framework": ("topthink/framework", "thinkphp"),
    "symfony/http-foundation": ("symfony/http-foundation", "symfony"),
    "symfony/http-kernel": ("symfony/http-kernel", "symfony"),
}


def _norm_ecosystem(raw: str) -> str:
    s = (raw or "").strip().lower()
    if s.startswith("pkg:"):
        s = s[4:].split("/", 1)[0]
    for eco, aliases in ECOSYSTEM_ALIASES.items():
        if s == eco or s in aliases:
            return eco
    return s


def _purl_ecosystem(purl: str) -> str:
    if isinstance(purl, str) and purl.lower().startswith("pkg:"):
        return _norm_ecosystem(purl[4:].split("/", 1)[0])
    return ""


def _bulletins_ecosystems(text: str) -> set[str]:
    low = text.lower()
    found = set()
    if re.search(r"\b(npm|vue|react|vite|nuxt|next\.js|nextjs|node\.js|nodejs|express|webpack)\b", low):
        found.add("npm")
    if re.search(r"\b(pypi|python|django|flask|fastapi|jinja2|werkzeug|starlette|uvicorn|gunicorn)\b", low):
        found.add("pypi")
    if re.search(r"\b(php|laravel|thinkphp|symfony|composer|twig|blade)\b", low):
        found.add("packagist")
    if re.search(r"\b(java|spring|maven|struts|log4j|tomcat|fastjson|shiro)\b", low):
        found.add("maven")
    return found


def _name_candidates(name: str) -> list[str]:
    cname = name.strip().lower()
    if not cname:
        return []
    out = [cname]
    for alias in PRODUCT_ALIASES.get(cname, ()):
        if alias not in out:
            out.append(alias)
    if "/" in cname and not cname.startswith("@"):
        vendor, pkg = cname.split("/", 1)
        if vendor and vendor not in ("framework", "core", "bundle") and vendor not in out:
            out.append(vendor)
        if pkg and pkg not in ("framework", "core", "client", "server") and pkg not in out:
            out.append(pkg)
    return out


def _ver_tuple(raw: str):
    if not raw:
        return None
    m = VER_RE.search(raw.strip())
    if not m:
        return None
    return tuple(int(x) for x in m.group(1).split("."))


def _cmp_ver(a: tuple[int, ...], b: tuple[int, ...]) -> int:
    n = max(len(a), len(b))
    pa = a + (0,) * (n - len(a))
    pb = b + (0,) * (n - len(b))
    return -1 if pa < pb else (1 if pa > pb else 0)


def _check_range(ver: tuple[int, ...], expr: str):
    parts = RANGE_PART_RE.findall(expr)
    if not parts:
        return None
    for op, target_str in parts:
        target = tuple(int(x) for x in target_str.split("."))
        c = _cmp_ver(ver, target)
        ok = (
            (op == "<" and c < 0)
            or (op == "<=" and c <= 0)
            or (op == ">" and c > 0)
            or (op == ">=" and c >= 0)
            or (op in ("=", "==") and c == 0)
        )
        if not ok:
            return False
    return True


def _extract_conditions(b: dict):
    explicit_range = (b.get("affected_range") or "").strip()
    fixed = (b.get("fixed_version") or "").strip()
    source = "explicit"
    if not explicit_range and not fixed:
        text = " ".join(
            str(b.get(k) or "") for k in ("fix", "title", "kev_action", "nvd_title")
        )
        m_fix = re.search(
            r"(?:fixed\s+in|upgrade\s+to|update\s+to|升级至|修复版本[：:\s]*)\s*v?(\d+(?:\.\d+){1,3})",
            text,
            re.I,
        )
        if m_fix:
            fixed = m_fix.group(1)
            source = "advisory_text"
        m_before = re.search(
            r"(?:before|prior\s+to|低于|早于|<)\s*v?(\d+(?:\.\d+){1,3})",
            text,
            re.I,
        )
        if m_before:
            explicit_range = f"< {m_before.group(1)}"
            source = "advisory_text"
    return explicit_range, fixed, source


def parse_sbom_input(b: dict):
    if isinstance(b.get("name"), str) and b["name"].strip():
        return [
            {
                "name": clean(b["name"], 100),
                "version": clean(b.get("version", ""), 60),
                "ecosystem": clean(b.get("ecosystem", ""), 40),
                "patch_note": clean(b.get("patch_note", ""), 200),
                "source": "manual",
            }
        ]
    raw = b.get("text", "")
    if not isinstance(raw, str) or not raw.strip():
        raise InputError("请输入组件名称或粘贴 SBOM 清单（CycloneDX / SPDX / package.json / composer.json / requirements.txt / 文本列表）")
    if len(raw) > 500000:
        raise InputError("SBOM 内容不能超过 500 KB")
    text = raw.strip()
    items = []
    if text.startswith("{"):
        try:
            doc = json.loads(text)
        except json.JSONDecodeError as exc:
            raise InputError("SBOM JSON 格式无效") from exc
        if not isinstance(doc, dict):
            raise InputError("SBOM JSON 须为对象")
        if isinstance(doc.get("components"), list):
            for c in doc["components"][:500]:
                if isinstance(c, dict) and c.get("name"):
                    eco = _purl_ecosystem(c.get("purl") or "") or _norm_ecosystem(str(c.get("type") or ""))
                    items.append(
                        {
                            "name": clean(str(c["name"]), 100),
                            "version": clean(str(c.get("version") or ""), 60),
                            "ecosystem": clean(eco, 40),
                            "patch_note": "",
                            "source": "cyclonedx",
                        }
                    )
        elif isinstance(doc.get("packages"), list):
            for p in doc["packages"][:500]:
                if isinstance(p, dict) and p.get("name"):
                    items.append(
                        {
                            "name": clean(str(p["name"]), 100),
                            "version": clean(str(p.get("versionInfo") or ""), 60),
                            "ecosystem": "spdx",
                            "patch_note": "",
                            "source": "spdx",
                        }
                    )
        elif isinstance(doc.get("dependencies"), dict) or isinstance(doc.get("devDependencies"), dict):
            for section in ("dependencies", "devDependencies", "peerDependencies"):
                deps = doc.get(section)
                if not isinstance(deps, dict):
                    continue
                for pkg, ver in list(deps.items())[:500]:
                    if not isinstance(pkg, str) or not pkg.strip():
                        continue
                    items.append(
                        {
                            "name": clean(pkg.strip(), 100),
                            "version": clean(str(ver or "").strip(), 60),
                            "ecosystem": "npm",
                            "patch_note": "",
                            "source": "package_json",
                        }
                    )
                    if len(items) >= 500:
                        break
        elif isinstance(doc.get("require"), dict) or isinstance(doc.get("require-dev"), dict):
            for section in ("require", "require-dev"):
                deps = doc.get(section)
                if not isinstance(deps, dict):
                    continue
                for pkg, ver in list(deps.items())[:500]:
                    if not isinstance(pkg, str) or not pkg.strip() or pkg.startswith("ext-"):
                        continue
                    items.append(
                        {
                            "name": clean(pkg.strip(), 100),
                            "version": clean(str(ver or "").strip(), 60),
                            "ecosystem": "packagist",
                            "patch_note": "",
                            "source": "composer_json",
                        }
                    )
                    if len(items) >= 500:
                        break
        else:
            raise InputError("未识别的 JSON 清单（支持 CycloneDX、SPDX、package.json、composer.json）")
    else:
        for line in text.splitlines()[:500]:
            s = line.strip()
            if not s or s.startswith(("#", "-", "--")):
                continue
            patch = ""
            if "#" in s:
                s, patch = s.split("#", 1)
                s, patch = s.strip(), clean(patch.strip(), 200)
            s = s.split(";", 1)[0].strip()
            eco = ""
            if s.startswith("@") and "@" in s[1:]:
                name, ver = s.rsplit("@", 1)
                eco = "npm"
            elif "@" in s and not s.startswith("@"):
                name, ver = s.rsplit("@", 1)
            elif any(op in s for op in ("==", "~=", ">=", "<=")):
                m_pip = re.match(r"^([a-zA-Z0-9_.-]+)(?:\[[^\]]+\])?\s*(?:==|~=|>=|<=)\s*([^,\s]+)", s)
                if m_pip:
                    name, ver = m_pip.group(1), m_pip.group(2)
                    eco = "pypi"
                else:
                    parts = s.split()
                    name = parts[0]
                    ver = parts[1] if len(parts) > 1 else ""
            else:
                parts = s.split()
                name = parts[0]
                ver = parts[1] if len(parts) > 1 else ""
            name = re.sub(r"\[[^\]]+\]$", "", name.strip())
            if not name:
                continue
            items.append(
                {
                    "name": clean(name, 100),
                    "version": clean(ver.strip(), 60),
                    "ecosystem": eco,
                    "patch_note": patch,
                    "source": "sbom_text",
                }
            )
    if not items:
        raise InputError("未能解析出有效软件组件")
    return items


def save_components(db, actor: str, b: dict):
    if b.get("delete"):
        cid = int(b["delete"])
        if not db.execute("DELETE FROM components WHERE id=?", (cid,)).rowcount:
            raise InputError("组件记录不存在")
        audit(db, actor, f"删除 SBOM 组件 #{cid}")
        return {"ok": True, "deleted": cid}

    asset_id = b.get("asset_id", "")
    assets = {a["id"]: a for a in merged(db)}
    a = assets.get(asset_id)
    if not a:
        raise InputError("请选择已登记的目标资产")
    items = parse_sbom_input(b)
    ts = now()
    saved = 0
    for it in items:
        db.execute(
            """INSERT INTO components(asset_id,project,target,name,version,ecosystem,patch_note,source,actor,ts)
               VALUES(?,?,?,?,?,?,?,?,?,?)
               ON CONFLICT(asset_id,name,version) DO UPDATE SET
               ecosystem=coalesce(nullif(excluded.ecosystem,''),ecosystem),
               patch_note=coalesce(nullif(excluded.patch_note,''),patch_note),
               source=excluded.source, actor=excluded.actor, ts=excluded.ts""",
            (
                asset_id,
                a.get("project") or "未分组",
                a["target"],
                it["name"],
                it["version"],
                it["ecosystem"],
                it["patch_note"],
                it["source"],
                actor,
                ts,
            ),
        )
        saved += 1
    audit(db, actor, f"更新资产组件清单 {a['target']} · {saved} 项")
    return {"ok": True, "saved": saved}


# ── 扫描指纹 → SBOM 自动发现（AT：SBOM 应"扫出来"而非手填）────────────────────
# 基线扫描已会探测组件清单（composer.json/package.json/requirements.txt/installed.json）
# 与版本泄露头（Server / X-Powered-By）。这里把"探到的清单/版本"解析成结构化组件，
# 入 components 表并匹配情报；仅对高置信（affected，组件名命中且版本落在受影响范围）
# 写 exposure 的 suspected 候选（§6：机器只产候选，人工复核后方可 confirmed）。
_SERVER_VER_RE = re.compile(r"([A-Za-z][A-Za-z0-9_.+-]*)/(\d+(?:\.\d+)+)")
_CONFIRMED_STATES = ("confirmed", "mitigated", "fixed")


def _components_from_banner(header, source):
    out = []
    for name, ver in _SERVER_VER_RE.findall(header or "")[:10]:
        out.append(
            {"name": name.lower(), "version": ver, "ecosystem": "", "patch_note": "", "source": source}
        )
    return out


def _components_from_installed_json(text):
    """composer 的 vendor/composer/installed.json：{"packages":[{name,version}]} 或顶层 list。"""
    try:
        doc = json.loads(text)
    except (json.JSONDecodeError, ValueError, RecursionError):
        return []
    pkgs = doc.get("packages") if isinstance(doc, dict) else (doc if isinstance(doc, list) else [])
    out = []
    for p in (pkgs or [])[:500]:
        if isinstance(p, dict) and p.get("name"):
            out.append(
                {
                    "name": clean(str(p["name"]), 100),
                    "version": clean(str(p.get("version") or ""), 60),
                    "ecosystem": "packagist",
                    "patch_note": "",
                    "source": "scan:installed.json",
                }
            )
    return out


def components_from_scan(manifests, headers):
    """把扫描捕获的清单 body 与版本头解析成组件列表（去重，**不保留原始 body**）。

    manifests: [{"path":.., "body":..}]；headers: {"server":.., "powered":..}。
    供 baseline 在扫描进程内就地调用——body 只在内存中解析，不写库、不入 result。
    """
    items = {}

    def add(c):
        name = (c.get("name") or "").strip()
        if not name:
            return
        items.setdefault((name.lower(), (c.get("version") or "").strip()), c)

    for m in manifests or []:
        path = m.get("path", "")
        body = (m.get("body") or "").strip() if isinstance(m.get("body"), str) else ""
        if not body:
            continue
        try:
            if path.endswith("/installed.json"):
                parsed = _components_from_installed_json(body)
            elif path.endswith(".json"):
                # 按路径定解析器：.json 只当 JSON 解析，不回退文本（避免把 HTML/垃圾响应误解析）
                parsed = (
                    [dict(c, source="scan:" + path) for c in parse_sbom_input({"text": body})]
                    if body.startswith("{")
                    else []
                )
            else:  # requirements.txt 等文本清单
                parsed = [dict(c, source="scan:" + path) for c in parse_sbom_input({"text": body})]
        except Exception:  # noqa: BLE001 - 解析不可信响应体不得影响扫描
            parsed = []
        for c in parsed:
            add(c)
    for c in _components_from_banner(headers.get("server", ""), "scan:Server"):
        add(c)
    for c in _components_from_banner(headers.get("powered", ""), "scan:X-Powered-By"):
        add(c)
    return list(items.values())


def _map_severity(label):
    return {"critical": "critical", "high": "critical", "medium": "warning"}.get(label, "info")


def discover(db, project, asset_id, components, actor="scanner"):
    """扫描发现落库：组件入 components 表 → 匹配情报 → 高置信写 suspected 候选 + 告警。

    仅写 verdict=affected（组件名命中公告且精确版本落在受影响范围）的候选；已被人工判定为
    confirmed/mitigated/fixed 的 exposure 不回退。返回 {components, candidates}。
    """
    if not components:
        return {"components": 0, "candidates": 0}
    asset = {a["id"]: a for a in merged(db)}.get(asset_id)
    if not asset:
        return {"components": 0, "candidates": 0}
    proj = asset.get("project") or project or "未分组"
    target = asset["target"]
    ts = now()
    saved = 0
    for c in components[:500]:
        db.execute(
            """INSERT INTO components(asset_id,project,target,name,version,ecosystem,patch_note,source,actor,ts)
               VALUES(?,?,?,?,?,?,?,?,?,?)
               ON CONFLICT(asset_id,name,version) DO UPDATE SET
               ecosystem=coalesce(nullif(excluded.ecosystem,''),ecosystem),
               source=excluded.source, actor=excluded.actor, ts=excluded.ts""",
            (
                asset_id, proj, target,
                clean(str(c.get("name", "")), 100), clean(str(c.get("version", "")), 60),
                clean(str(c.get("ecosystem", "")), 40), clean(str(c.get("patch_note", "")), 200),
                clean(str(c.get("source", "scan")), 40), actor, ts,
            ),
        )
        saved += 1
    from atlasec.core import taxonomy as layers

    matches = [m for m in evaluate(db, proj, asset_id)["matches"] if m["verdict"] == "affected"]
    written = []
    for m in matches:
        row = db.execute(
            "SELECT status FROM exposure WHERE ref=? AND asset_id=? AND component=?",
            (m["ref"], asset_id, m["component"]),
        ).fetchone()
        if row and row["status"] in _CONFIRMED_STATES:
            continue  # 人工已判定，不回退为候选
        evid = clean(
            f"扫描发现 {m['component']} {m['actual_version']} 疑似受影响："
            f"{m.get('title') or m['ref']}（{m.get('severityLabel') or ''}）；修复条件 {m['advisory_condition']}",
            400,
        )
        db.execute(
            """INSERT INTO exposure(ref,asset_id,component,project,target,status,severity,evidence,owner,updated)
               VALUES(?,?,?,?,?,'suspected',?,?,'',?)
               ON CONFLICT(ref,asset_id,component) DO UPDATE SET
               status=CASE WHEN exposure.status IN('confirmed','mitigated','fixed') THEN exposure.status ELSE 'suspected' END,
               severity=excluded.severity,evidence=excluded.evidence,updated=excluded.updated,
               project=excluded.project,target=excluded.target""",
            (m["ref"], asset_id, m["component"], proj, target, _map_severity(m["severity"]), evid, ts),
        )
        layers.classify(db, m["ref"])
        written.append(m)
    if written:
        audit(db, actor, f"SBOM 扫描发现 {proj}/{target}：组件 {saved} 项，疑似受影响候选 {len(written)} 项（待复核）")
        try:
            from atlasec.modules.notify import notifications

            for m in written[:50]:
                notifications.alert_candidate(
                    db,
                    source="sbom-scan",
                    project=proj,
                    target=target,
                    category="sbom-exposure",
                    fingerprint=f"sbom:{m['ref']}:{asset_id}:{m['component']}",
                    summary=f"{m['component']} {m['actual_version']} 疑似受影响：{m.get('title') or m['ref']}"
                    f"（{m.get('severityLabel') or ''}，扫描发现待复核）",
                    severity="high" if _map_severity(m["severity"]) == "critical" else "medium",
                )
        except Exception:  # noqa: BLE001 - 告警失败不得影响扫描落库
            pass
    return {"components": saved, "candidates": len(written)}


def list_components(db, project="", asset_id=""):
    where = "WHERE 1"
    args = []
    if project:
        where += " AND project=?"
        args.append(project)
    if asset_id:
        where += " AND asset_id=?"
        args.append(asset_id)
    return rows(db, f"SELECT * FROM components {where} ORDER BY project,target,name,version", args)


def evaluate(db, project="", asset_id="", persist=False):
    from atlasec.modules.delivery import intel_explain

    assets = [
        a
        for a in merged(db)
        if (not project or a.get("project") == project)
        and (not asset_id or a["id"] == asset_id)
    ]
    assets_by_id = {a["id"]: a for a in assets}
    comps = list_components(db, project, asset_id)
    bulletins = rows(db, "SELECT * FROM intel WHERE withdrawn=0 ORDER BY updated DESC LIMIT 500")
    total_bulletins = db.execute("SELECT COUNT(*) FROM intel WHERE withdrawn=0").fetchone()[0]
    confirmed_exp = db.execute(
        "SELECT COUNT(*) FROM exposure WHERE status='confirmed'"
        + (" AND project=?" if project else ""),
        (project,) if project else (),
    ).fetchone()[0]
    exposures = {
        (r["ref"], r["asset_id"], r["component"]): dict(r)
        for r in db.execute("SELECT * FROM exposure")
    }
    dispositions = {
        r["finding_key"]: dict(r) for r in db.execute("SELECT * FROM dispositions")
    }

    # Pre-compile name regex per component candidate alias
    comp_regex = {}
    for c in comps:
        for alias in _name_candidates(c["name"]):
            if alias not in comp_regex:
                comp_regex[alias] = re.compile(rf"(?<![a-z0-9]){re.escape(alias)}(?![a-z0-9])", re.I)

    matches = []
    for b in bulletins:
        text = " ".join(str(b.get(k) or "") for k in ("title", "kev_title", "nvd_title"))
        b_ecosystems = _bulletins_ecosystems(text)
        explicit_range, fixed, cond_src = _extract_conditions(b)
        cond_label = explicit_range or (f"< {fixed} (修复版本 {fixed})" if fixed else "未提供版本范围")
        fixed_t = _ver_tuple(fixed)
        cvss = intel_explain.cvss_detail(b)
        for c in comps:
            c_eco = _norm_ecosystem(c.get("ecosystem", ""))
            if c_eco in ECOSYSTEM_ALIASES and b_ecosystems and c_eco not in b_ecosystems:
                continue
            hit_alias = ""
            for alias in _name_candidates(c["name"]):
                pat = comp_regex.get(alias)
                if pat and pat.search(text):
                    hit_alias = alias
                    break
            if not hit_alias:
                continue
            actual_ver = c["version"].strip()
            actual_t = _ver_tuple(actual_ver)
            hit_note = f"{c['name']}" + (f" (映射 {hit_alias})" if hit_alias != c["name"].strip().lower() else "")
            matched_reasons = [f"组件名命中公告：{hit_note}"]
            excluded_reasons = []
            unknown_reasons = []

            if c["patch_note"]:
                excluded_reasons.append(f"已登记发行版/运维补丁：{c['patch_note']}")

            if actual_t is None:
                unknown_reasons.append("组件缺少精确版本号，无法仅凭名称确认漏洞")
            else:
                if fixed_t is not None:
                    if _cmp_ver(actual_t, fixed_t) >= 0:
                        excluded_reasons.append(f"当前版本 {actual_ver} >= 修复版本 {fixed}")
                    else:
                        matched_reasons.append(f"当前版本 {actual_ver} < 修复版本 {fixed}")
                if explicit_range:
                    in_range = _check_range(actual_t, explicit_range)
                    if in_range is True:
                        matched_reasons.append(f"满足受影响版本范围 ({explicit_range})")
                    elif in_range is False:
                        excluded_reasons.append(f"当前版本 {actual_ver} 不在受影响范围 ({explicit_range})")
                if fixed_t is None and not explicit_range:
                    unknown_reasons.append("公告缺少结构化受影响版本范围，不可仅凭关键词确认")

            if excluded_reasons:
                verdict = "excluded"
            elif actual_t is not None and (fixed_t is not None or explicit_range) and len(matched_reasons) >= 2:
                verdict = "affected"
            else:
                verdict = "unknown"

            exposure = exposures.get((b["ref"], c["asset_id"], c["name"]))
            disposition = (
                dispositions.get(f"exposure:{b['ref']}:{c['asset_id']}:{c['name']}")
                or dispositions.get(f"sbom:{c['asset_id']}:{c['name']}")
                or dispositions.get(f"cve:{b['ref']}:{c['asset_id']}")
            )
            priority = intel_explain.priority_factors(
                b,
                {
                    "verdict": verdict,
                    "condition_source": cond_src,
                    "patch_note": c.get("patch_note", ""),
                },
                assets_by_id.get(c["asset_id"], {}),
                disposition,
                exposure,
            )
            matches.append(
                {
                    "ref": b["ref"],
                    "advisory_kind": "ADV" if str(b["ref"]).startswith("ADV-") else "CVE",
                    "title": b.get("title") or b.get("kev_title") or b.get("nvd_title") or b["ref"],
                    "cvss": b.get("cvss"),
                    "cvss_detail": cvss,
                    "severity": cvss["severity"],
                    "severityLabel": cvss["severityLabel"],
                    "kev_date": b.get("kev_date"),
                    "epss": b.get("epss"),
                    "epss_date": b.get("epss_date"),
                    "asset_id": c["asset_id"],
                    "project": c["project"],
                    "target": c["target"],
                    "component": c["name"],
                    "ecosystem": c_eco or c.get("ecosystem") or "",
                    "actual_version": actual_ver or "未知",
                    "advisory_condition": cond_label,
                    "condition_source": cond_src,
                    "verdict": verdict,
                    "matched_reasons": matched_reasons,
                    "excluded_reasons": excluded_reasons,
                    "unknown_reasons": unknown_reasons,
                    "priority": priority,
                    "owner": priority["factors"]["owner"],
                    "disposition": (disposition or {}).get("state", ""),
                    "patch_note": c.get("patch_note", ""),
                }
            )

    matches.sort(key=lambda m: (-m["priority"]["score"], m["ref"], m["component"]))
    assets_with_sbom = len({c["asset_id"] for c in comps})
    eco_counts = {}
    for c in comps:
        ek = _norm_ecosystem(c.get("ecosystem", "")) or "other"
        eco_counts[ek] = eco_counts.get(ek, 0) + 1
    custom = intel_explain.custom_findings(db, project, asset_id)
    summary = {
        "totalBulletins": total_bulletins,
        "totalAssets": len(assets),
        "assetsWithSbom": assets_with_sbom,
        "missingInventoryAssets": max(0, len(assets) - assets_with_sbom),
        "identifiedComponents": len(comps),
        "versionedComponents": sum(1 for c in comps if _ver_tuple(c["version"]) is not None),
        "candidateMatches": len(matches),
        "affectedCount": sum(1 for m in matches if m["verdict"] == "affected"),
        "excludedCount": sum(1 for m in matches if m["verdict"] == "excluded"),
        "unknownCount": sum(1 for m in matches if m["verdict"] == "unknown"),
        "confirmedExposureCount": confirmed_exp,
        "unratedCount": sum(1 for m in matches if not m["cvss_detail"]["rated"]),
        "kevCount": sum(1 for m in matches if m.get("kev_date")),
        "advisoriesWithoutCve": len({m["ref"] for m in matches if m["advisory_kind"] == "ADV"}),
        "customPolicyFindings": len(custom),
        "ecosystemBreakdown": eco_counts,
    }
    result = {
        "components": comps,
        "matches": matches[:200],
        "customFindings": custom,
        "summary": summary,
    }
    result["explanation"] = intel_explain.explanation(
        db, project, asset_id, result, matches, comps, assets
    )
    result["diff"] = intel_explain.apply_snapshot(
        db, project, asset_id, {"matches": matches, "summary": summary}, persist=persist
    )
    result["snapshot"] = {"persisted": bool(persist), "scope": {"project": project or "", "asset": asset_id or ""}}
    return result
