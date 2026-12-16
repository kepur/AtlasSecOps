"""SBOM / software inventory management and explainable CVE matching (AT-07)."""

import json
import re

from projects import InputError
from store import audit, clean, merged, now, rows

VER_RE = re.compile(r"(\d+(?:\.\d+){1,4})")
RANGE_PART_RE = re.compile(r"(<=|>=|<|>|==|=)\s*(\d+(?:\.\d+){1,4})")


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
        raise InputError("请输入组件名称或粘贴 SBOM 清单（CycloneDX / SPDX / 文本列表）")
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
                    items.append(
                        {
                            "name": clean(str(c["name"]), 100),
                            "version": clean(str(c.get("version") or ""), 60),
                            "ecosystem": clean(str(c.get("type") or c.get("purl") or ""), 40),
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
        else:
            raise InputError("未识别的 JSON SBOM（支持 CycloneDX components 或 SPDX packages）")
    else:
        for line in text.splitlines()[:500]:
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            patch = ""
            if "#" in s:
                s, patch = s.split("#", 1)
                s, patch = s.strip(), clean(patch.strip(), 200)
            if "@" in s and not s.startswith("@"):
                name, ver = s.rsplit("@", 1)
            elif "==" in s:
                name, ver = s.split("==", 1)
            else:
                parts = s.split()
                name = parts[0]
                ver = parts[1] if len(parts) > 1 else ""
            if not name.strip():
                continue
            items.append(
                {
                    "name": clean(name.strip(), 100),
                    "version": clean(ver.strip(), 60),
                    "ecosystem": "",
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


def evaluate(db, project="", asset_id=""):
    assets = [
        a
        for a in merged(db)
        if (not project or a.get("project") == project)
        and (not asset_id or a["id"] == asset_id)
    ]
    comps = list_components(db, project, asset_id)
    bulletins = rows(db, "SELECT * FROM intel WHERE withdrawn=0 ORDER BY updated DESC LIMIT 500")
    total_bulletins = db.execute("SELECT COUNT(*) FROM intel WHERE withdrawn=0").fetchone()[0]
    confirmed_exp = db.execute(
        "SELECT COUNT(*) FROM exposure WHERE status='confirmed'"
        + (" AND project=?" if project else ""),
        (project,) if project else (),
    ).fetchone()[0]

    # Pre-compile name regex per component
    comp_regex = {}
    for c in comps:
        cname = c["name"].strip().lower()
        if cname and cname not in comp_regex:
            comp_regex[cname] = re.compile(rf"(?<![a-z0-9]){re.escape(cname)}(?![a-z0-9])", re.I)

    matches = []
    for b in bulletins:
        text = " ".join(str(b.get(k) or "") for k in ("title", "kev_title", "nvd_title"))
        explicit_range, fixed, cond_src = _extract_conditions(b)
        cond_label = explicit_range or (f"< {fixed} (修复版本 {fixed})" if fixed else "未提供版本范围")
        fixed_t = _ver_tuple(fixed)
        for c in comps:
            pat = comp_regex.get(c["name"].strip().lower())
            if not pat or not pat.search(text):
                continue
            actual_ver = c["version"].strip()
            actual_t = _ver_tuple(actual_ver)
            matched_reasons = [f"组件名命中公告：{c['name']}"]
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

            matches.append(
                {
                    "ref": b["ref"],
                    "title": b.get("title") or b.get("kev_title") or b.get("nvd_title") or b["ref"],
                    "cvss": b.get("cvss"),
                    "kev_date": b.get("kev_date"),
                    "epss": b.get("epss"),
                    "asset_id": c["asset_id"],
                    "project": c["project"],
                    "target": c["target"],
                    "component": c["name"],
                    "actual_version": actual_ver or "未知",
                    "advisory_condition": cond_label,
                    "condition_source": cond_src,
                    "verdict": verdict,
                    "matched_reasons": matched_reasons,
                    "excluded_reasons": excluded_reasons,
                    "unknown_reasons": unknown_reasons,
                }
            )

    assets_with_sbom = len({c["asset_id"] for c in comps})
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
    }
    return {"components": comps, "matches": matches[:200], "summary": summary}
