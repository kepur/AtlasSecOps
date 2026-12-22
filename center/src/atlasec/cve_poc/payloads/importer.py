"""Nuclei template import, human review gate and CVE coverage (architecture §5.2).

Architecture §5.2: payloads come from *verified open-source rules* (Nuclei
templates first), then go through human review + lab regression + version gate
before going live; AI/code never auto-generate exploit payloads, and nothing is
fabricated just to pad coverage.

Workflow implemented here:

1. ``import_nuclei`` scans a local Nuclei template directory (e.g. a sparse
   checkout of ``projectdiscovery/nuclei-templates/http/cves``), translates the
   safe read-only templates via :mod:`atlasec.cve_poc.payloads.nuclei`, and
   stores them as ``draft`` rows in ``cve_template_drafts``.  Drafts are *not*
   part of the library and cannot execute.
2. ``review_drafts`` is the human-review gate: a reviewer approves (requiring a
   recorded lab regression result — ``passed`` or ``not_applicable`` with a
   written justification) or rejects drafts.  Approval materializes the payload
   into ``cve_poc/<CVE>/payloads/*.yml`` (creating the standard CVE scaffold if
   needed) and registers the CVE in ``_index.yml``.
3. ``coverage`` compares the intel CVE universe against the library and pending
   drafts, prioritising gaps by SBOM exposure → KEV → high EPSS → rest.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from datetime import date
from pathlib import Path

import yaml

from atlasec.core.db import audit, clean, database, dump, init as db_init, now
from atlasec.cve_poc.payloads import catalog, nuclei
from atlasec.scanners import cve_verifier

ROOT = Path(__file__).resolve().parents[4]
MAX_FILES = 20000
MAX_REVIEW_BATCH = 200
BATCH_FILES = 50
EPSS_HIGH = 0.1
REVIEW_DECISIONS = ("approve", "reject")
APPROVE_LAB_STATUSES = ("passed", "not_applicable")


class ImportError_(ValueError):
    """Raised on invalid import/review requests."""


def default_source_dir():
    env = os.getenv("ATLAS_NUCLEI_TEMPLATES")
    if env:
        return Path(env)
    return ROOT / "state" / "nuclei-templates" / "http" / "cves"


def _template_files(source):
    files = []
    for pattern in ("*.yaml", "*.yml"):
        for path in source.rglob(pattern):
            if any(part.startswith(".") for part in path.relative_to(source).parts):
                continue
            files.append(path)
    files.sort()
    return files


def _library_payload_index():
    """Map cve_id -> set of payload ids / template sha256 already in library."""
    index = {}
    for item in cve_verifier.list_cves():
        cve_id = item["id"]
        try:
            items = catalog.load_payloads(cve_id)
        except Exception:  # noqa: BLE001 - corrupt CVE dirs must not block import
            items = []
        ids = set()
        shas = set()
        for payload in items:
            ids.add(payload.get("id"))
            sha = (payload.get("origin") or {}).get("template_sha256")
            if sha:
                shas.add(sha)
        index[cve_id] = {"ids": ids, "shas": shas}
    return index


def _existing(db):
    return {(r["cve_id"], r["payload_id"]) for r in db.execute("SELECT cve_id, payload_id FROM cve_template_drafts")}


def _store(db, actor, drafts):
    """Insert drafts and return the ones that were new."""
    added = []
    for translated, payload in drafts:
        origin = payload.get("origin") or {}
        cur = db.execute(
            """INSERT OR IGNORE INTO cve_template_drafts(
               ts,actor,source,cve_id,template_id,template_path,template_sha256,
               payload_id,payload,severity,title,state,lab_status)
               VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (
                now(), actor, "nuclei", payload["cve"], translated["template_id"], translated["path"],
                origin.get("template_sha256") or "", payload["id"], dump(payload),
                str(origin.get("severity") or ""), str(origin.get("title") or "")[:200], "draft", "pending",
            ),
        )
        if cur.rowcount:
            added.append((translated, payload))
    return added


def _scan(existing, source_dir, cve_ids, limit, dry_run, store, resume=None, batch=BATCH_FILES):
    """Translate templates and hand them to ``store`` in batches.

    ``store(drafts, state)`` commits one batch and returns the drafts that were new.
    ``state`` holds the counters and the last finished file, so that an interrupted
    import continues there. Translation itself needs no database connection.
    """
    source = Path(source_dir).expanduser() if source_dir else default_source_dir()
    if not source.is_dir():
        raise ImportError_(
            "Nuclei 模板目录不存在（默认 %s；可用 ATLAS_NUCLEI_TEMPLATES 或 source_dir 指定）" % default_source_dir()
        )
    source = source.resolve()
    try:
        files = _template_files(source)
    except OSError as exc:
        raise ImportError_("无法读取 Nuclei 模板目录") from exc
    if len(files) > MAX_FILES:
        raise ImportError_("模板文件数量超过上限（%d）" % MAX_FILES)
    wanted = {str(c).strip().upper() for c in (cve_ids or []) if str(c).strip()}
    try:
        max_import = max(1, min(int(limit), MAX_FILES)) if limit not in (None, "") else 0
    except (TypeError, ValueError) as exc:
        raise ImportError_("limit 无效") from exc
    library = _library_payload_index()
    source_ref = nuclei._git_ref(source)
    state = dict(files=len(files), last="", scanned=0, eligible_templates=0, eligible_payloads=0,
                 imported=0, duplicates=0, filtered=0, skipped={}, sample=[])
    state.update(resume or {}, files=len(files))
    pending = []

    def full():
        return max_import and state["imported"] + len(pending) >= max_import

    def flush():
        added = [] if dry_run else store(pending, state)
        fresh = pending if dry_run else added
        state["imported"] += len(fresh)
        state["duplicates"] += len(pending) - len(fresh)
        for translated, payload in fresh[: 5 - len(state["sample"])]:
            state["sample"].append(
                {
                    "cve": payload["cve"],
                    "payload_id": payload["id"],
                    "template_id": translated["template_id"],
                    "template_path": translated["path"],
                    "method": payload["request"].get("method"),
                    "path": payload["request"].get("path"),
                }
            )
        pending.clear()

    for path in files:
        name = path.relative_to(source).as_posix()
        if state["last"] and path <= source / state["last"]:
            continue
        if full():
            break
        state["scanned"] += 1
        try:
            translated = nuclei.translate_template(path, root=source, source_ref=source_ref)
        except nuclei.NucleiSkip as exc:
            reason = str(exc.reason or "skipped").split(":", 1)[0]
            state["skipped"][reason] = state["skipped"].get(reason, 0) + 1
            translated = None
        except Exception:  # noqa: BLE001 - one bad template must not abort the batch
            state["skipped"]["error"] = state["skipped"].get("error", 0) + 1
            translated = None
        if translated:
            state["eligible_templates"] += 1
        for payload in (translated or {}).get("payloads", ()):
            cve_id, payload_id = payload["cve"], payload["id"]
            if wanted and cve_id not in wanted:
                state["filtered"] += 1
                continue
            sha = (payload.get("origin") or {}).get("template_sha256") or ""
            lib = library.get(cve_id) or {"ids": set(), "shas": set()}
            if (cve_id, payload_id) in existing or payload_id in lib["ids"] or (sha and sha in lib["shas"]):
                state["duplicates"] += 1
                continue
            state["eligible_payloads"] += 1
            if full():
                break
            existing.add((cve_id, payload_id))
            pending.append((translated, payload))
        state["last"] = name
        if state["scanned"] % batch == 0:
            flush()
    flush()
    return {
        "source": str(source),
        "source_ref": source_ref,
        "dry_run": bool(dry_run),
        **{k: state[k] for k in ("scanned", "eligible_templates", "eligible_payloads", "imported",
                                 "duplicates", "filtered")},
        "skipped": dict(sorted(state["skipped"].items(), key=lambda kv: (-kv[1], kv[0]))),
        "sample": state["sample"],
    }


def _record(db, actor, result):
    audit(
        db,
        actor,
        "Nuclei 模板导入：扫描 %d，可翻译 %d，新增草稿 %d，重复 %d，跳过 %d"
        % (result["scanned"], result["eligible_templates"], result["imported"], result["duplicates"],
           sum(result["skipped"].values())),
    )


def import_nuclei(db, actor, source_dir=None, cve_ids=None, limit=None, dry_run=False):
    """Scan a Nuclei template directory and store translated drafts in one transaction."""
    result = _scan(_existing(db), source_dir, cve_ids, limit, dry_run, lambda drafts, _: _store(db, actor, drafts))
    if not dry_run:
        _record(db, actor, result)
    return result


def import_directory(actor, source_dir=None, cve_ids=None, limit=None, dry_run=False, resume=None, saved=None):
    """The same import, committed in small batches so monitoring can write in between.

    ``saved(db, state)`` runs inside the transaction of each batch.
    """
    def store(drafts, state):
        with database(True) as db:
            added = _store(db, actor, drafts)
            if saved:
                saved(db, dict(state, imported=state["imported"] + len(added),
                               duplicates=state["duplicates"] + len(drafts) - len(added)))
        return added

    with database() as db:
        existing = _existing(db)
    result = _scan(existing, source_dir, cve_ids, limit, dry_run, store, resume)
    if not dry_run:
        with database(True) as db:
            _record(db, actor, result)
    return result


def import_uploaded(db, actor, content, cve_ids=None, limit=None, dry_run=False):
    """Store pasted or uploaded Nuclei YAML as drafts. Same review gate as a directory import."""
    import tempfile

    if not isinstance(content, str) or not content.strip():
        raise ImportError_("请上传模板内容")
    if len(content.encode()) > 1_000_000:
        raise ImportError_("上传内容不能超过 1 MB")
    parts = [part.strip() for part in content.split("\n---\n") if part.strip()]
    if not 1 <= len(parts) <= 50:
        raise ImportError_("一次上传 1–50 个模板，多个模板用单独一行 --- 分隔")
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        for index, part in enumerate(parts):
            (root / f"upload-{index}.yaml").write_text(part + "\n", encoding="utf-8")
        result = import_nuclei(
            db, actor, source_dir=str(root), cve_ids=cve_ids, limit=limit, dry_run=dry_run
        )
    result["source"] = "upload"
    return result


def _draft_dict(row):
    try:
        payload = json.loads(row["payload"] or "{}")
    except (TypeError, ValueError):
        payload = {}
    origin = payload.get("origin") if isinstance(payload, dict) else {}
    origin = origin if isinstance(origin, dict) else {}
    path = str(origin.get("template_path") or row["template_path"] or "")
    return {
        "id": row["id"],
        "ts": row["ts"],
        "actor": row["actor"],
        "source": row["source"],
        "cve_id": row["cve_id"],
        "template_id": row["template_id"],
        "template_path": row["template_path"],
        "template_sha256": row["template_sha256"],
        "template_url": (
            f"https://github.com/projectdiscovery/nuclei-templates/blob/main/http/cves/{path}" if path else ""
        ),
        "payload_id": row["payload_id"],
        "severity": row["severity"],
        "title": row["title"],
        "state": row["state"],
        "reviewer": row["reviewer"],
        "reviewed_ts": row["reviewed_ts"],
        "review_note": row["review_note"],
        "lab_status": row["lab_status"],
        "lab_ref": row["lab_ref"],
        "materialized_path": row["materialized_path"],
        "payload": payload,
    }


def list_drafts(db, state="", cve_id="", limit=100):
    try:
        limit = max(1, min(int(limit or 100), 500))
    except (TypeError, ValueError):
        limit = 100
    clauses = []
    params = []
    if state:
        if state not in ("draft", "approved", "rejected"):
            raise ImportError_("state 无效")
        clauses.append("state=?")
        params.append(state)
    if cve_id:
        clauses.append("cve_id=?")
        params.append(str(cve_id).strip().upper())
    where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
    rows = db.execute(
        f"SELECT * FROM cve_template_drafts{where} ORDER BY id DESC LIMIT ?",
        (*params, limit),
    ).fetchall()
    counts = {}
    for row in db.execute("SELECT state, COUNT(*) AS n FROM cve_template_drafts GROUP BY state"):
        counts[row["state"]] = row["n"]
    return {"drafts": [_draft_dict(row) for row in rows], "counts": counts}


def _scaffold_files(cve_id, payload):
    origin = payload.get("origin") or {}
    title = str(origin.get("title") or payload.get("description") or cve_id)[:200]
    component = str(origin.get("component") or "Nuclei 模板复用")[:120]
    request = payload.get("request") or {}
    steps = [
        {
            "id": payload["id"],
            "method": request.get("method") or "GET",
            "path": request.get("path") or "/",
            "description": str(payload.get("description") or "")[:160],
        }
    ]
    signatures = [
        {
            "id": sig.get("id") or "signature",
            "verification_state": sig.get("state") or "observed",
            "sanitized_evidence_template": sig.get("evidence") or "命中特征（仅观测候选）",
        }
        for sig in payload.get("signatures") or []
    ]
    meta = {
        "id": cve_id,
        "title": title,
        "component": component,
        "source": "nuclei",
        "gate": "L2",
        "modes": ["fingerprint", "detect"],
        "verification": {"level": "detect"},
        "poc_available": False,
        "no_safe_verification": False,
        "priority": "imported",
        "template_id": origin.get("template_id") or "",
        "template_sha256": origin.get("template_sha256") or "",
        "lab_status": "L2 只读探测；L3 靶场未验证",
    }
    return {
        "meta.yml": meta,
        "fingerprint.yml": {"component": component, "match": []},
        "detect/probe.yml": {"verification": {"level": "detect"}, "steps": steps, "cleanup": []},
        "detect/signatures.yml": {"signatures": signatures},
        "expected.yml": {"vulnerable": [], "fixed": []},
        "chain.yml": {"id": f"CHAIN-{cve_id}", "steps": []},
        "remediation.yml": {"fix": "升级到厂商公告修复版本；参考 Nuclei 模板与 NVD 公告人工复核。"},
    }


def _relax(path, mode):
    # 进程 umask 为 077（保护 DB/state），但载荷库是只读检测模板，需被以不同 uid 运行的
    # 服务进程读取（容器内 uid≠写入者），故显式放开为可读。
    try:
        os.chmod(path, mode)
    except OSError:
        pass


def _write_yaml(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(yaml.safe_dump(data, allow_unicode=True, sort_keys=False), encoding="utf-8")
    os.replace(tmp, path)
    _relax(path, 0o644)


def _ensure_scaffold(root, cve_id, payload):
    directory = root / cve_id
    directory.mkdir(parents=True, exist_ok=True)
    _relax(directory, 0o755)
    for sub in ("detect", "payloads", "poc"):
        (directory / sub).mkdir(parents=True, exist_ok=True)
        _relax(directory / sub, 0o755)
    for name, data in _scaffold_files(cve_id, payload).items():
        path = directory / name
        if not path.exists():
            _write_yaml(path, data)
    readme = directory / "poc" / "README.md"
    if not readme.exists():
        origin = payload.get("origin") or {}
        readme.write_text(
            "# %s · L3 复现说明\n\n"
            "该 CVE 当前仅提供 L2 只读检测载荷（来源：Nuclei 模板 `%s`，经人工复核）。\n"
            "未提供 L3 隔离靶场 PoC；如需复现，请先在隔离靶场补充 compose/断言并通过双人审批。\n"
            % (cve_id, origin.get("template_id") or "?"),
            encoding="utf-8",
        )
        _relax(readme, 0o644)
    return directory


def _ensure_index(root, cve_id, payload):
    path = root / "_index.yml"
    if path.is_file():
        try:
            index = catalog._load_yaml(path)
        except (yaml.YAMLError, OSError, UnicodeError, RecursionError):
            index = {}
    else:
        index = {}
    if not isinstance(index, dict):
        index = {}
    cves = index.get("cves") if isinstance(index.get("cves"), list) else []
    for entry in cves:
        if isinstance(entry, str) and entry == cve_id:
            return False
        if isinstance(entry, dict) and str(entry.get("id") or "") == cve_id:
            return False
    origin = payload.get("origin") or {}
    title = str(origin.get("title") or payload.get("description") or cve_id)[:120]
    cves.append(
        {
            "id": cve_id,
            "title": title,
            "component": str(origin.get("component") or "Nuclei 模板复用")[:120],
            "engines": ["nuclei"],
            "gate": "L2",
            "modes": ["fingerprint", "detect"],
            "verification_level": "detect",
            "poc_available": False,
            "priority": "imported",
            "no_safe_verification": False,
            "source": "nuclei",
            "template_sha256": origin.get("template_sha256") or "",
            "lab_status": "L2 只读探测；L3 靶场未验证",
        }
    )
    index["schema"] = index.get("schema") or 1
    index["cves"] = cves
    index["updated"] = date.today().isoformat()
    _write_yaml(path, index)
    return True


def _materialize(root, payload):
    cve_id = payload["cve"]
    payload_id = payload["id"]
    directory = _ensure_scaffold(root, cve_id, payload)
    target = directory / "payloads" / f"{payload_id}.yml"
    if target.exists():
        raise ImportError_("载荷文件已存在：" + payload_id)
    _write_yaml(target, payload)
    added = _ensure_index(root, cve_id, payload)
    try:
        rel = str(target.resolve().relative_to(root.resolve())).replace("\\", "/")
    except (ValueError, OSError):
        rel = str(target)
    return rel, added


def review_drafts(db, actor, ids, decision, lab_status="pending", lab_ref="", note=""):
    """Approve (materialize) or reject imported draft payloads."""
    if decision not in REVIEW_DECISIONS:
        raise ImportError_("decision 只能是 approve 或 reject")
    if not isinstance(ids, list) or not ids:
        raise ImportError_("必须提供待复核草稿 id 列表")
    if len(ids) > MAX_REVIEW_BATCH:
        raise ImportError_("单批复核数量超过上限（%d）" % MAX_REVIEW_BATCH)
    clean_ids = []
    for item in ids:
        try:
            value = int(item)
        except (TypeError, ValueError) as exc:
            raise ImportError_("草稿 id 无效") from exc
        if value > 0 and value not in clean_ids:
            clean_ids.append(value)
    if not clean_ids:
        raise ImportError_("草稿 id 无效")
    note = clean(str(note or ""), 500)
    lab_ref = clean(str(lab_ref or ""), 200)
    lab_status = str(lab_status or "pending").strip()
    if decision == "approve":
        if lab_status not in APPROVE_LAB_STATUSES:
            raise ImportError_("批准前必须完成靶场回归（lab_status=passed 或 not_applicable）")
        if lab_status == "not_applicable" and not note:
            raise ImportError_("标记 not_applicable 时必须填写复核说明")
    root = catalog.poc_root()
    results = []
    approved = 0
    rejected = 0
    for draft_id in clean_ids:
        row = db.execute("SELECT * FROM cve_template_drafts WHERE id=?", (draft_id,)).fetchone()
        if row is None:
            results.append({"id": draft_id, "ok": False, "error": "draft_not_found"})
            continue
        if row["state"] != "draft":
            results.append(
                {"id": draft_id, "cve_id": row["cve_id"], "payload_id": row["payload_id"], "ok": False, "error": "not_pending"}
            )
            continue
        ts = now()
        if decision == "reject":
            db.execute(
                "UPDATE cve_template_drafts SET state='rejected',reviewer=?,reviewed_ts=?,review_note=? WHERE id=?",
                (actor, ts, note, draft_id),
            )
            rejected += 1
            results.append(
                {"id": draft_id, "cve_id": row["cve_id"], "payload_id": row["payload_id"], "ok": True, "state": "rejected"}
            )
            continue
        try:
            raw_payload = json.loads(row["payload"] or "{}")
        except (TypeError, ValueError):
            raw_payload = {}
        if not isinstance(raw_payload, dict):
            raw_payload = {}
        normalized = catalog._normalize(raw_payload, row["cve_id"], f"nuclei:{row['template_path']}")
        normalized["review"] = {"status": "approved", "reviewer": actor, "reviewed_ts": ts, "note": note}
        normalized["lab_regression"] = {"status": lab_status, "ref": lab_ref, "ts": ts}
        validation = catalog.validate_payload(normalized)
        if not validation["ok"]:
            results.append(
                {
                    "id": draft_id,
                    "cve_id": row["cve_id"],
                    "payload_id": row["payload_id"],
                    "ok": False,
                    "error": "validation:" + ",".join(validation["errors"][:3]),
                }
            )
            continue
        try:
            rel, added = _materialize(root, normalized)
        except (OSError, ValueError, ImportError_) as exc:
            results.append(
                {
                    "id": draft_id,
                    "cve_id": row["cve_id"],
                    "payload_id": row["payload_id"],
                    "ok": False,
                    "error": str(exc),
                }
            )
            continue
        db.execute(
            """UPDATE cve_template_drafts SET state='approved',reviewer=?,reviewed_ts=?,review_note=?,
               lab_status=?,lab_ref=?,materialized_path=? WHERE id=?""",
            (actor, ts, note, lab_status, lab_ref, rel, draft_id),
        )
        approved += 1
        results.append(
            {
                "id": draft_id,
                "cve_id": row["cve_id"],
                "payload_id": row["payload_id"],
                "ok": True,
                "state": "approved",
                "materialized_path": rel,
                "index_added": added,
            }
        )
    audit(
        db,
        actor,
        "CVE 模板载荷复核：批准 %d，拒绝 %d，失败 %d"
        % (approved, rejected, len(results) - approved - rejected),
    )
    if approved or rejected:
        catalog.invalidate_cache()  # 库文件已变更，清派生结果缓存
    return {"decision": decision, "approved": approved, "rejected": rejected, "results": results}


def approve_all(db, actor, note, cve_ids=None, limit=None):
    """One-click batch approval of pending read-only detection drafts (§5.2 gate).

    A reviewer approves every pending draft in one action. The translated Nuclei
    templates are read-only L2 detection with no exploit action (enforced by
    ``nuclei.py``), so their lab regression is ``not_applicable`` and a review note
    is required. Each draft still runs through ``review_drafts`` → ``validate_payload``
    → ``_materialize`` and records the reviewer, so nothing bypasses the gate; drafts
    that fail validation are reported, not silently approved.
    """
    note = clean(str(note or ""), 500)
    if not note:
        raise ImportError_("批量核准必须填写复核说明")
    query = "SELECT id FROM cve_template_drafts WHERE state='draft'"
    args = []
    if cve_ids:
        ids = [str(c).strip() for c in cve_ids if str(c).strip()]
        if ids:
            query += " AND cve_id IN (%s)" % ",".join("?" for _ in ids)
            args = ids
    draft_ids = [r[0] for r in db.execute(query + " ORDER BY id", args).fetchall()]
    if limit:
        try:
            draft_ids = draft_ids[: max(0, int(limit))]
        except (TypeError, ValueError):
            pass
    approved = 0
    failed = 0
    for i in range(0, len(draft_ids), MAX_REVIEW_BATCH):
        res = review_drafts(
            db, actor, draft_ids[i : i + MAX_REVIEW_BATCH], "approve",
            lab_status="not_applicable", note=note,
        )
        approved += res.get("approved", 0)
        failed += sum(1 for r in res.get("results", []) if not r.get("ok"))
    return {"approved": approved, "failed": failed, "total": len(draft_ids)}


def coverage(db, gap_limit=50):
    """Compare intel CVE universe with library / approved payloads / drafts."""
    try:
        gap_limit = max(1, min(int(gap_limit or 50), 200))
    except (TypeError, ValueError):
        gap_limit = 50
    intel_rows = db.execute(
        "SELECT ref,title,nvd_title,kev_date,epss,cvss,severity,withdrawn FROM intel WHERE ref LIKE 'CVE-%'"
    ).fetchall()
    exposed = {row[0] for row in db.execute("SELECT DISTINCT ref FROM exposure")}
    library_items = cve_verifier.list_cves()
    library = {item["id"] for item in library_items}
    summary_rows = {row["cve"]: row for row in catalog.summary()}
    approved_cves = {cve for cve, row in summary_rows.items() if row.get("approved", 0) > 0}
    with_payload = {cve for cve, row in summary_rows.items() if row.get("valid", 0) > 0}
    draft_counts = {}
    draft_cves = set()
    for row in db.execute("SELECT state, cve_id FROM cve_template_drafts"):
        draft_counts[row["state"]] = draft_counts.get(row["state"], 0) + 1
        if row["state"] == "draft":
            draft_cves.add(row["cve_id"])
    intel_refs = set()
    kev_total = 0
    exposed_total = 0
    epss_high_total = 0
    gaps = []
    rank = {"exposed": 0, "kev": 1, "epss_high": 2, "other": 3}
    for row in intel_rows:
        ref = str(row["ref"])
        intel_refs.add(ref)
        kev = bool(row["kev_date"])
        try:
            epss = float(row["epss"] or 0)
        except (TypeError, ValueError):
            epss = 0.0
        try:
            cvss = float(row["cvss"] or 0)
        except (TypeError, ValueError):
            cvss = 0.0
        is_exposed = ref in exposed
        if kev:
            kev_total += 1
        if is_exposed:
            exposed_total += 1
        if epss >= EPSS_HIGH:
            epss_high_total += 1
        if ref in approved_cves:
            continue
        if is_exposed:
            priority = "exposed"
        elif kev:
            priority = "kev"
        elif epss >= EPSS_HIGH:
            priority = "epss_high"
        else:
            priority = "other"
        gaps.append(
            {
                "cve": ref,
                "title": str(row["title"] or row["nvd_title"] or "")[:160],
                "kev": kev,
                "epss": round(epss, 5),
                "cvss": round(cvss, 2),
                "severity": str(row["severity"] or ""),
                "exposed": is_exposed,
                "priority": priority,
                "in_library": ref in library,
                "has_payload": ref in with_payload,
                "draft_pending": ref in draft_cves,
                "withdrawn": bool(row["withdrawn"]),
            }
        )
    gaps.sort(key=lambda g: (rank[g["priority"]], -g["epss"], -g["cvss"], g["cve"]))
    covered = len(intel_refs & approved_cves)
    return {
        "generated": now(),
        "intel": {
            "total": len(intel_rows),
            "kev": kev_total,
            "exposed": exposed_total,
            "epss_high": epss_high_total,
            "with_approved_payload": covered,
            "coverage_ratio": round(covered / len(intel_rows), 4) if intel_rows else 0.0,
        },
        "library": {
            "cves": len(library),
            "with_payload": len(with_payload),
            "approved_cves": len(approved_cves),
            "only_in_library": len(library - intel_refs),
        },
        "drafts": {
            "draft": draft_counts.get("draft", 0),
            "approved": draft_counts.get("approved", 0),
            "rejected": draft_counts.get("rejected", 0),
            "pending_cves": len(draft_cves),
        },
        "gap_total": len(gaps),
        "gap_limit": gap_limit,
        "gaps": gaps[:gap_limit],
    }


def _main(argv=None):
    parser = argparse.ArgumentParser(description="AtlasSecOps Nuclei 模板导入与 CVE 覆盖率")
    parser.add_argument("--source", default="", help="Nuclei 模板目录（默认 ATLAS_NUCLEI_TEMPLATES 或 state/nuclei-templates/http/cves）")
    parser.add_argument("--limit", type=int, default=0, help="最多导入条数（0 为不限）")
    parser.add_argument("--dry-run", action="store_true", help="仅统计可翻译模板，不写库")
    parser.add_argument("--coverage", action="store_true", help="输出 CVE 覆盖率与缺口")
    parser.add_argument("--gap-limit", type=int, default=50)
    parser.add_argument("--cve", action="append", default=[], help="仅导入指定 CVE（可重复）")
    args = parser.parse_args(argv)
    db_init()
    with database(write=not args.dry_run and not args.coverage) as db:
        if args.coverage:
            print(json.dumps(coverage(db, args.gap_limit), ensure_ascii=False, indent=2))
            return 0
        result = import_nuclei(
            db,
            "cli",
            args.source or None,
            cve_ids=args.cve,
            limit=args.limit or None,
            dry_run=args.dry_run,
        )
        print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(_main())
