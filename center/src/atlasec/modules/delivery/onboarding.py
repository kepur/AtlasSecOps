"""Project onboarding: batch preview, save-and-scan, and trackable batch jobs.

Covers UX-01, UX-02, UX-05 and AT-01/AT-11 without changing the legacy
`/api/domains` behaviour when neither preview nor start_scan is requested.
"""

import json
import re
import secrets
from collections import OrderedDict

import atlasec.modules.exposure.baseline as baseline_audit
import atlasec.modules.assets.projects as projects
from atlasec.modules.delivery.common import ImportError, json_load
from atlasec.core.db import audit, clean, config, digest, dump, now, rows

MAX_ROWS = 500
PREVIEW_TTL = 1800
ACTIVE = ("queued", "running")
TERMINAL = ("completed", "partial", "failed", "cancelled", "skipped")
STATE_LABELS = {
    "queued": "排队",
    "running": "运行",
    "completed": "完成",
    "partial": "部分完成",
    "failed": "失败",
    "cancelled": "取消",
    "skipped": "跳过",
}


def _split(line):
    parts = re.split(r"[\s,，]+", line, maxsplit=1)
    return parts[0], (parts[1].strip() if len(parts) == 2 else None)


def parse_rows(db, project, text, note):
    """Return per-line classification. Total = valid + invalid + duplicate + existing."""
    if not isinstance(text, str) or not isinstance(note, str) or len(note) > 100:
        raise InputError("请输入域名，备注不超过 100 个字符")
    lines = [(i, s.strip()) for i, s in enumerate(text.splitlines(), 1) if s.strip()]
    if not 1 <= len(lines) <= MAX_ROWS:
        raise InputError(f"每次可导入 1–{MAX_ROWS} 行域名")
    _, assets = config(db)
    existing = {}
    for key, a in assets.items():
        if not key.startswith("a-") or a.get("project") != project:
            continue
        try:
            existing[projects.normalize(a["target"])] = key
        except ValueError:
            continue
    seen = {}
    out = []
    for line_no, raw in lines:
        token, memo_raw = _split(raw)
        memo = memo_raw if memo_raw is not None else note.strip()
        row = {
            "line": line_no,
            "raw": clean(raw, 160),
            "target": "",
            "note": "",
            "status": "valid",
            "reason": "",
        }
        try:
            target = projects.normalize(token)
        except (ValueError, UnicodeError):
            row.update(status="invalid", reason="域名格式无效（需完整域名，不含路径、参数或非标准端口）")
            out.append(row)
            continue
        if len(memo) > 100:
            row.update(target=target, status="invalid", reason="备注超过 100 个字符")
            out.append(row)
            continue
        row["target"] = target
        row["note"] = clean(memo, 100)
        if target in seen:
            row.update(status="duplicate", reason=f"与第 {seen[target]} 行重复")
        elif target in existing:
            row.update(status="existing", reason="项目内已存在该域名", existingId=existing[target])
        else:
            seen[target] = line_no
        out.append(row)
    counts = {
        "valid": sum(1 for r in out if r["status"] == "valid"),
        "invalid": sum(1 for r in out if r["status"] == "invalid"),
        "duplicate": sum(1 for r in out if r["status"] == "duplicate"),
        "existing": sum(1 for r in out if r["status"] == "existing"),
    }
    assert sum(counts.values()) == len(lines)
    counts["total"] = len(lines)
    return out, counts


def _preview_digest(project, rows):
    return digest(dump([project, [[r["line"], r["status"], r["target"]] for r in rows]]))


def preview(db, actor, b):
    project = projects.title(b.get("project"))
    rows_out, counts = parse_rows(db, project, b.get("domains"), b.get("note", ""))
    token = secrets.token_urlsafe(16)
    expires = now() + PREVIEW_TTL
    digest_value = _preview_digest(project, rows_out)
    db.execute(
        """INSERT INTO import_previews(ts,actor,project,token,digest,total,valid,invalid,duplicate,existing,rows,expires)
           VALUES(?,?,?,?,?,?,?,?,?,?,?,?)""",
        (
            now(),
            actor,
            project,
            token,
            digest_value,
            counts["total"],
            counts["valid"],
            counts["invalid"],
            counts["duplicate"],
            counts["existing"],
            dump(rows_out),
            expires,
        ),
    )
    audit(db, actor, f"批量导入预览 · {project} · {counts['total']} 行")
    return {
        "project": project,
        "token": token,
        "expires": expires,
        "total": counts["total"],
        "counts": counts,
        "rows": rows_out,
        "nextStep": "确认后调用保存并开始扫描；无效行不会保存，重复/已存在行不会重复添加",
    }


def job_dict(row):
    item = dict(row)
    for key in ("asset_ids", "payload", "result"):
        item[key] = json_load(item.get(key), [] if key == "asset_ids" else {})
    total = item.get("total") or 0
    done = item.get("done") or 0
    item["progress"] = {"done": done, "total": total, "percent": round(done * 100 / total, 1) if total else 0}
    item["stateLabel"] = STATE_LABELS.get(item["state"], item["state"])
    item["nextRunAt"] = item.get("next_run_at") or 0
    item["active"] = item["state"] in ACTIVE
    item["canRetry"] = item["state"] in ("failed", "partial", "skipped", "cancelled")
    return item


def _job(db, job_id):
    row = db.execute("SELECT * FROM delivery_jobs WHERE id=?", (job_id,)).fetchone()
    return job_dict(row) if row else None


def list_jobs(db, project="", state="", limit=50):
    where, args = "WHERE 1", []
    if project:
        where += " AND project=?"
        args.append(project)
    if state:
        where += " AND state=?"
        args.append(state)
    data = rows(db, f"SELECT * FROM delivery_jobs {where} ORDER BY id DESC LIMIT ?", [*args, limit])
    return [job_dict(r) for r in data]


def _start_scans(db, actor, ids, layer):
    accepted, rejected = [], []
    for key in ids:
        try:
            item = baseline_audit.enqueue_scan(db, actor, key, layer)
            accepted.append({"asset_id": key, **item})
        except projects.InputError as exc:
            rejected.append({"asset_id": key, "error": str(exc)})
    return accepted, rejected


def enroll_and_scan(db, actor, admin, b):
    """Save valid rows and queue first-round scans only for newly added, authorized assets."""
    project = projects.title(b.get("project"))
    if "authorize" in b and type(b["authorize"]) is not bool:
        raise ImportError("授权选项必须为布尔值")
    layer = b.get("layer", "all")
    if layer not in baseline_audit.LAYER_LABELS:
        raise ImportError("请选择有效的安全层级")
    rows_out, counts = parse_rows(db, project, b.get("domains"), b.get("note", ""))
    token = b.get("preview_token")
    if token:
        saved = db.execute(
            "SELECT * FROM import_previews WHERE token=? AND project=? AND consumed=0 AND expires>?",
            (str(token), project, now()),
        ).fetchone()
        if not saved or saved["digest"] != _preview_digest(project, rows_out):
            raise ImportError("预览已过期或导入内容已变化，请重新预览", {"counts": counts})
        db.execute("UPDATE import_previews SET consumed=1 WHERE id=?", (saved["id"],))
    new_targets = OrderedDict(
        (r["target"], r["note"]) for r in rows_out if r["status"] == "valid"
    )
    if not new_targets:
        if counts["invalid"] and not (counts["duplicate"] or counts["existing"]):
            bad = [str(r["line"]) for r in rows_out if r["status"] == "invalid"]
            raise ImportError(
                "第 " + "、".join(bad[:12]) + " 行无效。请填写完整域名，不带路径、参数或非标准端口，备注不超过 100 字。本次未保存。",
                {"counts": counts, "rows": rows_out},
            )
        raise ImportError(
            f"本次没有新增域名（共 {counts['total']} 行：重复 {counts['duplicate']}，已存在 {counts['existing']}，无效 {counts['invalid']}）",
            {"counts": counts, "rows": rows_out},
        )
    domains_text = "\n".join(
        f"{target} {note}" if note else target for target, note in new_targets.items()
    )
    payload = {
        "project": project,
        "revision": b.get("revision"),
        "create": b.get("create"),
        "authorize": b.get("authorize"),
        "health_path": b.get("health_path", "/"),
        "note": b.get("note", ""),
        "domains": domains_text,
    }
    result = projects.enroll(db, actor, admin, payload)
    ids = result["ids"]
    dedupe = digest(f"{project}|onboarding|{layer}|{','.join(sorted(ids))}")
    active = db.execute(
        "SELECT * FROM delivery_jobs WHERE dedupe=? AND state IN ('queued','running') ORDER BY id DESC LIMIT 1",
        (dedupe,),
    ).fetchone()
    if active:
        return {
            **result,
            "importCounts": counts,
            "job": job_dict(active),
            "duplicate": True,
            "preview": {"rows": rows_out},
        }
    _, assets = config(db)
    authorized = [k for k in ids if k in assets and projects.allowed(db, k, assets[k])]
    unauthorized = [k for k in ids if k not in authorized]
    accepted, rejected = ([], [])
    if b.get("start_scan", True) and authorized:
        accepted, rejected = _start_scans(db, actor, authorized, layer)
    if not b.get("start_scan", True):
        state, reason = "skipped", "仅登记，未请求立即扫描"
    elif not authorized:
        state, reason = "skipped", "域名尚未获管理员授权，未启动首轮任务"
    elif accepted:
        state, reason = "queued", ""
    elif rejected:
        state, reason = "skipped", rejected[0]["error"]
    else:
        state, reason = "skipped", "没有可执行的域名"
    total = len(ids)
    skipped_count = len(unauthorized) + len(rejected)
    ts = now()
    job_id = db.execute(
        """INSERT INTO delivery_jobs(ts,actor,project,kind,state,dedupe,total,done,failed,skipped,
           attempts,paused,next_run_at,asset_ids,payload,result,error,updated)
           VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
        (
            ts,
            actor,
            project,
            "onboarding_scan",
            state,
            dedupe,
            total,
            0,
            0,
            skipped_count,
            1,
            0,
            ts if state == "queued" else 0,
            dump(ids),
            dump({"layer": layer, "authorize": bool(b.get("authorize")), "counts": counts}),
            dump(
                {
                    "tasks": accepted,
                    "rejected": rejected,
                    "unauthorized": unauthorized,
                    "reason": reason,
                    "layer": layer,
                }
            ),
            reason,
            ts,
        ),
    ).lastrowid
    audit(db, actor, f"保存并开始扫描 · {project} · 新增 {result['count']} · 任务 #{job_id} {state}")
    return {
        **result,
        "importCounts": counts,
        "authorized": len(authorized),
        "unauthorized": unauthorized,
        "tasks": accepted,
        "rejected": rejected,
        "job": _job(db, job_id),
        "duplicate": False,
        "preview": {"rows": rows_out},
    }


def _scan_states(db, tasks):
    if not tasks:
        return {}
    ids = [t["id"] for t in tasks if isinstance(t, dict) and t.get("id")]
    if not ids:
        return {}
    marks = ",".join("?" for _ in ids)
    return {
        r["id"]: dict(r)
        for r in db.execute(
            f"SELECT id,asset_id,state,summary FROM baseline_scans WHERE id IN ({marks})", ids
        )
    }


def tick(db, ts=None):
    """Advance queued/running jobs from their scan tasks. Safe to call repeatedly."""
    ts = ts or now()
    changed = 0
    for row in db.execute(
        "SELECT * FROM delivery_jobs WHERE state IN ('queued','running') AND paused=0 ORDER BY id"
    ):
        result = json_load(row["result"], {})
        tasks = result.get("tasks", [])
        states = _scan_states(db, tasks)
        if not tasks:
            continue
        done = sum(1 for s in states.values() if s["state"] == "done")
        failed_states = [s for s in states.values() if s["state"] == "error"]
        cancelled_states = [s for s in states.values() if s["state"] == "stopped"]
        pending = [s for s in states.values() if s["state"] in ("queued", "running")]
        failed = len(failed_states)
        state = row["state"]
        error = row["error"]
        next_run = row["next_run_at"]
        if pending:
            state = "running" if any(s["state"] == "running" for s in pending) else "queued"
            next_run = ts + 5
        elif failed == 0 and not cancelled_states and done == len(tasks):
            state = "completed"
            next_run = 0
        elif done > 0:
            state = "partial"
            next_run = 0
            error = (failed_states[0]["summary"] if failed_states else cancelled_states[0]["summary"])[:200]
        elif cancelled_states and failed == 0:
            state = "cancelled"
            next_run = 0
        else:
            state = "failed"
            next_run = 0
            error = (failed_states[0]["summary"] if failed_states else "任务失败")[:200]
        if (state, done, failed, error, next_run) != (
            row["state"],
            row["done"],
            row["failed"],
            row["error"],
            row["next_run_at"],
        ):
            db.execute(
                """UPDATE delivery_jobs SET state=?,done=?,failed=?,error=?,next_run_at=?,updated=? WHERE id=?""",
                (state, done, failed, error, next_run, ts, row["id"]),
            )
            changed += 1
            if state in ("completed", "partial", "failed"):
                audit(db, row["actor"], f"批量任务 #{row['id']} {STATE_LABELS[state]} · {row['project']}")
    return changed


def job_action(db, actor, b):
    try:
        job_id = int(b.get("id"))
    except (TypeError, ValueError):
        raise ImportError("请选择任务编号")
    action = b.get("action")
    if action not in ("pause", "resume", "cancel", "retry"):
        raise ImportError("操作需为 pause / resume / cancel / retry")
    row = db.execute("SELECT * FROM delivery_jobs WHERE id=?", (job_id,)).fetchone()
    if not row:
        raise ImportError("任务不存在")
    job = job_dict(row)
    ts = now()
    if action == "pause":
        if job["state"] not in ACTIVE:
            raise ImportError("仅进行中的任务可以暂停调度")
        db.execute("UPDATE delivery_jobs SET paused=1,updated=? WHERE id=?", (ts, job_id))
        audit(db, actor, f"暂停批量任务 #{job_id} 调度")
    elif action == "resume":
        if job["state"] not in ACTIVE or not job["paused"]:
            raise ImportError("任务未处于暂停状态")
        db.execute(
            "UPDATE delivery_jobs SET paused=0,next_run_at=?,updated=? WHERE id=?",
            (ts, ts, job_id),
        )
        audit(db, actor, f"恢复批量任务 #{job_id} 调度")
    elif action == "cancel":
        if job["state"] not in ACTIVE:
            raise ImportError("任务已结束，无需取消")
        for task in job["result"].get("tasks", []):
            try:
                baseline_audit.cancel(db, actor, int(task["id"]))
            except (projects.InputError, KeyError, TypeError, ValueError):
                continue
        db.execute(
            "UPDATE delivery_jobs SET state='cancelled',paused=0,next_run_at=0,error=?,updated=? WHERE id=?",
            ("已手动取消后续工作", ts, job_id),
        )
        audit(db, actor, f"取消批量任务 #{job_id}")
    else:
        if job["state"] not in ("failed", "partial", "skipped", "cancelled"):
            raise ImportError("仅失败、部分完成、跳过或取消的任务可以重试")
        result = job["result"]
        states = _scan_states(db, result.get("tasks", []))
        failed_ids = [
            t["asset_id"]
            for t in result.get("tasks", [])
            if states.get(t["id"], {}).get("state") != "done"
        ] + [r["asset_id"] for r in result.get("rejected", []) if isinstance(r, dict)]
        failed_ids = list(dict.fromkeys(failed_ids))
        if not failed_ids:
            raise ImportError("没有可重试的失败项")
        _, assets = config(db)
        ready = [k for k in failed_ids if k in assets and projects.allowed(db, k, assets[k])]
        if not ready:
            raise ImportError("失败项当前未授权或已移除，无法重试")
        layer = result.get("layer", "all")
        accepted, rejected = _start_scans(db, actor, ready, layer)
        new_id = db.execute(
            """INSERT INTO delivery_jobs(ts,actor,project,kind,state,dedupe,total,done,failed,skipped,
               attempts,paused,next_run_at,asset_ids,payload,result,error,updated)
               VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (
                ts,
                actor,
                job["project"],
                "onboarding_scan_retry",
                "queued" if accepted else "failed",
                job["dedupe"],
                len(failed_ids),
                0,
                0,
                len(failed_ids) - len(ready),
                job["attempts"] + 1,
                0,
                ts if accepted else 0,
                dump(failed_ids),
                dump({**job["payload"], "retry_of": job_id}),
                dump({"tasks": accepted, "rejected": rejected, "unauthorized": [], "layer": layer}),
                "" if accepted else (rejected[0]["error"] if rejected else "没有可重试的域名"),
                ts,
            ),
        ).lastrowid
        audit(db, actor, f"按失败项重试批量任务 #{job_id} → #{new_id} · {len(failed_ids)} 项")
        return {"ok": True, "job": _job(db, new_id), "retryOf": job_id}
    return {"ok": True, "job": _job(db, job_id)}


def scan_selection(db, actor, b):
    """UX-03/UX-04/AT-02: start scan for a chosen scope; unselected items are not run.

    scope: {"layer": "all|network|platform|k8s|runtime|web|cdn", "items": [...]}
    Only the requested scope is queued; the response explains skipped/unsupported items.
    """
    asset_id = b.get("id", "")
    layer = b.get("layer", "all")
    items = b.get("items")
    if layer not in baseline_audit.LAYER_LABELS:
        raise ImportError("请选择有效的安全层级")
    if items is not None and (
        not isinstance(items, list) or any(x not in ("xff", "components", "audit", "baseline", "web", "network", "cdn", "k8s", "runtime", "platform") for x in items)
    ):
        raise ImportError("请选择有效检测项")
    _, assets = config(db)
    a = assets.get(asset_id)
    if not a:
        raise ImportError("请选择已登记域名")
    requested = set(items) if items is not None else {layer}
    plan = []
    skipped = []
    # Only XFF / components / existing audit reports: no network probe needed.
    needs_network = any(x in requested for x in ("baseline", "all", "web", "network", "cdn", "k8s", "runtime", "platform"))
    if needs_network:
        if not projects.allowed(db, asset_id, a):
            raise ImportError("该域名尚未获管理员授权，请先授权后再执行扫描")
        scan = baseline_audit.enqueue_scan(db, actor, asset_id, layer if layer != "all" or "baseline" in requested else "all")
        plan.append({"type": "baseline", "layer": layer, "task": scan, "network": True})
    else:
        skipped.append({"item": "baseline", "reason": "未选择分层扫描，未执行网络访问"})
    if "components" in requested:
        import atlasec.modules.intel_sbom.sbom as sbom_match

        evaluation = sbom_match.evaluate(db, a.get("project", ""), asset_id)
        plan.append(
            {
                "type": "components",
                "network": False,
                "evidenceSource": "offline",
                "summary": evaluation["summary"],
                "matches": len(evaluation["matches"]),
            }
        )
    elif items is not None and "components" not in requested:
        skipped.append({"item": "components", "reason": "未选择组件/SBOM 匹配"})
    if "audit" in requested:
        audits = db.execute("SELECT COUNT(*) FROM nginx_audits").fetchone()
        plan.append(
            {
                "type": "audit",
                "network": False,
                "evidenceSource": "external_report",
                "existingAudits": audits[0],
            }
        )
    if "xff" in requested:
        plan.append(
            {
                "type": "xff",
                "network": False,
                "evidenceSource": "offline",
                "note": "离线核验最近 7 天已导入日志；如需向 CDN 节点发包请使用 XFF 主动探测",
            }
        )
    if "cdn" in requested and "baseline" not in requested:
        skipped.append({"item": "cdn", "reason": "CDN 主动探测需单独确认，未随离线选择自动发起"})
    out = {
        "assetId": asset_id,
        "target": a["target"],
        "project": a.get("project", ""),
        "requested": sorted(requested),
        "executed": plan,
        "skipped": skipped,
        "networkAccess": any(p.get("network") for p in plan),
        "evidenceSources": sorted({p.get("evidenceSource", "production") for p in plan}),
        "uncoveredReasons": [s["reason"] for s in skipped],
        "reportScope": {
            "selected": sorted(requested),
            "requiredDependencies": [p["type"] for p in plan],
            "notExecuted": [s["item"] for s in skipped],
        },
    }
    ts = now()
    job_id = db.execute(
        """INSERT INTO delivery_jobs(ts,actor,project,kind,state,dedupe,total,done,failed,skipped,
           attempts,paused,next_run_at,asset_ids,payload,result,error,updated)
           VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
        (
            ts,
            actor,
            a.get("project", ""),
            "selection",
            "completed",
            digest(f"selection|{asset_id}|{sorted(requested)}|{ts // 5}"),
            1,
            1,
            0,
            0,
            1,
            0,
            0,
            dump([asset_id]),
            dump({"asset_id": asset_id, "layer": layer, "items": items}),
            dump(out),
            "",
            ts,
        ),
    ).lastrowid
    out["jobId"] = job_id
    audit(db, actor, f"按层/单项选择执行 · {a['target']} · {sorted(requested)}")
    return out
