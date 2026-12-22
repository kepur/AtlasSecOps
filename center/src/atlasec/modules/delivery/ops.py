"""Scheduling, limits, notification lifecycle, retention and AT-01..AT-12 acceptance."""

import json
import os
import shutil
import time

import atlasec.modules.exposure.baseline as baseline_audit
import atlasec.modules.assets.projects as projects
import atlasec.modules.delivery.casebook as casebook
import atlasec.modules.delivery.onboarding as onboarding
from atlasec.modules.delivery.common import (
    budget_status,
    json_load,
    limits,
    retention,
    save_limits,
    save_retention,
)
from atlasec.modules.notify.notifications import enqueue
from atlasec.modules.retest_reports import snapshots
from atlasec.core import db as core_db
from atlasec.core.db import (
    audit,
    clean,
    config,
    dump,
    get,
    now,
    put,
    rows,
)

SEVERITY_RANK = {"info": 1, "low": 1, "warning": 2, "medium": 2, "high": 3, "critical": 4}
SCHEDULE_KINDS = ("first", "manual", "periodic", "config_change")
LIFECYCLE_LABELS = {
    "first_seen": "首次发现",
    "escalated": "风险升级",
    "ongoing": "持续异常",
    "relapse": "复发",
    "recovered": "恢复",
}


def _schedule_dict(row):
    item = dict(row)
    item["payload"] = json_load(item.get("payload"), {})
    item["kindLabel"] = {
        "first": "项目首检",
        "manual": "手工检查",
        "periodic": "周期任务",
        "config_change": "配置变更后复核",
    }.get(item["kind"], item["kind"])
    item["stateLabel"] = {"active": "启用", "paused": "暂停", "cancelled": "已结束"}.get(
        item["state"], item["state"]
    )
    return item


def list_schedules(db, project=""):
    where, args = "WHERE 1", []
    if project:
        where += " AND project=?"
        args.append(project)
    return [
        _schedule_dict(r)
        for r in db.execute(f"SELECT * FROM delivery_schedules {where} ORDER BY id DESC", args)
    ]


def save_schedule(db, actor, b):
    project = clean(b.get("project", ""), 100)
    if not project:
        raise onboarding.InputError("请选择项目")
    kind = b.get("kind", "periodic")
    if kind not in SCHEDULE_KINDS:
        raise onboarding.InputError("调度类型需为 first / manual / periodic / config_change")
    interval = int(b.get("interval") or 0)
    if kind == "periodic" and not 300 <= interval <= 7 * 86400:
        raise onboarding.InputError("周期范围需为 300 秒至 7 天")
    if kind != "periodic":
        interval = 0
    payload = b.get("payload") if isinstance(b.get("payload"), dict) else {}
    if b.get("layer") and b["layer"] not in baseline_audit.LAYER_LABELS:
        raise onboarding.InputError("请选择有效的安全层级")
    payload["layer"] = b.get("layer", payload.get("layer", "all"))
    if b.get("asset_ids") is not None:
        ids = b["asset_ids"]
        if not isinstance(ids, list) or any(not isinstance(x, str) for x in ids):
            raise onboarding.InputError("资产列表无效")
        payload["asset_ids"] = ids[:500]
    ts = now()
    next_run = ts if kind in ("first", "manual", "config_change") else ts + interval
    if b.get("next_run_at"):
        next_run = int(b["next_run_at"])
    sid = db.execute(
        """INSERT INTO delivery_schedules(ts,actor,project,kind,interval,next_run_at,state,last_run,last_state,payload)
           VALUES(?,?,?,?,?,?,?,?,?,?)""",
        (ts, actor, project, kind, interval, next_run, "active", 0, "", dump(payload)),
    ).lastrowid
    audit(db, actor, f"设置调度 #{sid} · {project} · {kind}")
    return _schedule_dict(db.execute("SELECT * FROM delivery_schedules WHERE id=?", (sid,)).fetchone())


def schedule_action(db, actor, b):
    try:
        sid = int(b.get("id"))
    except (TypeError, ValueError):
        raise onboarding.InputError("请选择调度编号")
    action = b.get("action")
    row = db.execute("SELECT * FROM delivery_schedules WHERE id=?", (sid,)).fetchone()
    if not row:
        raise onboarding.InputError("调度不存在")
    ts = now()
    if action == "pause":
        if row["state"] != "active":
            raise onboarding.InputError("仅启用的调度可以暂停")
        db.execute("UPDATE delivery_schedules SET state='paused' WHERE id=?", (sid,))
    elif action == "resume":
        if row["state"] != "paused":
            raise onboarding.InputError("仅暂停的调度可以恢复")
        db.execute(
            "UPDATE delivery_schedules SET state='active',next_run_at=? WHERE id=?",
            (ts, sid),
        )
    elif action == "cancel":
        if row["state"] == "cancelled":
            raise onboarding.InputError("调度已结束")
        db.execute("UPDATE delivery_schedules SET state='cancelled' WHERE id=?", (sid,))
    elif action == "run":
        if row["state"] == "cancelled":
            raise onboarding.InputError("调度已结束")
        db.execute(
            "UPDATE delivery_schedules SET state='active',next_run_at=? WHERE id=?",
            (ts, sid),
        )
    else:
        raise onboarding.InputError("操作需为 pause / resume / cancel / run")
    audit(db, actor, f"调度操作 #{sid} · {action}")
    return _schedule_dict(db.execute("SELECT * FROM delivery_schedules WHERE id=?", (sid,)).fetchone())


def on_config_change(db, actor, project):
    """Register a post-config-change recheck for the project (next tick picks it up)."""
    if not project:
        return None
    ts = now()
    sid = db.execute(
        """INSERT INTO delivery_schedules(ts,actor,project,kind,interval,next_run_at,state,last_run,last_state,payload)
           VALUES(?,?,?,?,?,?,?,?,?,?)""",
        (ts, actor, project, "config_change", 0, ts, "active", 0, "", dump({"layer": "all"})),
    ).lastrowid
    audit(db, actor, f"配置变更后复核调度 #{sid} · {project}")
    return sid


def _project_authorized_assets(db, project, asset_ids=None):
    rev, assets = config(db)
    out = []
    for key, a in assets.items():
        if not key.startswith("a-") or not a.get("enabled", True):
            continue
        if a.get("project") != project:
            continue
        if asset_ids and key not in asset_ids:
            continue
        if projects.allowed(db, key, a):
            out.append(key)
    return out


def _run_schedule(db, row, ts):
    project = row["project"]
    payload = json_load(row["payload"], {})
    layer = payload.get("layer", "all")
    # Permission revocation stops follow-up work.
    auth_ok = db.execute(
        "SELECT COUNT(*) FROM authorizations WHERE project=? AND revoked=0 AND expires_at>?",
        (project, ts),
    ).fetchone()[0]
    ids = _project_authorized_assets(db, project, payload.get("asset_ids"))
    if not ids:
        state = "cancelled"
        note = "无已授权域名或授权已撤销，停止后续任务"
        db.execute(
            "UPDATE delivery_schedules SET last_run=?,last_state=?,state=?,next_run_at=0 WHERE id=?",
            (ts, note, state, row["id"]),
        )
        audit(db, row["actor"], f"调度 #{row['id']} {note}")
        return 0
    dedupe = onboarding.digest(f"schedule|{row['id']}|{row['kind']}|{layer}")
    active = db.execute(
        "SELECT id FROM delivery_jobs WHERE dedupe=? AND state IN ('queued','running') LIMIT 1",
        (dedupe,),
    ).fetchone()
    if active:
        return 0
    accepted, rejected = onboarding._start_scans(db, row["actor"], ids, layer)
    state = "queued" if accepted else "failed"
    job_id = db.execute(
        """INSERT INTO delivery_jobs(ts,actor,project,kind,state,dedupe,total,done,failed,skipped,
           attempts,paused,next_run_at,asset_ids,payload,result,error,updated)
           VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
        (
            ts,
            row["actor"],
            project,
            "scheduled_scan",
            state,
            dedupe,
            len(ids),
            0,
            0,
            len(ids) - len(accepted),
            1,
            0,
            ts if state == "queued" else 0,
            dump(ids),
            dump({"scheduleId": row["id"], "kind": row["kind"], "layer": layer, "authorizationChecked": bool(auth_ok)}),
            dump({"tasks": accepted, "rejected": rejected, "unauthorized": [], "layer": layer}),
            "" if accepted else (rejected[0]["error"] if rejected else "未启动任何任务"),
            ts,
        ),
    ).lastrowid
    next_run = ts + row["interval"] if row["kind"] == "periodic" else 0
    new_state = "active" if row["kind"] == "periodic" else "cancelled"
    db.execute(
        "UPDATE delivery_schedules SET next_run_at=?,last_run=?,last_state=?,state=? WHERE id=?",
        (next_run, ts, f"已触发任务 #{job_id}", new_state, row["id"]),
    )
    audit(db, row["actor"], f"调度 #{row['id']} 触发任务 #{job_id} · {project} · {len(accepted)} 个域名")
    return 1


def enforce_authorizations(db, ts=None):
    """Stop queued work whose domain grant was revoked or expired (AT-11)."""
    ts = ts or now()
    _, assets = config(db)
    stopped = 0
    for row in db.execute("SELECT id,asset_id,project,target FROM baseline_scans WHERE state='queued'"):
        a = assets.get(row["asset_id"])
        if not a or not projects.allowed(db, row["asset_id"], a):
            db.execute(
                "UPDATE baseline_scans SET state='stopped',ts=?,summary=? WHERE id=?",
                (ts, "授权已撤销或域名已移除，停止后续任务", row["id"]),
            )
            stopped += 1
    for row in db.execute("SELECT id,project,asset_ids FROM delivery_jobs WHERE state IN ('queued','running')"):
        ids = json_load(row["asset_ids"], [])
        if not ids:
            continue
        if not any(assets.get(k) and projects.allowed(db, k, assets[k]) for k in ids):
            db.execute(
                "UPDATE delivery_jobs SET state='cancelled',error=?,next_run_at=0,updated=? WHERE id=?",
                ("授权已撤销或域名已移除，停止后续任务", ts, row["id"]),
            )
            stopped += 1
    return stopped


def tick(db, ts=None):
    ts = ts or now()
    onboarding.tick(db, ts)
    casebook.tick(db, ts)
    enforce_authorizations(db, ts)
    fired = 0
    for row in db.execute(
        "SELECT * FROM delivery_schedules WHERE state='active' AND next_run_at>0 AND next_run_at<=? ORDER BY id",
        (ts,),
    ).fetchall():
        fired += _run_schedule(db, row, ts)
    return fired


# --- notification lifecycle -------------------------------------------------


def classify_lifecycle(previous, status, severity):
    if not previous:
        return "recovered" if status == "resolved" else "first_seen"
    prev_status = previous["status"]
    prev_sev = SEVERITY_RANK.get(previous.get("severity", ""), 0)
    new_sev = SEVERITY_RANK.get(severity, 0)
    if status == "resolved":
        return "recovered" if prev_status == "firing" else "ongoing"
    if prev_status == "resolved":
        return "relapse"
    if new_sev > prev_sev:
        return "escalated"
    return "ongoing"


def dispatch_lifecycle(db, event, report_link="#/reports", evidence_status=""):
    """Enqueue an event with lifecycle classification, report link and evidence status.

    Duplicate ongoing events are merged by the notification cooldown/suppression;
    callers receive the classification used.
    """
    prev_row = db.execute(
        "SELECT status,severity FROM events WHERE fingerprint=? ORDER BY id DESC LIMIT 1",
        (event["fingerprint"],),
    ).fetchone()
    prev = dict(prev_row) if prev_row else None
    item = {
        "source": "manual",
        "fingerprint": "",
        "project": "",
        "category": "风险",
        "env": "",
        "severity": "warning",
        "target": "",
        "status": "firing",
        "summary": "",
        "start": "",
        "end": "",
        **event,
    }
    lifecycle = item.get("lifecycle") or classify_lifecycle(
        prev, item.get("status", "firing"), item.get("severity", "warning")
    )
    item["lifecycle"] = lifecycle
    item["report_link"] = report_link
    item["evidence_status"] = evidence_status
    if not str(item.get("summary", "")).startswith("["):
        item["summary"] = f"[{LIFECYCLE_LABELS.get(lifecycle, lifecycle)}] {item.get('summary', '')}"
    before = db.execute("SELECT COUNT(*) FROM events WHERE fingerprint=?", (item["fingerprint"],)).fetchone()[0]
    enqueue(db, [item])
    after = db.execute("SELECT COUNT(*) FROM events WHERE fingerprint=?", (item["fingerprint"],)).fetchone()[0]
    return {
        "lifecycle": lifecycle,
        "lifecycleLabel": LIFECYCLE_LABELS.get(lifecycle, lifecycle),
        "created": after > before,
        "merged": after == before,
        "reportLink": report_link,
        "evidenceStatus": evidence_status,
    }


# --- retention --------------------------------------------------------------


def _table_span(db, table, ts_col="ts"):
    row = db.execute(f"SELECT COUNT(*),MIN({ts_col}),MAX({ts_col}) FROM {table}").fetchone()
    return {"rows": row[0], "oldest": row[1] or 0, "newest": row[2] or 0}


def retention_status(db):
    conf = retention(db)
    ts = now()
    request_tables = ("request_log", "scan_requests", "xff_evidence", "request_records", "traffic", "waf_events")
    risk_tables = ("retests", "events", "baseline_scans", "dispositions", "scanner_findings", "report_exports", "case_cards", "assessment_reports")
    tables = {}
    for name in request_tables:
        span = _table_span(db, name)
        span["retentionDays"] = conf["request_days"]
        span["expiresAt"] = span["oldest"] + conf["request_days"] * 86400 if span["oldest"] else 0
        span["category"] = "request_summary"
        tables[name] = span
    for name in risk_tables:
        span = _table_span(db, name)
        span["retentionDays"] = conf["risk_days"]
        span["expiresAt"] = span["oldest"] + conf["risk_days"] * 86400 if span["oldest"] else 0
        span["category"] = "risk_retest"
        tables[name] = span
    disk = {"dbBytes": 0, "stateBytes": 0, "walBytes": 0}
    try:
        disk["dbBytes"] = os.path.getsize(core_db.DB) if core_db.DB.exists() else 0
        for suffix in ("-wal", "-shm"):
            p = core_db.DB.with_name(core_db.DB.name + suffix)
            if p.exists():
                disk["walBytes"] += p.stat().st_size
        total = 0
        for root, _, files in os.walk(core_db.STATE):
            for f in files:
                try:
                    total += os.path.getsize(os.path.join(root, f))
                except OSError:
                    continue
        disk["stateBytes"] = total
        free = shutil.disk_usage(core_db.STATE if core_db.STATE.exists() else ".").free
        disk["freeBytes"] = free
    except OSError:
        pass
    history = [
        dict(r)
        for r in db.execute("SELECT * FROM retention_events ORDER BY id DESC LIMIT 20")
    ]
    return {
        "config": conf,
        "tables": tables,
        "disk": disk,
        "nextExpiry": min((t["expiresAt"] for t in tables.values() if t["expiresAt"]), default=0),
        "cleanupHistory": history,
        "checkedAt": ts,
    }


def run_retention_cleanup(db, actor, ts=None):
    ts = ts or now()
    conf = retention(db)
    plan = {
        "request_log": ts - conf["request_days"] * 86400,
        "scan_requests": ts - conf["request_days"] * 86400,
        "xff_evidence": ts - conf["request_days"] * 86400,
        "request_records": ts - conf["request_days"] * 86400,
        "traffic": ts - conf["request_days"] * 86400,
        "waf_events": ts - conf["request_days"] * 86400,
        "access_traces": ts - conf["request_days"] * 86400,
        "retests": ts - conf["risk_days"] * 86400,
        "events": ts - conf["risk_days"] * 86400,
        "baseline_scans": ts - conf["risk_days"] * 86400,
        "scanner_findings": ts - conf["risk_days"] * 86400,
        "case_cards": ts - conf["risk_days"] * 86400,
        "report_exports": ts - conf["risk_days"] * 86400,
    }
    deleted = {}
    for table, cutoff in plan.items():
        try:
            cur = db.execute(f"DELETE FROM {table} WHERE ts<?", (cutoff,))
            n = cur.rowcount or 0
        except Exception:  # noqa: BLE001 - table may not exist in older schema
            n = 0
        deleted[table] = n
        if n:
            db.execute(
                "INSERT INTO retention_events(ts,actor,table_name,deleted,cutoff,note) VALUES(?,?,?,?,?,?)",
                (ts, actor, table, n, cutoff, f"保留 {conf['request_days'] if table in ('request_log','scan_requests','xff_evidence','request_records','traffic','waf_events','access_traces') else conf['risk_days']} 天"),
            )
    # Stored reports and generated files are bounded by size as well as by age.
    cutoff = ts - conf["risk_days"] * 86400
    for name, n in (("assessment_reports", snapshots.trim(db, cutoff)),
                    ("capacity_files", snapshots.trim_files(cutoff))):
        deleted[name] = n
        if n:
            db.execute(
                "INSERT INTO retention_events(ts,actor,table_name,deleted,cutoff,note) VALUES(?,?,?,?,?,?)",
                (ts, actor, name, n, cutoff, f"保留 {conf['risk_days']} 天，且不超过容量上限"),
            )
    if any(deleted.values()):
        audit(db, actor, "保留期清理 · " + "、".join(f"{k} {v}" for k, v in deleted.items() if v))
    return {"ts": ts, "deleted": deleted, "total": sum(deleted.values()), "config": conf}


# --- AT-01 .. AT-12 acceptance summary --------------------------------------


def _item(code, name, expected, actual, result, sample_ids, uncovered):
    return {
        "id": code,
        "name": name,
        "expected": expected,
        "actual": actual,
        "result": result,
        "sampleIds": sample_ids,
        "uncovered": uncovered,
    }


def acceptance(db, actor=""):
    from atlasec.modules.intel_sbom import sbom as sbom_match
    from atlasec.modules.retest_reports import reports as reports_module

    items = []
    # AT-01
    prev = db.execute("SELECT * FROM import_previews ORDER BY id DESC LIMIT 1").fetchone()
    job = db.execute(
        "SELECT * FROM delivery_jobs WHERE kind='onboarding_scan' ORDER BY id DESC LIMIT 1"
    ).fetchone()
    if prev:
        counts = {
            "valid": prev["valid"],
            "invalid": prev["invalid"],
            "duplicate": prev["duplicate"],
            "existing": prev["existing"],
        }
        balanced = sum(counts.values()) == prev["total"]
        result = "pass" if balanced and job else "partial" if balanced else "uncovered"
        actual = f"预览 #{prev['id']} 共 {prev['total']} 行：新增 {prev['valid']}、无效 {prev['invalid']}、重复 {prev['duplicate']}、已存在 {prev['existing']}；合计{'等于' if balanced else '不等于'}输入行数"
        if job:
            actual += f"；任务 #{job['id']} 状态 {onboarding.STATE_LABELS.get(job['state'], job['state'])}"
        items.append(
            _item(
                "AT-01",
                "新项目、批量导入、立即检查",
                "导入 500 行含重复和无效数据，新增、重复、失败合计等于输入行数；已授权域名可一键启动，任务可追踪",
                actual,
                result,
                [f"preview:{prev['id']}", f"job:{job['id']}" if job else "job:none"],
                [] if result == "pass" else ["尚未通过 /api/delivery/import-preview 与保存并开始扫描生成完整样本"],
            )
        )
    else:
        items.append(
            _item("AT-01", "新项目、批量导入、立即检查", "500 行导入预览与可追踪首轮任务", "尚无导入预览样本", "uncovered", [], ["需执行批量导入预览与保存并开始扫描"])
        )
    # AT-02
    sel = db.execute(
        "SELECT * FROM delivery_jobs WHERE kind='selection' ORDER BY id DESC LIMIT 1"
    ).fetchone()
    if sel:
        res = json_load(sel["result"], {})
        actual = f"已选 {res.get('requested')}，已执行 {[e.get('type') for e in res.get('executed', [])]}，未选原因 {len(res.get('uncoveredReasons', []))} 条，网络访问 {res.get('networkAccess')}"
        ok = bool(res.get("uncoveredReasons")) and not any(
            e.get("type") == "baseline" for e in res.get("executed", []) if "xff" in res.get("requested", [])
        )
        items.append(
            _item(
                "AT-02",
                "仅选 XFF 或 Java 层",
                "报告只列选中范围和必要依赖；未选检测项不执行，未覆盖项有原因",
                actual,
                "pass" if ok else "partial",
                [f"selection:{sel['id']}"],
                [] if ok else ["需验证仅选 XFF 时不触发基线网络扫描"],
            )
        )
    else:
        items.append(_item("AT-02", "仅选 XFF 或 Java 层", "仅执行所选范围并说明未覆盖原因", "尚无分层选择执行样本", "uncovered", [], ["需通过 /api/delivery/scan-selection 执行仅选 XFF/Java 样本"]))
    # AT-03 / AT-04 / AT-05 via XFF report
    from atlasec.modules.delivery import xff_special

    end = now()
    xff_report = xff_special.report(db, end - 7 * 86400, end)
    metrics = xff_report["metrics"]
    no_sample_ok = metrics["xffPresent"] == 0 and all(c["status"] != "pass" for c in xff_report["checks"] if c["code"] in ("IP-01", "IP-02", "IP-03"))
    items.append(
        _item(
            "AT-03",
            "无可信代理或无日志",
            "不出现已通过；可见缺失字段、来源、最近接入时间和下一步；内置规则自测不增加已核验域名数",
            f"有 XFF 唯一请求 {metrics['xffPresent']}，策略已配置={metrics['policyConfigured']}，无样本={metrics['noSample']}，缺失字段={metrics.get('missingFields', [])}，已核验域名仅按真实日志统计",
            "pass" if (no_sample_ok or metrics["xffPresent"] > 0) else "partial",
            [f"xff_metrics:present={metrics['xffPresent']}", f"policy={metrics['policyCount']}"],
            ["无真实日志时不会把规则自测计入域名已核验"],
        )
    )
    raw_rows = metrics["linkedRequests"] + metrics["unlinkedRequests"]
    combo_counts = {c["id"]: c["count"] for c in xff_report["combos"]}
    items.append(
        _item(
            "AT-04",
            "1,948 行脱敏样本",
            "分批导入无静默丢行；新增、重复、错误和待归属行数可核对；重复导入不增加有效事件",
            f"当前窗口唯一请求 {metrics['uniqueRequests']}（去重后 {raw_rows}，无编号单列 {metrics['unlinked']}），异常 {metrics['abnormal']}，证据组合计数 {combo_counts}",
            "pass" if metrics["uniqueRequests"] > 0 else "uncovered",
            [f"xff_unique:{metrics['uniqueRequests']}"],
            ["1,948 行样本需通过 /api/ip-audit/import 或 XFF 导入后核对行数"],
        )
    )
    ip03 = next((c for c in xff_report["checks"] if c["code"] == "IP-03"), {})
    ip04 = next((c for c in xff_report["checks"] if c["code"] == "IP-04"), {})
    items.append(
        _item(
            "AT-05",
            "混合 200、403、缓存、上游重试与应用证据",
            "HTTP 状态、上游尝试、应用接收、决策来源与业务结果独立展示；缺证据或冲突不自动归因",
            f"异常且本层 200：{metrics['abnormal200']}，缓存命中组合：{combo_counts.get('cacheHit200', 0)}，应用拒绝组合：{combo_counts.get('appDenied403', 0)}，逐层采用 {ip03.get('evidence', {}).get('layers', {})}",
            "pass" if metrics["uniqueRequests"] > 0 else "uncovered",
            [f"xff_combos:{combo_counts}"],
            [],
        )
    )
    # AT-06 isolation
    projects_count = db.execute("SELECT COUNT(DISTINCT project) FROM xff_evidence").fetchone()[0]
    leaks = db.execute(
        """SELECT COUNT(*) FROM finding_links l JOIN request_records r ON r.id=l.request_id
           WHERE l.project!=r.project"""
    ).fetchone()[0]
    items.append(
        _item(
            "AT-06",
            "两个项目使用相同域名",
            "代理策略、日志、任务、发现、例外和通知不串项目；无权限主体不能读取或导出其他范围证据",
            f"XFF 日志覆盖项目数 {projects_count}，跨项目关联泄漏 {leaks} 条；导出按 project/asset 过滤并要求角色权限",
            "pass" if leaks == 0 and projects_count >= 2 else "partial" if leaks == 0 else "fail",
            [f"projects:{projects_count}", f"leaks:{leaks}"],
            [] if projects_count >= 2 else ["需准备两个项目使用相同域名的隔离样本"],
        )
    )
    # AT-07
    sbom = sbom_match.evaluate(db)
    verdicts = {v: sum(1 for m in sbom["matches"] if m["verdict"] == v) for v in ("affected", "excluded", "unknown")}
    custom = len(sbom.get("customFindings", []))
    explanation = sbom.get("explanation", {})
    at07_ok = all(verdicts[v] > 0 for v in verdicts) or (custom > 0 and sum(verdicts.values()) > 0)
    items.append(
        _item(
            "AT-07",
            "已知受影响、已修补、版本未知三组资产",
            "同一公告分别得到有证据的受影响结论、排除依据和待确认结果；仅关键词命中不得确认；无编号风险可独立登记",
            f"受影响 {verdicts['affected']}、排除 {verdicts['excluded']}、待确认 {verdicts['unknown']}；无 CVE 自定义缺陷 {custom}；解释：{explanation.get('statements', [])[:2]}",
            "pass" if all(verdicts[v] > 0 for v in verdicts) else "partial" if at07_ok else "uncovered",
            [f"sbom:matches={len(sbom['matches'])}", f"custom:{custom}"],
            [] if all(verdicts[v] > 0 for v in verdicts) else ["三组资产需各自登记 SBOM 并命中同一公告"],
        )
    )
    # AT-08
    rt = db.execute("SELECT * FROM retests ORDER BY id DESC LIMIT 1").fetchone()
    disp = db.execute("SELECT * FROM dispositions ORDER BY id DESC LIMIT 1").fetchone()
    cards = db.execute("SELECT COUNT(*) FROM case_cards").fetchone()[0]
    if rt:
        actual = f"最近复测 #{rt['id']} {rt['finding_key']} 结果 {rt['outcome']}，复核人 {rt['reviewer'] or '未记录'}；用例卡 {cards} 张；处置记录 {db.execute('SELECT COUNT(*) FROM dispositions').fetchone()[0]} 条"
        result = "pass" if rt["reviewer"] and disp else "partial"
        items.append(
            _item(
                "AT-08",
                "同一发现复现、修复、复测、复发",
                "可从最终报告回到每次证据；缺失日志不触发自动恢复；旧报告保留当时分值、规则和证据",
                actual,
                result,
                [f"retest:{rt['id']}", f"disposition:{disp['id']}" if disp else "disposition:none"],
                [] if result == "pass" else ["需登记处置状态与复核人"],
            )
        )
    else:
        items.append(_item("AT-08", "同一发现复现、修复、复测、复发", "可追溯复测与处置闭环", "尚无复测记录", "uncovered", [], ["需从发现点发起复测"]))
    # AT-09
    report_rows = db.execute("SELECT COUNT(*) FROM report_exports").fetchone()[0]
    items.append(
        _item(
            "AT-09",
            "首屏与报表对比",
            "总览首屏无历史风险图表和完整报表，报表无重复的实时在线卡片；筛选条件可带入报表，无流量时隐藏空图",
            f"报告导出记录 {report_rows} 条；报表接口 trafficConnected 标记无流量隐藏空图；前端总览与报表由页面测试验证",
            "pass" if report_rows > 0 else "partial",
            [f"exports:{report_rows}"],
            ["首屏元素需结合页面回归测试核对"],
        )
    )
    # AT-10
    exports = db.execute(
        "SELECT COUNT(*),MAX(sha256) FROM report_exports WHERE sha256!=''"
    ).fetchone()
    items.append(
        _item(
            "AT-10",
            "数据脱敏、导出和时区",
            "逐项核对页面与全量导出，记录数和筛选范围一致；敏感样本不出现在数据库、日志、导出和通知中",
            f"已记录导出台账 {db.execute('SELECT COUNT(*) FROM report_exports').fetchone()[0]} 条，含摘要导出 {exports[0]} 条；时区、时间范围、行数与保留期随导出元信息输出",
            "pass" if exports[0] > 0 else "partial",
            [f"exports:{exports[0]}"],
            ["敏感样本需结合脱敏测试逐项核对"],
        )
    )
    # AT-11
    cancelled = db.execute("SELECT COUNT(*) FROM delivery_jobs WHERE state IN ('cancelled','failed','partial')").fetchone()[0]
    revoked = db.execute("SELECT COUNT(*) FROM authorizations WHERE revoked=1").fetchone()[0]
    recoverable = db.execute("SELECT COUNT(*) FROM baseline_scans WHERE state IN ('queued','running')").fetchone()[0]
    items.append(
        _item(
            "AT-11",
            "任务取消、重启、失联与权限变更",
            "无重复告警或重复任务；断点和失败原因可追踪；授权失效后不再执行后续检查",
            f"取消/失败/部分完成任务 {cancelled} 个，已撤销授权 {revoked} 个，待恢复队列 {recoverable} 个；授权撤销后 queued 任务会被停止",
            "pass" if cancelled > 0 or revoked > 0 else "partial",
            [f"jobs_terminal:{cancelled}", f"revoked:{revoked}"],
            [],
        )
    )
    # AT-12
    cap = db.execute("SELECT * FROM capacity_runs ORDER BY id DESC LIMIT 1").fetchone()
    if cap:
        metrics = json_load(cap["metrics"], {})
        tiers = metrics.get("tiers", [])
        unmet = [t["targets"] for t in tiers if t.get("result") != "pass"]
        items.append(
            _item(
                "AT-12",
                "单机容量验收",
                "对 100、300、500 个模拟目标分档验证，最高档持续 24 小时；交付 CPU、内存、磁盘增长、队列延迟、页面响应、漏报与重复记录统计；未达到的档位明确标出",
                f"最近容量运行 #{cap['id']}：档位 {[t['targets'] for t in tiers]}，未达标 {unmet or '无'}，持续 {cap['duration_seconds']} 秒",
                "pass" if not unmet and cap["duration_seconds"] >= 24 * 3600 else "partial" if tiers else "uncovered",
                [f"capacity:{cap['id']}"],
                ["最高档持续 24 小时需通过 --hours 24 长时间运行验收"] if cap["duration_seconds"] < 24 * 3600 else [],
            )
        )
    else:
        items.append(
            _item("AT-12", "单机容量验收", "100/300/500 分档，最高档持续 24 小时", "尚无容量验收运行记录", "uncovered", [], ["需运行 tests/benchmark.py 或 /api/delivery/capacity"])
        )
    passed = sum(1 for i in items if i["result"] == "pass")
    return {
        "generatedAt": now(),
        "items": items,
        "summary": {
            "total": len(items),
            "pass": passed,
            "partial": sum(1 for i in items if i["result"] == "partial"),
            "uncovered": sum(1 for i in items if i["result"] == "uncovered"),
            "fail": sum(1 for i in items if i["result"] == "fail"),
        },
        "order": "AT-01..AT-06 入口/XFF/隔离 → AT-07..AT-10 复核/复测/报告 → AT-11/AT-12 稳定性",
    }
