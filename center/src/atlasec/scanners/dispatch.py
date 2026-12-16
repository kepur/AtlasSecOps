"""Worker-side fail-closed dispatch for planned scanner tasks (v3 §4).

The worker never launches scanner binaries by itself. Each claimed task is
re-validated against the registry, capability matrix, authorization gate and
L3 approvals at execution time. Without an injected isolated executor active
tasks stop at ``awaiting_executor``; import-mode tasks are marked completed
because no execution is required.
"""

from __future__ import annotations

from atlasec.core.db import audit, dump, now
from atlasec.scanners import contracts, sandbox_runner

MAX_PER_TICK = 5
STALE_SECONDS = 600


def _row(r, description):
    cols = [c[0] if isinstance(c, (tuple, list)) else c for c in description]
    return dict(zip(cols, r))


def _task_from_row(row):
    return contracts.ScanTask(
        task_id=row["task_id"],
        project=row["project"],
        asset_id=row["asset_id"],
        target=row["target"],
        capability=row["capability"],
        engine=row["engine"],
        profile=row.get("profile") or "",
        gate=row["gate"],
        authorization_id=row.get("authorization_id") or "",
        parameters={},
    )


def recover_stale(db, ts=None, age=STALE_SECONDS):
    """Re-queue rows left in running state by an interrupted worker."""
    ts = int(ts or now())
    return db.execute(
        "UPDATE scanner_tasks SET state='planned' WHERE state='running' AND ts<?",
        (ts - age,),
    ).rowcount


def claim(db):
    row = db.execute(
        "SELECT * FROM scanner_tasks WHERE state='planned' ORDER BY id LIMIT 1"
    ).fetchone()
    if not row:
        return None
    item = _row(row, db.execute("SELECT * FROM scanner_tasks LIMIT 0").description)
    changed = db.execute(
        "UPDATE scanner_tasks SET state='running' WHERE task_id=? AND state='planned'",
        (item["task_id"],),
    ).rowcount
    if not changed:
        return None
    item["state"] = "running"
    return item


def _finish(db, task_id, state, plan, execution, actor="worker"):
    plan = dict(plan or {})
    plan["execution"] = execution
    db.execute(
        "UPDATE scanner_tasks SET state=?, plan=? WHERE task_id=?",
        (state, dump(plan), task_id),
    )
    detail = execution.get("reason") or execution.get("note") or ""
    audit(db, actor, f"扫描任务 {task_id} → {state}（{detail}）")


def process(db, row, executor=None):
    plan = {}
    try:
        task = _task_from_row(row)
        plan = sandbox_runner.plan_task(task, db=db)
    except Exception as exc:  # noqa: BLE001 - one task must not halt the worker
        execution = {"state": "failed", "reason": "plan_error", "error": str(exc)[:200], "at": now()}
        _finish(db, row["task_id"], "failed", plan, execution)
        return {"task_id": row["task_id"], "state": "failed", "reasons": [execution["error"]]}
    if not plan.get("allowed"):
        reasons = plan.get("reasons") or []
        execution = {"state": "rejected", "reasons": reasons, "at": now()}
        _finish(db, row["task_id"], "rejected", plan, execution)
        return {"task_id": row["task_id"], "state": "rejected", "reasons": reasons}
    mode = plan.get("effective_mode") or ""
    if mode in ("report_import", "api_import"):
        execution = {"state": "import_only", "note": "L1 导入模式，无需执行器", "at": now()}
        _finish(db, row["task_id"], "completed", plan, execution)
        return {"task_id": row["task_id"], "state": "completed", "mode": mode}
    if executor is None:
        execution = {"state": "awaiting_executor", "reason": "未注入隔离执行器", "at": now()}
        _finish(db, row["task_id"], "awaiting_executor", plan, execution)
        return {"task_id": row["task_id"], "state": "awaiting_executor", "reasons": ["executor_missing"]}
    issues = plan.get("environment_issues") or []
    if issues:
        execution = {"state": "failed", "reason": "sandbox_environment_unsafe", "issues": issues, "at": now()}
        _finish(db, row["task_id"], "failed", plan, execution)
        return {"task_id": row["task_id"], "state": "failed", "reasons": issues}
    try:
        result = executor(plan)
    except Exception as exc:  # noqa: BLE001
        execution = {"state": "failed", "reason": "executor_error", "error": str(exc)[:200], "at": now()}
        _finish(db, row["task_id"], "failed", plan, execution)
        return {"task_id": row["task_id"], "state": "failed", "reasons": [execution["error"]]}
    safe = result if isinstance(result, (dict, list, str, int, float, bool, type(None))) else str(result)[:500]
    execution = {"state": "completed", "result": safe, "at": now()}
    _finish(db, row["task_id"], "completed", plan, execution)
    return {"task_id": row["task_id"], "state": "completed", "mode": mode}


def drain(db, executor=None, limit=MAX_PER_TICK):
    summaries = []
    for _ in range(max(1, int(limit))):
        row = claim(db)
        if not row:
            break
        summaries.append(process(db, row, executor=executor))
    return summaries
