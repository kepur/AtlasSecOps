"""按项目三档定时扫描编排（每小时基线 / 每日 CVE 全量 / 深度跨层组合白帽验证）。

引擎（baseline / cve_sweep / combo_sweep）与告警都已存在，本模块只做"到点把对应档次
排进既有队列"并推进下次到期时间；真正的探测由 worker 既有 claim 循环执行。

安全：默认三档全部关闭，须管理员在界面开启后方自动排程；授权由各引擎自身强制
（baseline 校验 projects.allowed，cve_sweep/combo_sweep 走授权资产）。引擎已有活跃
任务、或项目无授权资产时静默跳过（仍推进 next_due，不空转）。
"""

from atlasec.core.db import audit, clean, now
from atlasec.modules.assets.projects import InputError
from atlasec.modules.delivery import ops as delivery_ops
from atlasec.scanners import combo_sweep, cve_sweep

TIERS = ("hourly", "daily", "deep")
TIER_LABELS = {"hourly": "每小时基线", "daily": "每日 CVE 全量", "deep": "深度跨层组合"}
DEFAULT_INTERVAL = {"hourly": 1, "daily": 24, "deep": 168}
MIN_INTERVAL = {"hourly": 1, "daily": 6, "deep": 24}
MAX_INTERVAL = {"hourly": 24, "daily": 168, "deep": 720}


def _clamp_interval(tier, val):
    try:
        v = int(val)
    except (TypeError, ValueError):
        return DEFAULT_INTERVAL[tier]
    return max(MIN_INTERVAL[tier], min(MAX_INTERVAL[tier], v))


def get(db, project):
    """返回 {project, tiers:{tier:{enabled,interval_hours,last_run,next_due}}}；未设置给默认（关闭）。"""
    project = clean(str(project or ""), 100)
    rows = {
        r["tier"]: r
        for r in db.execute(
            "SELECT tier,enabled,interval_hours,last_run,next_due FROM scan_schedules WHERE project=?",
            (project,),
        ).fetchall()
    }
    out = {}
    for tier in TIERS:
        r = rows.get(tier)
        out[tier] = {
            "enabled": bool(r["enabled"]) if r else False,
            "interval_hours": r["interval_hours"] if r else DEFAULT_INTERVAL[tier],
            "last_run": r["last_run"] if r else 0,
            "next_due": r["next_due"] if r else 0,
        }
    return {"project": project, "tiers": out}


def set_schedule(db, actor, b):
    """设置项目三档调度；b={"project":.., "tiers":{tier:{enabled,interval_hours}}}。只写给出的档。"""
    project = clean(str((b or {}).get("project") or ""), 100)
    if not project:
        raise InputError("必须指定项目")
    tiers = (b or {}).get("tiers") or {}
    if not isinstance(tiers, dict):
        raise InputError("调度配置格式不正确")
    ts = now()
    for tier in TIERS:
        cfg = tiers.get(tier)
        if cfg is None:
            continue
        if not isinstance(cfg, dict):
            raise InputError(f"{TIER_LABELS[tier]} 配置格式不正确")
        enabled = 1 if cfg.get("enabled") else 0
        interval = _clamp_interval(tier, cfg.get("interval_hours", DEFAULT_INTERVAL[tier]))
        existing = db.execute(
            "SELECT next_due FROM scan_schedules WHERE project=? AND tier=?", (project, tier)
        ).fetchone()
        # 首次开启 → 立即到期（下个 worker 周期即跑一次）；否则保留原 next_due
        if enabled and not (existing and existing["next_due"]):
            next_due = ts
        else:
            next_due = existing["next_due"] if existing else 0
        db.execute(
            """INSERT INTO scan_schedules(project,tier,enabled,interval_hours,last_run,next_due,actor,updated)
               VALUES(?,?,?,?,0,?,?,?)
               ON CONFLICT(project,tier) DO UPDATE SET
               enabled=excluded.enabled, interval_hours=excluded.interval_hours,
               next_due=excluded.next_due, actor=excluded.actor, updated=excluded.updated""",
            (project, tier, enabled, interval, next_due, clean(str(actor or ""), 60), ts),
        )
    audit(db, actor, f"更新项目「{project}」扫描调度")
    return get(db, project)


def _enqueue(db, actor, project, tier, interval_hours):
    """把一档扫描排进既有队列；返回简短说明。引擎幂等异常（已在运行/无目标）由 tick 吞掉。"""
    if tier == "hourly":
        assets = delivery_ops._project_authorized_assets(db, project, None)
        if not assets:
            return "无授权资产"
        return f"基线入队 {cve_sweep._enqueue_baseline(db, actor, assets)} 项"
    if tier == "daily":
        cve_sweep.start(db, actor, {"project": project, "window_hours": interval_hours})
        return "CVE 全量白帽探测已启动"
    if tier == "deep":
        combo_sweep.start(db, actor, {"project": project, "window_hours": interval_hours, "depth": 2})
        return "深度跨层组合已启动"
    return "未知档次"


def tick(db, actor="scheduler", ts=None):
    """worker 每周期调用：到期且开启的档次排队并推进 next_due。返回 {due, fired}。"""
    ts = ts or now()
    due = db.execute(
        "SELECT project,tier,interval_hours FROM scan_schedules "
        "WHERE enabled=1 AND next_due<=? ORDER BY next_due LIMIT 50",
        (ts,),
    ).fetchall()
    fired = 0
    for r in due:
        try:
            note = _enqueue(db, actor, r["project"], r["tier"], r["interval_hours"])
            fired += 1
        except (ValueError, InputError) as exc:
            note = f"跳过（{exc}）"
        db.execute(
            "UPDATE scan_schedules SET last_run=?, next_due=? WHERE project=? AND tier=?",
            (ts, ts + r["interval_hours"] * 3600, r["project"], r["tier"]),
        )
        audit(db, actor, f"定时调度 {TIER_LABELS.get(r['tier'], r['tier'])}「{r['project']}」：{note}")
    return {"due": len(due), "fired": fired}
