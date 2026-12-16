"""Sandboxed scanner planning and fail-closed execution guards (v3 §4.2-4.3).

No real scanner process is launched by this module. It validates registry,
capability, authorization gate, L3 dual approval and resource constraints and
produces an execution plan. An actual isolated executor must be injected by the
deployment layer (non-root container, no Docker socket, allowlisted targets).
"""

from __future__ import annotations

import os
from pathlib import Path

from atlasec.core import security
from atlasec.scanners import contracts, registry as registry_mod

DEFAULT_LIMITS = {
    "cpu_seconds": 120,
    "memory_mb": 512,
    "timeout_seconds": 300,
    "network": "authorized_only",
}
MAX_LIMITS = {"cpu_seconds": 600, "memory_mb": 4096, "timeout_seconds": 900}
ACTION_BY_CAPABILITY = {
    "templates": "detect",
    "cve_candidates": "detect",
    "fingerprint": "fingerprint",
    "sqli": "active_safe",
    "auxiliary_scan": "poc",
    "lab_poc": "poc",
    "lab_browser_xss": "poc",
}


def _limits(overrides):
    limits = dict(DEFAULT_LIMITS)
    for key, cap in MAX_LIMITS.items():
        value = (overrides or {}).get(key, limits[key])
        if type(value) is not int or value <= 0 or value > cap:
            raise contracts.ContractError(f"沙箱资源限制无效: {key}")
        limits[key] = int(value)
    if (overrides or {}).get("privileged") or (overrides or {}).get("docker_socket"):
        raise contracts.ContractError("沙箱禁止特权模式与 Docker Socket")
    return limits


def sandbox_environment_ok(paths=None):
    """Best-effort runtime check for deployment; returns issues list (empty = ok)."""
    issues = []
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        issues.append("running_as_root")
    for candidate in paths or ("/var/run/docker.sock", "/run/docker.sock"):
        if Path(candidate).exists():
            issues.append("docker_socket_present")
            break
    return issues


def _action_for(task):
    supplied = task.parameters.get("action")
    if supplied:
        return supplied
    return ACTION_BY_CAPABILITY.get(task.capability, "active_safe")


def plan_task(task, db=None, registry=None, matrix=None):
    """Return a fail-closed execution plan for a ScanTask."""
    task = task.validate()
    registry = registry or registry_mod.load_registry()
    matrix = matrix if matrix is not None else registry_mod.load_matrix()
    reasons = []
    limits = _limits(task.parameters.get("limits"))
    engine = registry["by_id"].get(task.engine)
    mode = engine["effective_mode"] if engine else "disabled"
    selected = registry_mod.select_engines(
        task.capability, task.profile or None, task.gate, registry=registry, matrix=matrix
    )
    ids = {item["id"] for item in selected}
    if not engine:
        reasons.append("engine_not_registered")
    elif task.engine not in ids:
        reasons.append("engine_not_allowed_for_capability_or_gate")
    if task.gate == "L1":
        if mode not in ("report_import", "api_import"):
            reasons.append("l1_requires_import_mode")
    elif mode != "sandboxed_active" and not (task.gate == "L3" and mode == "lab_only"):
        reasons.append(f"engine_not_active:{mode}")
    if task.gate == "L3" and mode != "lab_only":
        reasons.append("l3_requires_lab_only_engine")
    if engine and engine.get("verification_issues"):
        reasons.append("engine_artifact_unverified")
    decision = None
    if task.gate in ("L2", "L3"):
        if db is None:
            reasons.append("missing_database_for_authorization")
        else:
            decision = security.authorize_action(
                db, task.authorization_id, task.target, _action_for(task), gate=task.gate
            )
            if not decision["allowed"]:
                reasons.append(decision["reason"])
    else:
        decision = {"allowed": True, "gate": "L1", "reason": "import_only"}
    return {
        "allowed": not reasons,
        "reasons": sorted(set(reasons)),
        "task_id": task.task_id,
        "engine": task.engine,
        "capability": task.capability,
        "profile": task.profile,
        "gate": task.gate,
        "effective_mode": mode,
        "authorization": decision,
        "limits": limits,
        "sandboxed": task.gate != "L1",
        "environment_issues": sandbox_environment_ok() if task.gate != "L1" else [],
        "argv": _safe_argv(task, mode),
    }


def _safe_argv(task, mode):
    if mode in ("report_import", "api_import", "disabled"):
        return []
    if task.engine == "ffuf":
        return ["ffuf", "-u", f"{task.target}/FUZZ", "-w", "<catalog>", "-of", "json"]
    if task.engine == "nuclei":
        return ["nuclei", "-u", task.target, "-jsonl", "-duc"]
    if task.engine == "zap":
        return ["zap-baseline.py", "-t", task.target, "-J", "report.json"]
    if task.engine == "wapiti":
        return ["wapiti", "-u", task.target, "--format", "json"]
    if task.engine == "nikto":
        return ["nikto", "-h", task.target, "-Format", "json"]
    if task.engine == "sqlmap":
        return ["sqlmap", "-u", task.target, "--batch", "--level=1", "--risk=1"]
    return []


def execute_task(task, db, executor, registry=None, matrix=None):
    """Run through an injected isolated executor only after all guards pass."""
    plan = plan_task(task, db=db, registry=registry, matrix=matrix)
    if not plan["allowed"]:
        raise security.ScopeError("沙箱门禁拒绝: " + ",".join(plan["reasons"]))
    if executor is None:
        raise RuntimeError("未配置隔离执行器（部署层需注入非 root、无 Docker Socket 的沙箱）")
    return executor(plan)
