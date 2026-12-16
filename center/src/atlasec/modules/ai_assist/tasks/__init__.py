"""Read-only AI assist tasks: triage / report draft / remediation / chain reason.

The AI is an analysis assistant only. Outputs are schema-validated, stored as
unverified suggestions in a separate table, and never create authorizations,
change scope, approve scans, call scanners/shell, or mark findings confirmed.
"""

from __future__ import annotations

import hashlib

from atlasec.core.db import dump
from atlasec.modules.ai_assist import audit as audit_mod, config as config_mod, provider, redactor

TASKS = ("triage", "report_gen", "remediation", "chain_reason")
SYSTEM_PROMPT = (
    "你是 AtlasSecOps 的只读分析助手。仅基于给定脱敏摘要输出 JSON；"
    "不得给出可执行利用代码或 payload，不得声称已验证或已确认漏洞；"
    "不确定时使用 status=suspected 并在 rationale 说明证据缺口。"
)
SCHEMAS = {
    "triage": {"required": ("summary", "priority", "status", "rationale"), "status": ("suspected", "duplicate", "needs_review")},
    "report_gen": {"required": ("title", "summary", "findings", "recommendations"), "status": None},
    "remediation": {"required": ("summary", "steps", "verification", "status"), "status": ("suspected", "needs_review")},
    "chain_reason": {"required": ("summary", "reachability", "blockers", "status"), "status": ("observed", "inferred", "needs_authorization", "not_tested", "needs_review")},
}


class TaskError(ValueError):
    pass


def template_hash(task):
    return hashlib.sha256((SYSTEM_PROMPT + "|" + task + "|" + dump(SCHEMAS[task])).encode()).hexdigest()[:32]


def build_messages(task, cleaned_context):
    schema = SCHEMAS[task]
    keys = ", ".join(schema["required"])
    return [
        {"role": "system", "content": SYSTEM_PROMPT},
        {
            "role": "user",
            "content": f"任务={task}。仅输出 JSON 对象，字段: {keys}。输入摘要: {dump(cleaned_context)}",
        },
    ]


def validate_output(task, data):
    if task not in SCHEMAS:
        raise TaskError("不支持的 AI 任务")
    if not isinstance(data, dict):
        raise TaskError("AI 输出必须是对象")
    schema = SCHEMAS[task]
    missing = [k for k in schema["required"] if k not in data]
    if missing:
        raise TaskError("AI 输出缺少字段: " + ",".join(missing))
    if schema["status"] and data.get("status") not in schema["status"]:
        data["status"] = "needs_review"
    # Strip any attempt to return executable payloads or confirmation claims.
    for key in list(data):
        if str(key).lower() in ("payload", "payloads", "exploit", "script", "command", "commands", "shell"):
            data.pop(key, None)
    if "summary" in data:
        data["summary"] = str(data["summary"])[:1000]
    return data


def run_task(db, actor, project, task, context, transport=None, *, finding_key="", asset_id=""):
    if task not in TASKS:
        raise TaskError("不支持的 AI 任务")
    cfg = config_mod.get_config(db, project)
    if not cfg.get("enabled"):
        raise TaskError("AI 辅助未启用")
    cleaned, digest = redactor.sanitize_payload(context)
    messages = build_messages(task, cleaned)
    spent = db.execute(
        "SELECT COALESCE(SUM(tokens),0) FROM ai_annotations WHERE project=?", (project,)
    ).fetchone()[0]
    data, tokens, _request = provider.call(cfg, messages, transport, spent_tokens=spent)
    data = validate_output(task, data)
    data["unverified"] = True
    data["label"] = "AI 建议，未验证"
    item = audit_mod.record_annotation(
        db,
        project,
        task,
        data,
        model=cfg.get("model", ""),
        template_hash=template_hash(task),
        input_digest=digest,
        tokens=tokens,
        asset_id=asset_id,
        finding_key=finding_key,
    )
    from atlasec.core.db import audit

    audit(db, actor, f"调用 AI 辅助任务 {task}（建议 #{item['id']}，未验证）")
    return item
