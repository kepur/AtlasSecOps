"""AI assist configuration (server-side, write-only API key, disabled by default)."""

from __future__ import annotations

from atlasec.core import security
from atlasec.core.db import audit, dump, now

PROVIDERS = ("openai_compatible", "azure_openai", "anthropic_compatible", "local")
LOCAL_HOSTS = ("localhost", "127.0.0.1", "::1", "[::1]")
MAX_BUDGET = 2_000_000


class AIConfigError(ValueError):
    pass


def _default(project):
    return {
        "project": project,
        "enabled": False,
        "provider": "",
        "base_url": "",
        "model": "",
        "api_key": "",
        "allow_external": False,
        "budget_tokens": 0,
        "updated_by": "",
        "updated": 0,
    }


def _row(db, project):
    r = db.execute("SELECT * FROM ai_config WHERE project=?", (project,)).fetchone()
    if not r:
        return _default(project)
    item = dict(r) if not isinstance(r, tuple) else None
    if item is None:
        cols = [c[0] for c in db.execute("SELECT * FROM ai_config LIMIT 0").description]
        item = dict(zip(cols, r))
    item["enabled"] = bool(item["enabled"])
    item["allow_external"] = bool(item["allow_external"])
    return item


def mask_key(key):
    if not key:
        return ""
    return key[:2] + "…" + key[-2:] if len(key) > 6 else "***"


def public_config(db, project):
    item = _row(db, project)
    return {
        "project": item["project"],
        "enabled": item["enabled"],
        "provider": item["provider"],
        "base_url": item["base_url"],
        "model": item["model"],
        "has_key": bool(item["api_key"]),
        "api_key_masked": mask_key(item["api_key"]),
        "allow_external": item["allow_external"],
        "budget_tokens": item["budget_tokens"],
        "updated_by": item["updated_by"],
        "updated": item["updated"],
    }


def get_config(db, project):
    """Internal config (never expose api_key through API responses)."""
    return _row(db, project)


def validate_base_url(provider, base_url, allow_external):
    url = str(base_url or "").strip().rstrip("/")
    if not url:
        return ""
    if not url.startswith(("https://", "http://")):
        raise AIConfigError("AI 端点需为 http(s) URL")
    host = url.split("://", 1)[1].split("/", 1)[0].split(":", 1)[0].lower()
    if not allow_external and host not in [h.strip("[]") for h in LOCAL_HOSTS]:
        raise AIConfigError("未开启外网调用时仅允许本机推理端点")
    if provider != "local" and url.startswith("http://") and host not in [h.strip("[]") for h in LOCAL_HOSTS]:
        raise AIConfigError("外部 AI 端点必须使用 HTTPS")
    if url.count("@") or "?" in url or "#" in url:
        raise AIConfigError("AI 端点不得包含凭据、查询串或片段")
    return url


def save_config(db, actor, project, data):
    if not isinstance(project, str) or not project.strip() or len(project) > 100:
        raise AIConfigError("缺少项目")
    if not isinstance(data, dict):
        raise AIConfigError("配置格式无效")
    current = _row(db, project)
    enabled = data.get("enabled", current["enabled"])
    if type(enabled) is not bool:
        raise AIConfigError("enabled 必须是布尔值")
    provider = data.get("provider", current["provider"]) or ""
    if provider and provider not in PROVIDERS:
        raise AIConfigError("不支持的 AI 提供方")
    allow_external = data.get("allow_external", current["allow_external"])
    if type(allow_external) is not bool:
        raise AIConfigError("allow_external 必须是布尔值")
    base_url = validate_base_url(provider, data.get("base_url", current["base_url"]), allow_external)
    model = str(data.get("model", current["model"]) or "").strip()[:128]
    budget = data.get("budget_tokens", current["budget_tokens"])
    if type(budget) is not int or not 0 <= budget <= MAX_BUDGET:
        raise AIConfigError("预算超出范围")
    # Write-only key: empty/absent keeps existing secret; "__clear__" clears it.
    if "api_key" in data:
        key = data.get("api_key")
        if key == "__clear__":
            api_key = ""
        elif isinstance(key, str) and key.strip():
            api_key = key.strip()[:512]
        elif key in ("", None):
            api_key = current["api_key"]
        else:
            raise AIConfigError("API Key 格式无效")
    else:
        api_key = current["api_key"]
    if enabled and not provider:
        raise AIConfigError("启用前请选择 AI 提供方")
    if enabled and not model:
        raise AIConfigError("启用前请填写模型名称")
    if provider != "local" and allow_external and not api_key:
        raise AIConfigError("外部 AI 调用需要 API Key")
    db.execute(
        """INSERT INTO ai_config(project,enabled,provider,base_url,model,api_key,allow_external,budget_tokens,updated_by,updated)
        VALUES(?,?,?,?,?,?,?,?,?,?)
        ON CONFLICT(project) DO UPDATE SET enabled=excluded.enabled,provider=excluded.provider,
        base_url=excluded.base_url,model=excluded.model,api_key=excluded.api_key,
        allow_external=excluded.allow_external,budget_tokens=excluded.budget_tokens,
        updated_by=excluded.updated_by,updated=excluded.updated""",
        (
            project.strip(),
            int(enabled),
            provider,
            base_url,
            model,
            api_key,
            int(allow_external),
            budget,
            str(actor),
            now(),
        ),
    )
    audit(db, actor, f"更新 AI 辅助配置（{'启用' if enabled else '关闭'}）")
    return public_config(db, project.strip())


def disabled_response():
    return {"enabled": False, "reason": "ai_disabled"}
