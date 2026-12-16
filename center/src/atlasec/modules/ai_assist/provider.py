"""Pluggable AI provider transport (read-only, injectable, budget-limited).

No outbound network call happens here: callers inject a ``transport`` callable
that takes the request dict and returns the parsed JSON response. This keeps
tests offline and lets deployments enforce their own egress proxy allowlist.
"""

from __future__ import annotations

import json

from atlasec.modules.ai_assist import config as config_mod


class AIError(ValueError):
    pass


def build_request(cfg, messages, max_tokens=800):
    if not cfg.get("enabled"):
        raise AIError("AI 辅助未启用")
    if not isinstance(messages, list) or not messages:
        raise AIError("缺少提示消息")
    provider = cfg.get("provider")
    if provider == "anthropic_compatible":
        system = "\n".join(m["content"] for m in messages if m.get("role") == "system")
        rest = [m for m in messages if m.get("role") != "system"]
        body = {"model": cfg["model"], "max_tokens": max_tokens, "system": system, "messages": rest}
        return {
            "url": cfg["base_url"].rstrip("/") + "/v1/messages",
            "headers": {
                "x-api-key": cfg.get("api_key", ""),
                "anthropic-version": "2023-06-01",
                "content-type": "application/json",
            },
            "body": body,
            "provider": provider,
        }
    body = {"model": cfg["model"], "max_tokens": max_tokens, "temperature": 0, "messages": messages}
    headers = {"content-type": "application/json"}
    if cfg.get("api_key"):
        headers["Authorization"] = "Bearer " + cfg["api_key"]
    url = cfg["base_url"].rstrip("/") + ("/chat/completions" if provider == "openai_compatible" else "/openai/deployments/" + cfg["model"] + "/chat/completions?api-version=2024-06-01")
    return {"url": url, "headers": headers, "body": body, "provider": provider}


def extract_text(provider, response):
    if not isinstance(response, dict):
        raise AIError("AI 响应格式无效")
    if provider == "anthropic_compatible":
        blocks = response.get("content") or []
        text = "".join(str(b.get("text") or "") for b in blocks if isinstance(b, dict))
        usage = response.get("usage") or {}
        tokens = int(usage.get("input_tokens") or 0) + int(usage.get("output_tokens") or 0)
    else:
        choices = response.get("choices") or []
        text = str(((choices[0] or {}).get("message") or {}).get("content") or "") if choices else ""
        usage = response.get("usage") or {}
        tokens = int(usage.get("total_tokens") or usage.get("prompt_tokens") or 0)
    return text, tokens


def parse_json_output(text):
    """Strict JSON-only parsing: strip one code fence, reject prose/trailing junk."""
    if not isinstance(text, str):
        raise AIError("AI 输出不是文本")
    value = text.strip()
    if value.startswith("```"):
        lines = value.splitlines()
        if len(lines) >= 3 and lines[-1].strip() == "```":
            value = "\n".join(lines[1:-1]).strip()
    if not value.startswith("{"):
        raise AIError("AI 输出必须为 JSON 对象")
    try:
        data = json.loads(value)
    except json.JSONDecodeError as exc:
        raise AIError("AI 输出不是合法 JSON") from exc
    if not isinstance(data, dict):
        raise AIError("AI 输出必须为 JSON 对象")
    return data


def call(cfg, messages, transport, max_tokens=800, spent_tokens=0):
    """Execute one AI call through an injected transport, enforcing budget."""
    if not cfg.get("enabled"):
        raise AIError("AI 辅助未启用")
    if not callable(transport):
        raise AIError("未配置 AI 传输层")
    budget = int(cfg.get("budget_tokens") or 0)
    if budget and spent_tokens >= budget:
        raise AIError("AI 预算已用尽")
    request = build_request(cfg, messages, max_tokens=max_tokens)
    response = transport(request)
    text, tokens = extract_text(cfg.get("provider"), response)
    if budget and spent_tokens + tokens > budget:
        raise AIError("AI 预算超出上限")
    return parse_json_output(text), tokens, request
