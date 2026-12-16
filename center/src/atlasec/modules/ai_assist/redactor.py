"""Outbound redaction for AI requests: structured summaries only."""

from __future__ import annotations

import hashlib
import json

from atlasec.core import security
from atlasec.core.db import dump

STRIP_KEYS = {
    "cookie",
    "cookies",
    "set-cookie",
    "authorization",
    "proxy-authorization",
    "password",
    "passwd",
    "secret",
    "token",
    "api_key",
    "apikey",
    "session",
    "raw_body",
    "request_body",
    "response_body",
    "body",
    "payload",
    "raw_request",
    "raw_response",
    "ip",
    "client_ip",
    "remote_addr",
    "xff",
    "headers",
    "email",
    "phone",
}
MAX_ITEMS = 200


def _scrub(value, depth=0):
    if depth > 6:
        return "…"
    if isinstance(value, dict):
        out = {}
        for key, item in list(value.items())[:100]:
            lowered = str(key).strip().lower()
            if lowered in STRIP_KEYS or any(
                part in lowered for part in ("cookie", "authorization", "password", "secret", "token", "api_key")
            ):
                continue
            out[str(key)] = _scrub(item, depth + 1)
        return out
    if isinstance(value, list):
        return [_scrub(item, depth + 1) for item in value[:MAX_ITEMS]]
    if isinstance(value, str):
        return security.redact_text(value, size=400)
    if isinstance(value, (int, float, bool)) or value is None:
        return value
    return security.redact_text(str(value), size=200)


def sanitize_payload(context):
    """Strip credentials, raw bodies, IPs and query strings before any AI call."""
    if not isinstance(context, dict):
        raise ValueError("AI 输入必须是结构化摘要对象")
    cleaned = _scrub(context)
    digest = hashlib.sha256(dump(cleaned).encode()).hexdigest()
    return cleaned, digest
