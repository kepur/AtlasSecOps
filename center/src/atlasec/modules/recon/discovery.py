"""Authorized multi-level API path and subdomain discovery (v3 §7).

Pure planning/classification logic. Network access is supplied by an injected
client callable so offline tests use synthetic responses; nothing here sends
real traffic. Discovered routes default to ``unreviewed`` candidates and never
auto-expand scan scope.
"""

from __future__ import annotations

import hashlib
import os
import re
import time
from pathlib import Path
from urllib.parse import urlsplit

import yaml

ROOT = Path(__file__).resolve().parents[4]
ALLOWED_LEVELS = (0, 1, 2, 3)
DEFAULT_METHODS = ("GET", "HEAD", "OPTIONS")
BLOCK_KEYWORDS = ("cloudflare", "access denied", "request blocked", "web application firewall", "waf")
LOGIN_KEYWORDS = ("login", "sign in", "登录")
LEVEL_NAMES = {0: "L0", 1: "L1", 2: "L2", 3: "L3"}


def catalog_path():
    return Path(os.getenv("ATLAS_DISCOVERY_CATALOG") or ROOT / "repro_labs" / "discovery_catalog" / "api_paths.yml")


def load_catalog(path=None):
    with open(path or catalog_path(), encoding="utf-8") as handle:
        data = yaml.safe_load(handle) or {}
    if data.get("schema") != 1:
        raise ValueError("发现字典 schema 不支持")
    levels = data.get("levels") or {}
    if not isinstance(levels, dict):
        raise ValueError("发现字典缺少 levels")
    for key in ("L0", "L1"):
        if not isinstance(levels.get(key), list):
            raise ValueError(f"发现字典缺少 {key}")
    return data


def _expand(template, tokens):
    out = template
    for key, values in tokens.items():
        placeholder = "{" + key + "}"
        if placeholder in out:
            return [out.replace(placeholder, str(v)) for v in values]
    return [out]


def seed_paths(catalog=None, max_level=3, max_paths=500):
    catalog = catalog or load_catalog()
    if max_level not in ALLOWED_LEVELS:
        raise ValueError("max_level 必须在 0-3")
    levels = catalog["levels"]
    seed = []
    for entry in levels.get("L0") or []:
        path = entry["path"] if isinstance(entry, dict) else str(entry)
        seed.append({"path": path, "level": 0, "source": "catalog:L0"})
    for entry in levels.get("L1") or []:
        path = entry["path"] if isinstance(entry, dict) else str(entry)
        seed.append({"path": path, "level": 1, "source": "catalog:L1"})
    tokens = {
        "resource": catalog.get("resources") or [],
        "module": catalog.get("modules") or [],
        "chapter": catalog.get("chapters") or [],
        "id": [1],
        "action": catalog.get("actions") or [],
        "subresource": catalog.get("subresources") or [],
    }
    if max_level >= 2:
        for template in levels.get("L2_templates") or []:
            for path in _expand(template, tokens):
                seed.append({"path": path, "level": 2, "source": "catalog:L2"})
    if max_level >= 3:
        for template in levels.get("L3_templates") or []:
            for path in _expand(template, tokens):
                seed.append({"path": path, "level": 3, "source": "catalog:L3"})
    seen, result = set(), []
    for item in seed:
        key = item["path"]
        if key in seen:
            continue
        seen.add(key)
        result.append(item)
        if len(result) >= max_paths:
            break
    return result


def _valid_domain(domain):
    if not isinstance(domain, str) or len(domain) > 253:
        raise ValueError("域名无效")
    value = domain.strip().lower().rstrip(".")
    if not re.fullmatch(r"[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?", value) or ".." in value:
        raise ValueError("域名无效")
    return value


def subdomain_candidates(domain, catalog=None, max_items=200):
    catalog = catalog or load_catalog()
    base = _valid_domain(domain)
    prefixes = catalog.get("subdomain_prefixes") or []
    out = []
    for prefix in prefixes:
        host = f"{prefix}.{base}"
        if len(host) <= 253:
            out.append({"host": host, "prefix": prefix, "source": "catalog:subdomain"})
        if len(out) >= max_items:
            break
    return out


def baseline_samples(level, count=3, seed="atlasec"):
    """Deterministic nonexistent paths for soft-404 sampling at a level."""
    out = []
    prefix = "/api/" if level >= 1 else "/"
    for i in range(max(1, min(int(count), 10))):
        token = hashlib.sha256(f"{seed}|{level}|{i}".encode()).hexdigest()[:14]
        out.append(f"/{token}" if level == 0 else f"{prefix}{token}")
    return out


def _join(base_url, path):
    base = base_url.rstrip("/")
    return base + path if path.startswith("/") else base + "/" + path


def _body_hash(body):
    return hashlib.sha256(str(body or "").encode("utf-8", errors="ignore")).hexdigest()[:16]


def _signature(resp):
    return {
        "status": resp.get("status"),
        "length": int(resp.get("length") or len(str(resp.get("body") or ""))),
        "content_type": str(resp.get("content_type") or "").split(";")[0].lower(),
        "title": str(resp.get("title") or "").strip().lower()[:120],
        "body_hash": resp.get("body_hash") or _body_hash(resp.get("body")),
        "location": str(resp.get("location") or ""),
    }


def classify_response(response, baselines, blocked=False, root_signature=None):
    """Classify a probe response against per-level soft-404 baseline samples."""
    sig = _signature(response or {})
    if root_signature:
        root_signature = _signature(root_signature)
    status = sig["status"]
    if status in (401,):
        return {"kind": "login_page", "exists": False, "review_state": "unreviewed", "signature": sig}
    lowered = " ".join([sig["title"], str((response or {}).get("body") or "").lower()])
    if blocked or status in (406, 429) or any(k in lowered for k in BLOCK_KEYWORDS):
        return {"kind": "blocked", "exists": False, "review_state": "unreviewed", "signature": sig}
    if status in (301, 302, 303, 307, 308) and sig["location"]:
        loc = sig["location"].lower()
        if any(k in loc for k in ("login", "signin", "sso", "auth")):
            return {"kind": "login_page", "exists": False, "review_state": "unreviewed", "signature": sig}
    if root_signature and sig["status"] == root_signature["status"] and sig["body_hash"] == root_signature["body_hash"] and sig["title"] == root_signature["title"]:
        return {"kind": "default_site", "exists": False, "review_state": "unreviewed", "signature": sig}
    for base in baselines or []:
        b = _signature(base)
        if status == b["status"] and sig["content_type"] == b["content_type"] and sig["title"] == b["title"]:
            length_gap = abs(sig["length"] - b["length"])
            if sig["body_hash"] == b["body_hash"] or length_gap <= max(32, int(b["length"] * 0.1)):
                return {"kind": "soft_404", "exists": False, "review_state": "unreviewed", "signature": sig}
        if status == b["status"] and sig["body_hash"] == b["body_hash"]:
            return {"kind": "soft_404", "exists": False, "review_state": "unreviewed", "signature": sig}
    if status == 404 and not baselines:
        return {"kind": "soft_404", "exists": False, "review_state": "unreviewed", "signature": sig}
    if status and 200 <= status < 400:
        return {"kind": "candidate_route", "exists": True, "review_state": "unreviewed", "signature": sig}
    if status in (403,):
        return {"kind": "restricted_candidate", "exists": True, "review_state": "unreviewed", "signature": sig}
    return {"kind": "not_found", "exists": False, "review_state": "unreviewed", "signature": sig}


class RateLimiter:
    def __init__(self, max_requests=60, window=60.0):
        self.max_requests = max(1, int(max_requests))
        self.window = float(window)
        self._stamps = []

    def allow(self, now_ts=None):
        ts = time.monotonic() if now_ts is None else float(now_ts)
        self._stamps = [s for s in self._stamps if ts - s < self.window]
        if len(self._stamps) >= self.max_requests:
            return False
        self._stamps.append(ts)
        return True


def discover(
    client,
    base_url,
    catalog=None,
    max_level=1,
    methods=DEFAULT_METHODS,
    max_requests=120,
    limiter=None,
    stop_after_blocked=3,
    blocked_detector=None,
):
    """Probe authorized base_url with an injected client and classify routes.

    ``client(method, url)`` must return a response dict. Only GET/HEAD/OPTIONS
    are issued by default; any other method in ``methods`` is rejected.
    """
    if not isinstance(base_url, str) or not base_url.startswith(("http://", "https://")):
        raise ValueError("base_url 需要 http(s) 地址")
    bad = [m for m in methods if m.upper() not in DEFAULT_METHODS]
    if bad:
        raise ValueError("默认发现仅允许 GET/HEAD/OPTIONS；其他方法需授权策略显式允许")
    parsed = urlsplit(base_url)
    if parsed.username or parsed.password:
        raise ValueError("base_url 不得包含凭据")
    catalog = catalog or load_catalog()
    limiter = limiter or RateLimiter(max_requests=max_requests, window=60)
    seeds = seed_paths(catalog, max_level=max_level)
    by_level = {}
    for item in seeds:
        by_level.setdefault(item["level"], []).append(item)
    results, errors, requests_made = [], [], 0
    stop_reason = ""
    consecutive_blocked = 0
    method = next((m.upper() for m in methods if m.upper() in DEFAULT_METHODS), "GET")

    def call(path):
        nonlocal requests_made, consecutive_blocked, stop_reason
        if requests_made >= max_requests:
            stop_reason = "budget_exhausted"
            return None
        if not limiter.allow():
            stop_reason = "rate_limited"
            return None
        try:
            resp = client(method, _join(base_url, path))
        except Exception as exc:  # noqa: BLE001 - isolate transport outliers
            errors.append({"path": path, "error": type(exc).__name__})
            consecutive_blocked += 1
            if consecutive_blocked >= stop_after_blocked:
                stop_reason = "consecutive_errors"
            return None
        requests_made += 1
        if resp is None:
            errors.append({"path": path, "error": "empty_response"})
            return None
        return resp

    root_signature = None
    for level in sorted(by_level):
        if stop_reason:
            break
        baselines = []
        for sample in baseline_samples(level, 3, seed=parsed.netloc):
            resp = call(sample)
            if resp is None:
                break
            baselines.append(resp)
        if level == 0:
            root_resp = call("/")
            if root_resp is not None:
                root_signature = _signature(root_resp)
                results.append(
                    {
                        "path": "/",
                        "level": 0,
                        "method": method,
                        "kind": "candidate_route" if 200 <= int(root_resp.get("status") or 0) < 400 else "other",
                        "exists": 200 <= int(root_resp.get("status") or 0) < 400,
                        "review_state": "unreviewed",
                        "source": "catalog:L0",
                    }
                )
            continue
        for item in by_level[level]:
            if stop_reason:
                break
            resp = call(item["path"])
            if resp is None:
                continue
            blocked = bool(blocked_detector and blocked_detector(resp))
            classified = classify_response(
                resp, baselines, blocked=blocked, root_signature=root_signature
            )
            if classified["kind"] == "blocked":
                consecutive_blocked += 1
                if consecutive_blocked >= stop_after_blocked:
                    stop_reason = "waf_blocked"
            else:
                consecutive_blocked = 0
            results.append(
                {
                    "path": item["path"],
                    "level": level,
                    "method": method,
                    "kind": classified["kind"],
                    "exists": classified["exists"],
                    "review_state": "unreviewed",
                    "source": item["source"],
                    "status": classified["signature"]["status"],
                    "evidence_ref": "recon:"
                    + hashlib.sha256(
                        f"{item['path']}|{classified['signature']['status']}|{classified['signature']['body_hash']}".encode()
                    ).hexdigest()[:16],
                }
            )
    return {
        "base_url": base_url,
        "catalog_version": catalog.get("version", ""),
        "max_level": max_level,
        "method": method,
        "requests": requests_made,
        "stop_reason": stop_reason,
        "errors": errors,
        "candidates": results,
        "auto_expanded": False,
    }


def discover_subdomains(client, domain, catalog=None, max_items=50, max_requests=60):
    """Resolve candidate subdomains through an injected resolver client."""
    catalog = catalog or load_catalog()
    limiter = RateLimiter(max_requests=max_requests, window=60)
    attempted, resolved, errors = 0, [], []
    for item in subdomain_candidates(domain, catalog, max_items=max_items):
        if attempted >= max_requests or not limiter.allow():
            break
        attempted += 1
        try:
            answer = client(item["host"])
        except Exception as exc:  # noqa: BLE001
            errors.append({"host": item["host"], "error": type(exc).__name__})
            continue
        if answer:
            resolved.append(
                {
                    "host": item["host"],
                    "prefix": item["prefix"],
                    "review_state": "unreviewed",
                    "addresses": [str(a) for a in (answer if isinstance(answer, list) else [answer])][:8],
                }
            )
    return {"domain": _valid_domain(domain), "attempted": attempted, "resolved": resolved, "errors": errors, "auto_expanded": False}
