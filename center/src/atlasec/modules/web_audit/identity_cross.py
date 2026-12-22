"""Phase 2: active dual-identity authorization differential × boundary bypass (L2).

On boundary variants that already proved a bypass, a low-privilege and a
high-privilege session are compared on the SAME authorized resources:

  low-identity baseline (no boundary)  →  low-identity on bypass variant
  high-identity baseline               →  high-identity on bypass variant

A candidate is produced only when the low identity was blocked on the baseline
(401/403) and gains a 2xx/3xx on the bypass variant, or when the existing pure
``api_lab.compare_identities`` evaluation sees a differential. Everything is
candidate evidence for human review; nothing is auto-confirmed.

Credentials are NEVER accepted as literals and never persisted: identity header
values must be environment-variable references (``Authorization: Bearer ${VAR}``
or ``Cookie: ${VAR}``), resolved in memory right before the request. Prober
trace redaction keeps them out of the scan log; results only carry statuses,
lengths and response fingerprints.
"""

from __future__ import annotations

import hashlib
import os
import re

from atlasec.modules.api_lab import diff as api_lab
from atlasec.modules.cdn_xff import boundary as boundary_variants
from atlasec.modules.web_audit import lab

MAX_RESOURCES = 8
MAX_HEADERS = 6
MAX_MARKERS = 10
ENV_VALUE_RE = re.compile(
    r"^(?:(?:Bearer|Basic|Token) )?\$\{([A-Z][A-Z0-9_]{1,40})\}$"
)


class IdentityConfigError(ValueError):
    pass


def _label(value, default):
    text = str(value or default).strip()[:40]
    return text or default


def _header_name(name):
    return isinstance(name, str) and bool(lab.HEADER_NAME.fullmatch(name)) and name.lower() not in lab.RESERVED_HEADERS


def _identity(raw, default_label):
    if not isinstance(raw, dict) or set(raw) - {"label", "headers"}:
        raise IdentityConfigError("身份配置只能是 label / headers")
    headers_raw = raw.get("headers")
    if not isinstance(headers_raw, dict) or not 1 <= len(headers_raw) <= MAX_HEADERS:
        raise IdentityConfigError(f"身份请求头需为 1–{MAX_HEADERS} 个")
    headers = {}
    for name, value in headers_raw.items():
        if not _header_name(name):
            raise IdentityConfigError("身份请求头名称无效")
        if not isinstance(value, str) or not ENV_VALUE_RE.fullmatch(value.strip()):
            raise IdentityConfigError(
                "身份请求头的值必须使用环境变量引用（如 Bearer ${ATLAS_LOW_TOKEN} 或 ${ATLAS_LOW_COOKIE}），不接受明文凭据"
            )
        headers[name] = value.strip()
    return {"label": _label(raw.get("label"), default_label), "headers": headers}


def _resource(value):
    if not isinstance(value, str):
        raise IdentityConfigError("资源路径必须是字符串")
    path = value.strip()
    if (
        not path
        or len(path) > 200
        or not lab.SAFE_PATH.fullmatch(path)
        or "//" in path
        or path.startswith("/../")
        or "/./" in path
        or "/../" in path
        or path.endswith("/..")
        or "?" in path
        or "#" in path
        or re.search(r"[\r\n\x00]", path)
    ):
        raise IdentityConfigError("资源路径必须是安全的相对路径（以 / 开头、无查询串、无 ..）")
    return path


def validate_config(raw):
    """Validate and normalise the optional identity differential configuration."""
    if raw in (None, "", {}):
        return None
    if not isinstance(raw, dict):
        raise IdentityConfigError("identity_test 必须是对象")
    if set(raw) - {"low", "high", "resources", "same_tenant", "sensitive_markers"}:
        raise IdentityConfigError("identity_test 含不支持的字段")
    low = _identity(raw.get("low"), "低权限")
    high = _identity(raw.get("high"), "高权限")
    if low["headers"].keys() == high["headers"].keys() and all(
        low["headers"][k] == high["headers"][k] for k in low["headers"]
    ):
        raise IdentityConfigError("低权限与高权限身份不能使用相同的请求头配置")
    resources_raw = raw.get("resources")
    if not isinstance(resources_raw, list) or not 1 <= len(resources_raw) <= MAX_RESOURCES:
        raise IdentityConfigError(f"待对比资源需为 1–{MAX_RESOURCES} 个路径")
    resources = []
    for value in resources_raw:
        path = _resource(value)
        if path not in resources:
            resources.append(path)
    if not resources:
        raise IdentityConfigError("待对比资源不能为空")
    same_tenant = raw.get("same_tenant", True)
    if type(same_tenant) is not bool:
        raise IdentityConfigError("same_tenant 必须是布尔值")
    markers_raw = raw.get("sensitive_markers") or []
    if not isinstance(markers_raw, list) or len(markers_raw) > MAX_MARKERS:
        raise IdentityConfigError(f"sensitive_markers 最多 {MAX_MARKERS} 个")
    markers = []
    for marker in markers_raw:
        if not isinstance(marker, str) or not 1 <= len(marker) <= 80:
            raise IdentityConfigError("sensitive_markers 含无效项")
        if marker not in markers:
            markers.append(marker)
    return {
        "low": low,
        "high": high,
        "resources": resources,
        "same_tenant": same_tenant,
        "sensitive_markers": markers,
    }


def resolve_headers(identity, environ=None):
    """Resolve env references in memory. Never include the result in persisted output."""
    env = os.environ if environ is None else environ
    headers = {}
    for name, template in (identity or {}).get("headers", {}).items():
        match = ENV_VALUE_RE.fullmatch(str(template).strip())
        if not match:
            raise IdentityConfigError("身份请求头值必须是环境变量引用")
        variable = match.group(1)
        secret = env.get(variable)
        if not secret:
            raise IdentityConfigError(f"身份凭据环境变量未设置：{variable}")
        if re.search(r"[\r\n\x00]", secret):
            raise IdentityConfigError(f"身份凭据环境变量含非法字符：{variable}")
        headers[name] = template.replace("${" + variable + "}", secret)
    if not headers:
        raise IdentityConfigError("缺少身份请求头")
    return headers


def response_summary(response):
    """Sanitized comparable response fingerprint — no body text is retained."""
    body = response.get("body") or ""
    if isinstance(body, bytes):
        body = body.decode("utf-8", "replace")
    text = str(body)
    try:
        status = int(response.get("status"))
    except (TypeError, ValueError):
        status = None
    return {
        "status": status,
        "length": len(text),
        "content_hash": hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()[:24],
        "authenticated": True,
        "_body_excerpt": text[:4096],
    }


def _public_summary(summary):
    return {k: v for k, v in (summary or {}).items() if not k.startswith("_")}


def _ok(summary):
    status = (summary or {}).get("status")
    return isinstance(status, int) and 200 <= status < 400


def _blocked(summary):
    return (summary or {}).get("status") in (401, 403)


def judge_boundary_identity(
    low_base,
    high_base,
    low_variant,
    high_variant,
    resource,
    variant_label,
    same_tenant=True,
    sensitive_markers=None,
):
    """Judge one resource on one boundary variant for a low/high identity pair.

    Inputs are raw sender responses (only in-memory); the returned object is
    sanitized. A boundary-induced privilege differential requires a blocked low
    identity baseline that opens on the variant. Without such a flip we still
    forward the existing pure identity comparison, but treat any resulting
    differential as review-only.
    """
    a_base = response_summary(low_base or {})
    b_base = response_summary(high_base or {})
    a_var = response_summary(low_variant or {})
    b_var = response_summary(high_variant or {})
    boundary_flip = _blocked(a_base) and _ok(a_var)
    diff = api_lab.compare_identities(
        a_var,
        b_var,
        resource,
        same_tenant=bool(same_tenant),
        sensitive_markers=sensitive_markers,
    )
    parity = (
        _ok(a_var)
        and _ok(b_var)
        and a_var["status"] == b_var["status"]
        and a_var["content_hash"] == b_var["content_hash"]
    )
    high_can_access = _ok(b_base) or _ok(b_var)
    candidate_kind = ""
    conclusion = diff.get("conclusion", "not_tested")
    if boundary_flip:
        conclusion = "observed_differential"
        candidate_kind = "boundary_identity_bypass"
        relation = (
            "与高权限身份在绕过变体上的响应指纹一致"
            if parity
            else ("高权限身份可访问该资源" if high_can_access else "高权限身份亦被拒绝")
        )
        statement = (
            f"低权限身份基线 HTTP {a_base['status']} → 边界变体「{variant_label}」HTTP "
            f"{a_var['status']}；{relation}。边界绕过造成的越权候选，需人工复核。"
        )
    elif conclusion == "observed_differential":
        candidate_kind = "identity_differential"
        statement = str(diff.get("statement") or "双身份响应出现差异，需人工复核")
    else:
        statement = str(diff.get("statement") or "未观察到越权差分")
    comparison = {
        "low_base": _public_summary(a_base),
        "high_base": _public_summary(b_base),
        "low_variant": _public_summary(a_var),
        "high_variant": _public_summary(b_var),
        "boundary_flip": bool(boundary_flip),
        "high_can_access": bool(high_can_access),
        "parity_with_high": bool(parity),
        "identity_diff": diff.get("conclusion", "not_tested"),
        "candidate_kind": candidate_kind,
    }
    return {
        "resource": resource,
        "variant": variant_label,
        "conclusion": conclusion,
        "candidate": candidate_kind,
        "needs_review": bool(candidate_kind),
        "statement": statement[:280],
        "comparison": comparison,
        "verification_state": "observed" if candidate_kind else "not_tested",
    }


def plan_identity(config, max_bypass=1):
    """Worst-case active request count for the identity phase."""
    if not config:
        return 0
    resources = (config or {}).get("resources") or []
    return len(resources) * (2 + 2 * max(0, int(max_bypass)))


def _request_spec(resource, headers, variant):
    spec = {
        "method": "GET",
        "path": resource,
        "query": {},
        "form": None,
        "json": None,
        "headers": dict(headers),
        "stage": "identity",
        "note": "双身份越权差分 · " + resource,
    }
    if variant:
        spec = boundary_variants.apply_to_spec(spec, variant)
        spec.update(stage="identity", note=f"双身份越权差分 · {resource} · 边界变体 {variant.get('label', '')}")
    return spec


def _finding(item, variant, low_label, high_label):
    text = (
        f"低权限({low_label})×高权限({high_label}) · {item.get('statement', '')}"
    )
    return {
        "seq": 0,
        "category": "边界 × 双身份越权",
        "item": f"{item.get('resource', '')} · {variant.get('label', '')}"[:120],
        "state": "risk" if item.get("candidate") else "review",
        "evidence": text[:300],
        "technique": "cross_identity",
        "cross": True,
        "variant": variant.get("label", ""),
        "boundary_kind": variant.get("kind", ""),
        "bypass": True,
        "resource": item.get("resource", ""),
        "candidate_kind": item.get("candidate", ""),
    }


def probe_identity_cross(prober, profile, bypass_variants, config):
    """Actively compare low/high identities on bypass variants (bounded GETs only)."""
    try:
        cfg = validate_config(config)
    except IdentityConfigError as exc:
        return {
            "state": "needs_evidence",
            "reason": str(exc)[:160],
            "results": [],
            "candidates": [],
            "findings": [],
            "checked": 0,
        }
    if not cfg or not bypass_variants:
        return {
            "state": "not_tested",
            "results": [],
            "candidates": [],
            "findings": [],
            "checked": 0,
        }
    try:
        low_headers = resolve_headers(cfg["low"])
        high_headers = resolve_headers(cfg["high"])
    except IdentityConfigError as exc:
        return {
            "state": "needs_evidence",
            "reason": str(exc)[:160],
            "results": [],
            "candidates": [],
            "findings": [],
            "checked": 0,
        }
    # Only one bypass variant is promoted when identities are in play (bounded).
    variants = list(bypass_variants)[:1]
    results, candidates, findings = [], [], []
    start_sent = prober.sent
    labels = {"low": cfg["low"]["label"], "high": cfg["high"]["label"]}
    for resource in cfg["resources"]:
        try:
            low_base = prober.send(_request_spec(resource, low_headers, None))
            high_base = prober.send(_request_spec(resource, high_headers, None))
        except lab.ProbeStop:
            raise
        except Exception:  # noqa: BLE001 - one failed baseline does not abort others
            continue
        for variant in variants:
            try:
                low_var = prober.send(_request_spec(resource, low_headers, variant))
                high_var = prober.send(_request_spec(resource, high_headers, variant))
            except lab.ProbeStop:
                raise
            except Exception:  # noqa: BLE001
                continue
            item = judge_boundary_identity(
                low_base,
                high_base,
                low_var,
                high_var,
                resource,
                variant.get("label", ""),
                same_tenant=cfg.get("same_tenant", True),
                sensitive_markers=cfg.get("sensitive_markers") or None,
            )
            item["variant_kind"] = variant.get("kind", "")
            results.append(item)
            if item.get("candidate"):
                candidates.append(item)
                findings.append(_finding(item, variant, labels["low"], labels["high"]))
    checked = max(0, prober.sent - start_sent)
    return {
        "state": (
            "observed"
            if candidates
            else ("not_reproduced" if results else "needs_evidence")
        ),
        "labels": labels,
        "resources": len(cfg["resources"]),
        "variants": len(variants),
        "results": results,
        "candidates": candidates,
        "findings": findings,
        "checked": checked,
    }
