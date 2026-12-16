"""Multi-engine finding normalization, fingerprinting and sanitization (v3 §12)."""

from __future__ import annotations

import hashlib
import re
from urllib.parse import urlsplit

from atlasec.core import security, taxonomy
from atlasec.scanners import contracts

CWE_BY_TAG = {
    "sqli": "CWE-89",
    "xss": "CWE-79",
    "cmdi": "CWE-78",
    "traversal": "CWE-22",
    "ssti": "CWE-1336",
    "deser": "CWE-502",
    "ssrf": "CWE-918",
    "rfi": "CWE-98",
    "info_leak": "CWE-200",
    "http_proto": "CWE-444",
    "access": "CWE-284",
    "api": "CWE-284",
}
SEVERITY_MAP = {
    "critical": "critical",
    "high": "critical",
    "error": "critical",
    "medium": "warning",
    "moderate": "warning",
    "low": "warning",
    "warning": "warning",
    "info": "info",
    "informational": "info",
    "unknown": "info",
}
DANGEROUS_KEYS = {
    "request",
    "response",
    "raw_request",
    "raw_response",
    "cookie",
    "cookies",
    "authorization",
    "password",
    "body",
    "payload",
    "curl",
}
_CWE_RE = re.compile(r"CWE-\d{1,5}", re.IGNORECASE)


def normalize_path(value):
    if not value:
        return "/"
    text = str(value).strip()
    if "://" in text:
        parsed = urlsplit(text)
        path = parsed.path or "/"
    else:
        path = text.split("#", 1)[0].split("?", 1)[0]
    path = re.sub(r"/{2,}", "/", path)
    if not path.startswith("/"):
        path = "/" + path
    return path[:400] or "/"


def fingerprint(project, asset_id, engine, rule_id, normalized_path, param=""):
    material = "|".join(
        [
            str(project or ""),
            str(asset_id or ""),
            str(engine or "").lower(),
            str(rule_id or "").lower(),
            normalize_path(normalized_path),
            str(param or "").lower(),
        ]
    )
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def map_taxonomy(text):
    for tag, pattern in taxonomy.PATTERNS.items():
        if pattern.search(text or ""):
            return taxonomy.LAYER_BY_TAG.get(tag, "web"), tag
    return "web", "other"


def sanitize_evidence(value, limit=600):
    return security.redact_text(value, size=limit)


def normalize_finding(raw, context):
    """Normalize one engine finding. Unknown/raw-sensitive keys are discarded."""
    if not isinstance(raw, dict):
        raise contracts.ContractError("发现记录必须是对象")
    for key in DANGEROUS_KEYS & set(raw):
        raw.pop(key)
    engine = str(context.get("engine") or raw.get("engine") or "").strip().lower()
    rule_id = str(raw.get("rule_id") or raw.get("template_id") or raw.get("rule") or "").strip()
    if not engine or not rule_id:
        raise contracts.ContractError("发现缺少引擎或规则编号")
    path = normalize_path(raw.get("path") or raw.get("url") or context.get("target") or "/")
    param = str(raw.get("param") or raw.get("parameter") or "")[:64]
    title = sanitize_evidence(raw.get("name") or raw.get("title") or rule_id, 160)
    tag_text = " ".join(
        str(x) for x in [title, raw.get("description", ""), raw.get("tags", ""), raw.get("cwe", "")]
    )
    layer, tag = map_taxonomy(tag_text)
    cwe_raw = _CWE_RE.search(str(raw.get("cwe") or ""))
    cwe = cwe_raw.group(0).upper() if cwe_raw else CWE_BY_TAG.get(tag, "")
    severity = SEVERITY_MAP.get(str(raw.get("severity") or "").strip().lower(), "info")
    project = str(context.get("project") or "")
    asset_id = str(context.get("asset_id") or context.get("asset") or "")
    fp = fingerprint(project, asset_id, engine, rule_id, path, param)
    evidence_refs = list(context.get("evidence_refs") or [])
    if not evidence_refs:
        evidence_refs = [f"inference:{fp[:16]}"]
    verification_state = str(raw.get("verification_state") or context.get("verification_state") or "suspected")
    if verification_state not in contracts.VERIFICATION_STATES:
        verification_state = "suspected"
    if verification_state == "confirmed" and not any(
        not str(r).startswith("inference:") for r in evidence_refs
    ):
        verification_state = "suspected"
    cve_refs = []
    for cve in raw.get("cves") or raw.get("cve_refs") or []:
        cve_id = str(cve).strip().upper()
        if re.fullmatch(r"CVE-\d{4}-\d{4,}", cve_id):
            cve_refs.append(
                {
                    "id": cve_id,
                    "state": raw.get("cve_state") or "candidate_version_match",
                    "source": raw.get("source") or engine,
                }
            )
    record = contracts.FindingRecord(
        project=project,
        asset_id=asset_id,
        engine=engine,
        rule_id=rule_id,
        normalized_path=path,
        param=param,
        engine_version=str(context.get("version") or raw.get("version") or ""),
        engine_digest=str(context.get("digest") or raw.get("digest") or ""),
        profile=str(context.get("profile") or ""),
        gate=str(context.get("gate") or "L2"),
        layer=layer,
        tag=tag,
        severity=severity,
        title=title,
        verification_state=verification_state,
        review_state=str(context.get("review_state") or "open"),
        cwe=cwe,
        cve_refs=cve_refs,
        route_ref={
            "route_id": context.get("route_id") or "",
            "route_level": context.get("route_level") or "",
            "path": path,
            "param": param,
            "authentication": context.get("authentication") or "unknown",
            "source": context.get("route_source") or "",
        },
        tool_ref={
            "engine": engine,
            "version": str(context.get("version") or raw.get("version") or "<unverified>"),
            "digest": str(context.get("digest") or raw.get("digest") or "<unverified>"),
            "profile": str(context.get("profile") or ""),
            "upstream": str(raw.get("upstream") or ""),
            "last_verified": str(context.get("last_verified") or ""),
        },
        scope_ref={
            "campaign_id": context.get("campaign_id") or "",
            "authorization_id": context.get("authorization_id") or "",
            "scope": context.get("scope") or "",
            "window": context.get("window") or "",
        },
        composition_refs=list(context.get("composition_refs") or []),
        evidence_refs=[str(r) for r in evidence_refs],
        sanitized_evidence=sanitize_evidence(
            raw.get("evidence") or raw.get("description") or title
        ),
        fingerprint=fp,
    )
    return record.to_dict()


def merge_duplicates(records):
    """Keep the strongest verification state per fingerprint for cross-round dedup."""
    rank = {s: i for i, s in enumerate(contracts.VERIFICATION_STATES)}
    merged = {}
    for item in records:
        fp = item["fingerprint"]
        if fp not in merged or rank.get(item["verification_state"], 0) > rank.get(
            merged[fp]["verification_state"], 0
        ):
            merged[fp] = item
    return list(merged.values())
