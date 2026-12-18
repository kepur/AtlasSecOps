"""Per-CVE probe payload catalog (``cve_poc/<CVE>/payloads/*.yml``).

Every CVE directory in the library owns one or more structured, non-destructive
detect payloads.  A payload describes *what request to send* (HTTP probe or TLS
ClientHello), the unique safety marker it must carry (``atlasec-<token>``) and
the signatures used to turn the response into an ``observed`` candidate.

Safety invariants enforced here (and checked by ``cve_verifier.integrity_report``):

* every payload carries the ``atlasec-<token>`` marker;
* no payload may reference an external OOB URL (private / loopback only);
* L2 detect payloads are read-only (GET/HEAD/OPTIONS or TLS handshake) and must
  not contain destructive / exploit commands;
* CVEs without an explicit YAML file still get a synthesized payload derived
  from ``detect/probe.yml`` so that *every* library CVE has a probe payload.
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import secrets
from pathlib import Path
from urllib.parse import urlsplit

import yaml

ROOT = Path(__file__).resolve().parents[4]
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")
KINDS = ("http_probe", "tls_probe")
GATES = ("L2", "L3")
MODES = ("detect", "poc")
HTTP_METHODS = ("GET", "HEAD", "OPTIONS")
TLS_METHODS = ("TLS_CLIENT_HELLO",)
DEFAULT_MARKER = "atlasec-{{token}}"
DEFAULT_SENTINEL = "203.0.113.10"
MAX_TIMEOUT = 15
REVIEW_STATUSES = ("draft", "approved", "rejected")
LAB_STATUSES = ("pending", "passed", "failed", "not_applicable", "not_recorded")

_OOB_RE = re.compile(r"https?://[^\s\"'<>]+")
_FORBIDDEN_DETECT = (
    (re.compile(r"\brm\s+-[a-z]*r[a-z]*f\b", re.I), "destructive_rm"),
    (re.compile(r"\bdrop\s+(?:table|database)\b", re.I), "destructive_sql"),
    (re.compile(r"\btruncate\s+table\b", re.I), "destructive_sql"),
    (re.compile(r"\bmkfs\b|\bformat\s+[a-z]:", re.I), "destructive_disk"),
    (re.compile(r"\b(?:shutdown|reboot|halt|poweroff)\b", re.I), "destructive_host"),
    (re.compile(r"\bchmod\s+777\b", re.I), "destructive_perm"),
    (re.compile(r"/bin/(?:ba)?sh\b|\b(?:bash|sh)\s+-c\b", re.I), "shell_exec"),
    (re.compile(r"\bpowershell\b|\bcertutil\b|\bnc\s+-e\b", re.I), "shell_exec"),
    (re.compile(r"\b(?:wget|curl)\s+https?://", re.I), "external_fetch"),
    (re.compile(r"\beval\s*\(|\bos\.system\b|\bsubprocess\b", re.I), "code_exec"),
)
_SENSITIVE_HEADERS = ("cookie", "authorization", "proxy-authorization")


class PayloadError(ValueError):
    """Raised when a payload definition violates the safety contract."""


def poc_root():
    return Path(os.getenv("ATLAS_CVE_POC") or ROOT / "cve_poc")


# 库规模可达数千 CVE，summary()/all_payloads() 每次都遍历并解析上千 YAML 代价高。
# 按 _index.yml 的签名缓存结果；任何写操作（导入/核准/复核）调 invalidate_cache 主动失效，
# 跨进程/重启则由签名变化自然失效。
_RESULT_CACHE: dict = {}


def _lib_signature(root):
    base = Path(root) if root is not None else poc_root()
    index = base / "_index.yml"
    try:
        st = index.stat()
        return (str(base), st.st_mtime_ns, st.st_size)
    except OSError:
        return (str(base), 0, 0)


def invalidate_cache():
    """库文件变更后清空派生结果缓存（导入/核准/复核后调用）。"""
    _RESULT_CACHE.clear()


def _load_yaml(path):
    with open(path, encoding="utf-8") as handle:
        return yaml.safe_load(handle) or {}


def _private_host(host):
    if host in ("localhost",) or host.endswith((".local", ".internal")):
        return True
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        return False
    return addr.is_private or addr.is_loopback or addr.is_link_local


def new_token():
    return secrets.token_hex(6)


def _normalize(raw, cve_id, source):
    if not isinstance(raw, dict):
        return None
    request = raw.get("request")
    if not isinstance(request, dict):
        request = {}
    signatures = raw.get("signatures")
    if not isinstance(signatures, list):
        signatures = []
    clean_sigs = []
    for sig in signatures:
        if not isinstance(sig, dict):
            continue
        clean_sigs.append(
            {
                "id": str(sig.get("id") or "signature"),
                "match": sig.get("match") if isinstance(sig.get("match"), dict) else {"manual_review": True},
                "state": str(sig.get("state") or "observed"),
                "evidence": str(sig.get("evidence") or "命中特征（仅观测候选）"),
            }
        )
    origin = raw.get("origin") if isinstance(raw.get("origin"), dict) else {}
    review = raw.get("review") if isinstance(raw.get("review"), dict) else {}
    lab = raw.get("lab_regression") if isinstance(raw.get("lab_regression"), dict) else {}
    try:
        reviewed_ts = int(review.get("reviewed_ts") or 0)
    except (TypeError, ValueError):
        reviewed_ts = 0
    try:
        lab_ts = int(lab.get("ts") or 0)
    except (TypeError, ValueError):
        lab_ts = 0
    payload = {
        "id": str(raw.get("id") or "").strip(),
        "cve": cve_id,
        "kind": str(raw.get("kind") or "http_probe").strip(),
        "gate": str(raw.get("gate") or "L2").strip(),
        "mode": str(raw.get("mode") or "detect").strip(),
        "description": str(raw.get("description") or "").strip(),
        "marker": str(raw.get("marker") or DEFAULT_MARKER),
        "request": dict(request),
        "signatures": clean_sigs,
        "expected": raw.get("expected") if isinstance(raw.get("expected"), dict) else {},
        "cleanup": list(raw.get("cleanup") or []) if isinstance(raw.get("cleanup"), list) else [],
        "safe": bool(raw.get("safe", raw.get("mode", "detect") == "detect")),
        "source": source,
        # Curated / handwritten payload files carry no review block and are
        # treated as already reviewed; imported payloads must be explicitly
        # approved through the human-review gate before they can execute.
        "origin": dict(origin),
        "review": {
            "status": str(review.get("status") or "approved").strip(),
            "reviewer": str(review.get("reviewer") or ""),
            "reviewed_ts": reviewed_ts,
            "note": str(review.get("note") or ""),
        },
        "lab_regression": {
            "status": str(lab.get("status") or ("pending" if origin else "not_recorded")).strip(),
            "ref": str(lab.get("ref") or ""),
            "ts": lab_ts,
        },
    }
    return payload


def validate_payload(payload):
    """Return ``{ok, errors}`` for one normalized payload definition."""
    errors = []
    if not isinstance(payload, dict):
        return {"ok": False, "errors": ["payload_invalid"]}
    pid = payload.get("id") or ""
    if not pid or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:-]{2,96}", pid):
        errors.append("payload_id_invalid")
    if payload.get("kind") not in KINDS:
        errors.append("payload_kind_invalid")
    if payload.get("gate") not in GATES:
        errors.append("payload_gate_invalid")
    if payload.get("mode") not in MODES:
        errors.append("payload_mode_invalid")
    if not payload.get("description"):
        errors.append("payload_description_missing")
    marker = str(payload.get("marker") or "")
    if "atlasec-" not in marker:
        errors.append("payload_missing_marker")
    request = payload.get("request") or {}
    if not isinstance(request, dict) or not request:
        errors.append("payload_request_missing")
    else:
        method = str(request.get("method") or "").upper()
        kind = payload.get("kind")
        if kind == "http_probe":
            if method not in HTTP_METHODS:
                errors.append("payload_method_not_allowed")
            headers = request.get("headers") if isinstance(request.get("headers"), dict) else {}
            if any(str(k).lower() in _SENSITIVE_HEADERS for k in headers):
                errors.append("payload_sensitive_header")
            path = str(request.get("path") or "")
            if not path.startswith("/"):
                errors.append("payload_path_invalid")
        elif kind == "tls_probe":
            if method not in TLS_METHODS:
                errors.append("payload_method_not_allowed")
            try:
                port = int(request.get("port") or 0)
            except (TypeError, ValueError):
                port = 0
            if not 1 <= port <= 65535:
                errors.append("payload_port_invalid")
        try:
            timeout = float(request.get("timeout_seconds") or 5)
        except (TypeError, ValueError):
            timeout = 0
        if not 0 < timeout <= MAX_TIMEOUT:
            errors.append("payload_timeout_invalid")
    if not payload.get("signatures"):
        errors.append("payload_signatures_missing")
    for sig in payload.get("signatures") or []:
        if not isinstance(sig, dict) or not sig.get("id") or not isinstance(sig.get("match"), dict):
            errors.append("payload_signature_invalid")
    if payload.get("mode") == "detect" and payload.get("gate") == "L2":
        if payload.get("safe") is not True:
            errors.append("payload_l2_must_be_safe")
    if payload.get("mode") == "poc" and payload.get("gate") != "L3":
        errors.append("payload_poc_requires_l3")
    review = payload.get("review") if isinstance(payload.get("review"), dict) else {}
    if review and review.get("status") not in REVIEW_STATUSES:
        errors.append("payload_review_invalid")
    lab = payload.get("lab_regression") if isinstance(payload.get("lab_regression"), dict) else {}
    if lab and lab.get("status") not in LAB_STATUSES:
        errors.append("payload_lab_status_invalid")
    origin = payload.get("origin") if isinstance(payload.get("origin"), dict) else {}
    if origin.get("type") == "nuclei":
        if not origin.get("template_id") or not origin.get("template_sha256"):
            errors.append("payload_origin_invalid")
    try:
        text = json.dumps(payload, ensure_ascii=False)
    except (TypeError, ValueError):
        text = ""
    if "atlasec-" not in text:
        if "payload_missing_marker" not in errors:
            errors.append("payload_missing_marker")
    try:
        # Outbound request surface only: matcher words/evidence may legitimately
        # quote URLs found in responses (e.g. open-redirect signatures).
        outbound = json.dumps(
            {"request": payload.get("request") or {}, "cleanup": payload.get("cleanup") or []},
            ensure_ascii=False,
        )
    except (TypeError, ValueError):
        outbound = ""
    for url in _OOB_RE.findall(outbound):
        try:
            host = urlsplit(url).hostname or ""
        except ValueError:
            host = ""
        if not _private_host(host):
            errors.append("payload_external_oob")
            break
    if payload.get("gate") == "L2" or payload.get("mode") == "detect":
        for pattern, label in _FORBIDDEN_DETECT:
            if pattern.search(text):
                errors.append("payload_forbidden:" + label)
    return {"ok": not errors, "errors": errors}


def _signatures_from_detect(cve_id, directory, probe_steps):
    sigs = []
    sig_path = directory / "detect" / "signatures.yml"
    if sig_path.is_file():
        try:
            data = _load_yaml(sig_path)
        except (yaml.YAMLError, OSError, UnicodeError, RecursionError):
            data = {}
        for entry in data.get("signatures") or []:
            if not isinstance(entry, dict):
                continue
            sigs.append(
                {
                    "id": str(entry.get("id") or "signature"),
                    "match": {"manual_review": True},
                    "state": str(entry.get("verification_state") or "observed"),
                    "evidence": str(entry.get("sanitized_evidence_template") or "命中特征（仅观测候选）"),
                }
            )
    if not sigs:
        sigs.append(
            {
                "id": f"{cve_id}-manual-review",
                "match": {"manual_review": True},
                "state": "observed",
                "evidence": "探测响应需人工复核（不自动确认）",
            }
        )
    return sigs


def _fingerprint_weak_ciphers(directory):
    path = directory / "fingerprint.yml"
    if not path.is_file():
        return []
    try:
        data = _load_yaml(path)
    except (yaml.YAMLError, OSError, UnicodeError, RecursionError):
        return []
    ciphers = []
    for entry in data.get("match") or []:
        if isinstance(entry, dict) and entry.get("type") == "tls_cipher":
            for item in entry.get("weak_ciphers") or []:
                if isinstance(item, str) and item:
                    ciphers.append(item)
    return ciphers


def synthesize_payloads(cve_id, directory):
    """Derive detect payloads from ``detect/probe.yml`` for CVEs without YAML."""
    probe_path = directory / "detect" / "probe.yml"
    try:
        probe = _load_yaml(probe_path) if probe_path.is_file() else {}
    except (yaml.YAMLError, OSError, UnicodeError, RecursionError):
        probe = {}
    steps = probe.get("steps") if isinstance(probe.get("steps"), list) else []
    sigs = _signatures_from_detect(cve_id, directory, steps)
    weak = _fingerprint_weak_ciphers(directory)
    payloads = []
    for index, step in enumerate(steps):
        if not isinstance(step, dict):
            continue
        sid = str(step.get("id") or f"step-{index + 1}").strip()
        method = str(step.get("method") or "GET").strip().upper()
        description = str(step.get("description") or f"由 detect/probe.yml 步骤 {sid} 生成的探测载荷")
        timeout = step.get("timeout_seconds") or 5
        if method in TLS_METHODS or method == "TLS":
            step_sigs = sigs
            if weak:
                step_sigs = [
                    {
                        "id": f"{cve_id}-weak-cipher-negotiated",
                        "match": {"cipher_in": weak},
                        "state": "observed",
                        "evidence": "TLS 握手协商到弱套件 {cipher_suite}（仅观测候选，待人工复核）",
                    }
                ] + sigs
            payloads.append(
                {
                    "id": f"{cve_id}-{sid}",
                    "kind": "tls_probe",
                    "gate": "L2",
                    "mode": "detect",
                    "safe": True,
                    "description": description,
                    "marker": DEFAULT_MARKER,
                    "request": {
                        "method": "TLS_CLIENT_HELLO",
                        "port": int(step.get("port") or 443),
                        "timeout_seconds": timeout,
                        "sni": "{{target}}",
                        "user_agent_marker": "{{marker}}",
                    },
                    "signatures": step_sigs,
                    "expected": {},
                    "cleanup": list(probe.get("cleanup") or []),
                }
            )
        elif method in HTTP_METHODS:
            payloads.append(
                {
                    "id": f"{cve_id}-{sid}",
                    "kind": "http_probe",
                    "gate": "L2",
                    "mode": "detect",
                    "safe": True,
                    "description": description,
                    "marker": DEFAULT_MARKER,
                    "request": {
                        "method": method,
                        "path": str(step.get("path") or "/"),
                        "headers": {
                            "User-Agent": "AtlasSecOps-Detect/{{token}}",
                            "X-Atlas-Marker": "{{marker}}",
                        },
                        "query": {},
                        "body": "",
                        "timeout_seconds": timeout,
                    },
                    "signatures": sigs,
                    "expected": {},
                    "cleanup": list(probe.get("cleanup") or []),
                }
            )
    if not payloads:
        payloads.append(
            {
                "id": f"{cve_id}-generic-detect",
                "kind": "http_probe",
                "gate": "L2",
                "mode": "detect",
                "safe": True,
                "description": "由 CVE 目录自动生成的安全探测载荷（仅携带安全标记的只读 GET）",
                "marker": DEFAULT_MARKER,
                "request": {
                    "method": "GET",
                    "path": "/",
                    "headers": {
                        "User-Agent": "AtlasSecOps-Detect/{{token}}",
                        "X-Atlas-Marker": "{{marker}}",
                    },
                    "query": {},
                    "body": "",
                    "timeout_seconds": 5,
                },
                "signatures": sigs,
                "expected": {},
                "cleanup": [],
            }
        )
    return payloads


def load_payloads(cve_id, root=None):
    """Load and validate every probe payload for one CVE (file or synthesized)."""
    if not isinstance(cve_id, str) or not CVE_RE.match(cve_id):
        raise PayloadError("CVE 编号无效")
    base = Path(root) if root is not None else poc_root()
    directory = base / cve_id
    if not directory.is_dir():
        raise PayloadError("CVE 复现目录不存在")
    payloads = []
    payload_dir = directory / "payloads"
    if payload_dir.is_dir():
        for path in sorted(list(payload_dir.glob("*.yml")) + list(payload_dir.glob("*.yaml"))):
            try:
                data = _load_yaml(path)
            except (yaml.YAMLError, OSError, UnicodeError, RecursionError):
                payloads.append(
                    {
                        "id": f"{cve_id}-invalid-{path.stem}",
                        "cve": cve_id,
                        "kind": "http_probe",
                        "gate": "L2",
                        "mode": "detect",
                        "description": "",
                        "marker": "",
                        "request": {},
                        "signatures": [],
                        "expected": {},
                        "cleanup": [],
                        "safe": False,
                        "source": f"file:{path.name}",
                    }
                )
                continue
            if isinstance(data, dict) and isinstance(data.get("payloads"), list):
                raw_items = data["payloads"]
            elif isinstance(data, list):
                raw_items = data
            else:
                raw_items = [data]
            for raw in raw_items:
                item = _normalize(raw, cve_id, f"file:{path.name}")
                if item is not None:
                    payloads.append(item)
    if not payloads:
        for raw in synthesize_payloads(cve_id, directory):
            item = _normalize(raw, cve_id, "synthesized:detect/probe.yml")
            if item is not None:
                payloads.append(item)
    for item in payloads:
        item["validation"] = validate_payload(item)
    return payloads


def payloads_for_cve(cve_id, mode=None, valid_only=True, approved_only=True):
    items = load_payloads(cve_id)
    if mode:
        items = [p for p in items if p.get("mode") == mode]
    if valid_only:
        items = [p for p in items if (p.get("validation") or {}).get("ok")]
    if approved_only:
        items = [p for p in items if (p.get("review") or {}).get("status") == "approved"]
    return items


def library_cve_ids(root=None):
    base = Path(root) if root is not None else poc_root()
    path = base / "_index.yml"
    if not path.is_file():
        return []
    try:
        index = _load_yaml(path)
    except (yaml.YAMLError, OSError, UnicodeError, RecursionError):
        return []
    ids = []
    for entry in index.get("cves") or []:
        if isinstance(entry, str):
            entry = {"id": entry}
        if isinstance(entry, dict):
            cve_id = str(entry.get("id") or "").strip()
            if CVE_RE.match(cve_id):
                ids.append(cve_id)
    return ids


def all_payloads(root=None, valid_only=False):
    key = ("all_payloads", _lib_signature(root), bool(valid_only))
    cached = _RESULT_CACHE.get(key)
    if cached is not None:
        return cached
    items = []
    for cve_id in library_cve_ids(root):
        try:
            loaded = load_payloads(cve_id, root)
        except PayloadError:
            continue
        for item in loaded:
            if valid_only and not (item.get("validation") or {}).get("ok"):
                continue
            items.append(item)
    _RESULT_CACHE[key] = items
    return items


def approved_cve_ids(root=None):
    """CVE ids that already have a human-approved, valid detect payload."""
    return [row["cve"] for row in summary(root) if row.get("approved")]


def summary(root=None):
    key = ("summary", _lib_signature(root))
    cached = _RESULT_CACHE.get(key)
    if cached is not None:
        return cached
    rows = []
    for cve_id in library_cve_ids(root):
        try:
            items = load_payloads(cve_id, root)
        except PayloadError:
            continue
        valid = [p for p in items if (p.get("validation") or {}).get("ok")]
        approved = [p for p in valid if (p.get("review") or {}).get("status") == "approved"]
        rows.append(
            {
                "cve": cve_id,
                "total": len(items),
                "valid": len(valid),
                "approved": len(approved),
                "draft": sum(1 for p in items if (p.get("review") or {}).get("status") == "draft"),
                "rejected": sum(1 for p in items if (p.get("review") or {}).get("status") == "rejected"),
                "detect": sum(1 for p in items if p.get("mode") == "detect"),
                "poc": sum(1 for p in items if p.get("mode") == "poc"),
                "payloads": [
                    {
                        "id": p["id"],
                        "kind": p["kind"],
                        "gate": p["gate"],
                        "mode": p["mode"],
                        "safe": p["safe"],
                        "source": p["source"],
                        "valid": bool((p.get("validation") or {}).get("ok")),
                        "review_status": (p.get("review") or {}).get("status", "approved"),
                        "origin": (p.get("origin") or {}).get("type", ""),
                    }
                    for p in items
                ],
            }
        )
    _RESULT_CACHE[key] = rows
    return rows


def _render_value(value, ctx):
    if isinstance(value, str):
        out = value
        for key, replacement in ctx.items():
            out = out.replace("{{" + key + "}}", replacement)
        return out
    if isinstance(value, dict):
        return {k: _render_value(v, ctx) for k, v in value.items()}
    if isinstance(value, list):
        return [_render_value(v, ctx) for v in value]
    return value


def render_payload(payload, token=None, target="", sentinel=DEFAULT_SENTINEL):
    """Render placeholders (``{{token}}``, ``{{marker}}``, ``{{target}}``)."""
    token = token or new_token()
    ctx = {
        "token": token,
        "marker": f"atlasec-{token}",
        "target": target or "target.invalid",
        "sentinel": sentinel,
    }
    rendered = _render_value(
        {
            "id": payload["id"],
            "cve": payload["cve"],
            "kind": payload["kind"],
            "gate": payload["gate"],
            "mode": payload["mode"],
            "safe": payload.get("safe", False),
            "description": payload.get("description", ""),
            "request": payload.get("request") or {},
            "signatures": payload.get("signatures") or [],
            "expected": payload.get("expected") or {},
            "cleanup": payload.get("cleanup") or [],
        },
        ctx,
    )
    rendered["token"] = token
    rendered["marker"] = ctx["marker"]
    rendered["source"] = payload.get("source", "")
    return rendered
