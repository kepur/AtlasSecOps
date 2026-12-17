"""Nuclei template translator for per-CVE L2 detect payloads (architecture §5.2).

Architecture §5.2 asks payloads to *reuse verified open-source rules* (Nuclei
templates first) rather than auto-generating exploit payloads.  This module is
the deterministic importer/translator:

* it reads a Nuclei HTTP template and extracts the CVE id from
  ``info.classification.cve-id`` (falling back to the template id);
* it only accepts read-only requests (GET/HEAD/OPTIONS, no body, no attack
  payload lists, no interactsh/OOB callbacks, no ``flow`` orchestration);
* it translates Nuclei matchers (status / word / regex / simple dsl) into the
  probe matcher language understood by ``atlasec.scanners.cve_probe``;
* it always injects the ``atlasec-<token>`` safety marker and never copies
  credentials, cookies or destructive exploit steps.

Templates that cannot be translated safely raise :class:`NucleiSkip` with a
machine-readable reason.  They are counted and reported, never replaced by a
made-up script (``不为凑数造无意义脚本``).
"""

from __future__ import annotations

import hashlib
import re
import subprocess
import warnings
from pathlib import Path
from urllib.parse import urlsplit

import yaml

from atlasec.cve_poc.payloads import catalog

CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.I)
HTTP_METHODS = ("GET", "HEAD", "OPTIONS")
_SENSITIVE_HEADERS = ("cookie", "authorization", "proxy-authorization")
_DROP_HEADERS = (
    "host",
    "content-length",
    "connection",
    "accept-encoding",
    "transfer-encoding",
    "te",
    "upgrade",
    "expect",
)
_HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9!#$%&'*+.^_`|~-]{1,64}$")
_VAR_RE = re.compile(r"\{\{[^}]+\}\}")
_DSL_SPLIT_RE = re.compile(r"\s*&&\s*")
_DSL_STATUS_EQ = re.compile(r"^status_code\s*==\s*(\d{3})$")
_DSL_STATUS_NE = re.compile(r"^status_code\s*!=\s*(\d{3})$")
_DSL_CONTAINS = re.compile(r"^contains\(\s*(body|header)\s*,\s*(['\"])(.*?)\2\s*\)$")
_DSL_CONTAINS_MULTI = re.compile(r"^contains_(all|any)\(\s*(body|header)\s*,\s*(.+)\)$")
_DSL_REGEX = re.compile(r"^regex\(\s*(['\"])(.*?)\1\s*,\s*(body|header)\s*\)$")
_QUOTED_RE = re.compile(r"['\"]([^'\"]*)['\"]")


class NucleiSkip(ValueError):
    """Raised when a Nuclei template cannot be translated safely."""

    def __init__(self, reason):
        super().__init__(reason)
        self.reason = str(reason)


def _as_list(value):
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


def _slug(value):
    text = re.sub(r"[^A-Za-z0-9_.:-]+", "-", str(value or "")).strip("-")
    return text or "template"


def _payload_id(cve_id, template_id, req_idx, entry_idx):
    base = f"{cve_id}-nuclei-{_slug(template_id)}"
    if req_idx or entry_idx:
        base += f"-r{req_idx + 1}p{entry_idx + 1}"
    return base[:96]


def _resolve_target_path(raw_path):
    """Turn a Nuclei path expression into a host-relative read-only path."""
    if not isinstance(raw_path, str) or not raw_path.strip():
        raise NucleiSkip("path_invalid")
    path = raw_path.strip()
    scheme = ""
    port = 0
    if path.startswith("{{BaseURL}}"):
        path = path[len("{{BaseURL}}") :]
    elif path.startswith("{{RootURL}}"):
        path = path[len("{{RootURL}}") :]
    elif path.startswith("{{Hostname}}"):
        path = path[len("{{Hostname}}") :]
    elif path.startswith("{{Host}}"):
        path = path[len("{{Host}}") :]
    elif re.match(r"^https?://", path, re.I):
        parts = urlsplit(path)
        scheme = parts.scheme.lower()
        host = (parts.hostname or "").lower()
        if host not in ("{{hostname}}", "{{host}}", "{{baseurl}}"):
            raise NucleiSkip("hardcoded_host")
        try:
            port = parts.port or 0
        except ValueError as exc:
            raise NucleiSkip("path_invalid") from exc
        path = parts.path or "/"
        if parts.query:
            path += "?" + parts.query
    elif not path.startswith("/"):
        raise NucleiSkip("path_invalid")
    if not path:
        path = "/"
    if not path.startswith("/"):
        raise NucleiSkip("path_invalid")
    if "#" in path:
        path = path.split("#", 1)[0]
    path = path.replace("{{Hostname}}", "{{target}}").replace("{{Host}}", "{{target}}")
    for var in _VAR_RE.findall(path):
        if var != "{{target}}":
            raise NucleiSkip("template_variable")
    if len(path) > 2048 or any(ord(ch) < 32 for ch in path):
        raise NucleiSkip("path_invalid")
    return path, scheme, port


def _clean_headers(headers):
    if headers is None:
        headers = {}
    if not isinstance(headers, dict):
        raise NucleiSkip("header_invalid")
    out = {}
    for key, value in headers.items():
        if not isinstance(key, str):
            raise NucleiSkip("header_invalid")
        name = key.strip()
        lower = name.lower()
        if lower in _SENSITIVE_HEADERS:
            raise NucleiSkip("sensitive_header")
        if lower in _DROP_HEADERS:
            continue
        if not _HEADER_NAME_RE.match(name):
            raise NucleiSkip("header_invalid")
        if isinstance(value, (dict, list)) or value is None:
            raise NucleiSkip("header_invalid")
        val = str(value).strip()
        if len(val) > 512 or any(ch in val for ch in "\r\n"):
            raise NucleiSkip("header_invalid")
        if "{{" in val:
            raise NucleiSkip("template_variable")
        out[name] = val
    if len(out) > 20:
        raise NucleiSkip("header_invalid")
    out.pop("User-Agent", None)
    out.pop("user-agent", None)
    out["User-Agent"] = "AtlasSecOps-Detect/{{token}}"
    out["X-Atlas-Marker"] = "{{marker}}"
    return out


def _parse_raw(raw):
    if not isinstance(raw, str):
        raise NucleiSkip("raw_invalid")
    text = raw.replace("\r\n", "\n").replace("\r", "\n").strip("\n")
    lines = text.split("\n")
    while lines and lines[0].lstrip().startswith("@"):
        lines.pop(0)
    if not lines:
        raise NucleiSkip("raw_unparsed")
    match = re.match(r"^([A-Z]+)\s+(\S+)\s+HTTP/(\d(?:\.\d)?)\s*$", lines[0].strip())
    if not match:
        raise NucleiSkip("raw_unparsed")
    method, target = match.group(1), match.group(2)
    if method not in HTTP_METHODS:
        raise NucleiSkip(f"method_{method}")
    headers = {}
    idx = 1
    while idx < len(lines) and lines[idx].strip() != "":
        line = lines[idx]
        if line[:1] in (" ", "\t"):
            raise NucleiSkip("raw_header_continuation")
        if ":" not in line:
            raise NucleiSkip("raw_header_invalid")
        key, value = line.split(":", 1)
        headers[key.strip()] = value.strip()
        idx += 1
    body = "\n".join(lines[idx + 1 :]).strip() if idx < len(lines) else ""
    if body:
        raise NucleiSkip("request_body")
    return method, target, headers


def _raw_requests(req):
    if req.get("payloads") or req.get("attack"):
        raise NucleiSkip("attack_payloads")
    raws = req.get("raw")
    if isinstance(raws, str):
        raws = [raws]
    if not isinstance(raws, list) or not raws:
        raise NucleiSkip("raw_invalid")
    if len(raws) > 4:
        raise NucleiSkip("too_many_requests")
    entries = []
    for raw in raws:
        entries.append(_parse_raw(raw))
    return entries


def _structured_requests(req):
    if req.get("payloads") or req.get("attack"):
        raise NucleiSkip("attack_payloads")
    if req.get("body") not in (None, "", [], {}):
        raise NucleiSkip("request_body")
    methods = _as_list(req.get("method") or ["GET"])
    paths = _as_list(req.get("path") or ["/"])
    headers = req.get("headers") or {}
    if not isinstance(headers, dict):
        raise NucleiSkip("header_invalid")
    entries = []
    for method in methods:
        upper = str(method).upper()
        if upper not in HTTP_METHODS:
            raise NucleiSkip(f"method_{upper}")
        for path in paths:
            if not isinstance(path, str):
                raise NucleiSkip("path_invalid")
            entries.append((upper, path, headers))
    if not entries:
        raise NucleiSkip("no_http_request")
    if len(entries) > 4:
        raise NucleiSkip("too_many_requests")
    return entries


def _check_regex(pattern):
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", FutureWarning)
            re.compile(str(pattern))
    except re.error as exc:
        raise NucleiSkip("regex_invalid") from exc


_HEADER_PARTS = {
    "content_type": "Content-Type",
    "location": "Location",
    "set_cookie": "Set-Cookie",
}


def _word_match(words, part, condition, ignore_case):
    clean = [str(word) for word in words if str(word)]
    if not clean or len(clean) > 10 or any(len(word) > 200 for word in clean):
        raise NucleiSkip("matcher_invalid")
    if part in _HEADER_PARTS:
        header = _HEADER_PARTS[part]
        key = "header_contains_all" if condition == "and" else "header_contains_any"
        match = {key: {header: clean}}
    else:
        key = {
            ("body", "or"): "body_contains",
            ("body", "and"): "body_contains_all",
            ("header", "or"): "headers_contains",
            ("header", "and"): "headers_contains_all",
            ("all", "or"): "response_contains",
            ("all", "and"): "response_contains_all",
        }[(part, condition)]
        match = {key: clean}
    if ignore_case:
        match["ignore_case"] = True
    return match


def _regex_match(patterns, part, condition, ignore_case):
    clean = [str(pattern) for pattern in patterns if str(pattern)]
    if not clean or len(clean) > 10:
        raise NucleiSkip("matcher_invalid")
    for pattern in clean:
        _check_regex(pattern)
    if part in _HEADER_PARTS:
        header = _HEADER_PARTS[part]
        key = "header_regex_all" if condition == "and" else "header_regex_any"
        match = {key: {header: clean}}
    else:
        key = {
            ("body", "or"): "body_regex_any",
            ("body", "and"): "body_regex_all",
            ("header", "or"): "headers_regex_any",
            ("header", "and"): "headers_regex_all",
            ("all", "or"): "response_regex_any",
            ("all", "and"): "response_regex_all",
        }[(part, condition)]
        match = {key: clean}
    if ignore_case:
        match["ignore_case"] = True
    return match


def _status_match(matcher):
    raw = matcher.get("status")
    values = _as_list(raw)
    if not values:
        raise NucleiSkip("matcher_invalid")
    try:
        codes = sorted({int(value) for value in values})
    except (TypeError, ValueError) as exc:
        raise NucleiSkip("matcher_invalid") from exc
    if any(not 100 <= code <= 599 for code in codes):
        raise NucleiSkip("matcher_invalid")
    if matcher.get("negative"):
        return {"not_status_in": codes}
    return {"status_in": codes}


def _split_and(expr):
    """Split a dsl expression on top-level ``&&`` (respecting quotes)."""
    parts = []
    buf = []
    quote = ""
    idx = 0
    while idx < len(expr):
        ch = expr[idx]
        if quote:
            buf.append(ch)
            if ch == quote:
                quote = ""
        elif ch in ("'", '"'):
            quote = ch
            buf.append(ch)
        elif expr[idx : idx + 2] == "&&":
            parts.append("".join(buf).strip())
            buf = []
            idx += 2
            continue
        elif expr[idx : idx + 2] == "||":
            raise NucleiSkip("dsl_unsupported")
        else:
            buf.append(ch)
        idx += 1
    if quote:
        raise NucleiSkip("dsl_unsupported")
    tail = "".join(buf).strip()
    if tail:
        parts.append(tail)
    return parts


def _dsl_atom(atom):
    text = atom.strip()
    match = _DSL_STATUS_EQ.match(text)
    if match:
        code = int(match.group(1))
        if not 100 <= code <= 599:
            raise NucleiSkip("dsl_unsupported")
        return {"status_in": [code]}
    match = _DSL_STATUS_NE.match(text)
    if match:
        code = int(match.group(1))
        if not 100 <= code <= 599:
            raise NucleiSkip("dsl_unsupported")
        return {"not_status_in": [code]}
    match = _DSL_CONTAINS.match(text)
    if match:
        target, needle = match.group(1), match.group(3)
        if len(needle) > 200:
            raise NucleiSkip("matcher_invalid")
        return {"body_contains": [needle]} if target == "body" else {"headers_contains": [needle]}
    match = _DSL_CONTAINS_MULTI.match(text)
    if match:
        mode, target, rest = match.group(1), match.group(2), match.group(3)
        values = _QUOTED_RE.findall(rest)
        if not values or len(values) > 10 or any(len(v) > 200 for v in values):
            raise NucleiSkip("matcher_invalid")
        prefix = "body" if target == "body" else "headers"
        if mode == "all":
            return {prefix + "_contains_all": values}
        return {prefix + "_contains": values}
    match = _DSL_REGEX.match(text)
    if match:
        pattern, target = match.group(2), match.group(3)
        _check_regex(pattern)
        key = "body_regex_any" if target == "body" else "headers_regex_any"
        return {key: [pattern]}
    raise NucleiSkip("dsl_unsupported")


def _and_match(parts):
    if len(parts) == 1:
        return parts[0]
    return {"all": parts}


def _dsl_match(matcher):
    dsl = matcher.get("dsl")
    if isinstance(dsl, str):
        dsl = [dsl]
    if not isinstance(dsl, list) or not dsl or len(dsl) > 10:
        raise NucleiSkip("matcher_invalid")
    condition = str(matcher.get("condition") or "or").lower()
    if condition not in ("and", "or"):
        raise NucleiSkip("matcher_invalid")
    branches = []
    for expr in dsl:
        if not isinstance(expr, str) or not expr.strip():
            raise NucleiSkip("dsl_unsupported")
        atoms = [_dsl_atom(atom) for atom in _split_and(expr)]
        if not atoms:
            raise NucleiSkip("dsl_unsupported")
        branches.append(_and_match(atoms))
    if condition == "and":
        return _and_match(branches)
    if len(branches) == 1:
        return branches[0]
    return {"any": branches}


def _matcher_match(matcher):
    if not isinstance(matcher, dict):
        raise NucleiSkip("matcher_invalid")
    kind = str(matcher.get("type") or "").lower()
    if kind not in ("status", "word", "regex", "dsl"):
        raise NucleiSkip("matcher_unsupported:" + (kind or "unknown"))
    if matcher.get("negative") and kind != "status":
        raise NucleiSkip("negative_matcher")
    condition = str(matcher.get("condition") or "or").lower()
    if condition not in ("and", "or"):
        raise NucleiSkip("matcher_invalid")
    part = str(matcher.get("part") or "body").lower()
    if part not in ("body", "header", "all") and part not in _HEADER_PARTS:
        raise NucleiSkip("matcher_part_unsupported")
    ignore_case = bool(matcher.get("case-insensitive") or matcher.get("case_insensitive"))
    if kind == "status":
        return _status_match(matcher)
    if kind == "word":
        return _word_match(_as_list(matcher.get("words")), part, condition, ignore_case)
    if kind == "regex":
        return _regex_match(_as_list(matcher.get("regex")), part, condition, ignore_case)
    return _dsl_match(matcher)


def _translate_matchers(req):
    matchers = req.get("matchers")
    if not isinstance(matchers, list) or not matchers:
        raise NucleiSkip("no_matchers")
    if len(matchers) > 8:
        raise NucleiSkip("too_many_matchers")
    translated = [_matcher_match(matcher) for matcher in matchers]
    combined = str(req.get("matchers-condition") or req.get("matchers_condition") or "or").lower()
    if combined not in ("and", "or"):
        raise NucleiSkip("matcher_invalid")
    if len(translated) == 1:
        return translated[0]
    return {"all": translated} if combined == "and" else {"any": translated}


def _git_ref(source):
    try:
        out = subprocess.run(
            ["git", "-C", str(source), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        ref = out.stdout.strip()
        return ref if out.returncode == 0 and re.fullmatch(r"[0-9a-f]{40}", ref) else ""
    except (OSError, subprocess.SubprocessError):
        return ""


def _template_cves(data):
    info = data.get("info") if isinstance(data.get("info"), dict) else {}
    classification = info.get("classification") if isinstance(info.get("classification"), dict) else {}
    raw_ids = classification.get("cve-id")
    if raw_ids is None:
        raw_ids = classification.get("cve_id")
    cve_ids = []
    for item in _as_list(raw_ids):
        cve_id = str(item or "").strip().upper()
        if CVE_RE.match(cve_id) and cve_id not in cve_ids:
            cve_ids.append(cve_id)
    if not cve_ids:
        found = re.search(r"CVE-\d{4}-\d{4,}", str(data.get("id") or ""), re.I)
        if found:
            cve_ids.append(found.group(0).upper())
    return cve_ids


def translate_template(path, root=None, source_ref=None):
    """Translate one Nuclei template into draft detect payloads.

    Returns ``{template_id, cves, payloads, template_sha256, path}`` or raises
    :class:`NucleiSkip`.  The returned payloads are normalized and validated by
    the payload catalog (still ``review.status == "draft"``).
    """
    path = Path(path)
    root = Path(root) if root is not None else path.parent
    try:
        raw_bytes = path.read_bytes()
    except OSError as exc:
        raise NucleiSkip("io_error") from exc
    sha256 = hashlib.sha256(raw_bytes).hexdigest()
    text = raw_bytes.decode("utf-8", errors="replace")
    if "interactsh" in text.lower():
        raise NucleiSkip("interactsh_oob")
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise NucleiSkip("yaml_invalid") from exc
    if not isinstance(data, dict):
        raise NucleiSkip("template_invalid")
    if data.get("flow"):
        raise NucleiSkip("flow_unsupported")
    if data.get("payloads"):
        raise NucleiSkip("attack_payloads")
    http = data.get("http")
    if http is None:
        http = data.get("requests")
    if not isinstance(http, list) or not http:
        raise NucleiSkip("no_http_request")
    if len(http) > 4:
        raise NucleiSkip("too_many_requests")
    cve_ids = _template_cves(data)
    if not cve_ids:
        raise NucleiSkip("no_cve_id")
    if len(cve_ids) > 5:
        raise NucleiSkip("too_many_cves")
    template_id = str(data.get("id") or path.stem).strip()[:120] or path.stem
    info = data.get("info") if isinstance(data.get("info"), dict) else {}
    metadata = info.get("metadata") if isinstance(info.get("metadata"), dict) else {}
    title = re.sub(r"https?://\S+", "[ref]", str(info.get("name") or template_id)).strip()[:200]
    vendor = str(metadata.get("vendor") or "").strip()
    product = str(metadata.get("product") or "").strip()
    component = "/".join(part for part in (vendor, product) if part) or "Nuclei 模板复用"
    tags = info.get("tags")
    if isinstance(tags, list):
        tag_list = [str(tag).strip() for tag in tags if str(tag).strip()]
    else:
        tag_list = [tag.strip() for tag in str(tags or "").split(",") if tag.strip()]
    try:
        rel_path = str(path.resolve().relative_to(root.resolve()))
    except (ValueError, OSError):
        rel_path = path.name
    if source_ref is None:
        source_ref = _git_ref(root)
    source_label = "projectdiscovery/nuclei-templates"
    origin_base = {
        "type": "nuclei",
        "template_id": template_id,
        "template_path": rel_path.replace("\\", "/"),
        "template_sha256": sha256,
        "source": source_label,
        "source_ref": source_ref or "",
        "title": title,
        "component": component,
        "author": str(info.get("author") or "")[:200],
        "severity": str(info.get("severity") or ""),
        "verified": bool(metadata.get("verified")),
        "tags": tag_list[:10],
        "license": "MIT",
    }
    payloads = []
    for req_idx, req in enumerate(http):
        if not isinstance(req, dict):
            raise NucleiSkip("request_invalid")
        if req.get("unsafe") is True:
            raise NucleiSkip("unsafe_request")
        if "raw" in req:
            if req.get("method") is not None or req.get("path") is not None:
                raise NucleiSkip("request_ambiguous")
            entries = _raw_requests(req)
        else:
            entries = _structured_requests(req)
        sig_match = _translate_matchers(req)
        for entry_idx, (method, raw_path, headers) in enumerate(entries):
            path_norm, scheme, port = _resolve_target_path(raw_path)
            request = {
                "method": method,
                "path": path_norm,
                "headers": _clean_headers(headers),
                "query": {},
                "body": "",
                "timeout_seconds": 5,
            }
            if scheme:
                request["scheme"] = scheme
            if port:
                request["port"] = port
            for cve_id in cve_ids:
                payload_id = _payload_id(cve_id, template_id, req_idx, entry_idx)
                raw_payload = {
                    "id": payload_id,
                    "cve": cve_id,
                    "kind": "http_probe",
                    "gate": "L2",
                    "mode": "detect",
                    "safe": True,
                    "description": f"Nuclei 模板复用（{template_id}）：{title}"[:240],
                    "marker": "atlasec-{{token}}",
                    "request": dict(request, headers=dict(request["headers"])),
                    "signatures": [
                        {
                            "id": f"{payload_id}-match"[:96],
                            "match": sig_match,
                            "state": "observed",
                            "evidence": f"Nuclei 模板 {template_id} 匹配（仅观测候选，待人工复核）",
                        }
                    ],
                    "expected": {},
                    "cleanup": [],
                    "origin": dict(origin_base),
                    "review": {"status": "draft", "reviewer": "", "reviewed_ts": 0, "note": ""},
                    "lab_regression": {"status": "pending", "ref": "", "ts": 0},
                }
                normalized = catalog._normalize(raw_payload, cve_id, f"nuclei:{rel_path}")
                validation = catalog.validate_payload(normalized)
                if not validation["ok"]:
                    raise NucleiSkip("validation:" + ",".join(validation["errors"][:3]))
                payloads.append(normalized)
    if len(payloads) > 8:
        raise NucleiSkip("too_many_payloads")
    return {
        "template_id": template_id,
        "cves": cve_ids,
        "payloads": payloads,
        "template_sha256": sha256,
        "path": rel_path.replace("\\", "/"),
        "source_ref": source_ref or "",
    }
