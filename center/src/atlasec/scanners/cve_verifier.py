"""CVE PoC library loader and gate-aware verification planner (v3 §5)."""

from __future__ import annotations

import ipaddress
import os
import re
from pathlib import Path
from urllib.parse import urlsplit

import yaml

from atlasec.core import security

ROOT = Path(__file__).resolve().parents[3]
CVE_ID_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")
REQUIRED_FILES = (
    "meta.yml",
    "fingerprint.yml",
    "detect/probe.yml",
    "detect/signatures.yml",
    "expected.yml",
    "chain.yml",
    "remediation.yml",
)


def poc_root():
    return Path(os.getenv("ATLAS_CVE_POC") or ROOT / "cve_poc")


def _load_yaml(path):
    with open(path, encoding="utf-8") as handle:
        return yaml.safe_load(handle) or {}


def load_index():
    path = poc_root() / "_index.yml"
    if not path.is_file():
        return {"schema": 1, "cves": []}
    try:
        index = _load_yaml(path)
    except (yaml.YAMLError, OSError, UnicodeError, RecursionError):
        return {"cves": []}
    if not isinstance(index, dict) or not isinstance(index.get("cves"), list):
        return {"cves": []}
    return index


def list_cves():
    index = load_index()
    items = []
    root = poc_root()
    for entry in index.get("cves") or []:
        if isinstance(entry, str):
            entry = {"id": entry}
        if not isinstance(entry, dict):
            continue
        cve_id = str(entry.get("id") or "").strip()
        if not CVE_ID_RE.match(cve_id):
            continue
        directory = root / cve_id
        missing = [name for name in REQUIRED_FILES if not (directory / name).is_file()]
        if not (directory / "poc").is_dir():
            missing.append("poc/")
        if not (directory / "payloads").is_dir():
            missing.append("payloads/")
        item = dict(entry)
        item["directory"] = str(directory)
        item["complete"] = not missing
        item["missing"] = missing
        meta = {}
        if (directory / "meta.yml").is_file():
            try:
                meta = _load_yaml(directory / "meta.yml")
                if not isinstance(meta, dict):
                    raise ValueError("meta")
            except (yaml.YAMLError, OSError, ValueError, RecursionError):
                meta = {}
                item["complete"] = False
                missing.append("meta.yml 格式错误")
                item["error"] = "meta_invalid"
        item["meta"] = meta
        items.append(item)
    return items


def integrity_report():
    """Check required files, safety markers and OOB targets for the CVE library."""
    root = poc_root()
    errors = []
    cves = list_cves()
    if not cves:
        errors.append("index_empty")
    for item in cves:
        for missing in item["missing"]:
            errors.append(f"{item['id']}:missing:{missing}")
        directory = Path(item["directory"])
        payload_dir = directory / "payloads"
        if payload_dir.is_dir():
            for payload in payload_dir.rglob("*"):
                if not payload.is_file():
                    continue
                try:
                    text = payload.read_text(encoding="utf-8", errors="ignore")
                except OSError:
                    errors.append(f"{item['id']}:unreadable:{payload.name}")
                    continue
                if "atlasec-" not in text:
                    errors.append(f"{item['id']}:payload_missing_marker:{payload.name}")
                # Structured payload YAML is validated by the payload catalog
                # (outbound request surface only); loose files keep the raw scan.
                if payload.suffix.lower() not in (".yml", ".yaml"):
                    for url in re.findall(r"https?://[^\s\"'<>]+", text):
                        try:
                            host = urlsplit(url).hostname or ""
                        except ValueError:
                            host = ""
                        if not _private_host(host):
                            errors.append(f"{item['id']}:payload_external_oob:{url[:60]}")
        try:
            from atlasec.cve_poc.payloads import catalog as payload_catalog

            loaded = payload_catalog.load_payloads(item["id"], root)
        except Exception:  # noqa: BLE001 - integrity report must stay fail-safe
            loaded = []
        if not loaded:
            errors.append(f"{item['id']}:payload_missing")
        for payload in loaded:
            validation = payload.get("validation") or {}
            if not validation.get("ok"):
                for err in validation.get("errors") or ["invalid"]:
                    errors.append(f"{item['id']}:payload_invalid:{payload.get('id') or '?'}:{err}")
    return {"ok": not errors, "cves": len(cves), "errors": errors}


def _private_host(host):
    if host in ("localhost",) or host.endswith((".local", ".internal")):
        return True
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        return False
    return addr.is_private or addr.is_loopback


def load_cve(cve_id):
    if not isinstance(cve_id, str) or not CVE_ID_RE.match(cve_id):
        raise ValueError("CVE 编号无效")
    directory = poc_root() / cve_id
    if not directory.is_dir():
        raise ValueError("CVE 复现目录不存在")
    return {
        "id": cve_id,
        "meta": _load_yaml(directory / "meta.yml"),
        "fingerprint": _load_yaml(directory / "fingerprint.yml"),
        "probe": _load_yaml(directory / "detect" / "probe.yml"),
        "signatures": _load_yaml(directory / "detect" / "signatures.yml"),
        "expected": _load_yaml(directory / "expected.yml"),
        "chain": _load_yaml(directory / "chain.yml"),
        "remediation": _load_yaml(directory / "remediation.yml"),
    }


def verification_plan(cve_id, db, authorization_id, target, mode="detect", waiver=False):
    """Plan an L2 detect or L3 lab PoC; never sends requests by itself.

    ``waiver``（一键复合）passes the gate decision without a ledger/L3 approval;
    payload safety checks (no_safe_verification, payload availability) still apply.
    """
    item = load_cve(cve_id)
    meta = item["meta"]
    verification = meta.get("verification") or item["probe"].get("verification") or {}
    if mode == "detect":
        gate, action = "L2", "detect"
        if meta.get("no_safe_verification") or verification.get("level") == "no_safe_verification":
            return {
                "allowed": False,
                "gate": gate,
                "reasons": ["no_safe_verification"],
                "cve": cve_id,
            }
        steps = item["probe"].get("steps") or []
    elif mode == "poc":
        gate, action = "L3", "poc"
        steps = ["poc/lab/docker-compose.yaml", "poc/run.py", "poc/assertions.yaml"]
        if not meta.get("poc_available", True):
            return {
                "allowed": False,
                "gate": gate,
                "reasons": ["poc_not_available"],
                "cve": cve_id,
            }
    else:
        raise ValueError("verification mode 只能是 detect 或 poc")
    if waiver:
        decision = {
            "allowed": True,
            "gate": gate,
            "action": action,
            "reason": "composite_waiver",
            "authorization_id": authorization_id,
            "target": target,
        }
    else:
        decision = security.authorize_action(db, authorization_id, target, action, gate=gate)
    reasons = [] if decision["allowed"] else [decision["reason"]]
    try:
        from atlasec.cve_poc.payloads import catalog as payload_catalog

        payload_items = payload_catalog.payloads_for_cve(cve_id, mode=mode, valid_only=True)
    except Exception:  # noqa: BLE001 - payload catalog must not break planning
        payload_items = []
    if mode == "detect" and not payload_items:
        reasons.append("no_detect_payload")
    allowed = bool(decision["allowed"]) and not (mode == "detect" and not payload_items)
    return {
        "allowed": allowed,
        "gate": gate,
        "action": action,
        "cve": cve_id,
        "target": target,
        "authorization": decision,
        "reasons": reasons,
        "steps": steps,
        "payloads": [
            {
                "id": p["id"],
                "cve": p["cve"],
                "kind": p["kind"],
                "gate": p["gate"],
                "mode": p["mode"],
                "safe": p.get("safe", False),
                "description": p.get("description", ""),
                "marker": p.get("marker", ""),
                "request": p.get("request") or {},
                "signatures": p.get("signatures") or [],
                "expected": p.get("expected") or {},
                "cleanup": p.get("cleanup") or [],
                "source": p.get("source", ""),
            }
            for p in payload_items
        ],
        "payload_count": len(payload_items),
        "requires_lab": gate == "L3",
        "assertions": item["expected"],
        "cleanup": item["probe"].get("cleanup") or [],
    }
