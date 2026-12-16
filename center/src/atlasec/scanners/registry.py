"""Tool registry and capability matrix loader (v3 §4).

Fail-closed: entries with unreviewed licenses, placeholder version pins/digests
or invalid declared modes are downgraded to report_import when supported or
disabled. Dispatchers select engines by capability/profile/gate, never by brand.
"""

from __future__ import annotations

import re
from pathlib import Path

import yaml

BASE_DIR = Path(__file__).resolve().parent
PLACEHOLDERS = {"", "<registry-verified>", "sha256:<digest>", "pending", "unknown"}
DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
VALID_MODES = {"sandboxed_active", "api_import", "report_import", "lab_only", "disabled"}
GATES = ("L1", "L2", "L3")


def _load(path):
    with open(path, encoding="utf-8") as handle:
        return yaml.safe_load(handle) or {}


def _verified(tool):
    reasons = []
    if tool.get("license_review") != "approved":
        reasons.append("license_unreviewed")
    if str(tool.get("version_pin", "")).strip() in PLACEHOLDERS:
        reasons.append("version_unverified")
    if str(tool.get("source_digest", "")).strip() in PLACEHOLDERS or not DIGEST_RE.match(
        str(tool.get("source_digest", "")).strip()
    ):
        reasons.append("digest_unverified")
    return reasons


def evaluate(tool):
    """Return a normalized copy with effective_mode / disabled_reason."""
    item = dict(tool)
    reasons = []
    mode = item.get("execution_mode", "disabled")
    modes = list(item.get("modes") or [mode])
    if mode not in VALID_MODES:
        reasons.append("invalid_mode")
    if mode not in modes:
        reasons.append("mode_not_declared")
    if item.get("gate") not in GATES:
        reasons.append("invalid_gate")
    if mode == "lab_only" and item.get("gate") != "L3":
        reasons.append("lab_only_requires_l3")
    if item.get("gate") == "L3" and mode not in ("lab_only", "disabled", "metadata_import"):
        reasons.append("l3_requires_lab_only")
    reasons.extend(_verified(item))
    item["verification_issues"] = reasons
    if mode == "disabled":
        item["effective_mode"] = "disabled"
        item["disabled_reason"] = "declared_disabled"
        return item
    if reasons:
        # Never silently enable active execution for unverified artifacts.
        if "report_import" in modes and mode != "lab_only":
            item["effective_mode"] = "report_import"
            item["disabled_reason"] = ",".join(sorted(set(reasons)))
            return item
        if mode == "report_import" and item.get("gate") == "L1":
            item["effective_mode"] = "report_import"
            item["disabled_reason"] = "" if not reasons else ",".join(sorted(set(reasons)))
            return item
        item["effective_mode"] = "disabled"
        item["disabled_reason"] = ",".join(sorted(set(reasons)))
        return item
    item["effective_mode"] = mode
    item["disabled_reason"] = ""
    return item


def load_registry(path=None):
    data = _load(path or BASE_DIR / "registry.yaml")
    tools = []
    seen = set()
    for raw in data.get("tools") or []:
        if not isinstance(raw, dict):
            continue
        tid = str(raw.get("id") or "").strip()
        if not tid or tid in seen:
            continue
        seen.add(tid)
        tools.append(evaluate(raw))
    return {
        "meta": data.get("meta") or {},
        "tools": tools,
        "by_id": {t["id"]: t for t in tools},
    }


def load_matrix(path=None):
    data = _load(path or BASE_DIR / "capability_matrix.yml")
    return data.get("capabilities") or {}


def startup_audit(registry=None, matrix=None):
    registry = registry or load_registry()
    matrix = matrix if matrix is not None else load_matrix()
    counts = {}
    for tool in registry["tools"]:
        counts[tool["effective_mode"]] = counts.get(tool["effective_mode"], 0) + 1
    unknown_caps = sorted(
        cap
        for cap, item in matrix.items()
        if not isinstance(item, dict)
        or item.get("gate") not in GATES
        or not set(item.get("engines") or []) <= set(registry["by_id"])
    )
    return {
        "tools": len(registry["tools"]),
        "effective_modes": counts,
        "capabilities": len(matrix),
        "invalid_capabilities": unknown_caps,
        "verified": [t["id"] for t in registry["tools"] if not t.get("verification_issues")],
        "downgraded": [
            t["id"]
            for t in registry["tools"]
            if t["effective_mode"] == "report_import" and t.get("disabled_reason")
        ],
    }


def select_engines(capability, profile=None, gate=None, registry=None, matrix=None):
    """Resolve engines for a capability; unknown capability/gate returns []."""
    registry = registry or load_registry()
    matrix = matrix if matrix is not None else load_matrix()
    rule = matrix.get(capability)
    if not isinstance(rule, dict) or rule.get("gate") not in GATES:
        return []
    cap_gate = rule["gate"]
    if gate is not None and gate != cap_gate:
        return []
    profiles = set(rule.get("profiles") or [])
    if profile is not None and profile not in profiles:
        return []
    selected = []
    for tid in rule.get("engines") or []:
        tool = registry["by_id"].get(tid)
        if not tool:
            continue
        if tool["effective_mode"] == "disabled":
            continue
        if tool.get("gate") not in GATES or GATES.index(tool["gate"]) < GATES.index(cap_gate):
            continue
        allowed = set(tool.get("allowed_profiles") or [])
        if profile is not None and profile not in allowed:
            continue
        if profile is None and profiles and not (profiles & allowed):
            continue
        selected.append(
            {
                "id": tid,
                "name": tool.get("name", tid),
                "effective_mode": tool["effective_mode"],
                "profile": profile or next(iter(sorted(profiles & allowed)), ""),
                "gate": tool.get("gate", cap_gate),
                "capability": capability,
                "verified": not tool.get("verification_issues"),
                "version_pin": tool.get("version_pin", ""),
                "source_digest": tool.get("source_digest", ""),
            }
        )
    selected.sort(key=lambda item: (item["effective_mode"] != "sandboxed_active", item["id"]))
    return selected
