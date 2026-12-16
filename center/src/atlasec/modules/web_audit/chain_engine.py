"""CVE composition / attack-chain assessment engine (v3 §5.4).

Evaluates declared chains against per-step verification states. Neutral or
missing conditions are never rendered as "可入侵"/confirmed. Real chained
reproduction is L3 sandbox-only and is never triggered by this module.
"""

from __future__ import annotations

import os
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[4]
STATES = ("observed", "inferred", "confirmed", "needs_authorization", "not_tested", "not_reproduced")
CHAIN_FILES = ("id", "title", "steps", "evaluation")


def chains_dir():
    return Path(os.getenv("ATLAS_CVE_CHAINS") or ROOT / "cve_poc" / "chains")


def _load(path):
    with open(path, encoding="utf-8") as handle:
        return yaml.safe_load(handle) or {}


def list_chains(errors=None):
    out = []
    directory = chains_dir()
    if not directory.is_dir():
        return out
    for path in sorted(directory.glob("*.yml")):
        try:
            item = _load(path)
            check = validate_chain(item)
            if not check["valid"]:
                raise ValueError(", ".join(check["missing"]))
            if any(c["id"] == item["id"] for c in out):
                raise ValueError("重复编号")
        except (yaml.YAMLError, ValueError, OSError, RecursionError) as exc:
            if errors is not None:
                reason = str(exc) if type(exc) is ValueError else "文件无法读取或 YAML 无效"
                errors.append(f"{path.name} · {reason}")
            continue
        else:
            item["_file"] = path.name
            out.append(item)
    return out


def load_chain(chain_id):
    for item in list_chains():
        if item.get("id") == chain_id or item.get("_file") == chain_id:
            return item
    raise ValueError("组合链不存在")


def validate_chain(chain):
    if not isinstance(chain, dict):
        return {"valid": False, "missing": ["组合格式"]}
    missing = [k for k in CHAIN_FILES if k not in chain]
    if missing:
        return {"valid": False, "missing": missing}
    for field in ("id", "title"):
        if not isinstance(chain[field], str) or not chain[field].strip():
            return {"valid": False, "missing": [field]}
    steps = chain.get("steps")
    if not isinstance(steps, list) or not steps:
        return {"valid": False, "missing": ["steps"]}
    refs = []
    for step in steps:
        if not isinstance(step, dict) or not isinstance(step.get("ref"), str) or not step["ref"].strip() or step["ref"] in refs:
            return {"valid": False, "missing": ["step.ref"]}
        refs.append(str(step["ref"]))
    evaluation = chain.get("evaluation") or {}
    if not isinstance(evaluation, dict) or evaluation.get("mode") not in ("assessment", "assessment + sandbox_reproduce"):
        return {"valid": False, "missing": ["evaluation.mode"]}
    return {"valid": True, "refs": refs}


def evaluate_chain(chain, step_states):
    """step_states: {ref: {state, evidence_refs?, note?}}; fail-closed defaults."""
    check = validate_chain(chain)
    if not check["valid"]:
        raise ValueError("组合链定义无效: " + ",".join(check["missing"]))
    steps = []
    states = []
    for step in chain["steps"]:
        ref = str(step["ref"])
        supplied = step_states.get(ref) if isinstance(step_states, dict) else None
        if isinstance(supplied, str):
            supplied = {"state": supplied}
        if supplied is None:
            supplied = {}
        if not isinstance(supplied, dict) or not isinstance(supplied.get("evidence_refs", []), list):
            raise ValueError("步骤结果必须为对象或状态名称，证据编号必须为列表")
        state = supplied.get("state", "not_tested")
        if state not in STATES:
            state = "not_tested"
        # Never promote to confirmed without explicit evidence refs.
        refs = [str(r) for r in (supplied.get("evidence_refs") or []) if not str(r).startswith("inference:")]
        if state == "confirmed" and not refs:
            state = "inferred"
        states.append(state)
        steps.append(
            {
                "ref": ref,
                "state": state,
                "evidence_refs": [str(r) for r in (supplied.get("evidence_refs") or [])],
                "note": str(supplied.get("note") or "")[:200],
            }
        )
    if "needs_authorization" in states:
        conclusion = "needs_authorization"
    elif "not_reproduced" in states:
        conclusion = "not_reproduced"
    elif any(s in ("not_tested",) for s in states):
        conclusion = "not_tested"
    elif any(s == "inferred" for s in states):
        conclusion = "inferred"
    elif all(s == "observed" for s in states):
        conclusion = "observed"
    elif any(s == "confirmed" for s in states) and all(s in ("observed", "confirmed") for s in states):
        conclusion = "observed"
    else:
        conclusion = "inferred"
    sandbox_needed = (chain.get("evaluation") or {}).get("mode") == "assessment + sandbox_reproduce"
    return {
        "id": chain["id"],
        "title": chain.get("title", ""),
        "steps": steps,
        "conclusion": conclusion,
        "reachable_candidate": conclusion == "observed",
        "statement": _statement(conclusion),
        "sandbox_reproduction": "requires_l3" if sandbox_needed else "not_required",
        "auto_executed": False,
    }


def _statement(conclusion):
    return {
        "observed": "各跳均有观测证据支持；仍需人工复核，真实串联复现仅限 L3 靶场",
        "inferred": "存在推断环节，不构成已确认入侵结论",
        "needs_authorization": "需要额外授权或边界已停止",
        "not_tested": "存在未测试环节，结论为未测试",
        "not_reproduced": "存在未复现环节，判定为未复现",
        "confirmed": "需授权复测确认",
    }.get(conclusion, "未测试")


def graph(chain, evaluation=None):
    nodes = []
    edges = []
    prev = None
    states = {}
    if evaluation:
        states = {s["ref"]: s["state"] for s in evaluation.get("steps", [])}
    for step in chain.get("steps", []):
        ref = str(step.get("ref"))
        nodes.append({"id": ref, "state": states.get(ref, "not_tested"), "kind": step.get("kind", "capability")})
        if prev is not None:
            edges.append({"from": prev, "to": ref})
        prev = ref
    return {"nodes": nodes, "edges": edges}
