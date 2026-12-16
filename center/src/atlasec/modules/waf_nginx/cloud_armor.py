"""Cloud Armor CRS 3.3 / 4.22 regression matrix evaluation (v3 §2 #7 / P3).

Compares supplied per-rule observations against the versioned regression matrix
(``repro_labs/waf_crs_matrix/matrix.yml``). No traffic is generated here: an
isolated lab runner supplies the observed actions.
"""

from __future__ import annotations

import os
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[4]
ACTIONS = ("block", "deny", "log", "allow", "pass", "not_blocked")


def matrix_path():
    return Path(os.getenv("ATLAS_WAF_MATRIX") or ROOT / "repro_labs" / "waf_crs_matrix" / "matrix.yml")


def load_matrix(path=None):
    with open(path or matrix_path(), encoding="utf-8") as handle:
        data = yaml.safe_load(handle) or {}
    if data.get("schema") != 1:
        raise ValueError("CRS 回归矩阵 schema 不支持")
    cases = data.get("cases") or []
    if not isinstance(cases, list) or not cases:
        raise ValueError("CRS 回归矩阵缺少用例")
    seen = set()
    for case in cases:
        if not isinstance(case, dict) or not case.get("id") or case["id"] in seen:
            raise ValueError("CRS 回归用例编号无效或重复")
        seen.add(case["id"])
        if case.get("expected") not in ACTIONS:
            raise ValueError("CRS 回归用例预期动作无效")
    return data


def _blocked(action):
    return str(action or "").lower() in ("block", "deny")


def evaluate_case(case, observed_action):
    expected = case.get("expected")
    observed = str(observed_action or "").lower()
    if not observed or observed not in ACTIONS:
        return {"id": case["id"], "state": "needs_evidence", "expected": expected, "observed": observed or "missing"}
    expected_block = _blocked(expected)
    observed_block = _blocked(observed)
    if expected_block == observed_block:
        state = "pass"
    elif expected_block and not observed_block:
        state = "regression" if case.get("direction", "block") == "block" else "fail"
    else:
        state = "fail"
    return {"id": case["id"], "state": state, "expected": expected, "observed": observed, "cwe": case.get("cwe", ""), "rule_hint": case.get("rule_hint", "")}


def evaluate_matrix(observed, matrix=None):
    """observed: {case_id: action}; missing cases are reported as needs_evidence."""
    data = matrix or load_matrix()
    observed = observed if isinstance(observed, dict) else {}
    results = []
    for case in data["cases"]:
        if case["id"] in observed:
            results.append(evaluate_case(case, observed[case["id"]]))
        else:
            results.append({"id": case["id"], "state": "needs_evidence", "expected": case.get("expected"), "observed": "missing", "cwe": case.get("cwe", ""), "rule_hint": case.get("rule_hint", "")})
    counts = {}
    for item in results:
        counts[item["state"]] = counts.get(item["state"], 0) + 1
    return {
        "version": data.get("version", ""),
        "results": results,
        "counts": counts,
        "pass_rate": round(counts.get("pass", 0) / len(results), 3) if results else 0,
        "complete": "needs_evidence" not in counts,
    }


def compare_versions(crs33_observed, crs422_observed, matrix=None):
    """Compare two CRS versions on the same matrix; surfaces regressions/gains."""
    old = evaluate_matrix(crs33_observed, matrix)
    new = evaluate_matrix(crs422_observed, matrix)
    old_map = {r["id"]: r["state"] for r in old["results"]}
    new_map = {r["id"]: r["state"] for r in new["results"]}
    regressions = sorted(cid for cid in old_map if old_map[cid] == "pass" and new_map[cid] in ("regression", "fail"))
    gains = sorted(cid for cid in old_map if old_map[cid] in ("regression", "fail") and new_map[cid] == "pass")
    return {
        "crs_3_3": old,
        "crs_4_22": new,
        "regressions": regressions,
        "gains": gains,
        "unchanged_gaps": sorted(cid for cid in old_map if old_map[cid] != "pass" and new_map[cid] != "pass"),
    }
