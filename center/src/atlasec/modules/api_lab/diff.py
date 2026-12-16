"""Multi-identity authorization differential assessment (v3 §2 #10 / api_lab).

Compares sanitized observations captured from two authorized identities (Role A
low privilege, Role B high privilege) to classify horizontal/vertical access
control candidates. Pure evaluation; never sends requests and never treats a
status-code difference alone as confirmed unauthorized access.
"""

from __future__ import annotations

from atlasec.core import security

CONCLUSIONS = (
    "observed_differential",
    "no_differential",
    "needs_evidence",
    "not_tested",
)
DEFAULT_METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS")


def _normalize_signature(obs):
    if not isinstance(obs, dict):
        return None
    status = obs.get("status")
    try:
        status = int(status)
    except (TypeError, ValueError):
        return None
    return {
        "status": status,
        "length": int(obs.get("length") or 0),
        "content_hash": str(obs.get("content_hash") or ""),
        "authenticated": bool(obs.get("authenticated", True)),
    }


def compare_identities(role_a, role_b, resource, same_tenant=True, sensitive_markers=None):
    """Evaluate one resource observed by two identities.

    role_a / role_b: {subject, status, length?, content_hash?, authenticated?}
    """
    a = _normalize_signature(role_a)
    b = _normalize_signature(role_b)
    base = {"resource": str(resource or "")[:300], "same_tenant": bool(same_tenant)}
    if not a or not b:
        return dict(base, conclusion="needs_evidence", statement="缺少任一身份的可比对响应证据")
    if not a["authenticated"] or not b["authenticated"]:
        return dict(base, conclusion="needs_evidence", statement="身份未认证，不能用于越权判定")
    markers = [str(m) for m in (sensitive_markers or []) if str(m)]
    body_a = str(role_a.get("body_excerpt") or "")
    leaks = [m for m in markers if m in body_a and m not in str(role_b.get("body_excerpt") or "")]
    a_ok = 200 <= a["status"] < 300
    b_ok = 200 <= b["status"] < 300
    if a_ok and b_ok and not (a["content_hash"] and b["content_hash"]):
        return dict(
            base,
            conclusion="needs_evidence",
            statement="两个身份均返回成功响应，但缺少响应内容指纹，无法判定是否存在越权差异",
            comparison={"a": a, "b": b},
        )
    same_body = bool(a["content_hash"] and a["content_hash"] == b["content_hash"])
    same_shape = a["status"] == b["status"] and same_body and a["length"] == b["length"]
    if a_ok and b_ok and same_shape and not leaks:
        return dict(
            base,
            conclusion="no_differential",
            statement="两个身份返回一致的成功响应；需结合业务权限确认是否越权，当前无差异证据",
            comparison={"a": a, "b": b, "same_body": same_body, "markers": []},
        )
    if a_ok and (not b_ok or leaks or (same_tenant and b_ok and not same_body)):
        kind = "horizontal" if same_tenant else "vertical"
        return dict(
            base,
            conclusion="observed_differential",
            statement=(
                f"低权限身份获得了与高权限身份不同/不应有的响应（{kind} 越权候选，需人工复核与授权复测确认）"
            ),
            candidate=kind,
            comparison={
                "a": a,
                "b": b,
                "same_body": same_body,
                "sensitive_markers": leaks,
            },
            verification_state="observed",
            needs_review=True,
        )
    return dict(
        base,
        conclusion="no_differential",
        statement="未观察到可利用的访问控制差异",
        comparison={"a": a, "b": b, "same_body": same_body},
    )


def evaluate_method_permissions(role, method_results, allowed_methods=DEFAULT_METHODS):
    """Classify method permission issues from supplied per-method observations.

    method_results: {METHOD: {status, authenticated?, allow_header?}}
    """
    allowed = {str(m).upper() for m in allowed_methods}
    findings = []
    for method, obs in sorted((method_results or {}).items()):
        method = str(method).upper()
        if method not in allowed or not isinstance(obs, dict):
            continue
        status = obs.get("status")
        if type(status) is not int:
            findings.append({"method": method, "kind": "needs_evidence", "status": None})
            continue
        if method in ("TRACE", "CONNECT"):
            findings.append(
                {"method": method, "kind": "dangerous_method_enabled", "status": status}
                if 200 <= status < 400
                else {"method": method, "kind": "method_not_allowed", "status": status}
            )
        elif method == "OPTIONS":
            allow = str(obs.get("allow_header") or "").upper()
            risky = sorted(set(allow.replace(",", " ").split()) & {"PUT", "DELETE", "PATCH", "TRACE"})
            findings.append(
                {
                    "method": method,
                    "kind": "broad_allow_header" if risky else "options_observed",
                    "status": status,
                    "risky_methods": risky,
                }
            )
        elif 200 <= status < 300:
            findings.append({"method": method, "kind": "method_accepted", "status": status})
        elif status in (401, 403, 405):
            findings.append({"method": method, "kind": "method_denied", "status": status})
        else:
            findings.append({"method": method, "kind": "other_status", "status": status})
    risky_any = any(f["kind"] in ("dangerous_method_enabled", "broad_allow_header") for f in findings)
    return {
        "subject": str(role or "")[:128],
        "findings": findings,
        "risky": risky_any,
        "verification_state": "observed" if findings else "not_tested",
    }


def evaluate_session_controls(observations):
    """Session/token control review from supplied observations.

    Each item: {name, kind, ok} where kind is one of:
    cookie_flags, logout_invalidates, token_expiry, token_replay, csrf, rotation.
    """
    results = []
    issues = []
    for obs in observations or []:
        if not isinstance(obs, dict):
            continue
        name = str(obs.get("name") or "")[:80]
        kind = str(obs.get("kind") or "")
        ok = obs.get("ok")
        if kind not in (
            "cookie_flags",
            "logout_invalidates",
            "token_expiry",
            "token_replay",
            "csrf",
            "rotation",
        ) or type(ok) is not bool:
            results.append({"name": name, "kind": kind, "state": "needs_evidence"})
            continue
        results.append({"name": name, "kind": kind, "state": "pass" if ok else "fail"})
        if not ok:
            issues.append(f"{kind}:{name}")
    return {
        "results": results,
        "issues": issues,
        "conclusion": "issues_observed" if issues else ("pass" if results else "not_tested"),
        "verification_state": "observed" if results else "not_tested",
    }


def assess_api_lab(resources, role_a_name="role_a", role_b_name="role_b", sensitive_markers=None):
    """Run the identity differential over a list of supplied resource observations."""
    out = []
    for item in resources or []:
        if not isinstance(item, dict):
            continue
        out.append(
            compare_identities(
                item.get("role_a") or {},
                item.get("role_b") or {},
                item.get("resource", ""),
                same_tenant=item.get("same_tenant", True),
                sensitive_markers=sensitive_markers,
            )
        )
    candidates = [r for r in out if r["conclusion"] == "observed_differential"]
    needs = [r for r in out if r["conclusion"] == "needs_evidence"]
    return {
        "role_a": str(role_a_name)[:64],
        "role_b": str(role_b_name)[:64],
        "results": out,
        "summary": {
            "total": len(out),
            "observed_differential": len(candidates),
            "needs_evidence": len(needs),
            "no_differential": sum(1 for r in out if r["conclusion"] == "no_differential"),
        },
        "verification_state": "observed" if candidates else ("needs_evidence" if needs else "not_tested"),
        "sanitized": True,
        "disclaimer": security.redact_text(
            "仅在授权范围内对比两个已授权身份的响应；差异为越权候选，需人工复核与授权复测确认。"
        ),
    }
