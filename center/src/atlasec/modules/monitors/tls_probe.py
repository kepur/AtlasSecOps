"""TLS certificate metadata evaluation (v3 §2 #4): SAN/CN, expiry, chain, renewal."""

from __future__ import annotations

import ipaddress

RENEW_DAYS = 30


def _match_pattern(pattern, host):
    pattern = str(pattern or "").strip().lower().rstrip(".")
    host = str(host or "").strip().lower().rstrip(".")
    if not pattern or not host:
        return False
    if pattern.startswith("*."):
        base = pattern[2:]
        return host.endswith("." + base) and host.count(".") == base.count(".") + 1
    return pattern == host


def host_matches_cert(host, san=None, cn="", allow_ip=False):
    host = str(host or "").strip().lower().strip("[]")
    try:
        ipaddress.ip_address(host)
        is_ip = True
    except ValueError:
        is_ip = False
    if is_ip and not allow_ip:
        return {"matched": False, "reason": "ip_san_not_accepted"}
    names = [str(n).strip().lower() for n in (san or []) if str(n).strip()]
    if not names and cn:
        names = [str(cn).strip().lower()]
    matched = any(_match_pattern(n, host) for n in names)
    return {"matched": matched, "reason": "" if matched else "name_mismatch", "names": names[:50]}


def evaluate_certificate(cert, now_ts, expected_host="", previous=None, renew_days=RENEW_DAYS):
    """cert: {subject_cn, san[], not_before, not_after, chain_trusted?, ocsp?, serial?, fingerprint?}"""
    if not isinstance(cert, dict):
        return {"state": "needs_evidence", "issues": ["certificate_metadata_missing"], "verification_state": "not_tested"}
    not_after = cert.get("not_after")
    issues = []
    if type(not_after) is not int:
        return {"state": "needs_evidence", "issues": ["not_after_missing"], "verification_state": "not_tested"}
    days_left = int((not_after - int(now_ts)) // 86400)
    if days_left < 0:
        issues.append("expired")
    elif days_left <= renew_days:
        issues.append("expiring_soon")
    chain_trusted = cert.get("chain_trusted")
    if chain_trusted is False:
        issues.append("chain_untrusted")
    elif chain_trusted is None:
        issues.append("chain_unknown")
    ocsp = str(cert.get("ocsp") or "unknown").lower()
    if ocsp in ("revoked", "invalid"):
        issues.append("ocsp_" + ocsp)
    match = None
    if expected_host:
        match = host_matches_cert(expected_host, cert.get("san"), cert.get("subject_cn", ""))
        if not match["matched"]:
            issues.append(match["reason"] or "name_mismatch")
    renewal = None
    if isinstance(previous, dict):
        old_after = previous.get("not_after")
        old_fp = previous.get("fingerprint")
        new_fp = cert.get("fingerprint")
        renewed = bool(
            (type(old_after) is int and not_after > old_after) or (old_fp and new_fp and old_fp != new_fp)
        )
        renewal = {
            "renewed": renewed,
            "previous_not_after": old_after,
            "delta_seconds": (not_after - old_after) if type(old_after) is int else None,
        }
        if not renewed and "expiring_soon" in issues:
            issues.append("renewal_not_detected")
    if any(i in issues for i in ("expired", "chain_untrusted", "name_mismatch", "ocsp_revoked", "ip_san_not_accepted")):
        state = "failed"
    elif "chain_unknown" in issues and len(issues) == 1:
        state = "needs_evidence"
    elif issues:
        state = "warning"
    else:
        state = "ok"
    return {
        "state": state,
        "days_left": days_left,
        "issues": sorted(set(issues)),
        "host_match": match,
        "renewal": renewal,
        "verification_state": "observed",
    }
