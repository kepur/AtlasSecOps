"""Network-layer probe evaluation: dual-stack, ICMP, DNS change (v3 §2 #5).

Pure evaluation over supplied observations. No raw sockets and no outbound
packets are opened here; deployment probes inject their results.
"""

from __future__ import annotations

import ipaddress


def evaluate_dual_stack(observations):
    """observations: [{family: 'ipv4'|'ipv6', address?, ok: bool, latency_ms?, error?}]"""
    families = {"ipv4": [], "ipv6": []}
    for obs in observations or []:
        if not isinstance(obs, dict):
            continue
        family = obs.get("family")
        if family not in families:
            continue
        address = str(obs.get("address") or "")
        masked = address
        try:
            addr = ipaddress.ip_address(address.strip("[]"))
            masked = ".".join(str(addr).split(".")[:3] + ["0"]) + "/24" if addr.version == 4 else ":".join(addr.exploded.split(":")[:3]) + "::/48"
        except ValueError:
            pass
        families[family].append(
            {
                "address_masked": masked,
                "ok": bool(obs.get("ok")),
                "latency_ms": obs.get("latency_ms"),
                "error": str(obs.get("error") or "")[:120],
            }
        )
    v4_ok = any(x["ok"] for x in families["ipv4"])
    v6_ok = any(x["ok"] for x in families["ipv6"])
    if not families["ipv4"] and not families["ipv6"]:
        state = "not_tested"
    elif v4_ok and v6_ok:
        state = "dual_stack_ok"
    elif v4_ok or v6_ok:
        state = "single_stack_only"
    else:
        state = "unreachable"
    issues = []
    if state == "single_stack_only":
        missing = "ipv6" if v4_ok else "ipv4"
        if families[missing]:
            issues.append(f"{missing}_unreachable")
    if any(x["error"] for fam in families.values() for x in fam):
        issues.append("probe_error_observed")
    return {
        "state": state,
        "families": families,
        "issues": issues,
        "verification_state": "observed" if state != "not_tested" else "not_tested",
    }


def diff_dns(previous, current):
    """Compare two snapshots: {record_type: [values]}."""
    previous = previous if isinstance(previous, dict) else {}
    current = current if isinstance(current, dict) else {}
    changes = []
    for rtype in sorted(set(previous) | set(current)):
        old = sorted(str(v) for v in (previous.get(rtype) or []))
        new = sorted(str(v) for v in (current.get(rtype) or []))
        if old == new:
            continue
        changes.append(
            {
                "type": rtype,
                "added": sorted(set(new) - set(old)),
                "removed": sorted(set(old) - set(new)),
            }
        )
    return {
        "changed": bool(changes),
        "changes": changes,
        "verification_state": "observed" if (previous or current) else "not_tested",
    }


def evaluate_icmp(samples, loss_threshold=0.5):
    """Classify reachability from supplied samples [{ok, rtt_ms?}]."""
    samples = [s for s in (samples or []) if isinstance(s, dict)]
    if not samples:
        return {"state": "not_tested", "loss": None, "rtt_avg": None, "verification_state": "not_tested"}
    sent = len(samples)
    lost = sum(1 for s in samples if not s.get("ok"))
    loss = lost / sent
    rtts = [float(s["rtt_ms"]) for s in samples if s.get("ok") and isinstance(s.get("rtt_ms"), (int, float))]
    state = "unreachable" if loss >= 1.0 else ("packet_loss" if loss >= loss_threshold else "reachable")
    return {
        "state": state,
        "sent": sent,
        "lost": lost,
        "loss": round(loss, 3),
        "rtt_avg": round(sum(rtts) / len(rtts), 2) if rtts else None,
        "verification_state": "observed",
    }
