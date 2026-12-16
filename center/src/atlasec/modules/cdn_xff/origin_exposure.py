"""Origin exposure assessment from supplied observations (v3 §8 / A7).

This module never issues requests. It evaluates sanitized observations captured
by an authorized L2 probe and stops at the first internal/private boundary sign.
Reports say "疑似暴露，待所有者确认" and never claim internal access.
"""

from __future__ import annotations

import hashlib
import ipaddress

from atlasec.core import security


def _sanitize_evidence(text, limit=300):
    return security.redact_text(text, limit)


def assess_origin_exposure(observations, cdn_records=None, internal_networks=None):
    """Classify supplied host-binding/DNS/SAN/wildcard observations.

    Each observation: {source, host, addresses:[...], edge_body_hash?,
    origin_body_hash?, status?, note?}.
    """
    evidence = []
    stop = False
    internal_hits = []
    direct_candidates = []
    internal_nets = []
    for value in internal_networks or []:
        try:
            internal_nets.append(ipaddress.ip_network(str(value), strict=False))
        except ValueError:
            continue
    for index, obs in enumerate(observations or []):
        if not isinstance(obs, dict):
            continue
        source = str(obs.get("source") or "host_binding")[:40]
        host = str(obs.get("host") or "")
        addresses = obs.get("addresses") or []
        classes = []
        for raw in addresses[:20]:
            try:
                ip = ipaddress.ip_address(str(raw).strip("[]"))
            except ValueError:
                classes.append({"address_masked": "invalid", "kind": "invalid"})
                continue
            is_internal = not ip.is_global
            if internal_nets and any(ip in net for net in internal_nets):
                is_internal = True
            kind = "internal" if is_internal else "public"
            classes.append({"address_masked": security.mask_ip(str(ip)), "kind": kind})
            if is_internal:
                internal_hits.append(security.mask_ip(str(ip)))
        entry = {
            "source": source,
            "host": host,
            "addresses": classes,
            "status": obs.get("status"),
            "evidence_ref": "cdn_xff:"
            + hashlib.sha256(f"{source}|{host}|{classes}".encode()).hexdigest()[:16],
        }
        if any(c["kind"] == "internal" for c in classes):
            entry["kind"] = "origin_isolation_candidate"
            entry["statement"] = "源站隔离/敏感暴露候选：疑似暴露，待所有者确认；已停止进一步探测"
            stop = True
        elif obs.get("origin_body_hash") and obs.get("edge_body_hash"):
            same = obs["origin_body_hash"] == obs["edge_body_hash"]
            entry["body_compare"] = "same" if same else "different"
            if not same and obs.get("status") and 200 <= int(obs["status"]) < 400:
                entry["kind"] = "origin_exposure_candidate"
                entry["statement"] = "节点绑定 Host 请求得到与 CDN 边缘不同的后端响应，疑似可直连源站"
                direct_candidates.append(entry)
            else:
                entry["kind"] = "no_exposure_evidence"
        else:
            entry["kind"] = "no_exposure_evidence"
        entry["note"] = _sanitize_evidence(obs.get("note") or "")
        evidence.append(entry)
    if stop:
        conclusion = "origin_isolation_candidate"
        statement = "检测到疑似内部/私有地址暴露，按边界纪律停止；待所有者确认"
    elif direct_candidates:
        conclusion = "origin_exposure_candidate"
        statement = "疑似源站暴露（Host 绑定响应差异），待所有者确认"
    else:
        conclusion = "no_evidence"
        statement = "未发现可复核的源站暴露证据"
    return {
        "conclusion": conclusion,
        "statement": statement,
        "stop": stop,
        "truncated": stop,
        "internal_addresses_masked": sorted(set(internal_hits)),
        "evidence": evidence,
        "next_actions": [] if stop else ["等待授权复测确认或人工复核"],
        "violations": [] if not stop else ["internal_boundary_reached"],
    }
