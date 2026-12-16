"""Forged forwarding-header trust evaluation from supplied observations (v3 §8 / A6).

Pure observation analysis: decides whether a forwarded header from an untrusted
peer was adopted by the application. No packets are sent.
"""

from __future__ import annotations

import ipaddress

from atlasec.core import security


def _trusted(peer, networks):
    try:
        addr = ipaddress.ip_address(str(peer).strip("[]"))
    except ValueError:
        return False
    for net in networks or []:
        try:
            if addr in ipaddress.ip_network(str(net), strict=False):
                return True
        except ValueError:
            continue
    return False


def evaluate_forwarded_trust(trusted_networks, observations, header="X-Forwarded-For"):
    """observations: [{peer, injected, app_client, forwarded_hdr?, status?}]."""
    evidence = []
    spoofable = False
    needs_evidence = False
    for obs in observations or []:
        if not isinstance(obs, dict):
            continue
        peer = str(obs.get("peer") or "")
        injected = str(obs.get("injected") or "")
        app_client = str(obs.get("app_client") or "")
        trusted_peer = _trusted(peer, trusted_networks)
        item = {
            "peer_masked": security.mask_ip(peer) if _is_ip(peer) else peer[:60],
            "peer_trusted": trusted_peer,
            "header": header,
            "injected_masked": security.mask_ip(injected) if _is_ip(injected) else injected[:60],
        }
        if not app_client:
            item["kind"] = "needs_evidence"
            item["statement"] = "缺少应用实际采用的客户端地址证据，不判定为通过"
            needs_evidence = True
        elif trusted_peer:
            item["kind"] = "trusted_proxy_expected"
            item["statement"] = "来源属于受信代理网段，转发头正常参与解析"
        elif app_client == injected:
            item["kind"] = "xff_spoofable"
            item["statement"] = "非受信来源注入的转发头被应用采信，信任边界可能过宽"
            spoofable = True
        else:
            item["kind"] = "xff_rejected"
            item["statement"] = "非受信来源转发头未改变应用客户端地址"
        evidence.append(item)
    if spoofable:
        conclusion = "xff_spoofable"
    elif needs_evidence:
        conclusion = "needs_evidence"
    elif evidence:
        conclusion = "not_spoofable"
    else:
        conclusion = "not_tested"
    return {
        "conclusion": conclusion,
        "spoofable": spoofable,
        "stop_on_divergence": spoofable,
        "evidence": evidence,
        "confidence": "observed" if spoofable else "inferred",
    }


def _is_ip(value):
    try:
        ipaddress.ip_address(str(value).strip("[]"))
        return True
    except ValueError:
        return False
