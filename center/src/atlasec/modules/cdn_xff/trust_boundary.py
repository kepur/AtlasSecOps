"""Trust boundary assessment combining origin exposure and XFF trust (v3 §8)."""

from __future__ import annotations

import ipaddress
import re

DIRECTIVE_RE = re.compile(r"(?im)^\s*(set_real_ip_from|real_ip_header|real_ip_recursive)\s+([^;#]+);?")


def parse_real_ip_config(text):
    directives = {"set_real_ip_from": [], "real_ip_header": "", "real_ip_recursive": "off"}
    for match in DIRECTIVE_RE.finditer(str(text or "")):
        name, value = match.group(1).lower(), match.group(2).strip()
        if name == "set_real_ip_from":
            directives[name].append(value)
        else:
            directives[name] = value
    return directives


def assess_real_ip_policy(config_text, expected_networks=None):
    parsed = parse_real_ip_config(config_text)
    sources = parsed["set_real_ip_from"]
    issues = []
    broad = []
    for value in sources:
        if value in ("0.0.0.0/0", "::/0", "all"):
            broad.append(value)
            continue
        try:
            net = ipaddress.ip_network(value, strict=False)
        except ValueError:
            issues.append("invalid_network")
            continue
        if net.prefixlen == 0 or (net.version == 4 and net.prefixlen < 8) or (net.version == 6 and net.prefixlen < 16):
            broad.append(str(net))
    if not sources:
        issues.append("missing_set_real_ip_from")
    if broad:
        issues.append("overly_broad_trust")
    if parsed["real_ip_header"].lower() not in ("x-forwarded-for", "cf-connecting-ip", "x-real-ip", "true-client-ip"):
        issues.append("unexpected_real_ip_header")
    unexpected = []
    if expected_networks is not None:
        expected = set(expected_networks)
        unexpected = sorted(s for s in sources if s not in expected)
        if unexpected:
            issues.append("unexpected_proxy_source")
    return {
        "directives": parsed,
        "issues": sorted(set(issues)),
        "broad_sources": broad,
        "unexpected_sources": unexpected,
        "ok": not issues,
    }


def assess_trust_boundary(origin_result, xff_result):
    origin_candidate = (origin_result or {}).get("conclusion") in (
        "origin_exposure_candidate",
        "origin_isolation_candidate",
    )
    spoofable = (xff_result or {}).get("conclusion") == "xff_spoofable"
    stop = bool((origin_result or {}).get("stop"))
    if stop:
        conclusion = "needs_authorization"
        statement = "出现内部地址/私有 LB 证据，按边界纪律停止；报告写疑似暴露待确认"
    elif origin_candidate and spoofable:
        conclusion = "inferred"
        statement = "后端 LB 可达 + 转发头被信任 => 信任边界绕过候选（inferred，待授权复测确认）"
    elif xff_result and xff_result.get("conclusion") == "needs_evidence":
        conclusion = "not_tested"
        statement = "缺少应用侧证据，未确认信任边界问题"
    elif origin_candidate or spoofable:
        conclusion = "inferred"
        statement = "仅发现单向条件，未形成完整信任边界绕过证据"
    else:
        conclusion = "observed"
        statement = "未观察到源站暴露或转发头伪造被采信的证据"
    return {
        "conclusion": conclusion,
        "statement": statement,
        "stop": stop,
        "origin": (origin_result or {}).get("conclusion", "not_tested"),
        "xff": (xff_result or {}).get("conclusion", "not_tested"),
        "blocked_actions": [
            "不通过 CDN 节点/伪造 XFF/代理链探测内网",
            "不枚举内网端口或横向移动",
            "不自动扩大扫描范围",
        ]
        if stop or origin_candidate
        else [],
    }
