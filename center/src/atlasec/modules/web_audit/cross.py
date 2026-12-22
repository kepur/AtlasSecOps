"""Boundary × payload cross-scan orchestration (phase 1, L2 read-only).

Flow for one authorized https asset:

  1. baseline request (open / 401 / 403 / WAF)
  2. boundary discovery = official Host × vhost dictionary (www/api/h5/m/admin…)
     + CDN node binding (admin-managed nodes) + forged internal XFF segments
     (127.0.0.1 / 10/8 / 172.16/12 / 192.168/16 representatives)
  3. bypass verdict per variant — only a blocked→open flip or an echoed forged
     address counts as a bypass; plain 403s are normal blocking and not findings
  4. ONLY for bypass variants: replay the injection checks on the SAME request
     with the boundary change still applied (Host / node / XFF + parameter)
  5. CVE payload cross is layered by the caller (web_audit.combos /
     scanners.combo_sweep) using ``cve_probe.execute(boundary=...)`` with the
     same variant set, still approved-payload-only and bounded.

Nothing here confirms a vulnerability and nothing writes state.
"""

from __future__ import annotations

from atlasec.modules.cdn_xff import boundary as boundary_variants
from atlasec.modules.web_audit import identity_cross, lab

MAX_BYPASS_VARIANTS = boundary_variants.DEFAULT_MAX_BYPASS_VARIANTS
DEFAULT_OPTS = {
    "max_vhosts": boundary_variants.DEFAULT_MAX_VHOSTS,
    "max_nodes": boundary_variants.DEFAULT_MAX_NODES,
    "max_bypass_variants": boundary_variants.DEFAULT_MAX_BYPASS_VARIANTS,
    "include_vhost": True,
    "include_internal": True,
}

_KIND_META = {
    "vhost": ("边界变体 · vhost Host", "boundary_vhost"),
    "xff_internal": ("边界变体 · 内网段 XFF", "boundary_xff_internal"),
    "node": ("边界变体 · CDN 节点绑定", "boundary_node"),
    "node_xff": ("边界变体 · CDN 节点 × 内网段 XFF", "boundary_node_xff"),
}


def options(opts=None):
    out = dict(DEFAULT_OPTS)
    for key in ("max_vhosts", "max_nodes", "max_bypass_variants"):
        if isinstance(opts, dict) and key in opts:
            try:
                out[key] = int(opts[key])
            except (TypeError, ValueError):
                pass
    if isinstance(opts, dict):
        for key in ("include_vhost", "include_internal"):
            if isinstance(opts.get(key), bool):
                out[key] = opts[key]
    out["max_vhosts"] = max(1, min(out["max_vhosts"], boundary_variants.MAX_VHOSTS))
    out["max_nodes"] = max(0, min(out["max_nodes"], boundary_variants.MAX_NODES))
    out["max_bypass_variants"] = max(
        1, min(out["max_bypass_variants"], boundary_variants.MAX_BYPASS_VARIANTS)
    )
    return out


def build_variants(profile, db_nodes=None, opts=None):
    cfg = options(opts)
    return boundary_variants.generate_boundary_variants(
        profile.get("target", ""),
        db_nodes,
        max_vhosts=cfg["max_vhosts"],
        max_nodes=cfg["max_nodes"],
        include_vhost=cfg["include_vhost"],
        include_internal=cfg["include_internal"],
    )


def official_edge_nodes(db, target, asset_id="", limit=2):
    """Official CDN edge IPs (from monitoring answers / vendor pools) as node variants.

    Fail-closed: no configured pools or no vendor data simply yields ``[]``; the
    administrator's CDN nodes are still used. Never samples private addresses —
    ``active_probe.select_edges`` validates against the official vendor pools.
    """
    try:
        from atlasec.modules.cdn_xff import active_probe
        from atlasec.modules.cdn_xff.catalog import PRESETS_BY_VENDOR

        edges = active_probe.select_edges(
            db, target, asset_id=str(asset_id or ""), limit=max(1, min(int(limit), 4))
        )
    except Exception:  # noqa: BLE001 - optional enrichment, never blocks the cross scan
        return []
    out = []
    for edge in edges or []:
        ip = str(edge.get("ip") or "")
        if not ip:
            continue
        preset = PRESETS_BY_VENDOR.get(str(edge.get("vendor") or "")) or {}
        headers = preset.get("headers") or ["X-Forwarded-For"]
        out.append(
            {
                "name": f"官方边缘 {edge.get('label') or edge.get('vendor') or ''} {ip}".strip(),
                "connect_ip": ip,
                "headers": list(headers)[:1],
            }
        )
    return out


def plan_cross(profile, db_nodes=None, opts=None, identity_config=None):
    """Worst-case request count (boundary + bypass × injection + identity probes)."""
    cfg = options(opts)
    if identity_config:
        # Identity differential only promotes ONE bypass variant (bounded budget).
        cfg["max_bypass_variants"] = min(cfg["max_bypass_variants"], 1)
    variants = build_variants(profile, db_nodes, cfg)
    per_variant = 1 + len(profile.get("params") or []) * lab.INJECTION_TESTS
    return (
        1
        + len(variants)
        + cfg["max_bypass_variants"] * per_variant
        + identity_cross.plan_identity(identity_config, cfg["max_bypass_variants"])
    )


def _summary(response):
    if not response:
        return {"status": None, "length": 0, "ms": 0}
    return {
        "status": response.get("status"),
        "length": len(str(response.get("body") or "")),
        "ms": response.get("ms"),
    }


def probe_boundary(prober, profile, db_nodes=None, opts=None):
    """Baseline + boundary variants, per-variant verdict. Returns bypass list."""
    cfg = options(opts)
    base_spec = lab._base_spec(profile)
    base = prober.send(dict(base_spec, stage="boundary", note="交叉基线请求（边界门控）"))
    variants = build_variants(profile, db_nodes, cfg)
    results, bypass, findings = [], [], []
    for variant in variants:
        spec = boundary_variants.apply_to_spec(base_spec, variant)
        spec.update(stage="boundary", note=f"边界变体 {variant['label']}")
        try:
            response = prober.send(spec)
        except lab.ProbeStop:
            raise
        except Exception:  # noqa: BLE001 - a failed variant must not abort the run
            results.append(
                {
                    "label": variant["label"],
                    "kind": variant["kind"],
                    "status": None,
                    "state": "review",
                    "bypass": False,
                    "evidence": "边界变体连接或证书校验未通过，需人工核实",
                }
            )
            findings.append(
                _tag(
                    lab._finding(
                        "边界变体",
                        variant["label"],
                        "review",
                        "边界变体连接或证书校验未通过，需人工核实",
                        _KIND_META.get(variant["kind"], ("边界变体", "boundary"))[1],
                        prober.seq,
                    ),
                    variant,
                    False,
                )
            )
            continue
        state, evidence, is_bypass = boundary_variants.boundary_verdict(base, response, variant)
        results.append(
            {
                "label": variant["label"],
                "kind": variant["kind"],
                "status": response.get("status"),
                "state": state or "",
                "bypass": bool(is_bypass),
                "evidence": evidence,
            }
        )
        if state:
            category, technique = _KIND_META.get(
                variant["kind"], ("边界变体", "boundary")
            )
            findings.append(
                _tag(
                    lab._finding(
                        category,
                        variant["label"],
                        state,
                        evidence,
                        technique,
                        prober.seq,
                    ),
                    variant,
                    bool(is_bypass),
                )
            )
        if is_bypass:
            bypass.append(variant)
    return {
        "base": _summary(base),
        "variants": results,
        "bypass_variants": bypass,
        "findings": findings,
        "checked": 1 + len(variants),
        "sent": prober.sent,
        "_base_response": base,
    }


def _tag(finding, variant, is_bypass):
    finding["cross"] = True
    finding["variant"] = variant.get("label", "")
    finding["boundary_kind"] = variant.get("kind", "")
    finding["bypass"] = bool(is_bypass)
    if variant.get("segment"):
        finding["segment"] = variant["segment"]
    return finding


def cross_injection(prober, profile, variant):
    """Replay the read-only injection checks with ``variant`` kept on every request."""
    spec = boundary_variants.apply_to_spec(lab._base_spec(profile), variant)
    spec.update(stage="cross", note=f"变体基线 · 边界变体 {variant['label']}")
    base = prober.send(spec)
    return lab._probe_input_with_base(prober, profile, base, variant=variant)


def execute_cross(prober, profile, db_nodes=None, opts=None, identity_config=None):
    """Boundary discovery → bypass verdict → bypass × injection (+ identity diff)."""
    cfg = options(opts)
    if identity_config:
        cfg["max_bypass_variants"] = min(cfg["max_bypass_variants"], 1)
    boundary = probe_boundary(prober, profile, db_nodes, cfg)
    findings = list(boundary["findings"])
    runs = []
    promoted = boundary["bypass_variants"][: cfg["max_bypass_variants"]]
    for variant in promoted:
        try:
            core = cross_injection(prober, profile, variant)
        except lab.ProbeStop:
            raise
        except Exception:  # noqa: BLE001
            runs.append(
                {
                    "label": variant["label"],
                    "kind": variant["kind"],
                    "state": "error",
                    "checked": 0,
                    "hits": 0,
                }
            )
            continue
        findings.extend(core["findings"])
        runs.append(
            {
                "label": variant["label"],
                "kind": variant["kind"],
                "state": "done",
                "checked": core["checked"],
                "hits": sum(1 for f in core["findings"] if f.get("state") == "risk"),
            }
        )
    identity = {
        "state": "not_tested",
        "results": [],
        "candidates": [],
        "findings": [],
        "checked": 0,
    }
    if identity_config and promoted:
        try:
            identity = identity_cross.probe_identity_cross(
                prober, profile, promoted, identity_config
            )
        except lab.ProbeStop:
            raise
        except Exception:  # noqa: BLE001 - identity phase must not abort the cross scan
            identity = {
                "state": "needs_evidence",
                "reason": "双身份差分执行异常，未重试",
                "results": [],
                "candidates": [],
                "findings": [],
                "checked": 0,
            }
        findings.extend(identity.pop("findings", []) or [])
    boundary.pop("_base_response", None)
    boundary["bypass_variants"] = promotions(boundary["bypass_variants"])
    identity.pop("findings", None)
    return {
        "boundary": boundary,
        "findings": findings,
        "variant_runs": runs,
        "identity": identity,
        "promoted": len(promoted),
        "checked": (
            boundary["checked"]
            + sum(r["checked"] for r in runs)
            + len(promoted)
            + int(identity.get("checked") or 0)
        ),
        "sent": prober.sent,
    }


def promotions(variants):
    """Compact boundary descriptors for persistence in run results."""
    return [
        {
            "label": v.get("label", ""),
            "kind": v.get("kind", ""),
            "host": v.get("host", ""),
            "connect_ip": v.get("connect_ip", ""),
            "connect_host": v.get("connect_host", ""),
            "headers": dict(v.get("headers") or {}),
            "segment": v.get("segment", ""),
            "xff_ip": v.get("xff_ip", ""),
        }
        for v in variants or []
    ]
