"""Offline-testable enterprise identity connectors (v3 §2 #1 / P2).

All connectors are pure claim/attribute mappers. They never perform network I/O;
deployments inject verified claims (from a trusted gateway/LDAP bind/OIDC token
/SAML assertion already validated by the edge). Anything unverified is rejected
fail-closed.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from atlasec.modules.auth import rbac


class AuthError(ValueError):
    pass


@dataclass
class Identity:
    subject: str
    username: str
    display_name: str = ""
    groups: list = field(default_factory=list)
    provider: str = ""
    role: str = "viewer"
    attributes: dict = field(default_factory=dict)


def _clean(value, limit=128):
    if not isinstance(value, str):
        return ""
    return re.sub(r"[\x00-\x1f\x7f]", " ", value.strip())[:limit]


def resolve_identity(provider, subject, username, groups, mapping=None, display_name="", attributes=None):
    subject = _clean(subject, 256)
    username = _clean(username, 128)
    if not subject or not username:
        raise AuthError("身份缺少 subject 或用户名")
    if provider not in ("oidc", "saml", "ldap", "ad"):
        raise AuthError("不支持的身份来源")
    clean_groups = sorted({g.strip() for g in (groups or []) if rbac.valid_group_name(g)})
    return Identity(
        subject=subject,
        username=username,
        display_name=_clean(display_name, 128) or username,
        groups=clean_groups,
        provider=provider,
        role=rbac.role_for_groups(clean_groups, mapping),
        attributes={str(k): _clean(str(v), 256) for k, v in (attributes or {}).items()},
    )


def map_ldap_groups(entry_dns, base_dn):
    """Extract CN group names from LDAP/AD memberOf DNs without network access."""
    base = _clean(base_dn, 256).lower()
    groups = []
    for dn in entry_dns or []:
        if not isinstance(dn, str):
            continue
        first = dn.split(",", 1)[0]
        if "=" not in first:
            continue
        attr, _, value = first.partition("=")
        if attr.strip().lower() != "cn":
            continue
        name = value.strip()
        if base and base not in dn.lower():
            continue
        if rbac.valid_group_name(name):
            groups.append(name)
    return sorted(set(groups))


def oidc_identity(claims, mapping=None, allowed_issuer="", allowed_audience=""):
    """Map already-verified OIDC claims; rejects mismatched issuer/audience."""
    if not isinstance(claims, dict):
        raise AuthError("OIDC claims 必须是对象")
    iss = str(claims.get("iss") or "")
    if allowed_issuer and iss != allowed_issuer:
        raise AuthError("OIDC issuer 不匹配")
    aud = claims.get("aud")
    audiences = aud if isinstance(aud, list) else [aud] if aud else []
    if allowed_audience and allowed_audience not in audiences:
        raise AuthError("OIDC audience 不匹配")
    subject = claims.get("sub")
    username = claims.get("preferred_username") or claims.get("email") or subject
    raw_groups = claims.get("groups") or claims.get("roles") or []
    if isinstance(raw_groups, str):
        raw_groups = [g.strip() for g in raw_groups.split(",") if g.strip()]
    return resolve_identity(
        "oidc",
        subject,
        username,
        raw_groups,
        mapping=mapping,
        display_name=claims.get("name") or "",
        attributes={"iss": iss, "aud": ",".join(str(a) for a in audiences)},
    )


def saml_identity(attributes, mapping=None, name_id="", issuer=""):
    """Map SAML assertion attributes after the edge validated the signature."""
    if not isinstance(attributes, dict):
        raise AuthError("SAML 属性必须是对象")
    subject = name_id or attributes.get("uid") or attributes.get("email")
    username = attributes.get("uid") or attributes.get("email") or subject
    raw_groups = attributes.get("groups") or attributes.get("roles") or []
    if isinstance(raw_groups, str):
        raw_groups = [g.strip() for g in raw_groups.split(",") if g.strip()]
    return resolve_identity(
        "saml",
        subject,
        username,
        raw_groups,
        mapping=mapping,
        display_name=attributes.get("displayName") or attributes.get("name") or "",
        attributes={"issuer": issuer},
    )


def ldap_identity(dn, uid, member_of, base_dn, mapping=None, display_name=""):
    if not isinstance(dn, str) or not dn.lower().endswith(_clean(base_dn, 256).lower()):
        raise AuthError("LDAP 条目不在允许的 Base DN 内")
    groups = map_ldap_groups(member_of, base_dn)
    return resolve_identity(
        "ldap",
        dn,
        uid,
        groups,
        mapping=mapping,
        display_name=display_name,
        attributes={"base_dn": base_dn},
    )
