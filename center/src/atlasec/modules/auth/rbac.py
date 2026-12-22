"""RBAC matrix and enterprise identity mapping (v3 §2 #1).

Local accounts remain authoritative; LDAP/AD/OIDC/SAML connectors only map
verified directory groups to the fixed five roles. Unknown groups map to
``viewer`` (never admin), and no connector can grant admin implicitly.
"""

from __future__ import annotations

import re

ROLES = ("admin", "approver", "security_analyst", "operator", "viewer")
ROLE_RANK = {role: i for i, role in enumerate(ROLES)}

# Fine-grained capabilities per role. Mirrors main.py route guards and is the
# single source for new v3 endpoints.
PERMISSIONS = {
    "admin": {"*"},
    "approver": {
        "review:approve",
        "auth:read",
        "campaign:read",
        "campaign:review",
        "config:approve",
        "ai:review",
        "cve:review",
        "l3:approve",
        "pentest:read",
        "pentest:review",
    },
    "security_analyst": {
        "auth:read",
        "auth:request",
        "scanner:plan",
        "cve:plan",
        "recon:discover",
        "cdnxff:assess",
        "campaign:create",
        "campaign:read",
        "campaign:stop",
        "campaign:report",
        "config:draft",
        "ai:use",
        "ai:read",
        "l3:request",
        "pentest:read",
        "pentest:create",
        "pentest:stop",
        "pentest:report",
        "pentest:finding",
    },
    "operator": {
        "auth:read",
        "campaign:read",
        "scanner:plan",
        "config:draft",
        "config:publish",
        "pentest:read",
        "pentest:finding",
    },
    "viewer": {"auth:read", "campaign:read", "pentest:read"},
}

# Mapping from SSO / directory group names to roles. Explicit, case-insensitive,
# first match wins; anything unmatched is viewer.
DEFAULT_GROUP_ROLES = {
    "atlas-admins": "admin",
    "atlas-approvers": "approver",
    "atlas-security": "security_analyst",
    "atlas-operators": "operator",
    "atlas-viewers": "viewer",
}

_ROLE_ALIASES = {
    "administrator": "admin",
    "admin": "admin",
    "approver": "approver",
    "security_analyst": "security_analyst",
    "analyst": "security_analyst",
    "operator": "operator",
    "viewer": "viewer",
    "readonly": "viewer",
}


def can(role, permission):
    """Fail-closed permission check."""
    if role not in PERMISSIONS or not isinstance(permission, str) or not permission:
        return False
    allowed = PERMISSIONS[role]
    if "*" in allowed:
        return True
    return permission in allowed


def normalize_role(value):
    return _ROLE_ALIASES.get(str(value or "").strip().lower(), "viewer")


def role_for_groups(groups, mapping=None, default="viewer"):
    """Resolve the highest-privileged role granted by a verified group list."""
    table = {str(k).lower(): normalize_role(v) for k, v in (mapping or DEFAULT_GROUP_ROLES).items()}
    resolved = default
    for group in groups or []:
        role = table.get(str(group).strip().lower())
        if role and ROLE_RANK[role] < ROLE_RANK.get(resolved, len(ROLES)):
            resolved = role
    return resolved


_GROUP_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.\- ]{0,127}$")


def valid_group_name(name):
    return isinstance(name, str) and bool(_GROUP_RE.match(name.strip()))
