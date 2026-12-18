"""Authorization ledger, graded gates (L1-L3), SSRF checks and redaction helpers.

All active scanning, payload and PoC capabilities must pass through this module.
It is fail-closed: unknown gates/actions, missing ledger rows, expired approvals,
private targets without a lab authorization and L3 actions without two distinct
approvers are all rejected.
"""

from __future__ import annotations

import ipaddress
import json
import re
import time
from urllib.parse import urlsplit

GATES = ("L1", "L2", "L3")
GATE_RANK = {g: i for i, g in enumerate(GATES)}
ACTIONS = {
    "parse": "L1",
    "import": "L1",
    "fingerprint": "L2",
    "passive": "L2",
    "detect": "L2",
    "active_safe": "L2",
    "recon": "L2",
    "xff_probe": "L2",
    "poc": "L3",
    "chain_reproduce": "L3",
    "exploit": "L3",
}
LAB_ONLY_ACTIONS = {"poc", "chain_reproduce", "exploit"}
SECURITY_HEADERS = {
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "Content-Security-Policy": "default-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
    "Referrer-Policy": "no-referrer",
}
_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{1,63}$")
_HOST_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_HOST_RE = re.compile(r"^(\*\.)?[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?$")
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_SECRET_RE = re.compile(
    r"(?i)\b(authorization|proxy-authorization|cookie|set-cookie|bearer|token|password|passwd|secret|api[_-]?key|session)\b\s*[:=]\s*[^\s,;]+"
)
_QUERY_RE = re.compile(r"\?[^\s#]*")
_BEARER_RE = re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]+")


class ScopeError(ValueError):
    """Raised when an action is outside the authorization ledger or gate rules."""


def now():
    return int(time.time())


def ensure_schema(db):
    db.executescript(
        """
CREATE TABLE IF NOT EXISTS authorizations(
 id TEXT PRIMARY KEY, project TEXT NOT NULL, targets TEXT NOT NULL,
 environment TEXT NOT NULL DEFAULT 'production', written_ref TEXT NOT NULL,
 actor TEXT NOT NULL, approved_by TEXT NOT NULL, approved_at INTEGER NOT NULL,
 expires_at INTEGER NOT NULL, notes TEXT NOT NULL DEFAULT '',
 revoked INTEGER NOT NULL DEFAULT 0, revoked_by TEXT NOT NULL DEFAULT '',
 revoked_at INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS l3_requests(
 id INTEGER PRIMARY KEY AUTOINCREMENT, authorization_id TEXT NOT NULL,
 target TEXT NOT NULL, action TEXT NOT NULL, requested_by TEXT NOT NULL,
 state TEXT NOT NULL, created INTEGER NOT NULL, expires_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS l3_approvals(
 request_id INTEGER NOT NULL REFERENCES l3_requests(id) ON DELETE CASCADE,
 approver TEXT NOT NULL, ts INTEGER NOT NULL, PRIMARY KEY(request_id, approver)
);
"""
    )


def normalize_target(value):
    """Return a lower-case host / wildcard host from a URL or host string."""
    if not isinstance(value, str) or not value.strip() or len(value) > 512:
        raise ScopeError("目标必须是非空主机名或 URL")
    text = value.strip()
    if "://" in text:
        parsed = urlsplit(text)
        if parsed.username or parsed.password:
            raise ScopeError("目标不得包含凭据")
        if parsed.query or parsed.fragment:
            raise ScopeError("目标不得包含查询串或片段")
        host = (parsed.hostname or "").lower()
        if parsed.port:
            host = f"{host}:{parsed.port}"
    else:
        host = text.split("/", 1)[0].lower()
    if not host:
        raise ScopeError("目标主机为空")
    name, _, port = host.rpartition(":") if host.count(":") == 1 else (host, "", "")
    if port and (not port.isdigit() or not 1 <= int(port) <= 65535):
        raise ScopeError("端口无效")
    if name.startswith("*."):
        name = name[2:]
        if not _HOST_RE.match("x." + name) or ".." in name:
            raise ScopeError("通配域名无效")
        host = "*." + name
    elif not _HOST_RE.match(name) or ".." in name:
        raise ScopeError("目标主机名无效")
    return host


def target_host(target):
    host = normalize_target(target)
    if host.startswith("*."):
        raise ScopeError("通配符不能作为请求目标")
    return host.rpartition(":")[0] if host.count(":") == 1 else host


def is_private_host(host):
    bare = host.rpartition(":")[0] if host.count(":") == 1 else host
    bare = bare.strip("[]").lower()
    if bare in ("localhost",) or bare.endswith((".local", ".internal", ".lan")):
        return True
    try:
        addr = ipaddress.ip_address(bare)
    except ValueError:
        return False
    return not addr.is_global or addr.is_private or addr.is_loopback or addr.is_link_local


def validate_active_target(target, allow_private=False):
    """SSRF guard for outbound probes: reject private/link-local literals."""
    host = target_host(target)
    if is_private_host(host) and not allow_private:
        raise ScopeError("拒绝私网、回环或云元数据目标")
    return host


def _strip_port(value):
    """Strip :port only when there is a single colon (never split IPv6 literals)."""
    text = str(value or "")
    if text.count(":") == 1:
        return text.rpartition(":")[0]
    return text


def _matches(authorized_target, target_host_name):
    auth = _strip_port(authorized_target)
    target_no_port = _strip_port(target_host_name)
    if auth.startswith("*."):
        return target_no_port.endswith(auth[1:]) and target_no_port != auth[2:]
    return auth == target_no_port


def register_authorization(db, actor, data):
    ensure_schema(db)
    if not isinstance(data, dict):
        raise ScopeError("授权记录必须是对象")
    if not isinstance(actor, str) or not actor.strip():
        raise ScopeError("缺少登记人")
    auth_id = data.get("id")
    if not isinstance(auth_id, str) or not _ID_RE.match(auth_id):
        raise ScopeError("授权编号无效")
    project = data.get("project")
    if not isinstance(project, str) or not project.strip():
        raise ScopeError("缺少项目")
    environment = data.get("environment", "production")
    if environment not in ("production", "staging", "lab"):
        raise ScopeError("环境只能是 production / staging / lab")
    written_ref = data.get("written_ref")
    if not isinstance(written_ref, str) or not written_ref.strip() or len(written_ref) > 256:
        raise ScopeError("必须提供书面授权引用（合同/工单/邮件编号）")
    approved_by = data.get("approved_by")
    if not isinstance(approved_by, str) or not approved_by.strip():
        raise ScopeError("缺少审批人")
    if approved_by.strip() == actor.strip():
        raise ScopeError("登记人不能自批授权")
    project_scope = data.get("project_scope") is True
    targets = data.get("targets")
    if project_scope:
        normalized = ["*"]
    else:
        if not isinstance(targets, list) or not 1 <= len(targets) <= 100:
            raise ScopeError("授权目标需为 1 至 100 个主机或通配域名")
        normalized = sorted({normalize_target(t) for t in targets})
    if environment != "lab" and not project_scope:
        for t in normalized:
            host = t[2:] if t.startswith("*.") else t
            if is_private_host(host):
                raise ScopeError("生产/预发授权不得包含私网或回环目标")
    expires_at = data.get("expires_at")
    ts = now()
    if type(expires_at) is not int or expires_at <= ts:
        raise ScopeError("授权到期时间必须晚于当前时间")
    if expires_at > ts + 366 * 86400:
        raise ScopeError("授权有效期不得超过 366 天")
    db.execute(
        "INSERT INTO authorizations(id,project,targets,environment,written_ref,actor,approved_by,approved_at,expires_at,notes) VALUES(?,?,?,?,?,?,?,?,?,?)",
        (
            auth_id,
            project.strip(),
            json.dumps(normalized, ensure_ascii=False),
            environment,
            written_ref.strip(),
            actor.strip(),
            approved_by.strip(),
            ts,
            expires_at,
            str(data.get("notes") or "")[:500],
        ),
    )
    return get_authorization(db, auth_id)


def get_authorization(db, auth_id):
    ensure_schema(db)
    row = db.execute("SELECT * FROM authorizations WHERE id=?", (auth_id,)).fetchone()
    if not row:
        return None
    item = dict(row) if not isinstance(row, tuple) else None
    if item is None:
        cols = [c[0] for c in db.execute("SELECT * FROM authorizations LIMIT 0").description]
        item = dict(zip(cols, row))
    item["targets"] = json.loads(item["targets"])
    item["revoked"] = bool(item["revoked"])
    return item


def revoke_authorization(db, auth_id, actor):
    ensure_schema(db)
    cur = db.execute(
        "UPDATE authorizations SET revoked=1,revoked_by=?,revoked_at=? WHERE id=? AND revoked=0",
        (str(actor), now(), auth_id),
    )
    if not cur.rowcount:
        raise ScopeError("授权不存在或已撤销")


def list_authorizations(db, project=None):
    ensure_schema(db)
    if project:
        rows = db.execute(
            "SELECT id FROM authorizations WHERE project=? ORDER BY approved_at DESC",
            (project,),
        )
    else:
        rows = db.execute("SELECT id FROM authorizations ORDER BY approved_at DESC")
    return [get_authorization(db, r[0]) for r in rows]


def request_l3(db, actor, authorization_id, target, action, ttl=3600):
    ensure_schema(db)
    if action not in LAB_ONLY_ACTIONS:
        raise ScopeError("仅 PoC/组合复现/利用框架动作需要 L3 审批")
    auth = get_authorization(db, authorization_id)
    if not auth:
        raise ScopeError("授权不存在")
    if auth["environment"] != "lab":
        raise ScopeError("L3 仅允许隔离靶场或书面授权的同构环境")
    host = normalize_target(target)
    if not any(_matches(t, host) for t in auth["targets"]):
        raise ScopeError("目标不在授权范围内")
    ts = now()
    cur = db.execute(
        "INSERT INTO l3_requests(authorization_id,target,action,requested_by,state,created,expires_at) VALUES(?,?,?,?,?,?,?)",
        (authorization_id, host, action, str(actor), "pending", ts, ts + int(ttl)),
    )
    return cur.lastrowid


def decide_l3(db, request_id, approver, approve):
    ensure_schema(db)
    if not isinstance(approver, str) or not approver.strip():
        raise ScopeError("缺少审批人")
    req = db.execute("SELECT * FROM l3_requests WHERE id=?", (request_id,)).fetchone()
    if not req:
        raise ScopeError("审批请求不存在")
    cols = [c[0] for c in db.execute("SELECT * FROM l3_requests LIMIT 0").description]
    req = dict(zip(cols, req)) if not isinstance(req, dict) else req
    if req["state"] not in ("pending", "approved"):
        raise ScopeError("审批请求已关闭")
    if approver.strip() == req["requested_by"]:
        raise ScopeError("申请人不能自批 L3 请求")
    if approve:
        db.execute(
            "INSERT OR IGNORE INTO l3_approvals(request_id,approver,ts) VALUES(?,?,?)",
            (request_id, approver.strip(), now()),
        )
        n = db.execute(
            "SELECT COUNT(*) FROM l3_approvals WHERE request_id=?", (request_id,)
        ).fetchone()[0]
        if n >= 2:
            db.execute("UPDATE l3_requests SET state='approved' WHERE id=?", (request_id,))
    else:
        db.execute("UPDATE l3_requests SET state='rejected' WHERE id=?", (request_id,))
    return get_l3_request(db, request_id)


def get_l3_request(db, request_id):
    ensure_schema(db)
    row = db.execute("SELECT * FROM l3_requests WHERE id=?", (request_id,)).fetchone()
    if not row:
        return None
    cols = [c[0] for c in db.execute("SELECT * FROM l3_requests LIMIT 0").description]
    item = dict(zip(cols, row))
    item["approvers"] = [
        r[0]
        for r in db.execute(
            "SELECT approver FROM l3_approvals WHERE request_id=? ORDER BY ts",
            (request_id,),
        )
    ]
    return item


def _decision(allowed, gate, reason, authorization_id="", target=""):
    return {
        "allowed": bool(allowed),
        "gate": gate,
        "reason": reason,
        "authorization_id": authorization_id,
        "target": target,
    }


def _project_hosts(db, project):
    """Hosts registered on a project. Project authorization covers these, not a typed domain list."""
    from atlasec.core.db import config

    _rev, assets = config(db)
    hosts = set()
    for key, asset in (assets or {}).items():
        if not str(key).startswith("a-") or (asset or {}).get("project") != project:
            continue
        if (asset or {}).get("enabled", True) is False:
            continue
        try:
            hosts.add(target_host((asset or {}).get("target") or ""))
        except ScopeError:
            continue
    return hosts


def _project_enrolled(db, project):
    from atlasec.core.db import get

    raw = get(db, "scan_enrolled", [])
    return bool(project) and isinstance(raw, list) and project in [str(name) for name in raw]


def _project_l2(db, authorization_id, project, target, action, gate):
    if gate != "L2" or action in LAB_ONLY_ACTIONS:
        return _decision(False, gate, "project_auth_is_l2_only", authorization_id, target or "")
    try:
        host = target_host(target)
    except ScopeError:
        return _decision(False, gate, "invalid_target", authorization_id, target or "")
    if host not in _project_hosts(db, project):
        return _decision(False, gate, "target_out_of_scope", authorization_id, host)
    if is_private_host(host):
        return _decision(False, gate, "private_target_requires_lab", authorization_id, host)
    return _decision(True, gate, "project_authorized", authorization_id, host)


def authorize_action(db, authorization_id, target, action, gate=None):
    """Fail-closed decision for any outbound/active action."""
    if str(authorization_id or "").startswith("project:"):
        project = str(authorization_id).split(":", 1)[1]
        if action not in ACTIONS:
            return _decision(False, gate or "", "unknown_action", authorization_id, target or "")
        required = ACTIONS[action]
        gate = gate or required
        if gate not in GATES or GATE_RANK[gate] < GATE_RANK[required] or gate != required:
            return _decision(False, gate, "gate_mismatch", authorization_id, target or "")
        if not _project_enrolled(db, project):
            return _decision(False, gate, "project_not_enrolled", authorization_id, target or "")
        return _project_l2(db, authorization_id, project, target, action, gate)
    if action not in ACTIONS:
        return _decision(False, gate or "", "unknown_action", authorization_id or "", target or "")
    required = ACTIONS[action]
    gate = gate or required
    if gate not in GATES:
        return _decision(False, str(gate), "unknown_gate", authorization_id or "", target or "")
    if GATE_RANK[gate] < GATE_RANK[required] or gate != required:
        # Gate cannot be lowered, and actions are bound to their defined gate.
        return _decision(False, gate, "gate_mismatch", authorization_id or "", target or "")
    if gate == "L1":
        return _decision(True, gate, "import_only", authorization_id or "", target or "")
    if not authorization_id:
        return _decision(False, gate, "missing_authorization", "", target or "")
    auth = get_authorization(db, authorization_id)
    if not auth:
        return _decision(False, gate, "authorization_not_found", authorization_id, target or "")
    if auth["revoked"]:
        return _decision(False, gate, "authorization_revoked", authorization_id, target or "")
    if auth["expires_at"] <= now():
        return _decision(False, gate, "authorization_expired", authorization_id, target or "")
    try:
        host = target_host(target)
    except ScopeError:
        return _decision(False, gate, "invalid_target", authorization_id, target or "")
    matched = next((t for t in auth["targets"] if t != "*" and _matches(t, host)), None)
    if not matched and auth["targets"] == ["*"] and host in _project_hosts(db, auth["project"]):
        matched = host
    if not matched:
        return _decision(False, gate, "target_out_of_scope", authorization_id, host)
    if is_private_host(host) and auth["environment"] != "lab":
        return _decision(False, gate, "private_target_requires_lab", authorization_id, host)
    if gate == "L2":
        return _decision(True, gate, "authorized_non_destructive", authorization_id, host)
    # L3
    if action not in LAB_ONLY_ACTIONS:
        return _decision(False, gate, "action_not_l3", authorization_id, host)
    if auth["environment"] != "lab":
        return _decision(False, gate, "l3_requires_lab_environment", authorization_id, host)
    rows = db.execute(
        "SELECT id,state,expires_at,requested_by FROM l3_requests WHERE authorization_id=? AND target=? AND action=? ORDER BY id DESC",
        (authorization_id, host, action),
    )
    for req in rows:
        item = dict(zip(("id", "state", "expires_at", "requested_by"), req))
        if item["state"] == "approved" and item["expires_at"] > now():
            approvers = [
                r[0]
                for r in db.execute(
                    "SELECT approver FROM l3_approvals WHERE request_id=?", (item["id"],)
                )
            ]
            if len(set(approvers)) >= 2 and item["requested_by"] not in approvers:
                return _decision(True, gate, "l3_dual_approved", authorization_id, host)
    return _decision(False, gate, "l3_approval_required", authorization_id, host)


def require_action(db, authorization_id, target, action, gate=None):
    decision = authorize_action(db, authorization_id, target, action, gate)
    if not decision["allowed"]:
        raise ScopeError(f"授权门禁拒绝: {decision['reason']}")
    return decision


# --- redaction / masking -------------------------------------------------


def mask_ip(value):
    try:
        addr = ipaddress.ip_address(str(value).strip("[]"))
    except ValueError:
        return str(value)
    prefix = 24 if addr.version == 4 else 48
    return str(ipaddress.ip_network((addr, prefix), strict=False))


def redact_text(text, size=512):
    if text is None:
        return ""
    value = str(text)
    value = _BEARER_RE.sub(lambda m: m.group(1) + " ***", value)
    value = _SECRET_RE.sub("***", value)
    value = _QUERY_RE.sub("?…", value)

    def _mask(match):
        return mask_ip(match.group(0))

    value = _IPV4_RE.sub(_mask, value)
    return value[:size]


def redact_structure(value, depth=0):
    """Recursively remove credentials/query strings/IPs before AI or export."""
    if depth > 6:
        return "…"
    if isinstance(value, dict):
        out = {}
        for k, v in value.items():
            key = str(k).lower()
            if any(s in key for s in ("cookie", "authorization", "password", "secret", "token", "body", "payload")):
                out[str(k)] = "***"
            else:
                out[str(k)] = redact_structure(v, depth + 1)
        return out
    if isinstance(value, list):
        return [redact_structure(v, depth + 1) for v in value[:100]]
    if isinstance(value, str):
        return redact_text(value)
    return value
