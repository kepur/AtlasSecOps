"""Login configuration for the local account, LDAP/AD, and assertion SSO.

Directory passwords and SSO private keys are never accepted. The bind password
and the RSA public key are stored and are not returned to the browser.
LDAP here is a username/password check, not cross-application single sign-on.
"""

import json
import os
import re
import ssl
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey
from cryptography.hazmat.primitives.serialization import load_pem_public_key

from atlasec.core.db import audit, get, put
from atlasec.modules.assets.projects import InputError
from atlasec.modules.auth import connectors, rbac

KEY = "identity"
_HOST = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$")
_ATTR = re.compile(r"^[A-Za-z][A-Za-z0-9-]{0,31}$")
_TEXT = re.compile(r"[\x00-\x1f\x7f]")


class Denied(Exception):
    def __init__(self, message, forbidden=False):
        super().__init__(message)
        self.forbidden = forbidden


def _text(value, limit, label):
    if not isinstance(value, str):
        raise InputError(f"{label}需要文本")
    text = value.strip()
    if _TEXT.search(text) or len(text) > limit:
        raise InputError(f"{label}格式不对")
    return text


def ldap_escape(value):
    out = []
    for ch in value:
        if ch in "\\*()\x00":
            out.append("\\%02x" % ord(ch))
        else:
            out.append(ch)
    return "".join(out)


def load(db):
    raw = get(db, KEY) or {}
    ldap = raw.get("ldap") if isinstance(raw.get("ldap"), dict) else {}
    sso = raw.get("sso") if isinstance(raw.get("sso"), dict) else {}
    groups = ldap.get("groups") if isinstance(ldap.get("groups"), dict) else dict(rbac.DEFAULT_GROUP_ROLES)
    return {
        "local_login": raw.get("local_login", True) is not False,
        "ldap": {
            "enabled": bool(ldap.get("enabled")),
            "host": str(ldap.get("host") or ""),
            "port": int(ldap.get("port") or 636),
            "tls": ldap.get("tls") if ldap.get("tls") in ("ldaps", "starttls") else "ldaps",
            "verify": ldap.get("verify", True) is not False,
            "bind_dn": str(ldap.get("bind_dn") or ""),
            "bind_password": str(ldap.get("bind_password") or ""),
            "base_dn": str(ldap.get("base_dn") or ""),
            "user_filter": str(ldap.get("user_filter") or "(uid={username})"),
            "group_attr": str(ldap.get("group_attr") or "memberOf"),
            "groups": _clean_groups(groups),
        },
        "sso": {
            "enabled": bool(sso.get("enabled")),
            "issuer": str(sso.get("issuer") or ""),
            "audience": str(sso.get("audience") or ""),
            "public_key": str(sso.get("public_key") or ""),
        },
    }


def _clean_groups(groups):
    out = {}
    for name, role in (groups or {}).items():
        if rbac.valid_group_name(str(name)):
            out[str(name).strip()] = rbac.normalize_role(role)
    return out


def public(db):
    cfg = load(db)
    ldap, sso = cfg["ldap"], cfg["sso"]
    env_sso = bool(os.getenv("SSO_KEY_FILE") and os.getenv("SSO_ISSUER") and os.getenv("SSO_AUDIENCE"))
    return {
        "local_login": cfg["local_login"],
        "local_env": os.getenv("LOCAL_LOGIN", "1") == "1",
        "ldap": {
            "enabled": ldap["enabled"],
            "host": ldap["host"],
            "port": ldap["port"],
            "tls": ldap["tls"],
            "verify": ldap["verify"],
            "bind_dn": ldap["bind_dn"],
            "has_bind_password": bool(ldap["bind_password"]),
            "base_dn": ldap["base_dn"],
            "user_filter": ldap["user_filter"],
            "group_attr": ldap["group_attr"],
            "groups": ldap["groups"],
        },
        "sso": {
            "enabled": sso["enabled"],
            "issuer": sso["issuer"],
            "audience": sso["audience"],
            "has_public_key": bool(sso["public_key"]),
            "env_configured": env_sso,
            "env_issuer": os.getenv("SSO_ISSUER") or "",
            "env_audience": os.getenv("SSO_AUDIENCE") or "",
        },
    }


def options(db):
    cfg = load(db)
    ldap, sso = cfg["ldap"], cfg["sso"]
    return {
        "local": bool(cfg["local_login"] and os.getenv("LOCAL_LOGIN", "1") == "1"),
        "ldap": bool(ldap["enabled"] and ldap["host"] and ldap["bind_password"] and ldap["base_dn"]),
        "sso": bool(
            (sso["enabled"] and sso["public_key"] and sso["issuer"] and sso["audience"])
            or (os.getenv("SSO_KEY_FILE") and os.getenv("SSO_ISSUER") and os.getenv("SSO_AUDIENCE") and os.getenv("SSO_GROUPS"))
        ),
    }


def _parse_groups(payload, existing):
    if isinstance(payload.get("group_lines"), str):
        groups = {}
        for line in payload["group_lines"].splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if "=" not in line:
                raise InputError("组映射写成 组名=角色，一行一个")
            name, role = line.split("=", 1)
            if not rbac.valid_group_name(name.strip()):
                raise InputError("组名只允许字母、数字、空格、点、下划线和横线")
            if rbac.normalize_role(role) == "viewer" and role.strip().lower() not in ("viewer", "readonly"):
                raise InputError("角色只能是 viewer、operator、security_analyst、approver、admin")
            groups[name.strip()] = rbac.normalize_role(role)
        return groups
    if isinstance(payload.get("groups"), dict):
        return _clean_groups(payload["groups"])
    return existing


def _check_pem(pem):
    if not isinstance(pem, str) or "\x00" in pem or len(pem) > 8000:
        raise InputError("公钥格式不对")
    if "PRIVATE" in pem.upper():
        raise InputError("只接受公钥，不要粘贴私钥")
    try:
        key = load_pem_public_key(pem.encode())
    except (ValueError, TypeError):
        raise InputError("公钥不是有效的 PEM")
    if not isinstance(key, RSAPublicKey):
        raise InputError("公钥需要是 RSA")
    return pem.strip() + "\n"


def _ldap_fields(payload, current):
    data = payload.get("ldap") if isinstance(payload.get("ldap"), dict) else {}
    port = data.get("port", current["port"])
    try:
        port = int(port)
    except (TypeError, ValueError):
        raise InputError("端口需要数字")
    if not 1 <= port <= 65535:
        raise InputError("端口需要在 1–65535")
    tls = data.get("tls", current["tls"])
    if tls not in ("ldaps", "starttls"):
        raise InputError("目录连接只能是 LDAPS 或 StartTLS")
    host = _text(str(data.get("host", current["host"]) or ""), 253, "目录主机")
    if host and not _HOST.match(host):
        raise InputError("目录主机格式不对")
    bind_dn = _text(str(data.get("bind_dn", current["bind_dn"]) or ""), 256, "Bind DN")
    base_dn = _text(str(data.get("base_dn", current["base_dn"]) or ""), 256, "Base DN")
    for label, dn in (("Bind DN", bind_dn), ("Base DN", base_dn)):
        if dn and "=" not in dn:
            raise InputError(f"{label}需要是目录 DN")
    user_filter = _text(str(data.get("user_filter", current["user_filter"]) or ""), 180, "用户过滤器")
    if user_filter.count("{username}") != 1:
        raise InputError("用户过滤器必须包含一次 {username}")
    group_attr = _text(str(data.get("group_attr", current["group_attr"]) or ""), 32, "组属性")
    if not _ATTR.match(group_attr):
        raise InputError("组属性格式不对")
    password = data.get("bind_password", None)
    if password in (None, ""):
        password = current["bind_password"]
    elif not isinstance(password, str) or not 1 <= len(password) <= 256 or "\x00" in password:
        raise InputError("Bind 密码格式不对")
    enabled = bool(data.get("enabled", current["enabled"]))
    groups = _parse_groups(data, current["groups"])
    if enabled and not (host and bind_dn and base_dn and password and groups):
        raise InputError("开启目录登录需要主机、Bind DN、密码、Base DN 和至少一条组映射")
    return {
        "enabled": enabled,
        "host": host,
        "port": port,
        "tls": tls,
        "verify": data.get("verify", current["verify"]) is not False,
        "bind_dn": bind_dn,
        "bind_password": password,
        "base_dn": base_dn,
        "user_filter": user_filter,
        "group_attr": group_attr,
        "groups": groups,
    }


def _sso_fields(payload, current):
    data = payload.get("sso") if isinstance(payload.get("sso"), dict) else {}
    issuer = _text(str(data.get("issuer", current["issuer"]) or ""), 200, "Issuer")
    audience = _text(str(data.get("audience", current["audience"]) or ""), 200, "Audience")
    pem = data.get("public_key", None)
    if pem in (None, ""):
        pem = current["public_key"]
    else:
        pem = _check_pem(pem)
    enabled = bool(data.get("enabled", current["enabled"]))
    if enabled and not (issuer and audience and pem):
        raise InputError("开启企业 SSO 需要 issuer、audience 和公钥")
    return {"enabled": enabled, "issuer": issuer, "audience": audience, "public_key": pem}


def save(db, actor, payload):
    if not isinstance(payload, dict):
        raise InputError("登录配置格式不对")
    current = load(db)
    local_login = payload.get("local_login", current["local_login"]) is not False
    ldap = _ldap_fields(payload, current["ldap"])
    sso = _sso_fields(payload, current["sso"])
    env_local = os.getenv("LOCAL_LOGIN", "1") == "1"
    if not local_login and not ldap["enabled"] and not sso["enabled"] and env_local:
        raise InputError("至少保留本地账号、目录登录或企业 SSO 中的一种")
    put(db, KEY, {"local_login": local_login, "ldap": ldap, "sso": sso})
    audit(db, actor, "更新登录配置")
    return public(db)


def material(db):
    """Assertion SSO material. Saved config wins; otherwise the process environment."""
    sso = load(db)["sso"]
    groups = load(db)["ldap"]["groups"]
    if sso["enabled"] and sso["public_key"] and sso["issuer"] and sso["audience"]:
        return {
            "key": sso["public_key"].encode(),
            "issuer": sso["issuer"],
            "audience": sso["audience"],
            "groups": groups,
        }
    path = os.getenv("SSO_KEY_FILE")
    if not path or not os.getenv("SSO_ISSUER") or not os.getenv("SSO_AUDIENCE") or not os.getenv("SSO_GROUPS"):
        return None
    return {
        "key": Path(path).read_bytes(),
        "issuer": os.environ["SSO_ISSUER"],
        "audience": os.environ["SSO_AUDIENCE"],
        "groups": json.loads(os.environ["SSO_GROUPS"]),
    }


def _server(cfg, ldap3):
    tls = ldap3.Tls(
        validate=ssl.CERT_REQUIRED if cfg["verify"] else ssl.CERT_NONE,
        version=ssl.PROTOCOL_TLS_CLIENT,
    )
    return ldap3.Server(
        cfg["host"],
        port=int(cfg["port"]),
        use_ssl=cfg["tls"] == "ldaps",
        tls=tls,
        connect_timeout=5,
        get_info=ldap3.NONE,
    )


def _safe(exc):
    text = re.sub(r"(?i)(password|passwd)\s*[=:]\s*\S+", r"\1=***", str(exc))
    return re.sub(r"\s+", " ", text)[:200] or "目录连接失败"


def _open(conn, cfg):
    conn.open()
    if cfg["tls"] == "starttls" and not conn.start_tls():
        raise Denied("目录服务暂时不可用")


def _attr(entry, name):
    try:
        values = entry[name].values
    except Exception:
        return []
    return [str(v) for v in values or [] if v not in (None, "")]


def lookup(cfg, username, password):
    """Bind as the service account, find one user, then bind as that user."""
    try:
        import ldap3
        from ldap3.core.exceptions import LDAPException
    except ImportError:
        raise Denied("目录组件未安装")
    server = _server(cfg, ldap3)
    service = ldap3.Connection(
        server,
        user=cfg["bind_dn"],
        password=cfg["bind_password"],
        auto_bind=False,
        auto_referrals=False,
        receive_timeout=5,
        raise_exceptions=True,
    )
    try:
        _open(service, cfg)
        service.search(
            search_base=cfg["base_dn"],
            search_filter=cfg["user_filter"].replace("{username}", ldap_escape(username)),
            search_scope=ldap3.SUBTREE,
            attributes=[cfg["group_attr"], "displayName", "cn", "uid", "sAMAccountName"],
            size_limit=2,
            time_limit=5,
        )
        if len(service.entries) != 1:
            raise Denied("账号或密码错误")
        entry = service.entries[0]
        dn = entry.entry_dn
        groups = _attr(entry, cfg["group_attr"])
        display = (_attr(entry, "displayName") or _attr(entry, "cn") or [""])[0]
        uid = (_attr(entry, "uid") or _attr(entry, "sAMAccountName") or [username])[0]
    except Denied:
        raise
    except LDAPException:
        raise Denied("目录服务暂时不可用")
    finally:
        try:
            service.unbind()
        except Exception:
            pass
    user = ldap3.Connection(
        server,
        user=dn,
        password=password,
        auto_bind=False,
        auto_referrals=False,
        receive_timeout=5,
        raise_exceptions=False,
    )
    try:
        _open(user, cfg)
        if not user.bind():
            raise Denied("账号或密码错误")
    except Denied:
        raise
    except LDAPException:
        raise Denied("目录服务暂时不可用")
    finally:
        try:
            user.unbind()
        except Exception:
            pass
    return uid, dn, groups, display


def authenticate(db, username, password):
    cfg = load(db)["ldap"]
    if not cfg["enabled"]:
        raise Denied("目录登录未开启")
    if not isinstance(username, str) or not isinstance(password, str):
        raise Denied("账号或密码错误")
    username = username.strip()
    if not 1 <= len(username) <= 128 or not 1 <= len(password) <= 256 or _TEXT.search(username) or "\x00" in password:
        raise Denied("账号或密码错误")
    uid, dn, groups, display = lookup(cfg, username, password)
    try:
        ident = connectors.ldap_identity(
            dn, uid or username, groups, cfg["base_dn"], mapping=cfg["groups"], display_name=display
        )
    except connectors.AuthError:
        raise Denied("目录条目不在允许范围内", forbidden=True)
    known = {name.lower() for name in cfg["groups"]}
    if not any(str(group).lower() in known for group in ident.groups):
        raise Denied("不在授权组", forbidden=True)
    return ident.username, ident.role


def probe(db, payload):
    current = load(db)
    trial = dict(current)
    trial["ldap"] = _ldap_fields(payload if isinstance(payload, dict) else {}, current["ldap"])
    cfg = trial["ldap"]
    if not (cfg["host"] and cfg["bind_dn"] and cfg["bind_password"] and cfg["base_dn"]):
        raise InputError("先填写主机、Bind DN、密码和 Base DN")
    try:
        import ldap3
        from ldap3.core.exceptions import LDAPException
    except ImportError:
        raise InputError("目录组件未安装")
    server = _server(cfg, ldap3)
    conn = ldap3.Connection(
        server,
        user=cfg["bind_dn"],
        password=cfg["bind_password"],
        auto_bind=False,
        auto_referrals=False,
        receive_timeout=5,
        raise_exceptions=True,
    )
    try:
        _open(conn, cfg)
        conn.search(cfg["base_dn"], "(objectClass=*)", search_scope=ldap3.BASE, attributes=["objectClass"], size_limit=1, time_limit=5)
    except (LDAPException, Denied) as exc:
        raise InputError(_safe(exc))
    finally:
        try:
            conn.unbind()
        except Exception:
            pass
    return {"ok": True}
