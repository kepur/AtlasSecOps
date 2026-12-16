"""Bounded availability checks on exact, operator-authorized endpoints and passive evidence."""

import http.client
import ipaddress
import os
import socket
import ssl
import time
from urllib.parse import urlsplit

import projects
from store import asset_id, authorized, database, digest, now


def public_ip(ip):
    return (
        ip.is_global
        and not ip.is_multicast
        and not ip.is_reserved
        and not getattr(ip, "ipv4_mapped", None)
        and not getattr(ip, "sixtofour", None)
        and not getattr(ip, "teredo", None)
        and str(ip) != "168.63.129.16"
        and not (ip.version == 6 and ip in ipaddress.ip_network("64:ff9b::/96"))
    )


def check(asset):
    target, kind = asset["target"], asset["kind"]
    result = {"ok": None, "ts": now()}
    if asset.get("managed"):
        with database() as db:
            if (
                not projects.web_enabled()
                or kind != "http"
                or projects.normalize(target) != target
                or not projects.allowed(db, asset_id(asset), asset)
            ):
                return dict(result, error="未授权")
    elif kind not in ("http", "dns", "tcp") or kind + " " + target not in authorized():
        return dict(result, error="未授权")
    u = urlsplit(target if kind == "http" else "//" + target)
    start = time.monotonic()
    timeout = 5
    port = u.port or (443 if u.scheme == "https" else 80)
    try:
        addresses = socket.getaddrinfo(u.hostname, port, type=socket.SOCK_STREAM)
        result["dns"] = round((time.monotonic() - start) * 1000, 2)
        if not addresses or not all(
            public_ip(ipaddress.ip_address(addr[4][0])) for addr in addresses
        ):
            return dict(result, error="地址不在公网授权范围")
        if kind == "dns":
            return dict(result, ok=1, ms=result["dns"])
        family, typ, proto, _, addr = addresses[0]
        with socket.socket(family, typ, proto) as sock:
            sock.settimeout(timeout)
            sock.connect(addr)
            if kind == "tcp":
                result["ok"] = 1
            else:
                # Connect only to the address verified above. Never follow Location.
                conn = http.client.HTTPConnection(u.hostname, port, timeout=timeout)
                conn.sock = sock
                try:
                    if u.scheme == "https":
                        conn.sock = ssl.create_default_context().wrap_socket(
                            sock, server_hostname=u.hostname
                        )
                        cert = conn.sock.getpeercert()
                        result.update(
                            expiry=ssl.cert_time_to_seconds(cert["notAfter"]),
                            tls=conn.sock.version(),
                        )
                    conn.request(
                        "GET",
                        u.path or "/",
                        headers={"Host": u.netloc, "Connection": "close"},
                    )
                    with conn.getresponse() as resp:
                        result.update(
                            status=resp.status,
                            ok=int(200 <= resp.status < 300),
                            http={10: "1.0", 11: "1.1"}.get(resp.version),
                            redirects=int(300 <= resp.status < 400),
                        )
                        notes = []
                        if u.scheme == "http":
                            notes.append("未使用 HTTPS")
                        elif not resp.getheader("Strict-Transport-Security"):
                            notes.append("未观察到 HSTS")
                        if "text/html" in resp.getheader(
                            "Content-Type", ""
                        ) and not resp.getheader("Content-Security-Policy"):
                            notes.append("HTML 未观察到 CSP")
                        result["notes"] = notes
                finally:
                    conn.close()
    except ssl.SSLCertVerificationError as exc:
        result.update(
            ok=0,
            error={10: "证书过期", 62: "证书域名不匹配", 64: "证书 IP 不匹配"}.get(
                exc.verify_code, "证书验证失败"
            ),
        )
    except ssl.SSLError:
        result.update(ok=0, error="TLS 握手失败")
    except socket.gaierror:
        result.update(ok=0, error="DNS 解析失败")
    except TimeoutError:
        result.update(ok=0, error="连接或读取超时")
    except (OSError, http.client.HTTPException):
        result.update(ok=0, error="连接或协议异常")
    result["ms"] = round((time.monotonic() - start) * 1000, 2)
    return result


def forwarding_flags(record):
    """Use the logged original socket peer. Never trust client-provided provenance."""
    nets = [
        ipaddress.ip_network(x.strip())
        for x in os.getenv("TRUSTED_PROXIES", "").split(",")
        if x.strip()
    ]
    peer = ipaddress.ip_address(record["peer"])
    chain = record.get("xff", "")
    if not isinstance(chain, str) or len(chain) > 2048 or chain.count(",") > 30:
        return ["转发链长度异常"]
    if not nets:
        return ["未配置可信代理，无法判定"]

    def trusted(addr):
        return any(addr in net for net in nets)

    if not trusted(peer):
        return ["非可信直连携带转发头"] if chain or record.get("real_ip") else []
    if not chain:
        return ["可信代理缺少转发链"]
    try:
        hops = [ipaddress.ip_address(x.strip()) for x in chain.split(",")]
        while hops and trusted(hops[-1]):
            hops.pop()
        if not hops:
            return ["缺少可判定的客户端地址"]
        client = hops.pop()
        flags = []
        if hops:
            flags.append("可信边界外存在额外前缀")
        if not public_ip(client):
            flags.append("公网入口出现非公网客户端地址")
        for k, label in [("real_ip", "Real-IP"), ("client_ip", "应用客户端地址")]:
            if record.get(k) and ipaddress.ip_address(record[k]) != client:
                flags.append(label + " 与可信链不一致")
        return flags
    except ValueError:
        return ["转发地址格式异常"]


def event(a, category, summary, key, status="firing", source="atlas"):
    return {
        "project": a.get("project") or "未分组",
        "category": category,
        "severity": "warning",
        "env": a.get("env", ""),
        "source": source,
        "fingerprint": digest(source + "/" + key),
        "status": status,
        "summary": summary,
        "target": a["target"],
    }


def evaluate(db, key, a, r):
    from notifications import enqueue

    if r.get("ok") is None:
        return
    checks = [
        (
            "availability",
            not r["ok"],
            a["category"] or "可用性",
            r.get("error") or "未达到预期状态",
        )
    ]
    if r.get("expiry"):
        days = (r["expiry"] - now()) / 86400
        checks.append(("tls", days <= 30, "证书", f"证书剩余 {days:.1f} 天"))
    if "notes" in r:
        checks.append(("baseline", bool(r["notes"]), "安全基线", "、".join(r["notes"])))
    for code, bad, category, summary in checks:
        ident = key + "/" + code
        old = db.execute(
            "SELECT n,active FROM conditions WHERE id=?", (ident,)
        ).fetchone()
        n, active = old or (0, 0)
        n = max(n, 0) + 1 if bad else min(n, 0) - 1
        if n >= 2 or (active and n <= -2):
            active = int(bad)
            enqueue(
                db,
                [
                    event(
                        a,
                        category,
                        summary if bad else "连续两次检测恢复正常",
                        ident,
                        "firing" if bad else "resolved",
                    )
                ],
            )
        db.execute(
            "INSERT OR REPLACE INTO conditions VALUES(?,?,?)", (ident, n, active)
        )
