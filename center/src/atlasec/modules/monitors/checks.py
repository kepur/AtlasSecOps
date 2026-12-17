"""Bounded availability checks on exact, operator-authorized endpoints and passive evidence."""

import http.client
import ipaddress
import os
import socket
import ssl
import time
from urllib.parse import urlsplit

import atlasec.modules.monitors.journal as journal
import atlasec.modules.assets.projects as projects
from atlasec.modules.monitors.exchange import Trace
from atlasec.core.db import asset_id, authorized, database, digest, now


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
        target = projects.health_url(asset)
        result["health_path"] = asset.get("health_path", "/")
    elif kind not in ("http", "dns", "tcp") or kind + " " + target not in authorized():
        return dict(result, error="未授权")
    u = urlsplit(target if kind == "http" else "//" + target)
    start = time.monotonic()
    trace = Trace("GET", u.path or "/", u.scheme, u.netloc) if kind == "http" else None
    timeout = 5
    port = u.port or (443 if u.scheme == "https" else 80)
    try:
        addresses = socket.getaddrinfo(
            u.hostname, port, type=socket.SOCK_STREAM, flags=socket.AI_CANONNAME
        )
        result["dns"] = round((time.monotonic() - start) * 1000, 2)
        if trace:
            trace.lap("dns")
        if not addresses or not all(
            public_ip(ipaddress.ip_address(addr[4][0])) for addr in addresses
        ):
            return dict(result, error="地址不在公网授权范围")
        # Reuse the authorized check's public DNS answers, including both families.
        # Keep the original connection choice and trust policy unchanged.
        answers = list(dict.fromkeys(addr[4][0] for addr in addresses))
        result["dnsAnswers"] = answers[:64]
        result["dnsCount"] = len(answers)
        # The system resolver can return a canonical name, not a full CNAME chain.
        canonical = (addresses[0][3] or "").lower().rstrip(".")
        if canonical and canonical != u.hostname.lower().rstrip("."):
            result["dnsCanonical"] = canonical[:253]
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
                trace.connected(sock)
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
                        trace.secured(conn.sock)
                    headers = {"Host": u.netloc, "Connection": "close"}
                    conn.request("GET", u.path or "/", headers=headers)
                    trace.request(headers)
                    result["sent"] = True
                    with conn.getresponse() as resp:
                        trace.response(resp)
                        result["headers"] = journal.headers(resp)
                        result.update(
                            status=resp.status,
                            ok=int(200 <= resp.status < 300 or resp.status == 404),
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
    if trace:
        if result.get("error"):
            trace.data["error"] = result["error"]
        result["exchange"] = trace.finish()
    return result


def forwarding_flags(record):
    """Use the logged original socket peer. Never trust client-provided provenance."""
    from atlasec.modules.exposure.ip_audit import UNKNOWN, analyze, networks

    state, flags = analyze(record, networks(os.getenv("TRUSTED_PROXIES", "")))
    return [] if state == "unknown" and flags != [UNKNOWN] else flags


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
    from atlasec.modules.notify.notifications import enqueue

    if r.get("ok") is None:
        return
    checks = [
        (
            "availability",
            not r["ok"],
            a["category"] or "可用性",
            r.get("error") or (f"HTTP {r['status']} 未达到预期状态" if r.get("status") else "未达到预期状态"),
        )
    ]
    if r.get("expiry"):
        days = (r["expiry"] - now()) / 86400
        checks.append(("tls", days <= 30, "证书", f"证书剩余 {days:.1f} 天"))
    if "notes" in r:
        checks.append(("baseline", bool(r["notes"]), "安全基线", "、".join(r["notes"])))
    for code, bad, category, summary in checks:
        ident = key + "/" + code
        if code == "availability" and a.get("managed") and a.get("health_path", "/") != "/":
            summary = f"{a['health_path']} · {summary}"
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
