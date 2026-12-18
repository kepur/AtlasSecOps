import ipaddress
import os
import secrets
import socket
import ssl
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

ROOT = tempfile.TemporaryDirectory()
os.environ.update(
    ATLAS_STATE=ROOT.name,
    ATLAS_LIVE="0",
    ATLAS_CHECKS="0",
    LOCAL_LOGIN="1",
    WEBHOOK_TOKEN="unit-test",
    EDGE_TOKEN="edge-test",
    TRUSTED_PROXIES="10.0.0.0/8",
    CONTROL_TOKEN="control",
    METRICS_TOKEN="metrics",
)

import checks
import manage
import notifications
import prometheus
import store
import worker
from app import app, parse_import
from store import database, dump, now, rows

HEAD = {"X-Atlas": "1"}
AUTH = {"Authorization": "Bearer unit-test"}
ALERT = {
    "status": "firing",
    "labels": {
        "alertname": "ServiceDown",
        "instance": "example.org",
        "project": "支付",
        "group": "http",
    },
    "startsAt": "2026-01-01T18:00:00Z",
    "annotations": {"summary": "业务异常"},
}
ASSET = {
    "target": "https://example.org/health",
    "category": "站点",
    "project": "支付",
    "kind": "http",
    "env": "prd",
}
ADDRESS = (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("8.8.8.8", 443))


def vector(n):
    def fetch(expr):
        key = next(k for k, v in prometheus.QUERIES.items() if v == expr)
        if key in ("load", "cpu", "memory"):
            return [
                {
                    "metric": {"instance": "host:9100", "job": "node"},
                    "value": [now(), "1"],
                }
            ]
        series = (
            {
                "up": 1,
                "probe_success": 1,
                "probe_duration_seconds": 0.12,
                "probe_dns_lookup_time_seconds": 0.05,
                "probe_http_status_code": 200,
                "probe_http_redirects": 1,
                "probe_http_version": 2,
                "probe_ssl_earliest_cert_expiry": now() + 86400 * 20,
                "probe_tls_version_info": 1,
                "probe_http_duration_seconds": 0.03,
                "probe_custom_metric": 2,
            }
            if key == "probes"
            else {"": 99.9}
        )
        out = []
        for i in range(n):
            for name, value in series.items():
                labels = {
                    "job": "probe-" + str(i % 3),
                    "instance": f"https://host{i}.example.org/health",
                    "project": "收银台",
                    "group": "http",
                    "idc": "DC01",
                }
                if name == "probe_tls_version_info":
                    labels["version"] = "TLS 1.3"
                if name == "probe_http_duration_seconds":
                    labels["phase"] = "connect"
                out.append(
                    {
                        "metric": dict(labels, __name__=name),
                        "value": [now(), str(value)],
                    }
                )
        if key == "probes":
            out.append(
                {
                    "metric": {
                        "instance": "host:9100",
                        "job": "node",
                        "__name__": "up",
                    },
                    "value": [now(), "1"],
                }
            )
        return out

    return fetch


class Center(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        store.STATE = Path(self.tmp.name)
        store.DB = store.STATE / "test.sqlite"
        store.init()
        app.testing = True
        self.client = app.test_client()
        self.allow = store.STATE / "allow"
        self.allow.write_text("http " + ASSET["target"] + "\n")
        os.environ["ATLAS_ALLOW_FILE"] = str(self.allow)
        with database(True) as db:
            db.execute(
                "INSERT INTO sessions VALUES(?,?,?,?)",
                (store.digest("test"), "admin-test", "admin", now() + 300),
            )
        self.client.set_cookie("atlas", "test")

    def post(self, url, b):
        return self.client.post("/api/" + url, json=b, headers=HEAD)

    def webhook(self, *alerts):
        return self.client.post("/webhook", json={"alerts": alerts}, headers=AUTH)

    def state(self):
        return self.client.get("/api/state").get_json()

    def publish(self, **change):
        b = dict(change, revision=self.state()["revision"])
        preview = self.post("preview", b)
        self.assertEqual(preview.status_code, 200, preview.data)
        res = self.post("publish", dict(b, stamp=preview.json["stamp"]))
        self.assertEqual(res.status_code, 200, res.data)
        self.assertEqual(
            self.post("publish", dict(b, stamp=preview.json["stamp"])).status_code, 409
        )

    def test_auth_rotate_revoke(self):
        old = secrets.token_hex(8)
        manage.bootstrap(old)
        self.assertEqual(self.client.get("/api/state").status_code, 401)
        b = {"username": "ainerops", "password": old}
        self.assertEqual(self.client.post("/api/login", json=b).status_code, 403)
        self.assertEqual(self.post("login", b).status_code, 200)
        self.assertEqual(self.client.get("/api/state").status_code, 403)
        self.assertEqual(
            self.post("password", {"password": secrets.token_hex(12)}).status_code, 200
        )
        self.assertEqual(self.state()["revision"], 1)
        self.post("logout", {})
        self.assertEqual(self.client.get("/api/state").status_code, 401)
        self.assertEqual(self.post("login", b).status_code, 401)

    def test_sso_groups(self):
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        path = store.STATE / "sso.pem"
        path.write_bytes(
            key.public_key().public_bytes(
                serialization.Encoding.PEM,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            )
        )
        with patch.dict(
            os.environ,
            {
                "SSO_KEY_FILE": str(path),
                "SSO_ISSUER": "company",
                "SSO_AUDIENCE": "atlas",
                "SSO_GROUPS": '{"read":"viewer"}',
            },
        ):
            for group, expected in [("unknown", 403), ("read", 200)]:
                token = jwt.encode(
                    {
                        "iss": "company",
                        "aud": "atlas",
                        "groups": [group],
                        "exp": now() + 120,
                        "iat": now(),
                        "sub": "staff",
                    },
                    key,
                    algorithm="RS256",
                )
                result = self.client.post(
                    "/api/sso", json={}, headers={**HEAD, "X-Atlas-Assertion": token}
                )
                self.assertEqual(result.status_code, expected)
            self.assertEqual(self.post("channels", {"channels": []}).status_code, 403)
            self.assertEqual(self.state()["audit"], [])

    def test_directory_login_config(self):
        self.assertEqual(
            self.post("identity", {"ldap": {"enabled": True, "host": "ldap.example.org", "user_filter": "(uid=*)"}}).status_code,
            400,
        )
        saved = self.post(
            "identity",
            {
                "local_login": True,
                "ldap": {
                    "enabled": True,
                    "host": "ldap.example.org",
                    "port": 636,
                    "tls": "ldaps",
                    "verify": True,
                    "bind_dn": "cn=svc,dc=example,dc=org",
                    "bind_password": "s3cret-bind",
                    "base_dn": "dc=example,dc=org",
                    "user_filter": "(uid={username})",
                    "group_attr": "memberOf",
                    "groups": {"atlas-operators": "operator"},
                },
            },
        )
        self.assertEqual(saved.status_code, 200, saved.data)
        self.assertNotIn("s3cret-bind", saved.get_data(as_text=True))
        self.assertTrue(saved.json["ldap"]["has_bind_password"])
        self.assertNotIn("s3cret-bind", self.client.get("/api/state").get_data(as_text=True))
        self.client.delete_cookie("atlas")
        options = self.client.get("/api/login-options")
        self.assertEqual(options.status_code, 200, options.data)
        self.assertTrue(options.json["ldap"])
        self.assertFalse(options.json["sso"])
        self.client.set_cookie("atlas", "test")
        with patch(
            "atlasec.modules.auth.directory.lookup",
            return_value=("alice", "uid=alice,dc=example,dc=org", ["cn=other,dc=example,dc=org"], "Alice"),
        ):
            self.assertEqual(self.post("login", {"username": "alice", "password": "pw"}).status_code, 403)
        with patch(
            "atlasec.modules.auth.directory.lookup",
            return_value=("alice", "uid=alice,dc=example,dc=org", ["cn=atlas-operators,dc=example,dc=org"], "Alice"),
        ):
            ok = self.post("login", {"username": "alice", "password": "pw"})
        self.assertEqual(ok.status_code, 200, ok.data)
        me = self.client.get("/api/me").get_json()
        self.assertEqual(me["actor"], "ldap/alice")
        self.assertEqual(me["role"], "operator")

    def test_sso_config_rejects_private_key(self):
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        private = key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ).decode()
        self.assertEqual(
            self.post(
                "identity",
                {"sso": {"enabled": True, "issuer": "company", "audience": "atlas", "public_key": private}},
            ).status_code,
            400,
        )
        public = key.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        ).decode()
        saved = self.post(
            "identity",
            {
                "sso": {"enabled": True, "issuer": "company", "audience": "atlas", "public_key": public},
                "ldap": {"enabled": False, "groups": {"read": "viewer"}},
            },
        )
        self.assertEqual(saved.status_code, 200, saved.data)
        self.assertTrue(saved.json["sso"]["has_public_key"])
        self.assertNotIn("BEGIN PUBLIC KEY", saved.get_data(as_text=True))
        token = jwt.encode(
            {"iss": "company", "aud": "atlas", "groups": ["read"], "exp": now() + 120, "iat": now(), "sub": "staff"},
            key,
            algorithm="RS256",
        )
        result = self.client.post("/api/sso", json={}, headers={**HEAD, "X-Atlas-Assertion": token})
        self.assertEqual(result.status_code, 200, result.data)
        with database(True) as db:
            db.execute(
                "INSERT INTO sessions VALUES(?,?,?,?)",
                (store.digest("viewer"), "view", "viewer", now() + 300),
            )
        self.client.set_cookie("atlas", "viewer")
        self.assertEqual(self.post("identity", {"local_login": False}).status_code, 403)

    def test_yaml_versions(self):
        text = "scrape_configs:\n- job_name: blackbox\n  static_configs:\n  - targets: ['example.org:80','example.org:80']\n    labels: {group: tcp-port, idc: DC01}"
        self.publish(text=text)
        (a,) = self.state()["assets"]
        self.assertEqual(
            (a["category"], a["idc"], a["kind"]), ("tcp-port", "DC01", "observe")
        )
        self.publish(ids=[a["id"]], action="disable")
        self.assertFalse(self.state()["assets"][0]["enabled"])
        self.publish(rollback=2)
        store.init()
        self.assertTrue(self.state()["assets"][0]["enabled"])
        exported = self.client.get("/api/export").data.decode()
        self.assertEqual(parse_import(exported)[0]["target"], "example.org:80")
        self.publish(ids=[a["id"]], action="delete")
        self.assertFalse(self.state()["assets"])
        for bad in (
            "&a [*a]",
            "!!python/object/apply:os.system []",
            "- targets: [https://host/path?secret]",
        ):
            self.assertEqual(
                self.post("preview", {"revision": 5, "text": bad}).status_code, 400
            )

    def test_machines(self):
        self.assertEqual(self.client.post("/webhook", json={}).status_code, 401)
        self.assertEqual(self.webhook(ALERT, {}).status_code, 400)
        self.assertFalse(self.state()["events"])
        h = {"Authorization": "Bearer control"}
        self.assertEqual(
            self.client.get("/set-channel?channel_id=2", headers=h).status_code, 403
        )
        with patch.dict(os.environ, {"ENABLE_LEGACY": "1"}):
            self.assertEqual(
                self.client.get("/set-channel?channel_id=3", headers=h).status_code, 400
            )
            self.assertEqual(
                self.client.get("/set-channel?channel_id=4", headers=h).status_code, 200
            )
        self.assertEqual(self.state()["channels"], ["whatsapp"])
        self.assertEqual(self.client.get("/metrics").status_code, 401)
        self.assertIn(
            b"secops_notification_queue_depth",
            self.client.get(
                "/metrics", headers={"Authorization": "Bearer metrics"}
            ).data,
        )

    def test_grouping_routing_recovery(self):
        self.post(
            "route", {"project": "支付", "category": "http", "channels": ["telegram"]}
        )
        self.assertEqual(
            self.post("channels", {"channels": ["invalid"]}).status_code, 400
        )
        other = dict(ALERT, labels=dict(ALERT["labels"], project="其它"))
        self.assertEqual(self.webhook(ALERT, other).data, b"done")
        self.webhook(ALERT)
        self.webhook(dict(ALERT, status="resolved", endsAt="2026-01-02T00:00:00Z"))
        self.assertEqual(
            [x["route"] for x in self.state()["events"]],
            ["telegram", "whatsapp", "telegram"],
        )
        with database() as db:
            self.assertIn(
                "2026-01-02 02:00:00",
                db.execute("SELECT body FROM outbox").fetchone()[0],
            )
        with patch.dict(os.environ, {"ATLAS_LIVE": "1"}):
            f = MagicMock()
            notifications.deliver(f)
            f.assert_not_called()
        self.assertEqual(self.state()["deliveries"][-1]["state"], "mock")

    def test_retry_and_quotas(self):
        with patch.dict(os.environ, {"ATLAS_LIVE": "1", "WHATSAPP_DAILY_LIMIT": "1"}):
            self.webhook(ALERT)
            notifications.deliver(lambda *args: False)
            self.assertEqual(self.state()["deliveries"][0]["state"], "pending")
            with database(True) as db:
                db.execute("UPDATE outbox SET due=0")
            store.init()
            notifications.deliver(lambda *args: True)
            self.webhook(dict(ALERT, status="resolved"))
            notifications.deliver(lambda *args: True)
            self.assertEqual(
                [r["state"] for r in self.state()["deliveries"]], ["quota", "sent"]
            )

    def test_mock_gateway(self):
        res = self.post(
            "channel-config",
            {
                "whatsapp": {
                    "url": "https://gw.example.org",
                    "token": "mock-secret-cookie",
                    "group": "team",
                    "success_field": "success",
                },
                "telegram": {
                    "api_base": "https://api.telegram.org",
                    "token": "123456:mock_token_value",
                    "chat_id": "unit",
                },
            },
        )
        self.assertEqual(res.status_code, 200, res.data)
        cc = self.state()["channelConfig"]
        self.assertTrue(cc["whatsapp"]["configured"])
        self.assertTrue(cc["telegram"]["configured"])
        self.assertNotIn("mock-secret-cookie", str(cc))
        self.assertNotIn("mock_token_value", str(cc))
        with patch("requests.Session.post") as post:
            resp = post.return_value
            resp.status_code = 200
            resp.json.return_value = {"ok": True, "success": False}
            self.assertFalse(notifications.send("whatsapp", "test"))
            self.assertTrue(
                post.call_args.args[0].endswith("/api/v1/message/send/whatsapp")
            )
            self.assertEqual(
                post.call_args.kwargs["json"],
                {"name": "team", "type": "group", "message": "test"},
            )
            self.assertEqual(
                post.call_args.kwargs["headers"], {"Cookie": "mock-secret-cookie"}
            )
            self.assertTrue(notifications.send("telegram", "test"))
            self.assertEqual(
                post.call_args.args[0],
                "https://api.telegram.org/bot123456:mock_token_value/sendMessage",
            )
        # Updating chat_id with empty token preserves existing token
        res2 = self.post(
            "channel-config",
            {"telegram": {"chat_id": "-100999", "token": ""}},
        )
        self.assertEqual(res2.status_code, 200)
        self.assertTrue(self.state()["channelConfig"]["telegram"]["has_token"])
        # Bearer token for WhatsApp uses Authorization header
        res3 = self.post(
            "channel-config",
            {"whatsapp": {"token": "Bearer wa-api-token-123"}},
        )
        self.assertEqual(res3.status_code, 200)
        with patch("requests.Session.post") as post:
            resp = post.return_value
            resp.status_code = 200
            resp.json.return_value = {"success": True}
            self.assertTrue(notifications.send("whatsapp", "hi"))
            self.assertEqual(
                post.call_args.kwargs["headers"],
                {"Authorization": "Bearer wa-api-token-123"},
            )
        # Invalid inputs rejected
        self.assertEqual(
            self.post(
                "channel-config",
                {"telegram": {"token": "bad-token"}},
            ).status_code,
            400,
        )
        self.assertEqual(
            self.post(
                "channel-config",
                {"whatsapp": {"url": "http://insecure.example.org"}},
            ).status_code,
            400,
        )
        # Clear token works
        self.assertEqual(
            self.post(
                "channel-config",
                {"telegram": {"clear_token": True}},
            ).status_code,
            200,
        )
        self.assertFalse(self.state()["channelConfig"]["telegram"]["configured"])

    def test_alert_suppression_backoff(self):
        # Default policy: 60m repeat, 3 consecutive alerts, 12h backoff
        sup = self.state()["suppression"]
        self.assertEqual(
            (sup["enabled"], sup["repeat_minutes"], sup["max_repeats"], sup["backoff_hours"]),
            (True, 60, 3, 12),
        )
        # Invalid policy rejected
        self.assertEqual(
            self.post(
                "suppression",
                {"enabled": True, "repeat_minutes": 120, "max_repeats": 3, "backoff_hours": 1},
            ).status_code,
            400,
        )
        # Update policy
        res = self.post(
            "suppression",
            {"enabled": True, "repeat_minutes": 60, "max_repeats": 3, "backoff_hours": 12},
        )
        self.assertEqual(res.status_code, 200, res.data)

        t = [1_700_000_000]
        with patch("notifications.now", side_effect=lambda: t[0]):
            # 1st firing at t=0
            self.assertEqual(self.webhook(ALERT).status_code, 200)
            self.assertEqual(len(self.state()["events"]), 1)
            # +30m -> suppressed
            t[0] += 1800
            self.webhook(ALERT)
            self.assertEqual(len(self.state()["events"]), 1)
            # +1h -> 2nd firing
            t[0] += 1800
            self.webhook(ALERT)
            self.assertEqual(len(self.state()["events"]), 2)
            # +2h -> 3rd firing (hits max_repeats=3)
            t[0] += 3600
            self.webhook(ALERT)
            self.assertEqual(len(self.state()["events"]), 3)
            self.assertEqual(self.state()["suppression"]["active_backoff"], 1)
            # +3h (+1h after 3rd) -> suppressed by 12h backoff
            t[0] += 3600
            self.webhook(ALERT)
            self.assertEqual(len(self.state()["events"]), 3)
            # +13h (+11h after 3rd) -> still suppressed
            t[0] += 10 * 3600
            self.webhook(ALERT)
            self.assertEqual(len(self.state()["events"]), 3)
            # +14h (+12h after 3rd) -> 4th firing allowed
            t[0] += 3600
            self.webhook(ALERT)
            self.assertEqual(len(self.state()["events"]), 4)
            # +15h (+1h after 4th) -> still in backoff, suppressed
            t[0] += 3600
            self.webhook(ALERT)
            self.assertEqual(len(self.state()["events"]), 4)
            # Resolved -> sent immediately and resets streak
            t[0] += 100
            self.webhook(dict(ALERT, status="resolved", endsAt="2026-01-02T00:00:00Z"))
            self.assertEqual(len(self.state()["events"]), 5)
            self.assertEqual(self.state()["suppression"]["active_backoff"], 0)
            # New firing -> immediate, and next one allowed after 1h again
            t[0] += 100
            self.webhook(ALERT)
            self.assertEqual(len(self.state()["events"]), 6)
            t[0] += 3600
            self.webhook(ALERT)
            self.assertEqual(len(self.state()["events"]), 7)

    def test_db_webhook_config(self):
        # Generate DB webhook token
        res = self.post("webhook-config", {"enabled": True, "generate_token": True})
        self.assertEqual(res.status_code, 200, res.data)
        tok = res.json["generated"]["token"]
        self.assertGreaterEqual(len(tok), 32)
        wh = self.state()["webhookConfig"]
        self.assertEqual(wh["source"], "db")
        self.assertTrue(wh["configured"])
        self.assertNotIn(tok, str(wh))
        # Old env token no longer works once DB token is configured
        self.assertEqual(self.webhook(ALERT).status_code, 401)
        # New DB token works
        ok_resp = self.client.post(
            "/webhook",
            json={"alerts": [ALERT]},
            headers={"Authorization": "Bearer " + tok},
        )
        self.assertEqual(ok_resp.status_code, 200)
        self.assertEqual(ok_resp.data, b"done")
        # Disabling inbound webhook returns 403
        self.assertEqual(
            self.post("webhook-config", {"enabled": False}).status_code, 200
        )
        self.assertEqual(
            self.client.post(
                "/webhook",
                json={"alerts": [ALERT]},
                headers={"Authorization": "Bearer " + tok},
            ).status_code,
            403,
        )
        # Invalid short token rejected
        self.assertEqual(
            self.post("webhook-config", {"token": "short"}).status_code, 400
        )
        # DB legacy /set-channel config works without ENABLE_LEGACY env
        res2 = self.post(
            "webhook-config",
            {"legacy_enabled": True, "legacy_token": "db-legacy-control-token"},
        )
        self.assertEqual(res2.status_code, 200, res2.data)
        self.assertEqual(
            self.client.get(
                "/set-channel?channel_id=1",
                headers={"Authorization": "Bearer db-legacy-control-token"},
            ).status_code,
            200,
        )
        self.assertEqual(self.state()["channels"], ["telegram"])

    def test_edge(self):
        self.publish(asset=ASSET)
        a = self.state()["assets"][0]
        item = {"peer": "10.0.0.2", "xff": "8.8.8.8, 10.0.0.1", "asset_id": a["id"]}
        self.assertFalse(checks.forwarding_flags(item))
        for variant in [
            {"peer": "8.8.8.8"},
            {"xff": "bad"},
            {"xff": ""},
            {"real_ip": "1.1.1.1"},
            {"xff": "10.1.2.3,8.8.8.8"},
        ]:
            self.assertTrue(checks.forwarding_flags(dict(item, **variant)))
        resp = self.client.post(
            "/ingest/edge",
            json={"records": [dict(item, real_ip="1.1.1.1")]},
            headers={"Authorization": "Bearer edge-test"},
        )
        self.assertEqual(resp.json, {"flags": 1})
        self.assertEqual(self.state()["events"][0]["category"], "代理链")
        self.post("plan", {"event_id": 1})
        self.assertEqual(
            self.post("review", {"id": 1, "status": "已复核"}).status_code, 409
        )

    def test_check_guardrails(self):
        self.assertIsNone(
            checks.check(dict(ASSET, target="https://not-approved.example/"))["ok"]
        )
        for ip in [
            "127.0.0.1",
            "10.0.0.1",
            "169.254.169.254",
            "::1",
            "::ffff:127.0.0.1",
            "168.63.129.16",
        ]:
            self.assertFalse(checks.public_ip(ipaddress.ip_address(ip)))
        with (
            patch(
                "socket.getaddrinfo",
                return_value=[ADDRESS, (*ADDRESS[:4], ("127.0.0.1", 443))],
            ),
            patch("socket.socket") as socket_mock,
        ):
            self.assertIsNone(checks.check(ASSET)["ok"])
            socket_mock.assert_not_called()

    def test_http_tls(self):
        with (
            patch("socket.getaddrinfo", return_value=[ADDRESS]),
            patch("socket.socket"),
            patch("ssl.create_default_context") as ctx,
            patch("http.client.HTTPConnection") as conn,
        ):
            sock = ctx.return_value.wrap_socket.return_value
            sock.getpeercert.return_value = {"notAfter": "Dec 16 10:01:00 2030 GMT"}
            resp = conn.return_value.getresponse.return_value.__enter__.return_value
            resp.getheader.return_value = ""
            for status, ok in [(200, 1), (302, 0), (503, 0)]:
                resp.status = status
                row = checks.check(ASSET)
                self.assertEqual(row["ok"], ok)
                self.assertIn("expiry", row)
            self.assertEqual(conn.return_value.request.call_count, 3)
            for code, msg in [(10, "过期"), (62, "域名"), (20, "验证失败")]:
                exc = ssl.SSLCertVerificationError()
                exc.verify_code = code
                ctx.return_value.wrap_socket.side_effect = exc
                row = checks.check(ASSET)
                self.assertIn(msg, row["error"])
                self.assertNotIn("expiry", row)

    def test_transitions(self):
        with database(True) as db:
            for ok in [0, 0, 0, 1, 1, 1]:
                checks.evaluate(db, "one", ASSET, {"ok": ok})
        self.assertEqual(
            [e["status"] for e in self.state()["events"]], ["resolved", "firing"]
        )

    def test_prom(self):
        worker.sync(lambda: prometheus.collect(vector(3)))
        s = self.state()
        self.assertEqual(len(s["assets"]), 4)
        r = next(a for a in s["assets"] if a["kind"] == "prom")
        self.assertEqual(
            (r["tls"], r["ms"], r["availability"], r["extra"]["connect"]),
            ("TLS 1.3", 120, 99.9, 30),
        )
        self.publish(id=r["id"], asset=dict(r, project="new"))
        self.assertIn("new", [a["project"] for a in self.state()["assets"]])
        worker.sync(lambda: 1 / 0)
        self.assertIn("error", self.state()["prom"])
        self.assertEqual(len(self.state()["assets"]), 4)

    def test_inventory_scope_and_transitions(self):
        self.publish(asset=ASSET)
        key = self.state()["assets"][0]["id"]
        with patch.dict(os.environ, {"FINDINGS_TOKEN": "example"}):

            def report(asset, status):
                return self.client.post(
                    "/ingest/findings",
                    headers={"Authorization": "Bearer example"},
                    json={
                        "records": [
                            {
                                "asset_id": asset,
                                "cve": "CVE-2099-1234",
                                "component": "example",
                                "severity": "critical",
                                "status": status,
                            }
                        ]
                    },
                )

            self.assertEqual(report("missing", "suspected").status_code, 400)
            for status in ("suspected", "suspected", "confirmed", "fixed"):
                self.assertEqual(report(key, status).status_code, 200)
        self.assertEqual(
            [r["status"] for r in self.state()["events"]],
            ["resolved", "firing", "firing"],
        )

    def test_project_override(self):
        worker.sync(lambda: prometheus.collect(vector(1)))
        row = next(a for a in self.state()["assets"] if a["kind"] == "prom")
        self.publish(id=row["id"], asset=dict(row, project="结算", category="交易"))
        self.post(
            "route", {"project": "结算", "category": "交易", "channels": ["telegram"]}
        )
        alert = dict(
            ALERT,
            labels=dict(
                ALERT["labels"],
                job=row["job"],
                instance=row["target"],
                project=row["project"],
            ),
        )
        self.assertEqual(self.webhook(alert).status_code, 200)
        e = self.state()["events"][0]
        self.assertEqual((e["project"], e["route"]), ("结算", "telegram"))

    def test_muting_and_long_group(self):
        self.post("route", {"project": "支付", "minutes": 10, "channels": ["telegram"]})
        self.webhook(ALERT)
        self.assertFalse(self.state()["deliveries"])
        self.post("route", {"project": "支付", "minutes": 0, "channels": ["telegram"]})
        self.webhook(
            ALERT,
            *[
                dict(
                    ALERT,
                    labels=dict(ALERT["labels"], instance=f"host-{i}.example.org"),
                )
                for i in range(80)
            ],
        )
        with database() as db:
            chunks = rows(db, "SELECT body FROM outbox ORDER BY id")
            self.assertGreater(len(chunks), 1)
            self.assertTrue(all(len(c["body"]) <= 800 for c in chunks))
            self.assertIn("实例数：81", chunks[0]["body"])

    def test_tcp_dns(self):
        self.allow.write_text("tcp example.org:443\ndns example.org\n")
        with (
            patch("socket.getaddrinfo", return_value=[ADDRESS]),
            patch("socket.socket") as sock,
        ):
            self.assertEqual(
                checks.check({"kind": "dns", "target": "example.org"})["ok"], 1
            )
            a = {"kind": "tcp", "target": "example.org:443"}
            self.assertEqual(checks.check(a)["ok"], 1)
            sock.return_value.__enter__.return_value.connect.side_effect = (
                TimeoutError()
            )
            self.assertIn("超时", checks.check(a)["error"])

    def test_multijob_scrape_failure_and_secrecy(self):
        def fetch(expr):
            if expr != prometheus.QUERIES["probes"]:
                return []
            return [
                {
                    "metric": {
                        "__name__": name,
                        "instance": "https://example.org/x?token=REDACTME",
                        "job": "http",
                        "project": project,
                    },
                    "value": [now(), str(value)],
                }
                for name, value in [("probe_success", 1), ("up", 0)]
                for project in ("a", "b")
            ]

        worker.sync(lambda: prometheus.collect(fetch))
        assets = self.state()["assets"]
        self.assertEqual(len(assets), 2)
        self.assertNotIn("REDACTME", dump(assets))
        self.assertTrue(all(a["ok"] is None for a in assets))


if __name__ == "__main__":
    unittest.main()
