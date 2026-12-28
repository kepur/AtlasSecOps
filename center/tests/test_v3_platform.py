"""v3 platform tests: assessment modules, AI assist, campaigns, config release, notify, exporter, APIs."""

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from test_center import HEAD, app, database, now, store

from atlasec.core import security
from atlasec.modules.ai_assist import audit as ai_audit, config as ai_config, provider as ai_provider, redactor, tasks as ai_tasks
from atlasec.modules.api_lab import diff as api_lab
from atlasec.modules.campaigns import engine as campaigns
from atlasec.modules.cdn_xff import cdn_catalog, origin_exposure, report as cdn_report, trust_boundary, xff_spoof_probe
from atlasec.modules.config_release import release as releases
from atlasec.modules.exporter import metrics as exporter
from atlasec.modules.monitors import net_probe, tls_probe
from atlasec.modules.notify import templates
from atlasec.modules.recon import discovery
from atlasec.modules.waf_nginx import cloud_armor


class AssessmentModuleTests(unittest.TestCase):
    def test_recon_catalog_and_classification(self):
        catalog = discovery.load_catalog()
        seeds = discovery.seed_paths(catalog, max_level=3)
        paths = {s["path"] for s in seeds}
        for required in ("/", "/api/", "/api/v1/", "/v1/api/", "/api/v3/", "/mini/", "/doc/", "/openapi.json"):
            self.assertIn(required, paths)
        self.assertTrue(any(p.startswith("/api/v3/") and p.count("/") >= 4 for p in paths))
        self.assertEqual(max(s["level"] for s in seeds), 3)
        subs = {s["host"] for s in discovery.subdomain_candidates("abc.example")}
        for prefix in ("api.", "doc.", "lb.", "origin.", "internal."):
            self.assertIn(prefix + "abc.example", subs)
        self.assertEqual(discovery.classify_response({"status": 200, "body": "login", "title": "Sign in"}, [])["kind"], "candidate_route")
        self.assertEqual(discovery.classify_response({"status": 200, "body": "Access Denied by WAF"}, [])["kind"], "blocked")
        self.assertEqual(discovery.classify_response({"status": 401, "body": ""}, [])["kind"], "login_page")
        self.assertEqual(discovery.classify_response({"status": 302, "location": "/login"}, [])["kind"], "login_page")
        soft = {"status": 200, "length": 120, "content_type": "text/html", "title": "Not Found", "body_hash": "h1"}
        self.assertEqual(discovery.classify_response(dict(soft), [soft])["kind"], "soft_404")
        root = {"status": 200, "length": 500, "content_type": "text/html", "title": "Home", "body_hash": "root"}
        self.assertEqual(discovery.classify_response(dict(root), [soft], root_signature=root)["kind"], "default_site")
        self.assertEqual(discovery.classify_response({"status": 404, "body": ""}, [])["kind"], "soft_404")
        self.assertEqual(discovery.classify_response({"status": 403, "body": ""}, [])["kind"], "restricted_candidate")

    def test_recon_discover_injected_client(self):
        calls = []

        def client(method, url):
            calls.append((method, url))
            path = url.split("shop.example.org", 1)[-1]
            if path in ("/api/", "/api/v1/", "/api/v3/", "/v1/api/", "/mini/", "/doc/"):
                return {"status": 200, "body": '{"ok":true}', "title": "", "content_type": "application/json", "length": 11, "body_hash": "api:" + path}
            return {"status": 404, "body": "not found", "title": "404", "content_type": "text/html", "length": 9}

        result = discovery.discover(client, "https://shop.example.org", max_level=1, max_requests=40)
        self.assertTrue(all(m == "GET" for m, _ in calls))
        self.assertEqual(result["auto_expanded"], False)
        kinds = {c["path"]: c["kind"] for c in result["candidates"]}
        self.assertEqual(kinds.get("/api/"), "candidate_route")
        self.assertEqual(kinds.get("/mini/"), "candidate_route")
        self.assertTrue(all(c["review_state"] == "unreviewed" for c in result["candidates"]))
        with self.assertRaises(ValueError):
            discovery.discover(client, "https://shop.example.org", methods=("POST",))
        with self.assertRaises(ValueError):
            discovery.discover(client, "https://user:pw@shop.example.org")
        limiter = discovery.RateLimiter(max_requests=2, window=60)
        self.assertTrue(limiter.allow(0))
        self.assertTrue(limiter.allow(1))
        self.assertFalse(limiter.allow(2))

    def test_cdn_xff_catalog_and_boundary(self):
        with self.assertRaises(cdn_catalog.CatalogError):
            cdn_catalog.validate_source_url("cloudflare", "https://evil.example/ips")
        with self.assertRaises(cdn_catalog.CatalogError):
            cdn_catalog.validate_source_url("cloudflare", "http://www.cloudflare.com/ips-v4")
        with self.assertRaises(cdn_catalog.CatalogError):
            cdn_catalog.validate_cidrs(["10.0.0.0/8"])
        record = cdn_catalog.build_catalog_record(
            "cloudflare", cdn_catalog.official_source("cloudflare"), ["173.245.48.0/20", "104.16.0.0/13"], fetched_at=100, expires_at=200
        )
        self.assertTrue(record["digest"].startswith("sha256:"))
        self.assertEqual(cdn_catalog.active_catalog([record], now_ts=150)[0]["vendor"], "cloudflare")
        self.assertEqual(cdn_catalog.active_catalog([record], now_ts=250), [])
        self.assertEqual(cdn_catalog.classify_ip("104.16.1.1", [record], now_ts=150)["kind"], "cdn_node")
        self.assertEqual(cdn_catalog.classify_ip("10.1.1.1", [record], now_ts=150)["kind"], "internal")
        self.assertEqual(cdn_catalog.classify_ip("8.8.8.8", [record], now_ts=150)["kind"], "public_origin_or_other")
        self.assertEqual(cdn_catalog.classify_ip("bad", [record], now_ts=150)["kind"], "invalid")

        internal = origin_exposure.assess_origin_exposure(
            [{"source": "host_binding", "host": "origin.example", "addresses": ["10.0.0.5"], "note": "internal lb"}]
        )
        self.assertEqual(internal["conclusion"], "origin_isolation_candidate")
        self.assertTrue(internal["stop"])
        self.assertNotIn("10.0.0.5", json.dumps(internal))
        direct = origin_exposure.assess_origin_exposure(
            [{"source": "host_binding", "host": "abc.example", "addresses": ["8.8.8.8"], "status": 200, "edge_body_hash": "e", "origin_body_hash": "o"}]
        )
        self.assertEqual(direct["conclusion"], "origin_exposure_candidate")
        none = origin_exposure.assess_origin_exposure([])
        self.assertEqual(none["conclusion"], "no_evidence")

        spoof = xff_spoof_probe.evaluate_forwarded_trust(
            ["10.0.0.0/8"],
            [{"peer": "198.51.100.7", "injected": "10.9.9.9", "app_client": "10.9.9.9"}],
        )
        self.assertEqual(spoof["conclusion"], "xff_spoofable")
        self.assertTrue(spoof["stop_on_divergence"])
        trusted = xff_spoof_probe.evaluate_forwarded_trust(
            ["10.0.0.0/8"], [{"peer": "10.0.0.2", "injected": "10.9.9.9", "app_client": "10.9.9.9"}]
        )
        self.assertEqual(trusted["conclusion"], "not_spoofable")
        missing = xff_spoof_probe.evaluate_forwarded_trust(["10.0.0.0/8"], [{"peer": "198.51.100.7", "injected": "10.9.9.9"}])
        self.assertEqual(missing["conclusion"], "needs_evidence")
        self.assertEqual(xff_spoof_probe.evaluate_forwarded_trust([], [])["conclusion"], "not_tested")

        policy = trust_boundary.assess_real_ip_policy(
            "set_real_ip_from 0.0.0.0/0; real_ip_header X-Forwarded-For;", expected_networks=["173.245.48.0/20"]
        )
        self.assertIn("overly_broad_trust", policy["issues"])
        good_policy = trust_boundary.assess_real_ip_policy(
            "set_real_ip_from 173.245.48.0/20;\nreal_ip_header CF-Connecting-IP;", expected_networks=["173.245.48.0/20"]
        )
        self.assertTrue(good_policy["ok"], good_policy["issues"])

        boundary = trust_boundary.assess_trust_boundary(direct, spoof)
        self.assertEqual(boundary["conclusion"], "inferred")
        self.assertFalse(boundary["stop"])
        stopped = trust_boundary.assess_trust_boundary(internal, spoof)
        self.assertEqual(stopped["conclusion"], "needs_authorization")
        self.assertTrue(stopped["stop"])
        self.assertEqual(trust_boundary.assess_trust_boundary(none, missing)["conclusion"], "not_tested")

        report = cdn_report.build_report(
            "abc.example", internal, spoof, stopped, generated_at=1
        )
        blob = json.dumps(report, ensure_ascii=False)
        for phrase in cdn_report.FORBIDDEN_PHRASES:
            self.assertNotIn(phrase, blob)
        self.assertTrue(report["sanitized"])
        cleaned = cdn_report._clean_text("已进入内网 198.51.100.7")
        self.assertNotIn("已进入内网", cleaned)
        self.assertNotIn("198.51.100.7", cleaned)

    def test_cloud_armor_matrix(self):
        matrix = cloud_armor.load_matrix()
        ids = [c["id"] for c in matrix["cases"]]
        full = {cid: "block" for cid in ids}
        full["CRS-BENIGN-001"] = "allow"
        full["CRS-BENIGN-002"] = "allow"
        result = cloud_armor.evaluate_matrix(full)
        self.assertTrue(result["complete"])
        self.assertEqual(result["counts"], {"pass": len(ids)})
        partial = {"CRS-SQLI-001": "block", "CRS-BENIGN-001": "block"}
        out = cloud_armor.evaluate_matrix(partial)
        self.assertFalse(out["complete"])
        states = {r["id"]: r["state"] for r in out["results"]}
        self.assertEqual(states["CRS-SQLI-001"], "pass")
        self.assertEqual(states["CRS-BENIGN-001"], "fail")
        self.assertEqual(states["CRS-XSS-001"], "needs_evidence")
        old = {cid: "block" for cid in ids}
        old.update({"CRS-BENIGN-001": "allow", "CRS-BENIGN-002": "allow"})
        new = dict(old, **{"CRS-SQLI-001": "log", "CRS-XSS-001": "block"})
        diff = cloud_armor.compare_versions(old, new)
        self.assertIn("CRS-SQLI-001", diff["regressions"])
        self.assertEqual(diff["gains"], [])
        self.assertEqual(diff["crs_4_22"]["counts"].get("regression", 0) >= 1, True)

    def test_monitors(self):
        dual = net_probe.evaluate_dual_stack(
            [
                {"family": "ipv4", "address": "203.0.113.5", "ok": True, "latency_ms": 12},
                {"family": "ipv6", "address": "2001:db8::5", "ok": False, "error": "timeout"},
            ]
        )
        self.assertEqual(dual["state"], "single_stack_only")
        self.assertIn("ipv6_unreachable", dual["issues"])
        self.assertNotIn("203.0.113.5", json.dumps(dual))
        self.assertEqual(net_probe.evaluate_dual_stack([])["state"], "not_tested")
        self.assertEqual(net_probe.evaluate_dual_stack([{"family": "ipv4", "ok": True}, {"family": "ipv6", "ok": True}])["state"], "dual_stack_ok")
        dns = net_probe.diff_dns({"A": ["203.0.113.5"]}, {"A": ["203.0.113.6"], "AAAA": ["2001:db8::5"]})
        self.assertTrue(dns["changed"])
        self.assertEqual(len(dns["changes"]), 2)
        self.assertFalse(net_probe.diff_dns({"A": ["1"]}, {"A": ["1"]})["changed"])
        icmp = net_probe.evaluate_icmp([{"ok": True, "rtt_ms": 10}, {"ok": False}, {"ok": False}])
        self.assertEqual(icmp["state"], "packet_loss")
        self.assertEqual(net_probe.evaluate_icmp([{"ok": True, "rtt_ms": 10}, {"ok": True, "rtt_ms": 20}])["rtt_avg"], 15.0)
        self.assertEqual(net_probe.evaluate_icmp([{"ok": False}])["state"], "unreachable")

        ts = 1_800_000_000
        cert = {"subject_cn": "shop.example.org", "san": ["shop.example.org", "*.api.example.org"], "not_after": ts + 40 * 86400, "chain_trusted": True, "ocsp": "good", "fingerprint": "f1"}
        ok = tls_probe.evaluate_certificate(cert, ts, expected_host="shop.example.org")
        self.assertEqual(ok["state"], "ok")
        self.assertEqual(ok["days_left"], 40)
        wild = tls_probe.evaluate_certificate(cert, ts, expected_host="v2.api.example.org")
        self.assertTrue(wild["host_match"]["matched"])
        mismatch = tls_probe.evaluate_certificate(cert, ts, expected_host="evil.example.org")
        self.assertEqual(mismatch["state"], "failed")
        self.assertIn("name_mismatch", mismatch["issues"])
        ip_cert = tls_probe.evaluate_certificate({"san": ["203.0.113.5"], "not_after": ts + 86400 * 10, "chain_trusted": True}, ts, expected_host="203.0.113.5")
        self.assertEqual(ip_cert["state"], "failed")
        expired = tls_probe.evaluate_certificate({"san": ["shop.example.org"], "not_after": ts - 10, "chain_trusted": True}, ts, expected_host="shop.example.org")
        self.assertIn("expired", expired["issues"])
        untrusted = tls_probe.evaluate_certificate({"san": ["shop.example.org"], "not_after": ts + 86400 * 90, "chain_trusted": False, "ocsp": "revoked"}, ts)
        self.assertEqual(untrusted["state"], "failed")
        renewal = tls_probe.evaluate_certificate(dict(cert, not_after=ts + 86400 * 200, fingerprint="f2"), ts, previous=cert)
        self.assertTrue(renewal["renewal"]["renewed"])
        stale = tls_probe.evaluate_certificate(dict(cert, not_after=ts + 86400 * 20), ts, previous=dict(cert, not_after=ts + 86400 * 20))
        self.assertIn("renewal_not_detected", stale["issues"])
        self.assertEqual(tls_probe.evaluate_certificate(None, ts)["state"], "needs_evidence")

    def test_api_lab_and_notify_and_exporter(self):
        res = api_lab.assess_api_lab(
            [
                {"resource": "/api/orders/1", "role_a": {"status": 200, "length": 100, "content_hash": "h1"}, "role_b": {"status": 403, "length": 0}},
                {"resource": "/api/orders/2", "role_a": {"status": 200, "length": 100, "content_hash": "h2"}, "role_b": {"status": 200, "length": 100, "content_hash": "h2"}},
                {"resource": "/api/orders/3", "role_a": {"status": 401, "authenticated": False}, "role_b": {"status": 200}},
                {"resource": "/api/orders/4", "role_a": {"status": 200, "length": 50, "content_hash": "h3", "body_excerpt": "secret-token"}, "role_b": {"status": 200, "length": 50, "content_hash": "h3", "body_excerpt": "nothing"}},
            ],
            sensitive_markers=["secret-token"],
        )
        self.assertEqual(res["summary"]["total"], 4)
        self.assertGreaterEqual(res["summary"]["observed_differential"], 2)
        self.assertEqual(res["summary"]["needs_evidence"], 1)
        self.assertEqual(res["verification_state"], "observed")
        self.assertEqual(api_lab.compare_identities({"status": 200, "content_hash": "h"}, {"status": 200, "content_hash": "h"}, "/x")["conclusion"], "no_differential")
        self.assertEqual(api_lab.compare_identities({"status": 200}, {"status": 200}, "/x")["conclusion"], "needs_evidence")
        methods = api_lab.evaluate_method_permissions("viewer", {"GET": {"status": 200}, "DELETE": {"status": 200}, "OPTIONS": {"status": 200, "allow_header": "GET, DELETE, TRACE"}})
        self.assertTrue(methods["risky"])
        sessions = api_lab.evaluate_session_controls([{"name": "cookie", "kind": "cookie_flags", "ok": False}, {"name": "x", "kind": "bad", "ok": True}])
        self.assertEqual(sessions["conclusion"], "issues_observed")
        self.assertEqual(len(sessions["issues"]), 1)
        self.assertEqual(api_lab.evaluate_session_controls([])["conclusion"], "not_tested")

        event = {
            "project": "收银台",
            "asset": "api.abc.example",
            "type": "SQLi(CWE-89)",
            "severity": "warning",
            "status": "confirmed",
            "detected_at": 1_800_000_000,
            "resolved_at": 1_800_003_600,
            "duration": 3600,
            "evidence": "token=abc 198.51.100.7",
            "retest_id": "RT-1",
        }
        wa = templates.format_alert(event, "whatsapp")
        tg = templates.format_alert(event, "telegram")
        self.assertIn("发现", wa)
        self.assertIn("详见后台", wa)
        self.assertIn("结束时间", tg)
        self.assertIn("1小时0分", tg)
        self.assertNotIn("abc", tg.replace("abc.example", ""))
        self.assertNotIn("198.51.100.7", tg)
        ongoing = templates.alert_event({"ts": 1_800_000_000})
        self.assertEqual(ongoing["resolved_at"], 0)
        self.assertEqual(templates.format_alert({"ts": 1_800_000_000}, "telegram").count("进行中"), 1)
        weekly_rows = [
            {"asset": "api.abc.example", "type": "SQLi", "status": "confirmed", "severity": "warning"},
            {"asset": "doc.abc.example", "type": "暴露面", "status": "fixed", "severity": "info"},
        ]
        simple = templates.weekly_report(weekly_rows, 1_800_000_000, 1_800_604_800, mode="simple", channel="whatsapp")
        self.assertIn("新增2", simple)
        complex_text = templates.weekly_report(weekly_rows, 1_800_000_000, 1_800_604_800, mode="complex", channel="telegram", previous_rows=[weekly_rows[0]])
        self.assertIn("较上周", complex_text)
        self.assertIn("按类型", complex_text)
        with self.assertRaises(ValueError):
            templates.weekly_report([], 0, 1, mode="weird")

        for channel in ("signal", "mail"):
            with self.assertRaises(ValueError):
                templates.format_alert({}, channel=channel)
            with self.assertRaises(ValueError):
                templates.weekly_report([], 0, 1, channel=channel)

    def test_exporter_and_ai_helpers(self):
        import sqlite3

        db = sqlite3.connect(":memory:")
        db.row_factory = sqlite3.Row
        security.ensure_schema(db)
        db.executescript((store.ROOT / "schema.sql").read_text())
        text = exporter.render_metrics(db)
        self.assertIn("atlas_scrape_timestamp_seconds", text)
        self.assertIn("atlas_campaigns_total", text)
        self.assertIn("atlas_xff_evidence_total", text)
        self.assertIn("# TYPE atlas_authorizations_active gauge", text)

        cleaned, digest = redactor.sanitize_payload(
            {"finding": "x", "cookie": "s=1", "nested": {"authorization": "Bearer z", "ip": "198.51.100.7", "path": "/a?secret=1"}}
        )
        self.assertNotIn("cookie", cleaned)
        self.assertNotIn("authorization", cleaned["nested"])
        self.assertNotIn("ip", cleaned["nested"])
        self.assertNotIn("secret=1", cleaned["nested"]["path"])
        self.assertEqual(len(digest), 64)
        with self.assertRaises(ValueError):
            redactor.sanitize_payload(["not", "dict"])

        with self.assertRaises(ai_config.AIConfigError):
            ai_config.validate_base_url("openai_compatible", "http://api.example.com/v1", True)
        self.assertEqual(
            ai_config.validate_base_url("local", "http://127.0.0.1:9000/v1", False),
            "http://127.0.0.1:9000/v1",
        )
        self.assertEqual(ai_config.validate_base_url("openai_compatible", "https://api.example.com/v1", True), "https://api.example.com/v1")
        with self.assertRaises(ai_config.AIConfigError):
            ai_config.validate_base_url("local", "http://10.0.0.5:9000", False)
        with self.assertRaises(ai_config.AIConfigError):
            ai_config.validate_base_url("local", "https://user:pw@example.com", True)

        cfg = {"enabled": True, "provider": "openai_compatible", "base_url": "https://api.example.com/v1", "model": "m1", "api_key": "sk-secret-1234", "budget_tokens": 100}
        req = ai_provider.build_request(cfg, [{"role": "user", "content": "hi"}])
        self.assertTrue(req["url"].endswith("/chat/completions"))
        self.assertEqual(req["headers"]["Authorization"], "Bearer sk-secret-1234")
        with self.assertRaises(ai_provider.AIError):
            ai_provider.build_request(dict(cfg, enabled=False), [{"role": "user", "content": "hi"}])
        self.assertEqual(ai_provider.parse_json_output('```json\n{"a":1}\n```'), {"a": 1})
        for bad in ("not json", "[1,2]", "{} trailing", '{"a":1} extra'):
            with self.assertRaises(ai_provider.AIError):
                ai_provider.parse_json_output(bad)
        response = {"choices": [{"message": {"content": '{"summary":"ok"}'}}], "usage": {"total_tokens": 30}}
        data, tokens, _ = ai_provider.call(cfg, [{"role": "user", "content": "hi"}], lambda r: response, spent_tokens=0)
        self.assertEqual(data, {"summary": "ok"})
        self.assertEqual(tokens, 30)
        with self.assertRaises(ai_provider.AIError):
            ai_provider.call(cfg, [{"role": "user", "content": "hi"}], lambda r: response, spent_tokens=100)
        with self.assertRaises(ai_provider.AIError):
            ai_provider.call(dict(cfg, budget_tokens=20), [{"role": "user", "content": "hi"}], lambda r: response, spent_tokens=0)
        with self.assertRaises(ai_provider.AIError):
            ai_provider.call(cfg, [{"role": "user", "content": "hi"}], None)
        validated = ai_tasks.validate_output("triage", {"summary": "s", "priority": "high", "status": "made_up", "rationale": "r", "payload": "rm -rf /"})
        self.assertEqual(validated["status"], "needs_review")
        self.assertNotIn("payload", validated)
        with self.assertRaises(ai_tasks.TaskError):
            ai_tasks.validate_output("triage", {"summary": "s"})
        self.assertEqual(ai_tasks.template_hash("triage"), ai_tasks.template_hash("triage"))


class ApiV3Tests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.enterContext(patch.dict(os.environ, ATLAS_LIVE="0", PROM_URL="", TRUSTED_PROXIES=""))
        self.enterContext(patch.object(store, "STATE", Path(tmp.name)))
        self.enterContext(patch.object(store, "DB", Path(tmp.name) / "v3.sqlite"))
        store.init()
        self.c = app.test_client()
        with database(True) as db:
            for user, role in (
                ("admin", "admin"),
                ("viewer", "viewer"),
                ("security_analyst", "security_analyst"),
                ("approver", "approver"),
                ("operator", "operator"),
            ):
                db.execute("INSERT INTO sessions VALUES(?,?,?,?)", (store.digest(user), user, role, now() + 3600))

    def call(self, user, method, path, data=None):
        self.c.set_cookie("atlas", user)
        if method == "GET":
            return self.c.get("/api/" + path)
        return self.c.post("/api/" + path, json=data if data is not None else {}, headers=HEAD)

    def make_auth(self, auth_id="AUTH-P", env="production", targets=None, project="p1"):
        r = self.call(
            "admin",
            "POST",
            "authorizations",
            {
                "id": auth_id,
                "project": project,
                "targets": targets or ["shop.example.org"],
                "environment": env,
                "written_ref": "WO-2026-1",
                "approved_by": "bob",
                "expires_at": now() + 3600,
            },
        )
        self.assertEqual(r.status_code, 200, r.data)
        return r.json

    def test_overview_and_rbac(self):
        r = self.call("viewer", "GET", "v3/overview")
        self.assertEqual(r.status_code, 200)
        data = r.json
        self.assertEqual(data["schema_version"], 19)
        self.assertEqual(len(data["tools"]), 22)
        self.assertEqual(data["registry"]["tools"], 22)
        self.assertGreaterEqual(data["cve"]["count"], 1)
        self.assertTrue(data["cve"]["integrity"]["ok"])
        self.assertTrue(data["chains"])
        self.assertEqual(data["permissions"], ["auth:read", "campaign:read", "pentest:read"])
        self.assertNotIn("api_key", json.dumps(data))
        # viewer cannot create authorizations or campaigns
        self.assertEqual(self.call("viewer", "POST", "authorizations", {}).status_code, 403)
        self.assertEqual(self.call("viewer", "POST", "campaigns", {}).status_code, 403)
        # security_analyst cannot create authorizations (admin only)
        self.assertEqual(self.call("security_analyst", "POST", "authorizations", {}).status_code, 403)
        # approver cannot create campaigns
        self.assertEqual(self.call("approver", "POST", "campaigns", {}).status_code, 403)
        # unauthenticated is rejected
        self.c.delete_cookie("atlas")
        self.assertEqual(self.c.get("/api/v3/overview").status_code, 401)

    def test_authorization_ledger_and_l3_api(self):
        item = self.make_auth()
        self.assertEqual(item["targets"], ["shop.example.org"])
        self.assertEqual(len(self.call("viewer", "GET", "authorizations").json["items"]), 1)
        # self-approval rejected
        bad = self.call(
            "admin",
            "POST",
            "authorizations",
            {
                "id": "AUTH-X",
                "project": "p1",
                "targets": ["shop.example.org"],
                "environment": "production",
                "written_ref": "WO",
                "approved_by": "admin",
                "expires_at": now() + 3600,
            },
        )
        self.assertEqual(bad.status_code, 400)
        self.assertIn("自批", bad.json["error"])
        lab = self.make_auth("AUTH-LAB", env="lab", targets=["127.0.0.1"])
        self.assertEqual(lab["environment"], "lab")
        req = self.call("security_analyst", "POST", "l3/request", {"authorization_id": "AUTH-LAB", "target": "127.0.0.1", "action": "poc"})
        self.assertEqual(req.status_code, 200, req.data)
        rid = req.json["id"]
        self.assertEqual(self.call("security_analyst", "POST", "l3/decide", {"id": rid, "approve": True}).status_code, 403)
        self.assertEqual(self.call("approver", "POST", "l3/decide", {"id": rid, "approve": True}).status_code, 200)
        self.assertEqual(self.call("approver", "POST", "l3/decide", {"id": rid, "approve": True}).status_code, 200)
        self.assertEqual(self.call("admin", "POST", "l3/decide", {"id": rid, "approve": True}).status_code, 200)
        overview = self.call("viewer", "GET", "v3/overview").json
        self.assertEqual(overview["l3_requests"][0]["state"], "approved")
        self.assertEqual(overview["l3_requests"][0]["approvers"], 2)
        rev = self.call("admin", "POST", "authorizations/revoke", {"id": "AUTH-P"})
        self.assertTrue(rev.json["ok"])
        self.assertEqual(len(self.call("viewer", "GET", "v3/overview").json["authorizations"]), 1)

    def test_offline_replay_scope_history_and_validation(self):
        endpoint = "cve-poc/chains/replay"
        with database(True) as db:
            db.execute("UPDATE revisions SET body=?", (json.dumps({"a-1": {"project": "test", "target": "site.example"}}),))
            db.execute("""INSERT INTO baseline_scans(asset_id,project,target,state,ts,fail,warn,passed)
                          VALUES('a-1','test','site.example','done',1,1,0,2),
                          ('a-1','other','site.example','done',2,0,0,2)""")
            db.execute("""INSERT INTO scanner_findings(asset_id,project,target,engine,status,last_seen,reviewed_ts)
                          VALUES('a-1','test','site.example','zap','confirmed',3,4)""")
            db.execute("INSERT INTO intel(ref,updated) VALUES('CVE-2016-2183',1)")
            db.execute("""INSERT INTO exposure VALUES('CVE-2016-2183','a-1','sample','test','site.example',
                          'confirmed','warning','sensitive note','',2)""")
        payload = {"asset_id": "a-1", "steps": ["report/zap", "baseline", "CVE-2016-2183"]}
        self.assertEqual(self.call("viewer", "POST", endpoint, payload).status_code, 403)
        for change in ({"asset_id": "unknown"}, {"steps": ["baseline"]}, {"steps": ["baseline"] * 2},
                       {"steps": ["unknown", "baseline"]}, {"target": "other"}, {"step_states": {}},
                       {"chain_id": "other"}, {"steps": [[], {}]}):
            self.assertEqual(self.call("admin", "POST", endpoint, {**payload, **change}).status_code, 400)
        first = self.call("security_analyst", "POST", endpoint, payload)
        self.assertEqual(first.status_code, 200, first.data)
        self.assertEqual(first.json["conclusion"], "observed")
        self.assertEqual([s["ref"] for s in first.json["steps"]], payload["steps"])
        self.assertFalse(first.json["auto_executed"])
        self.assertNotIn("sensitive note", first.get_data(as_text=True))
        with database(True) as db:
            db.execute("UPDATE exposure SET status='fixed'")
        second = self.call("admin", "POST", endpoint, {"previous_id": 1}).json
        self.assertEqual(second["previous_id"], 1)
        self.assertEqual(second["steps"][-1]["previous_state"], "observed")
        self.assertEqual(second["steps"][-1]["state"], "not_reproduced")
        for prev in ({"previous_id": 999}, {"previous_id": 1, **payload}):
            self.assertEqual(self.call("admin", "POST", endpoint, prev).status_code, 400)
        self.assertEqual(second["conclusion"], "not_reproduced")
        self.assertEqual(second["blockers"], ["CVE-2016-2183"])
        self.assertEqual(self.call("viewer", "GET", endpoint + "/1").json, first.json)
        self.assertEqual(self.call("viewer", "GET", endpoint + "/999").status_code, 404)
        self.assertEqual(len(self.call("viewer", "GET", "v3/overview").json["replays"]), 2)
        preset = {"asset_id": "a-1", "chain_id": "CHAIN-ORIGIN-RCE-001"}
        result = self.call("admin", "POST", endpoint, preset).json
        self.assertEqual(result["steps"][0]["state"], "not_tested")
        assessment = {"asset_id": "a-1", "asset": "site.example",
                      "origin_observations": [{"host": "site.example", "addresses": ["10.0.0.1"]}]}
        bad = self.call("admin", "POST", "cdn-xff/assess", dict(assessment, asset="elsewhere"))
        self.assertEqual(bad.status_code, 400)
        self.assertEqual(self.call("admin", "POST", "cdn-xff/assess", assessment).status_code, 200)
        result = self.call("admin", "POST", endpoint, preset).json
        self.assertEqual(result["conclusion"], "needs_authorization")
        self.assertEqual(result["steps"][0]["evidence_refs"], ["boundary:1"])
        with database() as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM scanner_tasks").fetchone()[0], 0)
            self.assertEqual(db.execute("SELECT COUNT(*) FROM outbox").fetchone()[0], 0)
            self.assertEqual(db.execute("SELECT COUNT(*) FROM audit WHERE action LIKE '离线组合回放%'").fetchone()[0], 4)

    def test_lab_report_scope_review_and_evidence(self):
        self.make_auth("AUTH-L", "lab", ["lab.internal:8443"])
        self.make_auth()
        url = "cve-poc/lab/"
        with database(True) as db:
            db.execute("INSERT INTO intel(ref,updated) VALUES('CVE-2026-12345',1)")
        refs = ["CVE-2016-2183", "CVE-2026-12345"]
        scope = {"target": "lab.internal:8443", "authorization_id": "AUTH-L"}
        base = dict(scope, steps=refs, confirmed=True)
        for actor in ("security_analyst", "operator", "approver", "viewer"):
            self.assertEqual(self.call(actor, "POST", url+"start", base).status_code, 403)
        for change in ({"confirmed": False}, {"steps": refs*2}, {"steps": ["CVE-2000-2222"]},
                       {"target": "lab.internal"}, {"target": "shop.example.org", "authorization_id": "AUTH-P"},
                       {"step_states": {}}, {"target": "wrong.internal:8443"}):
            self.assertEqual(self.call("admin", "POST", url+"start", {**base, **change}).status_code, 400)
        empty = self.call("admin", "POST", url+"start", base).json
        self.assertEqual(empty["state"], "needs_evidence")
        self.assertFalse(empty["snapshot"]["auto_executed"])
        report = dict(scope, project="p1", report_id="lab-1", steps=[
            dict(ref=refs[0], source="row-1", note="test token=hidden", state="observed"),
            dict(ref=refs[1], source="row-2", note="uncertain", state="inferred")])
        for change in ({"project": "another"}, {"target": "other.internal"}, {"steps": [None]},
                       {"steps": [dict(report["steps"][0], state="confirmed")]},
                       {"steps": [dict(report["steps"][0], ref="sqli")]}, {"steps": report["steps"][:1]*2}):
            r = self.call("admin", "POST", url+"start", dict(base, report={**report, **change}))
            self.assertEqual(r.status_code, 400, r.data)
        r = self.call("admin", "POST", url+"start", dict(base, report=report, previous_id=empty["id"]))
        self.assertEqual(r.status_code, 200, r.data)
        self.assertNotIn("hidden", r.get_data(as_text=True))
        item = r.json
        self.assertEqual(item["state"], "pending_review")
        self.assertIsNone(item["review"])
        review = dict(id=item["id"], decision="reviewed", confirmed_refs=[refs[0]], note="manual")
        self.assertEqual(self.call("viewer", "POST", url+"review", review).status_code, 403)
        for change in ({"confirmed_refs": refs}, {"decision": "dismissed"}, {"id": empty["id"]}, {"note": ""}):
            self.assertEqual(self.call("approver", "POST", url+"review", {**review, **change}).status_code, 400)
        result = self.call("approver", "POST", url+"review", review)
        self.assertEqual(result.status_code, 200, result.data)
        self.assertEqual(result.json["review"]["confirmed_refs"], refs[:1])
        self.assertEqual(result.json["reviewer"], "approver")
        self.assertEqual(result.json["snapshot"], item["snapshot"])
        self.assertEqual(self.call("admin", "POST", url+"review", review).status_code, 400)
        self.assertEqual(self.call("viewer", "GET", url+str(item["id"])).json, result.json)
        with database() as db:
            for table in ("exposure", "lab_runs", "scanner_tasks", "outbox"):
                self.assertEqual(db.execute("SELECT COUNT(*) FROM "+table).fetchone()[0], 0)

    def test_lab_presets_and_revocation(self):
        self.make_auth("AUTH-L", "lab", ["lab.internal"])
        url = "cve-poc/lab/"
        base = dict(confirmed=True, target="lab.internal", authorization_id="AUTH-L")
        data = self.call("admin", "GET", "v3/overview").json
        presets = data["lab_presets"] + data["chains"]
        self.assertEqual(len({tuple(c["steps"]) for c in presets}), len(presets))
        self.assertGreaterEqual(len(presets), 7)
        for c in presets:
            r = self.call("admin", "POST", url+"start", dict(base, chain_id=c["id"]))
            self.assertEqual(r.status_code, 200, r.data)
            self.assertEqual([s["ref"] for s in r.json["snapshot"]["steps"]], c["steps"])
            self.assertEqual(r.json["state"], "needs_evidence")
        ref = "CVE-2016-2183"
        with database(True) as db:
            db.execute("UPDATE revisions SET body=?", (json.dumps({"a-1": {"project": "p1",
                        "target": "https://lab.internal/", "env": "lab"}}),))
            db.execute("INSERT INTO intel(ref,updated) VALUES(?,1)", (ref,))
            db.execute("""INSERT INTO exposure VALUES(?,'a-1','sample','p1','https://lab.internal/',
                          'confirmed','warning','sensitive note','',2)""", (ref,))
        record = self.call("admin", "POST", url+"start", dict(base, steps=[ref])).json
        self.assertEqual(record["state"], "pending_review")
        self.assertEqual(record["snapshot"]["steps"][0]["origin"], "inventory")
        with database(True) as db:
            db.execute("UPDATE authorizations SET revoked=1")
        review = dict(id=record["id"], decision="reviewed", confirmed_refs=[ref], note="manual")
        self.assertEqual(self.call("admin", "POST", url+"review", review).status_code, 400)
        self.assertEqual(self.call("admin", "POST", url+"start", dict(base, steps=[ref])).status_code, 400)

    def test_lab_supplement_keeps_source_and_exact_category(self):
        self.make_auth("AUTH-L", "lab", ["demo.internal"])
        url = "cve-poc/lab/"
        scope = dict(authorization_id="AUTH-L", target="demo.internal")
        base = dict(scope, confirmed=True, chain_id="pair-xss-sqli")
        with database(True) as db:
            db.execute("UPDATE revisions SET body=?", (json.dumps({"a-1": {"project": "p1",
                        "target": "demo.internal", "env": "lab"}}),))
            db.execute("""INSERT INTO scanner_findings(asset_id,project,target,engine,category,status,last_seen,reviewed_ts)
                          VALUES('a-1','p1','demo.internal','zap','XSS','confirmed',3,4),
                                ('a-1','other','demo.internal','zap','SQL 注入','confirmed',3,4)""")
        first = self.call("admin", "POST", url+"start", base).json
        self.assertEqual([s["state"] for s in first["snapshot"]["steps"]], ["observed", "not_tested"])
        r = self.call("admin", "POST", url+"review",
                      dict(id=first["id"], decision="reviewed", confirmed_refs=["xss"], note="test"))
        self.assertEqual(r.status_code, 400)
        report = dict(scope, report_id="report-a", project="p1", steps=[
            dict(ref="sqli", state="inferred", note="first report", source="row-1")])
        second = self.call("admin", "POST", url+"start", dict(base, previous_id=first["id"], report=report)).json
        self.assertEqual(second["snapshot"]["steps"][1]["report_id"], "report-a")
        report.update(report_id="report-b", steps=[
            dict(ref="xss", state="not_reproduced", note="second report", source="row-2")])
        third = self.call("admin", "POST", url+"start", dict(base, previous_id=second["id"], report=report)).json
        self.assertEqual([s["report_id"] for s in third["snapshot"]["steps"]], ["report-b", "report-a"])
        self.assertEqual(self.call("viewer", "GET", url+str(first["id"])).json, first)

    def test_invalid_catalog_does_not_break_overview(self):
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, ATLAS_CVE_CHAINS=tmp, ATLAS_CVE_POC=tmp):
            Path(tmp, "bad.yml").write_text("id: BAD\ntitle: test\nsteps: [{ref: abc}]\nevaluation: [wrong]")
            Path(tmp, "_index.yml").write_text("cves: [")
            r = self.call("viewer", "GET", "v3/overview")
            self.assertEqual(r.status_code, 200, r.data)
            self.assertTrue(r.json["chain_errors"])
            self.assertFalse(r.json["cve"]["integrity"]["ok"])
        chain = self.call("viewer", "GET", "cve-poc/chains").json["chains"][0]
        r = self.call("admin", "POST", "cve-poc/chains/evaluate", {
            "chain_id": chain["id"], "step_states": {chain["steps"][0]["ref"]: [1]}})
        self.assertEqual(r.status_code, 400)

    def test_scanner_cve_and_chain_api(self):
        self.make_auth()
        reg = self.call("viewer", "GET", "scanner/registry").json
        self.assertEqual(len(reg["tools"]), 22)
        self.assertEqual(reg["audit"]["invalid_capabilities"], [])
        plan = self.call(
            "security_analyst",
            "POST",
            "scanner/plan",
            {
                "project": "p1",
                "asset_id": "a-1",
                "target": "https://shop.example.org",
                "capability": "cve_candidates",
                "engine": "nuclei",
                "profile": "cve-detect",
                "gate": "L2",
                "authorization_id": "AUTH-P",
            },
        )
        self.assertEqual(plan.status_code, 200, plan.data)
        # Unverified placeholder registry pins are fail-closed.
        self.assertFalse(plan.json["plan"]["allowed"])
        self.assertEqual(plan.json["state"], "rejected")
        self.assertIn("engine_artifact_unverified", plan.json["plan"]["reasons"])
        self.assertEqual(self.call("viewer", "POST", "scanner/plan", {}).status_code, 403)

        cves = self.call("viewer", "GET", "cve-poc").json
        self.assertTrue(cves["integrity"]["ok"])
        self.assertEqual(cves["cves"][0]["id"], "CVE-2016-2183")
        denied = self.call("security_analyst", "POST", "cve-poc/plan", {"cve_id": "CVE-2016-2183", "target": "shop.example.org", "mode": "detect"})
        self.assertEqual(denied.status_code, 200)
        self.assertFalse(denied.json["allowed"])
        allowed = self.call(
            "security_analyst",
            "POST",
            "cve-poc/plan",
            {"cve_id": "CVE-2016-2183", "project": "p1", "target": "shop.example.org", "mode": "detect", "authorization_id": "AUTH-P"},
        )
        self.assertTrue(allowed.json["allowed"])
        self.assertEqual(allowed.json["gate"], "L2")
        chains = self.call("viewer", "GET", "cve-poc/chains").json["chains"]
        cid = chains[0]["id"]
        refs = [s["ref"] for s in chains[0]["steps"]]
        evaluated = self.call(
            "security_analyst",
            "POST",
            "cve-poc/chains/evaluate",
            {"chain_id": cid, "step_states": {ref: {"state": "observed", "evidence_refs": ["lab:1"]} for ref in refs}},
        )
        self.assertEqual(evaluated.status_code, 200)
        self.assertEqual(evaluated.json["conclusion"], "observed")
        self.assertFalse(evaluated.json["auto_executed"])
        self.assertEqual(len(evaluated.json["graph"]["nodes"]), len(refs))

    def test_recon_cdn_catalog_and_assess_api(self):
        recon = self.call("security_analyst", "POST", "recon/discover", {"project": "p1", "target": "shop.example.org", "max_level": 2})
        self.assertEqual(recon.status_code, 200)
        self.assertTrue(any(s["path"] == "/api/" for s in recon.json["seeds"]))
        self.assertTrue(any(s["host"] == "api.shop.example.org" for s in recon.json["subdomains"]))
        self.assertFalse(recon.json["auto_expanded"])
        soft = {"status": 200, "length": 50, "content_type": "text/html", "title": "404", "body_hash": "soft"}
        observed = self.call(
            "security_analyst",
            "POST",
            "recon/discover",
            {
                "project": "p1",
                "target": "shop.example.org",
                "max_level": 1,
                "baselines": [soft],
                "observations": [
                    {"path": "/api/", "level": 1, "response": {"status": 200, "length": 20, "content_type": "application/json", "body_hash": "api", "title": ""}},
                    {"path": "/api/v3/orders", "level": 2, "response": dict(soft)},
                    {"path": "/mini/", "level": 1, "response": {"status": 403, "body": ""}},
                ],
            },
        )
        self.assertEqual(observed.status_code, 200, observed.data)
        kinds = {c["path"]: c["kind"] for c in observed.json["candidates"]}
        self.assertEqual(kinds["/api/"], "candidate_route")
        self.assertEqual(kinds["/api/v3/orders"], "soft_404")
        self.assertEqual(kinds["/mini/"], "restricted_candidate")
        routes = self.call("viewer", "GET", "v3/overview").json["routes"]
        self.assertEqual(routes[0]["total"], 3)
        self.assertEqual(routes[0]["pending"], 3)

        rec = self.call(
            "security_analyst",
            "POST",
            "cdn-catalog",
            {"vendor": "cloudflare", "source_url": "https://www.cloudflare.com/ips-v4", "cidrs": ["173.245.48.0/20"]},
        )
        self.assertEqual(rec.status_code, 200, rec.data)
        self.assertTrue(rec.json["digest"].startswith("sha256:"))
        bad = self.call("security_analyst", "POST", "cdn-catalog", {"vendor": "cloudflare", "source_url": "https://evil.example/ips", "cidrs": ["173.245.48.0/20"]})
        self.assertEqual(bad.status_code, 400)
        assess = self.call(
            "security_analyst",
            "POST",
            "cdn-xff/assess",
            {
                "asset": "abc.example",
                "origin_observations": [{"source": "host_binding", "host": "abc.example", "addresses": ["10.0.0.9"]}],
                "trusted_networks": ["10.0.0.0/8"],
                "xff_observations": [{"peer": "198.51.100.7", "injected": "10.9.9.9", "app_client": "10.9.9.9"}],
            },
        )
        self.assertEqual(assess.status_code, 200, assess.data)
        self.assertEqual(assess.json["boundary"]["conclusion"], "needs_authorization")
        self.assertTrue(assess.json["origin"]["stop"])
        self.assertNotIn("10.0.0.9", json.dumps(assess.json))
        self.assertEqual(self.call("viewer", "POST", "cdn-xff/assess", {}).status_code, 403)

    def test_ai_assist_api_and_module_flow(self):
        cfg = self.call("security_analyst", "POST", "ai/config", {"project": "p1", "enabled": False, "provider": "openai_compatible", "base_url": "https://api.example.com/v1", "model": "m1", "api_key": "sk-secret-abcd", "allow_external": True})
        self.assertEqual(cfg.status_code, 200, cfg.data)
        self.assertTrue(cfg.json["config"]["has_key"])
        self.assertNotIn("sk-secret-abcd", json.dumps(cfg.json))
        self.assertEqual(cfg.json["config"]["api_key_masked"], "sk…cd")
        self.assertFalse(cfg.json["config"]["enabled"])
        # External endpoint without key is rejected.
        bad = self.call("security_analyst", "POST", "ai/config", {"project": "p2", "enabled": True, "provider": "openai_compatible", "base_url": "https://api.example.com/v1", "model": "m1", "allow_external": True})
        self.assertEqual(bad.status_code, 400)
        # Enabled config, but no transport configured in production: fail closed.
        on = self.call("security_analyst", "POST", "ai/config", {"project": "p1", "enabled": True})
        self.assertTrue(on.json["config"]["enabled"])
        run = self.call("security_analyst", "POST", "ai/run", {"project": "p1", "task": "triage", "context": {"finding": "x", "cookie": "secret"}})
        self.assertEqual(run.status_code, 400)
        self.assertIn("传输层", run.json["error"])
        self.assertEqual(self.call("viewer", "GET", "ai/annotations?project=p1").json["items"], [])

        with database(True) as db:
            cfg_row = ai_config.get_config(db, "p1")
            response = {"choices": [{"message": {"content": json.dumps({"summary": "s", "priority": "high", "status": "suspected", "rationale": "r", "payload": "x"})}}], "usage": {"total_tokens": 25}}
            item = ai_tasks.run_task(
                db,
                "security_analyst",
                "p1",
                "triage",
                {"finding": "SQLi", "cookie": "secret", "ip": "198.51.100.7"},
                transport=lambda req: response,
                finding_key="fp-1",
            )
            self.assertEqual(item["status"], "suggested")
            self.assertEqual(item["output"]["label"], "AI 建议，未验证")
            self.assertNotIn("payload", item["output"])
            self.assertEqual(item["tokens"], 25)
            stored = ai_audit.list_annotations(db, "p1")
            self.assertEqual(len(stored), 1)
            reviewed = ai_audit.review_annotation(db, item["id"], "approver", "accepted")
            self.assertEqual(reviewed["status"], "accepted")
            with self.assertRaises(ValueError):
                ai_audit.review_annotation(db, item["id"], "approver", "rejected")
        self.assertEqual(self.call("viewer", "POST", "ai/review", {"id": 1, "decision": "accepted"}).status_code, 403)
        self.assertEqual(self.call("approver", "POST", "ai/review", {"id": 1, "decision": "rejected"}).status_code, 400)
        # AI annotations never become formal findings
        self.assertEqual(self.call("viewer", "GET", "v3/overview").json["scanner_tasks"], [])

    def test_campaign_project_scope_defaults_to_whole_project(self):
        r = self.call(
            "admin",
            "POST",
            "authorizations",
            {
                "id": "AUTH-PROJ",
                "project": "p1",
                "project_scope": True,
                "environment": "production",
                "written_ref": "WO-2026-2",
                "approved_by": "bob",
                "expires_at": now() + 3600,
            },
        )
        self.assertEqual(r.status_code, 200, r.data)
        self.assertEqual(r.json["targets"], ["*"])
        # No target field needed; without project assets the gate fails closed.
        created = self.call(
            "security_analyst",
            "POST",
            "campaigns",
            {"project": "p1", "authorization_id": "AUTH-PROJ", "capabilities": ["recon"]},
        )
        self.assertEqual(created.status_code, 200, created.data)
        self.assertEqual(created.json["target"], "*")
        self.assertFalse(created.json["steps"][0]["allowed"])
        self.assertEqual(created.json["steps"][0]["reason"], "project_has_no_assets")
        # With registered project assets the whole project is covered.
        with database(True) as db:
            db.execute(
                "UPDATE revisions SET body=?",
                (
                    json.dumps(
                        {
                            "a-1": {"project": "p1", "target": "shop.example.org"},
                            "a-2": {"project": "p1", "target": "api.example.org"},
                            "a-3": {"project": "p2", "target": "other.example.org"},
                        }
                    ),
                ),
            )
        created = self.call(
            "security_analyst",
            "POST",
            "campaigns",
            {"project": "p1", "authorization_id": "AUTH-PROJ", "capabilities": ["recon", "cve_detect"]},
        )
        self.assertEqual(created.status_code, 200, created.data)
        cid = created.json["campaign_id"]
        self.assertEqual(created.json["target"], "*")
        self.assertTrue(all(s["allowed"] for s in created.json["steps"]))
        started = self.call("security_analyst", "POST", "campaigns/start", {"campaign_id": cid})
        self.assertEqual(started.status_code, 200, started.data)
        self.assertEqual(started.json["state"], "running")
        done = self.call("security_analyst", "POST", "campaigns/complete", {"campaign_id": cid, "step_results": {}})
        self.assertEqual(done.status_code, 200, done.data)
        report = done.json["report"]
        self.assertTrue(report["scope"]["project_wide"])
        self.assertEqual(report["scope"]["targets"], ["api.example.org", "shop.example.org"])
        self.assertEqual(report["scope"]["target"], "*")
        # A concrete target outside the project is still rejected.
        denied = self.call(
            "security_analyst",
            "POST",
            "campaigns",
            {"project": "p1", "target": "other.example.org", "authorization_id": "AUTH-PROJ"},
        )
        self.assertEqual(denied.status_code, 400)

    def test_campaign_api_full_flow(self):
        self.make_auth("AUTH-P", targets=["shop.example.org"])
        denied = self.call("security_analyst", "POST", "campaigns", {"project": "p1", "target": "other.example.org", "authorization_id": "AUTH-P"})
        self.assertEqual(denied.status_code, 400)
        created = self.call(
            "security_analyst",
            "POST",
            "campaigns",
            {
                "project": "p1",
                "target": "shop.example.org",
                "authorization_id": "AUTH-P",
                "capabilities": ["recon", "cve_detect"],
                "stop_conditions": {"max_requests": 100, "waf_block_stop": True},
            },
        )
        self.assertEqual(created.status_code, 200, created.data)
        cid = created.json["campaign_id"]
        self.assertEqual(created.json["state"], "planned")
        self.assertEqual(len(created.json["steps"]), 2)
        self.assertTrue(all(s["allowed"] for s in created.json["steps"]))
        self.assertEqual(self.call("approver", "POST", "campaigns/start", {"campaign_id": cid}).status_code, 403)
        started = self.call("security_analyst", "POST", "campaigns/start", {"campaign_id": cid})
        self.assertEqual(started.json["state"], "running")
        done = self.call(
            "security_analyst",
            "POST",
            "campaigns/complete",
            {
                "campaign_id": cid,
                "step_results": {
                    "recon": {"state": "observed", "evidence_refs": ["recon:abc"]},
                    "cve_detect": {"state": "confirmed", "evidence_refs": ["inference:only"]},
                },
                "tool_refs": {"nuclei": "3.3.0"},
            },
        )
        self.assertEqual(done.status_code, 200, done.data)
        report = done.json["report"]
        self.assertTrue(report["immutable"])
        self.assertEqual(report["authorization"]["id"], "AUTH-P")
        self.assertEqual(report["conclusion"], "inferred")
        states = {s["capability"]: s["state"] for s in report["steps"]}
        self.assertEqual(states["cve_detect"], "inferred")
        self.assertEqual(report["coverage"]["covered"], 2)
        self.assertEqual(report["tool_versions"], {"nuclei": "3.3.0"})
        self.assertEqual(self.call("security_analyst", "POST", "campaigns/stop", {"campaign_id": cid}).status_code, 400)
        reviewed = self.call("approver", "POST", "campaigns/review", {"campaign_id": cid, "decision": "reviewed"})
        self.assertEqual(reviewed.json["review_state"], "reviewed")
        listed = self.call("viewer", "GET", "campaigns?project=p1").json["items"]
        self.assertEqual(listed[0]["campaign_id"], cid)
        # Stopped campaign
        second = self.call("security_analyst", "POST", "campaigns", {"project": "p1", "target": "shop.example.org", "authorization_id": "AUTH-P", "capabilities": ["recon"]}).json["campaign_id"]
        self.call("security_analyst", "POST", "campaigns/start", {"campaign_id": second})
        stopped = self.call("security_analyst", "POST", "campaigns/stop", {"campaign_id": second, "reason": "manual"})
        self.assertEqual(stopped.json["state"], "stopped")
        self.assertEqual(stopped.json["stopped_reason"], "manual")
        # Campaign cannot start when authorization is revoked
        third = self.call("security_analyst", "POST", "campaigns", {"project": "p1", "target": "shop.example.org", "authorization_id": "AUTH-P", "capabilities": ["recon"]}).json["campaign_id"]
        self.call("admin", "POST", "authorizations/revoke", {"id": "AUTH-P"})
        self.assertEqual(self.call("security_analyst", "POST", "campaigns/start", {"campaign_id": third}).status_code, 400)

    def test_config_release_and_notify_and_assessment_api(self):
        draft = self.call("operator", "POST", "config-releases", {"project": "p1", "kind": "config", "body": {"a-1": {"target": "shop.example.org"}}, "note": "init"})
        self.assertEqual(draft.status_code, 200, draft.data)
        rid = draft.json["id"]
        self.assertEqual(len(draft.json["diff"]), 1)
        self.assertEqual(draft.json["state"], "draft")
        self.assertEqual(self.call("operator", "POST", "config-releases/approve", {"id": rid}).status_code, 403)
        self.assertEqual(self.call("approver", "POST", "config-releases/publish", {"id": rid}).status_code, 403)
        approved = self.call("approver", "POST", "config-releases/approve", {"id": rid})
        self.assertEqual(approved.json["state"], "approved")
        published = self.call("operator", "POST", "config-releases/publish", {"id": rid})
        self.assertEqual(published.json["state"], "published")
        self.assertGreaterEqual(published.json["revision"], 2)
        # self approval rejected
        self_draft = self.call("admin", "POST", "config-releases", {"project": "p1", "kind": "config", "body": {}})
        self.assertEqual(self.call("admin", "POST", "config-releases/approve", {"id": self_draft.json["id"]}).status_code, 400)
        second = self.call("operator", "POST", "config-releases", {"project": "p1", "kind": "config", "body": {}})
        self.call("approver", "POST", "config-releases/approve", {"id": second.json["id"]})
        self.call("operator", "POST", "config-releases/publish", {"id": second.json["id"]})
        rolled = self.call("operator", "POST", "config-releases/rollback", {"id": second.json["id"]})
        self.assertEqual(rolled.status_code, 200, rolled.data)
        self.assertEqual(rolled.json["state"], "published")
        self.assertEqual(rolled.json["rolled_back_from"], second.json["id"])
        self.assertIn("a-1", rolled.json["body"])

        for method in ("GET", "POST"):
            self.assertEqual(self.call("admin", method, "signal", {}).status_code, 404)
        self.assertNotIn("signal", self.call("admin", "GET", "v3/overview").json)
        for path, payload in (
            ("notify/preview", {"channel": "signal"}),
            ("notify/weekly", {"channels": ["whatsapp", "signal"]}),
            ("channel-config", {"signal": {}}),
            ("channels", {"channels": ["signal"]}),
            ("route", {"project": "test", "channels": ["signal"]}),
        ):
            self.assertEqual(self.call("admin", "POST", path, payload).status_code, 400, path)

        preview = self.call(
            "security_analyst",
            "POST",
            "notify/preview",
            {"kind": "alert", "channel": "whatsapp", "event": {"project": "p1", "asset": "a.example", "type": "XSS", "severity": "warning", "status": "confirmed", "detected_at": 1_800_000_000}},
        )
        self.assertEqual(preview.status_code, 200, preview.data)
        self.assertIn("详见后台", preview.json["text"])
        weekly = self.call("security_analyst", "POST", "notify/preview", {"kind": "weekly", "channel": "telegram", "mode": "complex", "rows": [{"asset": "a.example", "type": "SQLi", "status": "confirmed", "severity": "warning"}], "start_ts": 1_800_000_000, "end_ts": 1_800_604_800})
        self.assertIn("安全周报", weekly.json["text"])

        lab = self.call(
            "security_analyst",
            "POST",
            "api-lab/assess",
            {
                "resources": [
                    {"resource": "/api/orders/1", "role_a": {"status": 200, "length": 10, "content_hash": "a"}, "role_b": {"status": 403}},
                ]
            },
        )
        self.assertEqual(lab.json["summary"]["observed_differential"], 1)
        waf = self.call("security_analyst", "POST", "waf/crs-evaluate", {"observed": {"CRS-SQLI-001": "block"}})
        self.assertEqual(waf.status_code, 200)
        self.assertFalse(waf.json["complete"])
        compare = self.call("security_analyst", "POST", "waf/crs-evaluate", {"crs_33": {"CRS-SQLI-001": "block"}, "crs_422": {"CRS-SQLI-001": "log"}})
        self.assertIn("CRS-SQLI-001", compare.json["regressions"])
        mon = self.call("security_analyst", "POST", "v3/monitors/evaluate", {"kind": "tls", "cert": {"san": ["shop.example.org"], "not_after": now() + 86400 * 60, "chain_trusted": True}, "expected_host": "shop.example.org"})
        self.assertEqual(mon.json["state"], "ok")
        self.assertEqual(self.call("security_analyst", "POST", "v3/monitors/evaluate", {"kind": "bad"}).status_code, 400)
        text = self.call("viewer", "GET", "exporter/metrics").data.decode()
        self.assertIn("atlas_campaigns_total", text)

    def test_weekly_api_and_metrics_merge(self):
        self.assertEqual(self.call("viewer", "POST", "notify/weekly", {"enabled": True}).status_code, 403)
        cfg = self.call("admin", "GET", "notify/weekly").json["config"]
        self.assertFalse(cfg["enabled"])
        self.assertEqual(self.call("admin", "POST", "notify/weekly", {"enabled": True, "mode": "weird"}).status_code, 400)
        saved = self.call(
            "admin",
            "POST",
            "notify/weekly",
            {"enabled": True, "mode": "complex", "weekday": 2, "hour": 10, "channels": ["telegram"]},
        )
        self.assertEqual(saved.status_code, 200, saved.data)
        self.assertEqual(saved.json["config"]["weekday"], 2)
        self.assertTrue(self.call("viewer", "GET", "v3/overview").json["weekly"]["enabled"])
        prev = self.call("admin", "POST", "notify/weekly/run", {"dry_run": True})
        self.assertEqual(prev.json["state"], "preview")
        self.assertIn("telegram", prev.json["messages"])
        with database(True) as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM outbox").fetchone()[0], 0)
            db.execute(
                "INSERT INTO events(ts,source,fingerprint,project,category,env,severity,target,status,summary,route) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                (now() - 100, "webhook", "fp1", "p1", "XSS", "prd", "warning", "shop.example.org", "confirmed", "x", "telegram"),
            )
        skipped = self.call("admin", "POST", "notify/weekly/run", {})
        self.assertEqual(skipped.json["state"], "skipped")
        self.assertIn("channel_not_enabled", json.dumps(skipped.json["skipped"]))
        self.assertEqual(self.call("admin", "POST", "channels", {"channels": ["telegram"]}).status_code, 200)
        ran = self.call("admin", "POST", "notify/weekly/run", {})
        self.assertEqual(ran.json["state"], "enqueued", ran.data)
        self.assertEqual(ran.json["channels"], ["telegram"])
        with database() as db:
            row = db.execute("SELECT channel,body,state,live FROM outbox").fetchone()
            self.assertEqual(row["channel"], "telegram")
            self.assertIn("周报", row["body"])
        m = self.c.get("/metrics", headers={"Authorization": "Bearer metrics"})
        self.assertEqual(m.status_code, 200)
        text = m.data.decode()
        self.assertIn("secops_notification_queue_depth", text)
        self.assertIn("atlas_scrape_timestamp_seconds", text)
        self.assertIn("atlas_events_total", text)
        self.assertIn("atlas_campaigns_total", text)


if __name__ == "__main__":
    unittest.main()
