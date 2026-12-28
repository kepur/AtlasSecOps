import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from test_center import HEAD, app, database, now, store
from test_intel import CVE, NVD

import baseline_audit
import endpoint_trials as trials
import intel_feeds as feeds
import journal
import nginx_audit


class SecurityTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        store.STATE = Path(tmp.name)
        store.DB = store.STATE / "atlas.sqlite"
        self.routes = store.STATE / "test-routes.json"
        env = patch.dict(
            os.environ,
            ATLAS_INTEL="1",
            ATLAS_SITE_CHECKS="1",
            TRUSTED_PROXIES="",
            ATLAS_LIVE="0",
            PROM_URL="",
            ATLAS_TEST_ROUTES=str(self.routes),
            FINDINGS_TOKEN="test",
        )
        env.start()
        self.addCleanup(env.stop)
        store.init()
        self.c = app.test_client()
        with database(True) as db:
            for user in ("admin", "viewer", "security_analyst"):
                db.execute(
                    "INSERT INTO sessions VALUES(?,?,?,?)",
                    (store.digest(user), user, user, now() + 300),
                )
        self.c.set_cookie("atlas", "admin")
        self.ids = []
        for i, p in enumerate(["甲", "乙"], 1):
            d = self.post(
                "domains",
                {
                    "revision": i,
                    "project": p,
                    "create": True,
                    "authorize": True,
                    "domains": "stage.example.org",
                },
            )
            self.ids.extend(d.json["ids"])
        self.key = self.ids[0]
        self.item = {
            "asset_id": self.key,
            "status": "confirmed",
            "component": "Spring",
            "severity": "critical",
            "evidence": "审计结果 V1",
            "cve": CVE,
        }
        self.route = {
            "project": "甲",
            "domain": "stage.example.org",
            "sandbox": True,
            "method": "GET",
            "path": "/health",
            "repeat_safe": True,
        }
        self.routes.write_text(json.dumps([self.route]))

    def post(self, path, data):
        return self.c.post("/api/" + path, json=data, headers=HEAD)

    def ingest(self, item):
        return self.c.post(
            "/ingest/findings",
            json={"records": [item]},
            headers={"Authorization": "Bearer test"},
        )

    def get(self, path="security"):
        r = self.c.get("/api/" + path)
        self.assertEqual(r.status_code, 200, r.data)
        return r.json

    def test_layer(self):
        self.assertEqual(self.ingest(self.item).status_code, 200)
        self.assertEqual(self.get("intel?layer=runtime&tag=java")["total"], 1)
        self.assertEqual(self.get("intel?asset=" + self.ids[1])["total"], 0)
        self.assertEqual(self.get("security?project=乙")["coverage"], [])
        self.assertEqual(
            self.post(
                "intel",
                {
                    "title": "Nginx XSS SQL injection",
                    "url": "https://example.org/doc",
                    "cve": CVE,
                    "tags": ["k8s"],
                },
            ).status_code,
            200,
        )
        self.assertEqual(
            set(self.get("intel?layer=web")["items"][0]["tags"]),
            {"nginx", "java", "xss", "sqli", "k8s"},
        )
        self.assertEqual(
            self.get("intel?layer=platform")["items"][0]["manualTags"], ["k8s"]
        )
        self.assertEqual(
            self.get("intel/detail?ref=" + CVE + "&asset=" + self.ids[1])["items"], []
        )
        self.assertEqual(
            self.c.get("/api/intel?layer=platform&tag=xss").status_code, 400
        )

    def test_archive(self):
        self.post("intel/sync", {"days": 365})
        with database(True) as db:
            self.assertEqual(feeds.claim(db, now()), "archive")
        with patch.object(
            feeds, "download", return_value=json.dumps(dict(NVD, totalResults=2))
        ) as download:
            feeds.run("archive")
            self.assertIn("pubStartDate", download.call_args.args[1])
        a = self.get("intel")["sync"]["archive"]
        self.assertEqual(a["offset"], 1)
        with patch.object(feeds, "download", return_value="bad"):
            feeds.run("archive")
        self.assertEqual(self.get("intel")["sync"]["archive"]["offset"], 1)
        with patch.object(
            feeds,
            "download",
            return_value=json.dumps(dict(NVD, totalResults=2, startIndex=1)),
        ):
            feeds.run("archive")
        b = self.get("intel")["sync"]["archive"]
        self.assertEqual(b["offset"], 0)
        self.assertEqual(b["end"], a["start"])
        self.assertEqual(self.get("intel")["total"], 1)
        with database(True) as db:
            feeds.apply(db, "nvd", [], now() + 40 * 86400)
        self.assertEqual(self.get("intel")["total"], 1)
        self.post("intel/sync", {"days": 0})
        self.assertEqual(self.get("intel")["sync"]["archive"]["floor"], 915148800)

    def test_ip(self):
        self.assertTrue(all(r["ok"] for r in self.get("ip-audit/self-test")["cases"]))
        rec = {
            "asset_id": self.key,
            "request_id": "q",
            "peer": "10.0.0.1",
            "xff": "8.8.8.8",
            "client_ip": "8.8.8.8",
            "uri_client_ip": "192.0.2.1",
        }
        self.assertEqual(
            self.post("ip-audit/import", {"records": [rec]}).json["saved"], 1
        )
        self.assertEqual(self.get()["addresses"]["items"][0]["outcome"], "unknown")
        self.assertEqual(
            self.post("ip-audit/settings", {"networks": "0.0.0.0/0"}).status_code, 400
        )
        self.post("ip-audit/settings", {"networks": "10.0.0.0/24"})
        self.c.set_cookie("atlas", "security_analyst")
        self.assertEqual(
            self.post("ip-audit/settings", {"networks": ""}).status_code, 403
        )
        self.assertEqual(self.get()["proxies"], [])
        rec["request_id"] = "q2"
        self.assertEqual(
            self.post("ip-audit/import", {"records": [rec, rec]}).json["saved"], 1
        )
        log = self.get()["addresses"]
        self.assertIn("URI", str(log))
        self.assertNotIn(rec["xff"], str(log))
        self.assertEqual(self.get("security?project=乙")["addresses"]["items"], [])
        self.assertFalse(self.get("state")["events"])

    def test_trials(self):
        payload = {
            "profile": self.get()["routes"][0]["profile"],
            "count": 5,
            "confirmed": True,
        }
        self.assertEqual(
            self.post("trials", dict(payload, path="/other")).status_code, 400
        )
        self.assertEqual(self.post("trials", dict(payload, count=15)).status_code, 400)
        self.c.set_cookie("atlas", "viewer")
        self.assertEqual(self.post("trials", payload).status_code, 403)
        self.c.set_cookie("atlas", "admin")
        self.assertEqual(self.post("trials", payload).status_code, 200)
        self.assertEqual(self.post("trials", payload).status_code, 400)
        with database(True) as db:
            task = trials.claim(db)
        with (
            patch.object(
                trials,
                "measure",
                side_effect=[{"status": 200, "ms": 10}, {"status": 503, "ms": 30}],
            ),
            patch.object(trials.time, "sleep"),
        ):
            trials.run(task)
        r = self.get()["trials"][0]
        self.assertEqual(
            [r[k] for k in ("state", "avg", "p95", "ok")], ["stopped", 20, 30, 1]
        )
        # The answer that worked is only kept for the sample's own detail view.
        entries = self.get("requests")["items"]
        self.assertEqual([r["result"]["status"] for r in entries], [503])
        self.assertEqual(entries[0]["uri"], "/health")
        self.assertEqual(len(self.get("requests?view=all")["items"]), 2)
        self.assertIn("/health", self.c.get("/api/report?format=csv").data.decode())

    def test_trial_revoke(self):
        self.routes.write_text(
            json.dumps(
                [
                    dict(
                        self.route,
                        method="PUT",
                        json={"stub": "test"},
                        repeat_safe=False,
                    )
                ]
            )
        )
        route = self.get()["routes"][0]
        self.assertNotIn("stub", str(route))
        payload = {"profile": route["profile"], "count": 1, "confirmed": True}
        self.assertEqual(self.post("trials", dict(payload, count=5)).status_code, 400)
        self.post("trials", payload)
        with database(True) as db:
            task = trials.claim(db)
        self.routes.unlink()
        with patch.object(trials, "measure") as mock:
            trials.run(task)
            mock.assert_not_called()
        self.assertEqual(self.get()["trials"][0]["state"], "stopped")

    def test_audit_request(self):
        req = {
            "method": "GET",
            "uri": "/orders/{id}",
            "request_id": "safe-1",
            "status": 403,
            "ts": now(),
            "type": "application/json",
            "bytes": 12,
        }
        for invalid in (dict(req, uri="/user?secret=1"), dict(req, body="secret")):
            self.assertEqual(
                self.ingest(dict(self.item, request=invalid)).status_code, 400
            )
        self.assertFalse(self.get()["risks"])
        with patch.object(feeds, "download", return_value=json.dumps(NVD)):
            feeds.run("nvd")
        for _ in range(2):
            self.assertEqual(self.ingest(dict(self.item, request=req)).status_code, 200)
        self.ingest(dict(self.item, status="fixed"))
        data = self.get("report?project=甲")
        self.assertEqual(data["assessments"][0]["status"], "fixed")
        self.assertEqual(len(data["requests"]["items"]), 1)
        log = data["requests"]["items"][0]
        self.assertEqual(log["risks"][0]["cvss"], 8.1)
        self.assertEqual(log["risks"][0]["status"], "confirmed")
        self.assertEqual(log["result"]["status"], 403)
        self.assertFalse(self.get("requests?asset=" + self.ids[1])["items"])
        self.assertIn(CVE, self.c.get("/api/report?format=csv").data.decode())

    def test_paging_and_privacy(self):
        rsp = Mock()
        rsp.getheader.side_effect = lambda k, default=None: {
            "Set-Cookie": "secret",
            "Server": "nginx/1.2",
            "Content-Type": "text/html; charset=utf8",
        }.get(k, default)
        with database(True) as db:
            a = store.config(db)[1][self.key]
            for _ in range(21):
                journal.record(
                    db,
                    self.key,
                    a,
                    {"status": 200, "headers": journal.headers(rsp), "body": "secret"},
                    "scheduled",
                )
        self.assertFalse(self.get("requests")["items"])
        first = self.get("requests?view=all")
        self.assertEqual(len(first["items"]), 20)
        self.assertEqual(
            len(self.get("requests?view=all&before=" + str(first["before"]))["items"]), 1
        )
        full = self.c.get("/api/requests?format=jsonl&view=all&project=甲").data.decode()
        self.assertEqual(len(full.splitlines()), 22)
        self.assertNotIn("secret", full)
        self.assertIn("text/html", full)
        with database(True) as db:
            journal.cleanup(db, now() + 604801)
        self.assertFalse(self.get("requests?view=all")["items"])

    def test_manual_request(self):
        req = {
            "ts": now(),
            "method": "GET",
            "uri": "/catalog",
            "status": 200,
            "request_id": "manual-7",
        }
        self.ingest(self.item)
        self.assertEqual(
            self.post("assessment", dict(self.item, request=req)).status_code, 200
        )
        self.assertEqual(self.get("requests")["items"][0]["origin"], "manual_audit")
        self.assertEqual(self.get("requests")["items"][0]["risks"][0]["ref"], CVE)
        self.assertEqual(self.ingest(dict(self.item, request=req)).status_code, 200)
        self.assertEqual(len(self.get("requests")["items"]), 2)

    def test_trial_cancel(self):
        payload = {
            "profile": self.get()["routes"][0]["profile"],
            "count": 1,
            "confirmed": True,
        }
        task = self.post("trials", payload).json["id"]
        self.assertEqual(self.post("trials", {"cancel": task}).status_code, 200)
        with database(True) as db:
            self.assertIsNone(trials.claim(db))
        self.assertFalse(self.get("requests")["items"])

    def test_baseline_scan_and_alert(self):
        # Unapproved domain rejected
        d_unapproved = self.post(
            "domains",
            {
                "revision": 3,
                "project": "丙",
                "create": True,
                "authorize": False,
                "domains": "unapproved.example.org",
            },
        )
        self.assertEqual(self.post("baseline-scan", {"id": d_unapproved.json["ids"][0]}).status_code, 400)
        # Approved domain queued
        res = self.post("baseline-scan", {"id": self.key})
        self.assertEqual(res.status_code, 200, res.data)
        self.assertEqual(res.json["state"], "queued")

        def fake_req(_addr, _host, _netloc, _scheme, _port, method, path, _extra=None):
            if method == "TRACE":
                return 200, {}, "", ""
            if method == "OPTIONS":
                return 200, {"allow": "GET, HEAD, TRACE"}, "", ""
            if path == "/":
                return 200, {"server": "nginx/1.24.0"}, "<html>ok</html>", "TLSv1.2"
            if path == "/.env":
                return 200, {"content-type": "text/plain"}, "DB_PASS=secret\n", ""
            if path == "/.git/HEAD":
                return 403, {"content-type": "text/html"}, "forbidden", ""
            return 404, {"content-type": "text/plain"}, "not found", ""

        with (
            patch.object(baseline_audit, "_resolve_public", return_value=(2, 1, 6, "", ("93.184.216.34", 443))),
            patch.object(baseline_audit, "_single_request", side_effect=fake_req),
        ):
            with database(True) as db:
                scan = baseline_audit.claim(db)
            self.assertIsNotNone(scan)
            report = baseline_audit.run_probe(scan["target"])
            with database(True) as db:
                baseline_audit.finish(db, scan, report)

        scans = self.get(f"security?asset={self.key}")["baselineScans"]
        self.assertEqual(len(scans), 1)
        self.assertEqual(scans[0]["state"], "done")
        self.assertGreaterEqual(scans[0]["fail"], 2)  # TRACE 200 + /.env 200
        events = self.c.get("/api/state").json["events"]
        self.assertTrue(any(e["category"] == "暴露面基线" and e["status"] == "firing" for e in events))

        # Per-layer scan (runtime only) runs only runtime checks
        with database(True) as db:
            db.execute("DELETE FROM baseline_scans")
        res_rt = self.post("baseline-scan", {"id": self.key, "layer": "runtime"})
        self.assertEqual(res_rt.status_code, 200, res_rt.data)
        self.assertEqual(res_rt.json["layer"], "runtime")
        with (
            patch.object(baseline_audit, "_resolve_public", return_value=(2, 1, 6, "", ("93.184.216.34", 443))),
            patch.object(baseline_audit, "_single_request", side_effect=fake_req),
        ):
            with database(True) as db:
                scan_rt = baseline_audit.claim(db)
            rep_rt = baseline_audit.run_probe(scan_rt["target"], scan_rt["layer"])
            self.assertTrue(all(f["layer"] == "runtime" for f in rep_rt["findings"]))
            self.assertTrue(any(f["item"] == "/actuator" for f in rep_rt["findings"]))
            self.assertFalse(any(f["item"] == "/.env" for f in rep_rt["findings"]))

        # Intel layerCounts & expanded OSI attack categories (including frontend, PHP, Python, SSTI, deserialization)
        b_res = self.post(
            "intel",
            {
                "title": "SQL injection and command injection with path traversal in Nginx web server",
                "url": "https://example.org/advisory-osi",
                "cve": "CVE-2026-4455",
            },
        )
        self.assertEqual(b_res.status_code, 200, b_res.data)
        self.post(
            "intel",
            {
                "title": "Vue 3 prototype pollution, PHP Laravel deserialization and Python Django SSTI",
                "url": "https://example.org/advisory-frameworks",
                "cve": "CVE-2026-4456",
            },
        )
        cat = self.get("intel")
        self.assertIn("layerCounts", cat)
        self.assertGreaterEqual(cat["layerCounts"]["layers"]["web"], 1)
        self.assertGreaterEqual(cat["layerCounts"]["layers"]["runtime"], 2)
        self.assertGreaterEqual(cat["layerCounts"]["tags"]["sqli"], 1)
        self.assertGreaterEqual(cat["layerCounts"]["tags"]["cmdi"], 1)
        self.assertGreaterEqual(cat["layerCounts"]["tags"]["traversal"], 1)
        self.assertGreaterEqual(cat["layerCounts"]["tags"]["nginx"], 1)
        self.assertGreaterEqual(cat["layerCounts"]["tags"]["frontend"], 1)
        self.assertGreaterEqual(cat["layerCounts"]["tags"]["php"], 1)
        self.assertGreaterEqual(cat["layerCounts"]["tags"]["python"], 1)
        self.assertGreaterEqual(cat["layerCounts"]["tags"]["ssti"], 1)
        self.assertGreaterEqual(cat["layerCounts"]["tags"]["deser"], 1)

        # Runtime layer probe detects Vue/Vite SourceMap, PHP Composer/debug, and Python Django/requirements
        def framework_req(_addr, _host, _netloc, _scheme, _port, method, path, _extra=None):
            if path == "/":
                return (
                    200,
                    {"content-security-policy": "default-src 'self' 'unsafe-eval'"},
                    '<html><script src="/assets/app.js"></script><script src="https://cdn.example.net/vue.js"></script></html>',
                    "TLSv1.3",
                )
            if path == "/assets/app.js.map":
                return 200, {"content-type": "application/json"}, '{"version":3,"sources":["src/App.vue"],"mappings":"AAAA"}', ""
            if path == "/package.json":
                return 200, {"content-type": "application/json"}, '{"name":"web","dependencies":{"vue":"3.4.0"}}', ""
            if path == "/composer.json":
                return 200, {"content-type": "application/json"}, '{"require":{"laravel/framework":"10.0.0"}}', ""
            if path == "/requirements.txt":
                return 200, {"content-type": "text/plain"}, "django==4.2.1\n", ""
            if path == "/_atlas_baseline_404_probe_check":
                return 404, {"content-type": "text/html"}, "<h1>Page not found</h1><p>You're seeing this error because you have <code>DEBUG = True</code></p>", ""
            return 404, {"content-type": "text/plain"}, "not found", ""

        with (
            patch.object(baseline_audit, "_resolve_public", return_value=(2, 1, 6, "", ("93.184.216.34", 443))),
            patch.object(baseline_audit, "_single_request", side_effect=framework_req),
        ):
            fw_all = baseline_audit.run_probe("https://fw.example.org/", "all")
        items = {f["item"]: f for f in fw_all["findings"]}
        self.assertEqual(items["/assets/app.js.map"]["level"], "fail")
        self.assertEqual(items["/assets/app.js.map"]["tag"], "frontend")
        self.assertEqual(items["/package.json"]["level"], "fail")
        self.assertEqual(items["/composer.json"]["level"], "fail")
        self.assertEqual(items["/requirements.txt"]["level"], "fail")
        self.assertEqual(items["第三方脚本 SRI 校验"]["level"], "warn")
        self.assertEqual(items["Content-Security-Policy (XSS 缓解)"]["level"], "warn")
        self.assertTrue(any("Django Debug 页面" in k and v["level"] == "fail" for k, v in items.items()))

        # K8s layer and CDN/IP boundary layer + finish() XFF/policy correlation
        def k8s_cdn_req(_addr, _host, _netloc, _scheme, _port, method, path, _extra=None):
            if path == "/":
                return (
                    200,
                    {
                        "cf-ray": "123456-SJC",
                        "access-control-allow-origin": "*",
                        "access-control-allow-credentials": "true",
                        "set-cookie": "sid=xyz; Path=/",
                    },
                    "<html>ok</html>",
                    "TLSv1.3",
                )
            if path == "/metrics":
                return 200, {"content-type": "text/plain"}, "# HELP go_goroutines Number of goroutines\n", ""
            if path == "/version":
                return 200, {"content-type": "application/json"}, '{"gitVersion":"v1.29.0","goVersion":"go1.21"}', ""
            return 404, {"content-type": "text/plain"}, "not found", ""

        with (
            patch.object(baseline_audit, "_resolve_public", return_value=(2, 1, 6, "", ("93.184.216.34", 443))),
            patch.object(baseline_audit, "_single_request", side_effect=k8s_cdn_req),
        ):
            k8s_rep = baseline_audit.run_probe("https://k8s.example.org/", "k8s")
            cdn_rep = baseline_audit.run_probe("https://k8s.example.org/", "cdn")
        k8s_items = {f["item"]: f for f in k8s_rep["findings"]}
        self.assertEqual(k8s_items["/metrics"]["level"], "fail")
        self.assertEqual(k8s_items["/version"]["level"], "fail")
        self.assertTrue(all(f["tag"] in ("k8s", "container") for f in k8s_rep["findings"]))
        cdn_items = {f["item"]: f for f in cdn_rep["findings"]}
        self.assertEqual(cdn_items["CDN 边缘响应识别"]["level"], "pass")
        self.assertIn("Cloudflare", cdn_items["CDN 边缘响应识别"]["actual"])
        # 通配符 ACAO:* + credentials 属配置异常而非可利用漏洞（浏览器拦截带凭据的通配响应），仅 warn。
        self.assertEqual(cdn_items["CORS 策略 (ACAO / ACAC)"]["level"], "warn")
        # 服务端固定回 ACAO:*，不回显探测 Origin，反射探测不应产生误报。
        self.assertFalse(any("动态 Origin 反射" in k for k in cdn_items))
        self.assertEqual(cdn_items["Set-Cookie 安全属性"]["level"], "warn")

        # 动态反射任意 Origin + 携带凭据：这才是真正可利用的高危 CORS，应定级 fail。
        def reflect_req(_addr, _host, _netloc, _scheme, _port, method, path, _extra=None):
            origin = (_extra or {}).get("Origin", "")
            if path == "/":
                hdrs = {"content-type": "text/html"}
                if origin:  # 把请求 Origin 原样回显，模拟不安全的动态反射配置
                    hdrs["access-control-allow-origin"] = origin
                    hdrs["access-control-allow-credentials"] = "true"
                return 200, hdrs, "<html>ok</html>", "TLSv1.3"
            return 404, {"content-type": "text/plain"}, "not found", ""

        with (
            patch.object(baseline_audit, "_resolve_public", return_value=(2, 1, 6, "", ("93.184.216.34", 443))),
            patch.object(baseline_audit, "_single_request", side_effect=reflect_req),
        ):
            reflect_rep = baseline_audit.run_probe("https://reflect.example.org/", "web")
        reflect_items = {f["item"]: f for f in reflect_rep["findings"]}
        hit = next((f for k, f in reflect_items.items() if "动态 Origin 反射" in k), None)
        self.assertIsNotNone(hit, reflect_items.keys())
        self.assertEqual(hit["level"], "fail")
        self.assertIn("credentials", hit["actual"])

        # Enqueue and finish CDN layer scan, checking DB XFF/policy correlation
        with database(True) as db:
            db.execute("DELETE FROM baseline_scans")
            db.execute(
                """INSERT INTO xff_evidence(asset_id,project,target,env,entry,ts,origin,rid,outcome,present,boundary,compared,status,recomputed_ts,raw_meta,detail)
                   VALUES(?,?,?,?,?,?,?,?,?,1,1,1,200,0,'{}','{}')""",
                (self.key, "支付", "https://example.org/", "", "", now(), "edge", "r-200", "review"),
            )
        res_cdn = self.post("baseline-scan", {"id": self.key, "layer": "cdn"})
        self.assertEqual(res_cdn.status_code, 200, res_cdn.data)
        with (
            patch.object(baseline_audit, "_resolve_public", return_value=(2, 1, 6, "", ("93.184.216.34", 443))),
            patch.object(baseline_audit, "_single_request", side_effect=k8s_cdn_req),
        ):
            with database(True) as db:
                scan_cdn = baseline_audit.claim(db)
            rep_cdn = baseline_audit.run_probe(scan_cdn["target"], scan_cdn["layer"])
            with database(True) as db:
                baseline_audit.finish(db, scan_cdn, rep_cdn)
        latest_cdn = self.get(f"security?asset={self.key}")["baselineScans"][0]
        cdn_fin = {f["item"]: f for f in latest_cdn["findings"]}
        self.assertEqual(cdn_fin["IP 伪造放行日志核验 (7 天)"]["level"], "fail")
        self.assertEqual(cdn_fin["可信代理策略边界"]["level"], "warn")

    def test_nginx_and_ipmap_audit(self):
        # Empty rejected
        self.assertEqual(self.post("nginx-audit", {"text": "  "}).status_code, 400)
        # Unprotected CF-Connecting-IP / EO-Client-IP ip.map flagged as fail
        ip_map = """
map $http_cf_connecting_ip $real_ip {
    default "";
    "" $http_eo_client_ip;
    ~.+ $http_cf_connecting_ip;
}
map $http_x_forwarded_for $reject_fake_private_xff {
    default 0;
    "~^\\s*(?:127(?:\\.\\d{1,3}){3}|192\\.168(?:\\.\\d{1,3}){2}|172\\.(?:1[6-9]|2[0-9]|3[0-1])(?:\\.\\d{1,3}){2}|0\\.0\\.0\\.0)(?:\\s*,|$)" 1;
}
"""
        r1 = self.post("nginx-audit", {"label": "ip.map", "text": ip_map})
        self.assertEqual(r1.status_code, 200, r1.data)
        self.assertGreaterEqual(r1.json["fail"], 1)
        self.assertTrue(any(f["category"] == "IP 伪造风险" and f["level"] == "fail" for f in r1.json["findings"]))
        # Hardened sample passes with zero fail
        r2 = self.post("nginx-audit", {"label": "nginx.conf", "text": nginx_audit.SAMPLE_CONF})
        self.assertEqual(r2.status_code, 200, r2.data)
        self.assertEqual(r2.json["fail"], 0)
        self.assertEqual(len(self.get()["nginxAudits"]), 2)

    def test_project_board(self):
        findings = json.dumps(
            [
                {"level": "fail", "layer": "web", "category": "敏感路径", "item": ".env 泄露", "actual": "200", "detail": "secret"},
                {"level": "warn", "layer": "web", "category": "响应头", "item": "缺少 CSP", "actual": "无", "detail": "建议补上"},
                {"level": "pass", "layer": "network", "category": "协议", "item": "HTTPS", "actual": "ok", "detail": "加密"},
            ],
            ensure_ascii=False,
        )
        with database(True) as db:
            db.execute(
                """INSERT INTO baseline_scans(ts,asset_id,project,target,actor,layer,state,summary,passed,warn,fail,findings)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?)""",
                (now() - 100, self.key, "甲", "https://stage.example.org/", "admin", "all", "done", "旧记录", 0, 0, 9, "[]"),
            )
            db.execute(
                """INSERT INTO baseline_scans(ts,asset_id,project,target,actor,layer,state,summary,passed,warn,fail,findings)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?)""",
                (now(), self.key, "甲", "https://stage.example.org/", "admin", "all", "done", "有风险", 1, 1, 1, findings),
            )
            db.execute(
                """INSERT INTO baseline_scans(ts,asset_id,project,target,actor,layer,state,summary,passed,warn,fail,findings)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?)""",
                (now(), self.ids[1], "乙", "https://stage.example.org/", "admin", "all", "queued", "等待", 0, 0, 0, "[]"),
            )
        boards = {b["project"]: b for b in self.get("scan-projects")["projects"]}
        self.assertEqual(boards["甲"]["high"], 1)
        self.assertEqual(boards["甲"]["fail"], 1)
        self.assertEqual(boards["甲"]["warn"], 1)
        self.assertEqual(boards["甲"]["scanned"], 1)
        self.assertEqual(boards["乙"]["running"], 1)
        self.assertIsNone(self.get("security?project=甲")["projectReport"])
        report = self.get("security?project=甲&board=1")["projectReport"]
        self.assertEqual(len(report["targets"]), 1)
        self.assertEqual(report["targets"][0]["fail"], 1)
        self.assertEqual({r["item"] for r in report["targets"][0]["risks"]}, {".env 泄露", "缺少 CSP"})

    def test_clear_baseline_history_keeps_running(self):
        with database(True) as db:
            done = db.execute(
                """INSERT INTO baseline_scans(ts,asset_id,project,target,actor,layer,state,summary,passed,warn,fail,findings)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?)""",
                (now(), self.key, "甲", "https://stage.example.org/", "admin", "all", "done", "旧记录", 1, 0, 1, "[]"),
            ).lastrowid
            db.execute(
                """INSERT INTO scan_requests(ts,kind,scan_id,seq,asset_id,method,path,stage,note,status,ms,level,verdict,error,detail)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (now(), "baseline", done, 1, self.key, "GET", "/.env", "paths", "环境", 200, 10, "fail", "", "", "{}"),
            )
            db.execute(
                """INSERT INTO baseline_scans(ts,asset_id,project,target,actor,layer,state,summary,passed,warn,fail,findings)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?)""",
                (now(), self.key, "甲", "https://stage.example.org/", "admin", "all", "running", "进行中", 0, 0, 0, "[]"),
            )
            kept = db.execute(
                """INSERT INTO baseline_scans(ts,asset_id,project,target,actor,layer,state,summary,passed,warn,fail,findings)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?)""",
                (now() + 86400, self.key, "甲", "https://stage.example.org/", "admin", "all", "done", "另一天", 1, 0, 0, "[]"),
            ).lastrowid
            db.execute(
                """INSERT INTO scan_requests(ts,kind,scan_id,seq,asset_id,method,path,stage,note,status,ms,level,verdict,error,detail)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (now() + 86400, "baseline", kept, 1, self.key, "GET", "/health", "paths", "", 200, 10, "pass", "", "", "{}"),
            )
        denied = self.post("baseline-scan", {"clear": True})
        self.assertEqual(denied.status_code, 400, denied.data)
        wiped = self.post("baseline-scan", {"clear": True, "project": "甲"})
        self.assertEqual(wiped.status_code, 400, wiped.data)
        cleared = self.post(
            "baseline-scan",
            {"clear": True, "project": "甲", "kind": "baseline", "scan_id": done},
        )
        self.assertEqual(cleared.status_code, 200, cleared.data)
        self.assertEqual(cleared.json["deleted"], 1)
        self.assertEqual(cleared.json["requests"], 1)
        with database() as db:
            left = db.execute("SELECT id,state FROM baseline_scans WHERE project='甲' ORDER BY id").fetchall()
            reqs = db.execute("SELECT scan_id FROM scan_requests WHERE kind='baseline'").fetchall()
        self.assertEqual([row["state"] for row in left], ["running", "done"])
        self.assertEqual([row["scan_id"] for row in reqs], [kept])
        ranged = self.post(
            "baseline-scan",
            {"clear": True, "project": "甲", "kind": "baseline", "since": now() + 80000, "until": now() + 90000},
        )
        self.assertEqual(ranged.status_code, 200, ranged.data)
        self.assertEqual(ranged.json["deleted"], 1)
        self.assertEqual(ranged.json["requests"], 1)
        saved = self.post(
            "baseline-scan",
            {
                "rules": {
                    "baseline": {"enabled": True, "except_status": "403, 444"},
                    "whitehat": {"enabled": True, "status": 200, "min_bytes": 200},
                    "combo": {"enabled": False, "status": 200, "min_bytes": 500},
                }
            },
        )
        self.assertEqual(saved.status_code, 200, saved.data)
        self.assertEqual(saved.json["baseline"]["rules"][0]["op"], "not_in")
        self.assertEqual(saved.json["baseline"]["rules"][0]["value"], "403,444")
        self.assertEqual(saved.json["whitehat"]["match"], "all")
        self.assertEqual(len(saved.json["whitehat"]["rules"]), 2)
        self.assertFalse(saved.json["combo"]["enabled"])
        self.assertEqual(
            self.post("baseline-scan", {"rules": {"baseline": {"except_status": [99]}}}).status_code,
            400,
        )
        with database(True) as db:
            from atlasec.modules.exposure import alert_rules

            db.execute(
                """INSERT INTO scan_requests(ts,kind,scan_id,seq,asset_id,method,path,stage,note,status,ms,level,verdict,error,detail)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (now(), "whitehat", 9, 1, self.key, "GET", "/secret", "cve", "", 200, 3, "", "", "", '{"response":{"bytes":61}}'),
            )
            db.execute(
                """INSERT INTO scan_requests(ts,kind,scan_id,seq,asset_id,method,path,stage,note,status,ms,level,verdict,error,detail)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (now(), "whitehat", 9, 2, self.key, "GET", "/dump", "cve", "", 200, 3, "", "", "", '{"response":{"bytes":480}}'),
            )
            db.execute(
                """INSERT INTO scan_requests(ts,kind,scan_id,seq,asset_id,method,path,stage,note,status,ms,level,verdict,error,detail)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (now(), "baseline", 8, 1, self.key, "GET", "/ok", "paths", "", 403, 3, "", "", "", "{}"),
            )
            self.assertEqual(alert_rules.notify(db, "whitehat", 9, "甲", "https://stage.example.org/"), 1)
            self.assertEqual(alert_rules.notify(db, "whitehat", 9, "甲", "https://stage.example.org/"), 0)
            self.assertEqual(alert_rules.notify(db, "baseline", 8, "甲", "https://stage.example.org/"), 0)
            self.assertEqual(alert_rules.notify(db, "combo", 9, "甲", "https://stage.example.org/"), 0)
