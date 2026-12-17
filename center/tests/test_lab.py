import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from urllib.parse import parse_qs

from test_center import HEAD, app, database, now, store

import lab_probes as lab
import scanner_results as scanners
from projects import InputError


def response(status=200, body="", headers=None, ms=20.0, cookies=None):
    return {
        "status": status,
        "body": body,
        "headers": headers or {},
        "ms": ms,
        "set_cookie": cookies or [],
    }


class FakeProber(lab.Prober):
    def __init__(self, profile, handler):
        super().__init__(profile, interval=0)
        self.handler = handler
        self.seen = []

    def raw_request(self, req):
        self.seen.append(req)
        return self.handler(req)


class LabTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        store.STATE = Path(tmp.name)
        store.DB = store.STATE / "atlas.sqlite"
        self.labfile = store.STATE / "lab-probes.json"
        env = patch.dict(
            os.environ,
            ATLAS_INTEL="1",
            ATLAS_SITE_CHECKS="1",
            TRUSTED_PROXIES="",
            ATLAS_LIVE="0",
            PROM_URL="",
            ATLAS_LAB_PROBES=str(self.labfile),
            ATLAS_TEST_ROUTES=str(store.STATE / "test-routes.json"),
            FINDINGS_TOKEN="test",
            SCANNER_TOKEN="scanner-test",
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
        for i, (project, domain) in enumerate(
            [("甲", "stage.example.org"), ("乙", "other.example.org")], 1
        ):
            result = self.post(
                "domains",
                {
                    "revision": i,
                    "project": project,
                    "create": True,
                    "authorize": True,
                    "domains": domain,
                },
            )
            self.assertEqual(result.status_code, 200, result.data)
            self.ids.extend(result.json["ids"])
        self.key = self.ids[0]
        self.defn = {
            "sandbox": True,
            "project": "甲",
            "domain": "stage.example.org",
            "name": "搜索接口",
            "method": "POST",
            "path": "/api/search",
            "query": {"lang": "zh"},
            "json": {"keyword": "shirt", "filters": {"page": 1}},
            "headers": {"Authorization": "Bearer ${ATLAS_LAB_TOKEN}"},
            "login": {
                "method": "POST",
                "path": "/api/login",
                "form": {"username": "u", "password": "${ATLAS_LAB_PASSWORD}"},
            },
            "ip": {
                "enabled": True,
                "uri_params": ["ip"],
                "cdn_hosts": ["edge-stage.example.net"],
            },
        }
        self.write([self.defn])

    def write(self, specs):
        self.labfile.write_text(json.dumps(specs))

    def post(self, path, data, headers=None):
        return self.c.post(
            "/api/" + path,
            json=data,
            headers=HEAD if headers is None else headers,
        )

    def get(self, path="security"):
        r = self.c.get("/api/" + path)
        self.assertEqual(r.status_code, 200, r.data)
        return r.json

    def profile(self, db=None):
        if db is None:
            with database() as db:
                return lab.profiles(db)[0]
        return lab.profiles(db)[0]

    def test_profiles_and_permissions(self):
        sec = self.get()
        item = sec["labProfiles"][0]
        self.assertEqual(item["paramCount"], 3)
        self.assertEqual(item["paramNames"], ["query.lang", "json.keyword", "json.filters.page"])
        self.assertTrue(item["hasLogin"])
        self.assertTrue(item["hasHeaders"])
        self.assertEqual(item["cdnHosts"], ["edge-stage.example.net"])
        dumped = json.dumps(sec)
        self.assertNotIn("ATLAS_LAB_PASSWORD", dumped)
        self.assertNotIn("ATLAS_LAB_TOKEN", dumped)
        self.assertNotIn("shirt", dumped)
        self.assertFalse(self.get("security?project=乙")["labProfiles"])

        # Invalid sandbox flags, unsafe paths and disabled IP configs are rejected.
        bad = dict(self.defn, sandbox=False)
        self.write([bad])
        rejected = self.get()
        self.assertEqual(rejected["labProfiles"], [])
        self.assertTrue(rejected["labError"])
        self.write([dict(self.defn, path="/api/../secret")])
        rejected = self.get()
        self.assertEqual(rejected["labProfiles"], [])
        self.assertTrue(rejected["labError"])
        self.write([self.defn])

        profile = item["profile"]
        payload = {"profile": profile, "kind": "ip", "confirmed": True}
        self.c.set_cookie("atlas", "viewer")
        self.assertEqual(self.post("lab-probes", payload).status_code, 403)
        self.c.set_cookie("atlas", "admin")
        self.assertEqual(
            self.post("lab-probes", dict(payload, confirmed=False)).status_code, 400
        )
        self.assertEqual(
            self.post("lab-probes", dict(payload, kind="all")).status_code, 400
        )
        result = self.post("lab-probes", payload)
        self.assertEqual(result.status_code, 200, result.data)
        self.assertEqual(self.post("lab-probes", payload).status_code, 400)
        run = self.get()["labRuns"][0]
        self.assertEqual((run["state"], run["kind"], run["planned"]), ("queued", "ip", 20))
        self.assertEqual(
            self.post("lab-probes", dict(payload, kind="input")).status_code, 400
        )

    def test_login_state_and_request_encoding(self):
        os.environ["ATLAS_LAB_TOKEN"] = "token-1"
        os.environ["ATLAS_LAB_PASSWORD"] = "pw-1"
        profile = self.profile()

        def handler(req):
            if req["path"] == "/api/login":
                self.assertEqual(req["method"], "POST")
                self.assertIn("password=pw-1", req["body"].decode())
                return response(200, "ok", cookies=["sid=abc; Path=/; HttpOnly"])
            return response(200, "ok")

        prober = FakeProber(profile, handler)
        prober.login()
        self.assertEqual(prober.cookie, "sid=abc")
        prober.send(lab._base_spec(profile))
        login, first = prober.seen
        self.assertEqual(login["headers"].get("Cookie"), None)
        self.assertEqual(first["headers"].get("Cookie"), "sid=abc")
        self.assertEqual(first["headers"].get("Authorization"), "Bearer token-1")
        self.assertEqual(json.loads(first["body"]), {"keyword": "shirt", "filters": {"page": 1}})
        self.assertIn("lang=zh", first["path"])

        os.environ.pop("ATLAS_LAB_PASSWORD")
        failing = FakeProber(profile, handler)
        with self.assertRaises(lab.ProbeStop):
            failing.login()
        os.environ.pop("ATLAS_LAB_TOKEN")

    def test_ip_probes(self):
        os.environ["ATLAS_LAB_TOKEN"] = "token-1"
        self.addCleanup(os.environ.pop, "ATLAS_LAB_TOKEN", None)
        profile = self.profile()

        def handler(req):
            headers = req["headers"]
            host = req.get("host") or headers.get("Host", "")
            if host == "edge-stage.example.net":
                if "X-Forwarded-For" in headers:
                    return response(200, "client=" + headers["X-Forwarded-For"])
                return response(200, "node welcome")
            if "X-Forwarded-For" in headers and headers["X-Forwarded-For"] == "203.0.113.10":
                return response(200, "client=" + headers["X-Forwarded-For"])
            if "X-Real-IP" in headers:
                return response(403, "denied")
            if "ip=" in req["path"]:
                return response(200, "client=" + parse_qs(req["path"].split("?", 1)[1])["ip"][0])
            return response(200, "normal client")

        prober = FakeProber(profile, handler)
        result = lab.probe_ip(prober, profile)
        techniques = {(f["technique"], f["state"]) for f in result["findings"]}
        self.assertIn(("xff", "risk"), techniques)
        self.assertIn(("uri_ip", "risk"), techniques)
        self.assertIn(("cdn_host", "risk"), techniques)
        self.assertIn(("cdn_ip", "risk"), techniques)
        self.assertEqual(result["sent"], profile and 19)
        self.assertEqual(prober.sent, 19)

        # Access-control bypass without reflection is also reported as risk.
        def denied(req):
            if "X-Real-IP" in req["headers"]:
                return response(200, "allowed")
            return response(403, "blocked")

        bypass = lab.probe_ip(FakeProber(profile, denied), profile)
        self.assertTrue(
            any(
                f["technique"] == "x-real-ip" and f["state"] == "risk"
                for f in bypass["findings"]
            )
        )

        # Identical responses yield no findings when no node Host is probed.
        plain = dict(
            profile,
            ip={"enabled": True, "uri_params": [], "cdn_hosts": []},
        )
        quiet = lab.probe_ip(
            FakeProber(plain, lambda req: response(200, "same")), plain
        )
        self.assertEqual(quiet["findings"], [])

    def test_ip_verdict_block_is_not_a_finding(self):
        s = "SENTINEL-1"
        # 伪造请求被 403/401 拒绝 = nginx 对非白名单 IP 拦截生效 = 非候选证据
        self.assertEqual(lab._ip_verdict(response(404), response(403), s), (None, ""))
        self.assertEqual(lab._ip_verdict(response(200), response(403), s), (None, ""))
        self.assertEqual(lab._ip_verdict(response(200), response(401), s), (None, ""))
        # 基线被拦但携带伪造标识后放行 = 绕过访问限制 = risk
        self.assertEqual(lab._ip_verdict(response(403), response(200), s)[0], "risk")
        # 响应回显伪造地址 = risk
        self.assertEqual(
            lab._ip_verdict(response(200), response(200, body="x" + s + "y"), s)[0], "risk"
        )
        # 良性状态变化（非拦截）仍需人工确认 = review
        self.assertEqual(lab._ip_verdict(response(200), response(302), s)[0], "review")

    def test_form_and_json_injection_probes(self):
        form_def = {
            "sandbox": True,
            "project": "甲",
            "domain": "stage.example.org",
            "name": "表单接口",
            "method": "POST",
            "path": "/form",
            "form": {"q": "shirt", "page": "1"},
            "ip": {"enabled": False},
        }
        self.write([form_def])
        profile = self.profile()

        def form_handler(req):
            form = {k: v[0] for k, v in parse_qs(req["body"].decode()).items()}
            value = form.get("q", "")
            if form.get("page") != "1":
                return response(200, "page")
            if "'" in value and "AND" not in value and "SLEEP" not in value and "pg_sleep" not in value:
                return response(500, "You have an error in your SQL syntax")
            if "AND '1'='1" in value:
                return response(200, "A" * 10)
            if "AND '1'='2" in value:
                return response(200, "A" * 60)
            if "SLEEP(2)" in value or "pg_sleep(2)" in value:
                return response(200, "ok", ms=2020)
            if "<svg/onload=atlasxss9359()>" in value:
                return response(
                    200,
                    'echo <svg/onload=atlasxss9359()>',
                    headers={"content-type": "text/html; charset=utf-8"},
                )
            if "1337*7" in value:
                return response(200, "result 9359")
            if "etc/passwd" in value:
                return response(200, "root:x:0:0:root:/root:/bin/sh")
            if "atlasCmd9359" in value:
                return response(200, "out atlasCmd9359")
            if ";sleep 2;" in value:
                return response(200, "ok", ms=2020)
            return response(200, "results for shirt")

        result = lab.probe_input(FakeProber(profile, form_handler), profile)
        techniques = {f["technique"] for f in result["findings"]}
        for expected in (
            "sqli_error",
            "sqli_boolean",
            "sqli_time",
            "xss_reflected",
            "ssti",
            "lfi",
            "cmdi_output",
            "cmdi_time",
        ):
            self.assertIn(expected, techniques)
        self.assertEqual(result["sent"], 21)
        xss = next(f for f in result["findings"] if f["technique"] == "xss_reflected")
        self.assertEqual((xss["state"], xss["item"]), ("risk", "form.q"))

        # JSON leaf enumeration and nested injection.
        json_def = {
            "sandbox": True,
            "project": "甲",
            "domain": "stage.example.org",
            "name": "JSON 接口",
            "method": "POST",
            "path": "/json",
            "json": {"keyword": "shirt", "filters": {"page": 1}},
            "ip": {"enabled": False},
        }
        self.write([json_def])
        jprofile = self.profile()

        def json_handler(req):
            body = json.loads(req["body"])
            value = str(body.get("filters", {}).get("page", ""))
            if "<svg/onload=atlasxss9359()>" in value:
                return response(200, value, headers={"content-type": "text/html"})
            return response(200, "json baseline")

        jresult = lab.probe_input(FakeProber(jprofile, json_handler), jprofile)
        self.assertTrue(
            any(
                f["item"] == "json.filters.page" and f["technique"] == "xss_reflected"
                for f in jresult["findings"]
            )
        )

        # JSON responses only flag XSS for review, not as confirmed risk.
        def json_only(req):
            body = json.loads(req["body"])
            value = str(body.get("keyword", ""))
            if "<svg/onload=atlasxss9359()>" in value:
                return response(200, value, headers={"content-type": "application/json"})
            return response(200, "{}")

        review = lab.probe_input(FakeProber(jprofile, json_only), jprofile)
        xss = [f for f in review["findings"] if f["technique"] == "xss_reflected"]
        self.assertEqual(xss[0]["state"], "review")

    def test_run_and_cancel(self):
        profile_id = self.get()["labProfiles"][0]["profile"]
        self.assertEqual(
            self.post(
                "lab-probes",
                {"profile": profile_id, "kind": "ip", "confirmed": True},
            ).status_code,
            200,
        )
        with database(True) as db:
            task = lab.claim(db)
        self.assertEqual(task["state"], "running")
        fake = FakeProber(
            self.profile(),
            lambda req: response(200, "client=" + req["headers"].get("X-Forwarded-For", "")),
        )
        os.environ["ATLAS_LAB_TOKEN"] = "token-1"
        os.environ["ATLAS_LAB_PASSWORD"] = "pw-1"
        with patch.object(lab, "Prober", lambda profile, before=None: fake):
            # before is None here, so run()'s cancellation hook is not exercised.
            lab.run(task)
        os.environ.pop("ATLAS_LAB_TOKEN")
        os.environ.pop("ATLAS_LAB_PASSWORD")
        run = self.get()["labRuns"][0]
        self.assertEqual((run["state"], run["sent"]), ("done", fake.sent))
        self.assertGreater(len(run["findings"]), 0)
        self.assertNotIn("pw-1", json.dumps(run))
        self.assertNotIn("token-1", json.dumps(run))

        # Cancel queued task: claim must not pick it up.
        with database(True) as db:
            db.execute(
                "UPDATE lab_runs SET state='done',ts=ts-60 WHERE id=?",
                (run["id"],),
            )
        self.assertEqual(
            self.post(
                "lab-probes",
                {"profile": profile_id, "kind": "input", "confirmed": True},
            ).status_code,
            200,
        )
        queued = self.get()["labRuns"][0]
        cancelled = self.post("lab-probes", {"cancel": queued["id"]})
        self.assertEqual(cancelled.status_code, 200)
        with database(True) as db:
            self.assertIsNone(lab.claim(db))
        self.assertEqual(self.get()["labRuns"][0]["state"], "stopped")

    def test_scanner_nuclei_and_zap(self):
        nuclei = "\n".join(
            [
                json.dumps(
                    {
                        "template-id": "sqli-detect",
                        "info": {
                            "name": "SQL Injection",
                            "severity": "high",
                            "tags": ["sqli", "database"],
                            "description": "<b>SQL injection</b> confirmed by matcher",
                            "reference": ["https://example.org/ref"],
                        },
                        "host": "https://stage.example.org",
                        "matched-at": "https://stage.example.org/search?q=secret#frag",
                        "request": "SECRET_REQUEST",
                        "response": "SECRET_RESPONSE",
                        "curl-command": "curl SECRET_CURL",
                        "matcher-name": "error",
                    }
                ),
                json.dumps(
                    {
                        "template-id": "other",
                        "info": {"name": "Other", "severity": "info"},
                        "matched-at": "https://not-authorized.example.com/x",
                    }
                ),
            ]
        )
        token = {"Authorization": "Bearer scanner-test"}
        self.assertEqual(
            self.c.post("/ingest/scanner", json={"engine": "nuclei", "content": nuclei}).status_code,
            401,
        )
        result = self.c.post(
            "/ingest/scanner",
            json={"engine": "nuclei", "content": nuclei},
            headers=token,
        )
        self.assertEqual(result.status_code, 200, result.data)
        self.assertEqual(
            {k: result.json[k] for k in ("accepted", "updated", "ignored")},
            {"accepted": 1, "updated": 0, "ignored": 1},
        )
        again = self.c.post(
            "/ingest/scanner",
            json={"engine": "nuclei", "content": nuclei},
            headers=token,
        )
        self.assertEqual(again.json["accepted"], 0)
        self.assertEqual(again.json["updated"], 1)

        items = self.get("security?project=甲")["scannerResults"]
        self.assertEqual(len(items), 1)
        item = items[0]
        self.assertEqual(item["rule"], "sqli-detect")
        self.assertEqual(item["category"], "SQL 注入")
        self.assertEqual(item["severity"], "critical")
        self.assertEqual(item["location"], "https://stage.example.org/search")
        self.assertEqual(item["status"], "suspected")
        dumped = json.dumps(items)
        for secret in ("SECRET_REQUEST", "SECRET_RESPONSE", "SECRET_CURL", "secret"):
            self.assertNotIn(secret, dumped)
        self.assertIn("SQL injection", item["evidence"])
        self.assertNotIn("<b>", item["evidence"])

        zap = json.dumps(
            {
                "site": [
                    {
                        "@name": "https://stage.example.org",
                        "alerts": [
                            {
                                "pluginid": "40012",
                                "alert": "Cross Site Scripting (Reflected)",
                                "riskcode": "2",
                                "riskdesc": "Medium (High)",
                                "desc": "<p>Cross-site scripting issue</p>",
                                "solution": "Encode output",
                                "cweid": "79",
                                "instances": [
                                    {
                                        "uri": "https://stage.example.org/page?token=abc",
                                        "param": "q",
                                        "evidence": "<script>alert(1)</script>",
                                        "attack": "SECRET_ATTACK",
                                        "request": "SECRET_ZAP_REQUEST",
                                        "response": "SECRET_ZAP_RESPONSE",
                                    }
                                ],
                            }
                        ],
                    }
                ]
            }
        )
        imported = self.post(
            "scanner-import", {"engine": "zap", "content": zap}
        )
        self.assertEqual(imported.status_code, 200, imported.data)
        self.assertEqual(imported.json["accepted"], 1)
        zap_item = self.get("security?project=甲")["scannerResults"][0]
        self.assertEqual(zap_item["engine"], "zap")
        self.assertEqual(zap_item["category"], "XSS")
        self.assertEqual(zap_item["severity"], "warning")
        self.assertEqual(zap_item["location"], "https://stage.example.org/page")
        self.assertEqual(zap_item["parameter"], "q")
        zdump = json.dumps(self.get("security")["scannerResults"])
        for secret in ("SECRET_ATTACK", "SECRET_ZAP_REQUEST", "SECRET_ZAP_RESPONSE", "token=abc"):
            self.assertNotIn(secret, zdump)

        # Review permissions and state changes.
        self.c.set_cookie("atlas", "viewer")
        self.assertEqual(
            self.post("scanner-review", {"id": item["id"], "status": "confirmed"}).status_code,
            403,
        )
        self.c.set_cookie("atlas", "security_analyst")
        review = self.post("scanner-review", {"id": item["id"], "status": "confirmed"})
        self.assertEqual(review.status_code, 200)
        updated = self.get("security")["scannerResults"]
        row = next(r for r in updated if r["id"] == item["id"])
        self.assertEqual((row["status"], row["reviewed_by"]), ("confirmed", "security_analyst"))
        self.assertEqual(
            self.post("scanner-review", {"id": item["id"], "status": "bad"}).status_code,
            400,
        )
        self.assertEqual(
            self.post(
                "scanner-import", {"engine": "zap", "content": "{bad json"}
            ).status_code,
            400,
        )
        self.assertEqual(
            self.post("scanner-import", {"engine": "other", "content": "{}"}).status_code,
            400,
        )

    def test_cdn_nodes_and_virtual_dns_binding(self):
        os.environ["ATLAS_LAB_TOKEN"] = "token-1"
        self.addCleanup(os.environ.pop, "ATLAS_LAB_TOKEN", None)
        # Built-in CDN catalog present
        sec = self.get("security")
        pools = {c["vendor"]: c for c in sec["cdnPools"]["items"]}
        self.assertGreaterEqual(len(pools), 8)
        self.assertTrue(pools["cloudflare"]["sources"])

        # Private/loopback IPs rejected (SSRF guard)
        self.assertEqual(
            self.post(
                "cdn-nodes",
                {"vendor": "cloudflare", "name": "Bad Local", "connect_ip": "127.0.0.1"},
            ).status_code,
            400,
        )
        self.assertEqual(
            self.post(
                "cdn-nodes",
                {"vendor": "cloudflare", "name": "Bad Meta", "connect_ip": "169.254.169.254"},
            ).status_code,
            400,
        )

        # Non-admin denied
        self.c.set_cookie("atlas", "security_analyst")
        self.assertEqual(
            self.post(
                "cdn-nodes",
                {"vendor": "cloudflare", "name": "CF Edge", "connect_ip": "104.16.132.229"},
            ).status_code,
            403,
        )
        self.c.set_cookie("atlas", "admin")

        # Add valid Cloudflare CDN node with public Virtual DNS IP
        added = self.post(
            "cdn-nodes",
            {
                "vendor": "cloudflare",
                "name": "CF Edge 1",
                "connect_ip": "104.16.132.229",
                "project": "甲",
            },
        )
        self.assertEqual(added.status_code, 200, added.data)
        sec2 = self.get("security")
        self.assertEqual(len(sec2["cdnNodes"]), 1)
        self.assertIn("CF-Connection-IP", sec2["cdnNodes"][0]["headers"])
        self.assertGreaterEqual(sec2["labProfiles"][0]["virtualDnsCount"], 1)

        # Probe with DB CDN node performs Virtual DNS connection and detects bypass
        profile = dict(self.profile(), ip={"enabled": True, "uri_params": [], "cdn_hosts": []})
        db_nodes = sec2["cdnNodes"]

        def vdns_handler(req):
            if req.get("connect_ip") == "104.16.132.229":
                if req["headers"].get("CF-Connection-IP"):
                    return response(200, "allowed " + req["headers"]["CF-Connection-IP"])
                return response(200, "bypassed via cdn node")
            return response(403, "origin forbidden")

        res = lab.probe_ip(FakeProber(profile, vdns_handler), profile, db_nodes=db_nodes)
        techniques = {f["technique"] for f in res["findings"]}
        self.assertIn("cdn_virtual_dns", techniques)
        self.assertIn("cdn_ip", techniques)
        self.assertTrue(any(f["technique"] == "cdn_virtual_dns" and f["state"] == "risk" for f in res["findings"]))

        # Verify Prober.raw_request rejects private connect_ip at runtime too
        real_prober = lab.Prober(profile, interval=0)
        with self.assertRaises(lab.ProbeStop):
            real_prober.raw_request({"method": "GET", "path": "/", "headers": {}, "body": b"", "connect_ip": "10.0.0.1"})

        # Toggle and delete CDN node
        nid = added.json["id"]
        self.assertFalse(self.post("cdn-nodes", {"toggle": nid}).json["enabled"])
        self.assertTrue(self.post("cdn-nodes", {"delete": nid}).json["ok"])


if __name__ == "__main__":
    unittest.main()
