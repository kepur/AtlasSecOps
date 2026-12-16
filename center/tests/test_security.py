import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from test_center import HEAD, app, database, now, store
from test_intel import CVE, NVD

import endpoint_trials as trials
import intel_feeds as feeds
import journal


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
        entries = self.get("requests")["items"]
        self.assertEqual(len(entries), 2)
        self.assertEqual(entries[0]["uri"], "/health")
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
        first = self.get("requests")
        self.assertEqual(len(first["items"]), 20)
        self.assertEqual(
            len(self.get("requests?before=" + str(first["before"]))["items"]), 1
        )
        full = self.c.get("/api/requests?format=jsonl&project=甲").data.decode()
        self.assertEqual(len(full.splitlines()), 22)
        self.assertNotIn("secret", full)
        self.assertIn("text/html", full)
        with database(True) as db:
            journal.cleanup(db, now() + 604801)
        self.assertFalse(self.get("requests")["items"])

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
