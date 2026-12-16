import gzip
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from test_center import HEAD, app, database, now, store

import intel_feeds as feeds

CVE = "CVE-2099-1234"
BULLETIN = {
    "title": "示例厂商预警",
    "url": "https://example.org/security",
    "zero_day": True,
}
KEV = {
    "count": 1,
    "dateReleased": "2099-01-03",
    "vulnerabilities": [
        {
            "cveID": CVE,
            "dateAdded": "2099-01-02",
            "vulnerabilityName": "sample",
            "requiredAction": "Update",
        }
    ],
}
NVD = {
    "totalResults": 1,
    "startIndex": 0,
    "vulnerabilities": [
        {
            "cve": {
                "id": CVE,
                "lastModified": "2099-01-01T12:00:00",
                "vulnStatus": "Analyzed",
                "descriptions": [{"lang": "en", "value": "Test advisory"}],
                "metrics": {
                    "cvssMetricV31": [
                        {"type": "Primary", "cvssData": {"baseScore": 8.1}}
                    ]
                },
            }
        }
    ],
}


class IntelTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        env = patch.dict(
            os.environ, ATLAS_INTEL="1", ATLAS_LIVE="0", FINDINGS_TOKEN="fixture"
        )
        env.start()
        self.addCleanup(env.stop)
        store.STATE = Path(tmp.name)
        store.DB = store.STATE / "data.sqlite"
        store.init()
        self.c = app.test_client()
        with database(True) as db:
            for user in ("admin", "security_analyst", "viewer"):
                db.execute(
                    "INSERT INTO sessions VALUES(?,?,?,?)",
                    (store.digest(user), user, user, now() + 300),
                )
        self.c.set_cookie("atlas", "admin")
        self.assertEqual(
            self.post(
                "domains",
                {
                    "create": True,
                    "project": "支付",
                    "revision": 1,
                    "domains": "test.example.org",
                },
            ).status_code,
            200,
        )
        self.asset = self.c.get("/api/state").json["assets"][0]["id"]
        self.finding = {
            "asset_id": self.asset,
            "component": "test",
            "status": "confirmed",
            "severity": "critical",
            "cve": CVE,
        }

    def post(self, path, data):
        return self.c.post("/api/" + path, headers=HEAD, json=data)

    def feed(self, name, doc):
        with patch.object(
            feeds,
            "download",
            return_value=doc if isinstance(doc, bytes) else json.dumps(doc),
        ):
            feeds.run(name)

    def get(self, suffix=""):
        return self.c.get("/api/intel" + suffix).json

    def test_zero_day_merge(self):
        ref = self.post("intel", BULLETIN).json["ref"]
        self.assertTrue(ref.startswith("ADV-"))
        self.assertEqual(self.get("?tab=zero")["total"], 1)
        self.assertEqual(self.get("?tab=kev")["total"], 0)
        self.assertFalse(self.c.get("/api/state").json["events"])
        data = dict(self.finding, cve=ref, evidence="内部报告", owner="甲")
        self.assertEqual(self.post("assessment", data).status_code, 200)
        self.feed("kev", KEV)
        self.assertEqual(
            self.post("intel", dict(BULLETIN, ref=ref, cve=CVE)).json["ref"], CVE
        )
        self.assertEqual(self.get()["total"], 1)
        self.assertEqual(self.get("/detail?ref=" + CVE)["items"][0]["owner"], "甲")
        self.assertEqual(self.get("?tab=open&project=支付")["total"], 1)
        self.assertEqual(self.get("?project=其他")["total"], 0)
        report = self.c.get("/api/report?project=支付").json
        self.assertEqual(report["risks"], {"active": 1, "confirmed": 1, "exploited": 1})
        self.assertEqual(
            self.post("assessment", dict(data, cve=CVE, status="fixed")).status_code,
            200,
        )
        self.assertEqual(self.get("?tab=open")["total"], 0)
        self.assertEqual(
            self.c.get("/api/state").json["events"][0]["status"], "resolved"
        )

    def test_permissions(self):
        self.assertEqual(
            self.post("intel", dict(BULLETIN, url="javascript:void(0)")).status_code,
            400,
        )
        self.assertEqual(
            self.post(
                "intel", dict(BULLETIN, url="https://example.org/?secret=1")
            ).status_code,
            400,
        )
        self.c.set_cookie("atlas", "viewer")
        self.assertEqual(self.post("intel", BULLETIN).status_code, 403)
        self.c.set_cookie("atlas", "security_analyst")
        self.assertEqual(self.post("intel/sync", {"sync": True}).status_code, 403)
        self.assertEqual(self.post("intel", BULLETIN).status_code, 200)
        self.assertEqual(self.post("assessment", self.finding).status_code, 400)

    def test_replay_and_rollback(self):
        def send(items):
            return self.c.post(
                "/ingest/findings",
                json={"records": items},
                headers={"Authorization": "Bearer fixture"},
            )

        self.assertEqual(
            send([self.finding, dict(self.finding, asset_id="missing")]).status_code,
            400,
        )
        self.assertEqual(self.get()["total"], 0)
        self.assertEqual(send([self.finding, self.finding]).status_code, 200)
        self.assertEqual(len(self.c.get("/api/state").json["events"]), 1)
        self.assertEqual(self.get()["items"][0]["linked"], 1)
        self.assertEqual(self.get()["items"][0]["zero_day"], 0)
        self.assertEqual(send([dict(self.finding, status="fixed")]).status_code, 200)
        self.assertEqual(self.get()["items"][0]["active"], 0)

    def test_combined_feeds(self):
        for _ in range(2):
            self.feed("kev", KEV)
            self.feed("nvd", NVD)
        self.assertEqual(self.get()["total"], 1)
        self.assertEqual(self.get()["items"][0]["cvss"], 8.1)
        scores = (
            "#model_version:v1,score_date:2099-01-03T00:00:00Z\ncve,epss,percentile\n"
        )
        scores += "".join(f"CVE-2099-{i:04},0.1234,0.1\n" for i in range(10000))
        self.feed("epss", gzip.compress(scores.encode()))
        self.assertEqual(self.get()["items"][0]["epss"], 0.1234)
        self.assertEqual(self.get()["total"], 1)
        self.assertFalse(self.c.get("/api/state").json["events"])
        self.feed("epss", b"bad data")
        self.feed("kev", dict(KEV, count=0, vulnerabilities=[]))
        self.assertEqual(self.get()["items"][0]["epss"], 0.1234)
        self.assertEqual(self.get()["stats"]["kev"], 1)
        self.assertEqual(self.get()["sync"]["feeds"]["kev"]["errors"], 1)
        changed = dict(
            NVD["vulnerabilities"][0]["cve"],
            lastModified="2099-02-02",
            vulnStatus="Rejected",
        )
        self.feed("nvd", dict(NVD, vulnerabilities=[{"cve": changed}]))
        self.assertEqual(self.get()["items"][0]["withdrawn"], 1)
        self.assertEqual(self.get()["items"][0]["zero_day"], 0)

    def test_kev_alert_requires_open_assessment(self):
        res = self.c.post(
            "/ingest/findings",
            json={"records": [self.finding]},
            headers={"Authorization": "Bearer fixture"},
        )
        self.assertEqual(res.status_code, 200)
        self.feed("kev", KEV)
        self.feed("kev", KEV)
        events = self.c.get("/api/state").json["events"]
        self.assertEqual(len(events), 2)
        self.assertIn("KEV", events[0]["summary"])
        self.assertEqual(events[0]["project"], "支付")

    def test_upgrade(self):
        for state in ("confirmed", "fixed"):
            self.c.post(
                "/ingest/findings",
                json={"records": [dict(self.finding, status=state)]},
                headers={"Authorization": "Bearer fixture"},
            )
        with database(True) as db:
            db.execute("DROP TABLE exposure")
            db.execute("DROP TABLE intel")
            db.execute("DELETE FROM settings WHERE k='inventory_migrated'")
            db.execute("PRAGMA user_version=2")
        store.init()
        store.init()
        self.assertEqual(self.get("/detail?ref=" + CVE)["items"][0]["status"], "fixed")
        self.feed("kev", KEV)
        self.assertEqual(len(self.c.get("/api/state").json["events"]), 2)

    def test_download_boundaries(self):
        with patch("intel_feeds.requests.Session") as mock:
            session = mock.return_value.__enter__.return_value
            response = session.get.return_value.__enter__.return_value
            response.status_code = 302
            with self.assertRaises(ValueError):
                feeds.download(feeds.URLS["nvd"], {})
            self.assertFalse(session.get.call_args.kwargs["allow_redirects"])
            self.assertFalse(session.trust_env)
            response.status_code = 200
            response.iter_content.return_value = [b"test"]
            self.assertEqual(feeds.download(feeds.URLS["nvd"], {}), b"test")

    def test_sync(self):
        with database(True) as db:
            self.assertIsNone(feeds.claim(db, now()))
        self.post("intel/sync", {"sync": True})
        with database(True) as db:
            self.assertEqual(feeds.claim(db, now()), "kev")
            self.assertEqual(feeds.claim(db, now()), "nvd")
        with patch.object(
            feeds, "download", return_value=json.dumps(dict(NVD, totalResults=2))
        ) as get:
            feeds.run("nvd")
            self.assertNotIn("example.org", str(get.call_args))
            self.assertNotIn(self.asset, str(get.call_args))
        info = self.get()["sync"]["feeds"]["nvd"]
        self.assertEqual(info["offset"], 1)
        with database(True) as db:
            self.assertEqual(feeds.claim(db, now() + 12), "nvd")
        self.feed("nvd", dict(NVD, totalResults=2, startIndex=1))
        self.assertEqual(self.get()["sync"]["feeds"]["nvd"]["cursor"], info["stop"])
        with patch.dict(os.environ, ATLAS_INTEL="0"):
            self.assertEqual(self.post("intel/sync", {"auto": True}).status_code, 400)
            with database(True) as db:
                self.assertIsNone(feeds.claim(db, now()))
