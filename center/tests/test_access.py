import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from test_center import HEAD, app, database, now, store


class AccessTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        store.STATE = Path(tmp.name)
        store.DB = store.STATE / "audit.sqlite"
        store.init()
        self.client = app.test_client()
        self.client.set_cookie("atlas", "admin")
        with database(True) as db:
            for user in ("admin", "viewer", "security_analyst"):
                db.execute(
                    "INSERT INTO sessions VALUES(?,?,?,?)",
                    (store.digest(user), user, user, now() + 300),
                )
        env = patch.dict(
            os.environ,
            {
                "ACCESS_" + k.upper() + "_TOKEN": "mock-" + k
                for k in ("client", "edge", "gateway", "app")
            },
        )
        env.start()
        self.addCleanup(env.stop)
        for rev, p in enumerate(("甲", "乙"), 1):
            r = self.client.post(
                "/api/domains",
                headers=HEAD,
                json={
                    "domains": "example.org",
                    "project": p,
                    "create": True,
                    "revision": rev,
                },
            )
            self.assertEqual(r.status_code, 200)
        self.keys = {
            a["project"]: a["id"] for a in self.client.get("/api/state").json["assets"]
        }
        self.base = {
            "request_id": "audit-001",
            "asset_id": self.keys["甲"],
            "ts": now() - 300,
        }

    def send(self, stage, /, **kw):
        return self.client.post(
            "/ingest/access/" + stage,
            headers={"Authorization": "Bearer mock-" + stage},
            json={"records": [dict(self.base, **kw)]},
        )

    def report(self, suffix=""):
        return self.client.get("/api/report" + suffix).json["access"]

    def test_200_is_not_receipt(self):
        self.assertEqual(
            self.send("client", status=200, category="cdn").status_code, 200
        )
        self.send("edge", cache="hit", status=200)
        self.send("gateway", request_id="audit-002", status=200, upstream_status=200)
        data = self.report()
        self.assertEqual(len(data["traces"]), 2)
        self.assertEqual({r["verdict"] for r in data["traces"]}, {"缺应用证据"})
        self.assertEqual(sum(r["ok"] for r in data["stats"]), 1)
        self.assertEqual(sum(r["received"] for r in data["stats"]), 0)

    def test_distinct_layers_and_projects(self):
        self.send("app", status=403)
        self.send("client", status=403, category="host")
        self.send("gateway", status=403, upstream_status=403)
        self.send("client", asset_id=self.keys["乙"], status=200)
        d = self.report("?project=甲")
        self.assertEqual(d["traces"][0]["verdict"], "应用有接收记录")
        self.assertEqual(d["traces"][0]["app"], 403)
        self.assertEqual(d["stats"][0]["ok"], 0)
        self.assertEqual(d["stats"][0]["received"], 1)
        self.assertEqual(
            self.report("?project=乙")["traces"][0]["verdict"], "缺应用证据"
        )
        csv = self.client.get("/api/report?format=csv&project=甲").data.decode(
            "utf-8-sig"
        )
        self.assertIn("应用有接收记录", csv)
        self.assertNotIn("乙", csv)
        self.assertIn("audit-001", csv)
        self.assertIn("403", csv)

    def test_conflicts_and_order(self):
        self.send("app")
        self.send("client", status=200)
        self.assertEqual(self.send("client", status=200).json["skipped"], 1)
        self.assertEqual(self.report()["stats"][0]["received"], 1)
        self.send("client", status=403)
        self.send("edge", request_id="audit-002", status=200, cache="hit")
        self.send("app", request_id="audit-002")
        self.send("app", request_id="audit-003")
        self.send("client", request_id="audit-003", status=200, ts=now())
        d = self.report()["stats"][0]
        self.assertEqual((d["conflicts"], d["ok"], d["received"]), (3, 0, 0))

    def test_auth_and_validation(self):
        path = "/ingest/access/app"
        self.assertEqual(
            self.client.post(
                path,
                json={"records": [self.base]},
                headers={"Authorization": "Bearer mock-edge"},
            ).status_code,
            401,
        )
        with patch.dict(os.environ, ACCESS_APP_TOKEN="mock-edge"):
            self.assertEqual(
                self.client.post(
                    path,
                    json={"records": [self.base]},
                    headers={"Authorization": "Bearer mock-edge"},
                ).status_code,
                403,
            )
        for variant in [
            {"status": True},
            {"status": 999},
            {"status": "200"},
            {"ts": now() - 700000},
            {"asset_id": "unknown"},
            {"raw": "forbidden"},
            {"stage": "gateway"},
            {"request_id": "bad?id"},
        ]:
            self.assertEqual(self.send("app", **variant).status_code, 400)
        self.assertEqual(self.report()["traces"], [])

    def test_manual_separation_and_rollback(self):
        self.send("client", status=200, category="xff")
        row = dict(self.base, stage="app", category="uri_ip")

        def submit(records):
            return self.client.post(
                "/api/access/import", json={"records": records}, headers=HEAD
            )

        self.client.set_cookie("atlas", "viewer")
        self.assertEqual(submit([row]).status_code, 403)
        self.client.set_cookie("atlas", "security_analyst")
        self.assertEqual(submit([row, dict(row, uri="sensitive")]).status_code, 400)
        self.assertEqual(len(self.report()["traces"]), 1)
        self.assertEqual(submit([row]).status_code, 200)
        self.assertEqual(
            {r["verdict"] for r in self.report()["traces"]},
            {"缺应用证据", "手工记录含应用日志"},
        )

    def test_window(self):
        self.send("edge", ts=now() - 7400, status=302)
        self.assertEqual(self.report()["stats"], [])
        self.assertEqual(self.report("?hours=24")["traces"][0]["edge"], 302)
