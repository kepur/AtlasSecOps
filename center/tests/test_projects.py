import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from test_center import HEAD, app, checks, database, now, store, worker

import sources
import journal

TOKEN = {"Authorization": "Bearer telemetry-test"}


class ProjectTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        env = patch.dict(
            os.environ,
            ATLAS_CHECKS="0",
            ATLAS_SITE_CHECKS="1",
            PROM_URL="",
            TELEMETRY_TOKEN="telemetry-test",
        )
        env.start()
        self.addCleanup(env.stop)
        store.STATE = Path(tmp.name)
        store.DB = store.STATE / "test.sqlite"
        store.init()
        self.c = app.test_client()
        with database(True) as db:
            for user in ("admin", "operator", "approver", "viewer"):
                db.execute(
                    "INSERT INTO sessions VALUES(?,?,?,?)",
                    (store.digest(user), user, user, now() + 300),
                )
        self.c.set_cookie("atlas", "admin")

    def state(self):
        return self.c.get("/api/state").get_json()

    def post(self, path, **data):
        return self.c.post("/api/" + path, json=data, headers=HEAD)

    def add(self, name="支付", domains="shop.example.org", **kw):
        return self.post(
            "domains",
            project=name,
            revision=self.state()["revision"],
            domains=domains,
            create=True,
            **kw,
        )

    def ingest(self, **data):
        return self.c.post("/ingest/telemetry", json=data, headers=TOKEN)

    def test_project_and_batch(self):
        self.assertEqual(
            self.post("projects", project="支付", interval=900).status_code, 200
        )
        self.assertFalse(self.state()["assets"])
        self.assertEqual(self.state()["projects"][0]["name"], "支付")
        self.assertEqual(
            self.add(
                domains="hello.example.org\nlocalhost\n127.0.0.1\nuser@test.example.org"
            ).status_code,
            400,
        )
        self.assertFalse(self.state()["assets"])
        r = self.add(
            domains="Shop.example.org 入口\nhttps://shop.example.org/\napi.example.org,支付接口\ncdn.example.org",
            note="默认",
        )
        self.assertEqual((r.json["count"], r.json["skipped"]), (3, 1))
        self.assertEqual(
            {a["name"] for a in self.state()["assets"]}, {"入口", "支付接口", "默认"}
        )
        self.assertEqual(self.add().status_code, 400)
        self.assertEqual(self.add("结算").status_code, 200)
        self.assertTrue(
            all(
                a["interval"] == 900
                for a in self.state()["assets"]
                if a["project"] == "支付"
            )
        )
        self.assertEqual(
            self.post("projects", project="支付", interval=60, edit=True).status_code,
            200,
        )
        for a in self.state()["assets"]:
            self.assertEqual(a["interval"], 60 if a["project"] == "支付" else 300)
        self.assertEqual(
            self.post(
                "domains", project="支付", revision=1, domains="new.example.org"
            ).status_code,
            400,
        )

    def test_health_path_identity_and_approval(self):
        for bad in ["health", "https://site.example/a", "//site.example", "/a/../x", "/%2F",
                    "/a?token=x", "/a#b", "/a b", "/a\\b", "/a\r\n", "/./", "/" + "a"*512, 42, None]:
            self.assertEqual(self.add(health_path=bad).status_code, 400, bad)
        self.assertFalse(self.state()["assets"])
        self.assertEqual(self.add(health_path="/health", authorize=True, note="API").status_code, 200)
        a = self.state()["assets"][0]
        self.assertEqual((a["target"], a["health_path"]), ("https://shop.example.org/", "/health"))
        key = a["id"]
        self.assertTrue(a["approved"])
        self.assertEqual(self.post("probe-now", id=key).status_code, 200)
        with patch("checks.socket.getaddrinfo", return_value=[]) as dns:
            self.assertEqual(checks.check(dict(a, health_path="/other"))["error"], "未授权")
            dns.assert_not_called()
            checks.check(a)
            dns.assert_called_once()
        self.c.set_cookie("atlas", "operator")
        self.assertEqual(self.add(id=key, health_path="/other").status_code, 400)
        self.assertEqual(self.add(id=key, note="后端").status_code, 200)
        self.assertEqual(self.state()["assets"][0]["health_path"], "/health")
        self.c.set_cookie("atlas", "admin")
        self.assertEqual(self.add(id=key, health_path="/version.txt").status_code, 200)
        b = self.state()["assets"][0]
        self.assertEqual((b["id"], b["approved"], b["name"], b["health_path"]), (key, True, "后端", "/version.txt"))
        self.assertEqual(self.add(id=key, health_path="").status_code, 200)
        self.assertEqual(self.state()["assets"][0]["health_path"], "/")

    def test_health_batch(self):
        response = self.add(domains="a.example.org\nb.example.org", health_path="/health", authorize=True)
        self.assertEqual(response.status_code, 200)
        ids = response.json["ids"]
        self.assertTrue(all(a["approved"] and a["health_path"] == "/health" for a in self.state()["assets"]))
        self.assertEqual(self.add(ids=ids, authorize=True, health_path="/actuator/health").status_code, 200)
        self.assertTrue(all(a["approved"] and a["health_path"] == "/actuator/health" for a in self.state()["assets"]))
        self.assertEqual(self.add(ids=ids, authorize=False).status_code, 200)
        self.assertTrue(all(not a["approved"] and a["health_path"] == "/actuator/health" for a in self.state()["assets"]))

    def test_health_probe_status_history_and_alerts(self):
        self.add(authorize=True)
        a = self.state()["assets"][0]
        key = a["id"]
        with database(True) as db:
            worker.record(db, key, {"ts": now()-60, "ok": 0, "status": 503, "ms": 45})
        self.add(id=key, authorize=True, health_path="/version.txt")
        a = self.state()["assets"][0]
        self.assertEqual(a["ts"], 0)
        self.assertFalse(self.c.get("/api/history/" + key).json)
        with (
            patch("checks.socket.getaddrinfo", return_value=[(2,1,6,"",("8.8.8.8",443))]),
            patch("checks.socket.socket"),
            patch("checks.ssl.create_default_context") as ctx,
            patch("checks.http.client.HTTPConnection") as connection,
        ):
            sock = ctx.return_value.wrap_socket.return_value
            sock.getpeercert.return_value = {"notAfter": "Dec 16 10:01:00 2040 GMT"}
            sock.version.return_value = "TLSv1.3"
            resp = connection.return_value.getresponse.return_value.__enter__.return_value
            resp.getheader.side_effect = lambda k, default=None: "max-age=3600" if k == "Strict-Transport-Security" else default
            resp.version = 11
            for status, ok in [(200, 1), (204, 1), (302, 0), (403, 0), (503, 0), (404, 1)]:
                resp.status = status
                row = checks.check(a)
                self.assertEqual((row["status"], row["ok"]), (status, ok))
                self.assertEqual(row["exchange"]["path"], "/version.txt")
                self.assertEqual(connection.return_value.request.call_args.args, ("GET", "/version.txt"))
            connection.return_value.getresponse.side_effect = TimeoutError()
            self.assertEqual(checks.check(a)["ok"], 0)
        with database(True) as db:
            worker.record(db, key, row)
            journal.observe(db, key, a, row, "scheduled")
            journal.observe(db, key, a, row, "manual")
            for _ in range(2):
                checks.evaluate(db, key, a, row)
            self.assertEqual(db.execute("SELECT count(*) FROM events").fetchone()[0], 0)
            self.assertEqual(db.execute("SELECT count(*) FROM outbox").fetchone()[0], 0)
        saved = self.state()["assets"][0]
        self.assertEqual((saved["ok"], saved["availability"], saved["status"]), (1, 100, 404))
        self.assertEqual([v["ok"] for v in self.c.get("/api/history/" + key).json], [1])
        report = self.c.get("/api/report").json
        self.assertEqual([(r["id"], r["good"], r["n"]) for r in report["uptime"]], [(key, 1, 1)])
        self.assertEqual(report["strip"]["rows"][key][0][1:3], [1, 1])
        self.assertFalse(report["failures"])
        # It worked, so it is on record without being listed as a problem.
        self.assertFalse(report["requests"]["items"])
        kept = self.c.get("/api/requests?view=all").json["items"]
        self.assertEqual([r["uri"] for r in kept], ["/version.txt"])
        with database(True) as db:
            for _ in range(2):
                checks.evaluate(db, key, a, dict(row, status=503, ok=0))
            for _ in range(2):
                checks.evaluate(db, key, a, row)
            self.assertEqual([r[0] for r in db.execute("SELECT status FROM events ORDER BY id")], ["firing", "resolved"])

    def test_batch_grants(self):
        self.add(domains="a.example.org\nb.example.org")
        self.add("结算")
        rows = self.state()["assets"]
        keys = [r["id"] for r in rows if r["project"] == "支付"]
        self.assertEqual(
            self.add(ids=[r["id"] for r in rows], authorize=True).status_code, 400
        )
        self.assertEqual(self.add(ids=keys, authorize=True).json["count"], 2)
        self.assertEqual(sum(a["approved"] for a in self.state()["assets"]), 2)
        self.assertEqual(self.add(ids=keys, authorize=False).status_code, 200)
        self.assertFalse(any(a["approved"] for a in self.state()["assets"]))
        self.c.set_cookie("atlas", "operator")
        self.assertEqual(self.add(ids=keys, authorize=True).status_code, 400)

    def test_500(self):
        names = "\n".join(f"site-{i}.example.org" for i in range(500))
        self.assertEqual(
            self.add(domains=names + "\nover.example.org").status_code, 400
        )
        self.assertEqual(self.add(domains=names).json["count"], 500)
        self.assertEqual(len(self.c.get("/api/report").json["assets"]), 500)

    def test_grant(self):
        self.c.set_cookie("atlas", "operator")
        self.assertEqual(self.add(authorize=True).status_code, 400)
        self.assertEqual(self.add().status_code, 200)
        a = self.state()["assets"][0]
        self.assertFalse(a["approved"])
        self.c.set_cookie("atlas", "admin")
        with patch("checks.socket.getaddrinfo", return_value=[]) as dns:
            self.assertEqual(checks.check(a)["error"], "未授权")
            dns.assert_not_called()
            self.assertEqual(
                self.add(id=a["id"], note="主站", authorize=True).status_code, 200
            )
            self.assertTrue(self.state()["assets"][0]["approved"])
            with database() as db:
                opts = sources.settings(db)
                rev, assets = store.config(db)
            self.assertTrue(sources.site_active(opts))
            worker.local_task(worker.LocalProvider(), assets[a["id"]], rev, opts)
            dns.assert_called_once()
            self.assertEqual(self.add(id=a["id"], authorize=False).status_code, 200)
            self.assertEqual(checks.check(a)["error"], "未授权")
            self.assertIsNone(
                worker.local_task(worker.LocalProvider(), assets[a["id"]], rev, opts)
            )
            dns.assert_called_once()
        self.c.set_cookie("atlas", "viewer")
        self.assertEqual(self.post("projects", project="新项目").status_code, 403)

    def test_telemetry(self):
        self.add(domains="one.example.org =1+2\ntwo.example.org")
        self.add("结算")
        a, b, c = self.state()["assets"]
        ids = [r["id"] for r in (a, b, c) if r["project"] == "支付"]
        other = next(r["id"] for r in (a, b, c) if r["project"] == "结算")
        ts = now() // 60 * 60 - 60
        items = [
            {
                "asset_id": k,
                "ts": ts,
                "requests": 120,
                "transactions": 60,
                "connections": 30,
                "visits": 12,
            }
            for k in [*ids, other]
        ]
        event = {
            "asset_id": ids[0],
            "id": "abc",
            "ts": ts,
            "path": "/page?private=x",
            "severity": "high",
            "category": "异常请求",
            "action": "block",
            "client_ip": "192.0.2.11",
        }
        self.assertEqual(self.c.post("/ingest/telemetry", json={}).status_code, 401)
        self.assertEqual(
            self.ingest(
                traffic=items, events=[dict(event, asset_id="unknown")]
            ).status_code,
            400,
        )
        self.assertIsNone(self.c.get("/api/report").json["summary"]["requests"])
        self.assertEqual(
            self.ingest(
                traffic=items, events=[event, dict(event, asset_id=other)]
            ).json["newEvents"],
            2,
        )
        self.assertEqual(
            self.ingest(traffic=items, events=[event]).json["newEvents"], 0
        )
        with database(True) as db:
            for key in [ids[0], other]:
                worker.record(db, key, {"ts": ts, "ok": 1, "ms": 32})
        d = self.c.get("/api/report?project=支付").json
        self.assertEqual(d["summary"]["visits"], 24)
        self.assertEqual(d["summary"]["requests"], 240)
        self.assertIsNone(d["summary"]["bytes_in"])
        self.assertEqual(len(d["uptime"]), 1)
        self.assertEqual(d["series"][0]["transactions"], 2)
        self.assertEqual(d["series"][0]["connections"], 1)
        self.assertEqual(d["risk"]["high"], 1)
        self.assertEqual(d["blocks"][0]["n"], 1)
        self.assertEqual(d["events"][0]["path"], "/page")
        self.assertEqual(self.c.get("/api/report?hours=168").json["risk"]["high"], 2)
        self.assertEqual(self.c.get("/api/report?hours=8").status_code, 400)
        csv = self.c.get("/api/report?project=支付&format=csv").data.decode("utf-8-sig")
        self.assertNotIn("结算", csv)
        self.assertNotIn("private", csv)
        self.assertIn("'=1+2", csv)

    def test_approval(self):
        self.add()
        params = {"project": "支付", "address": "192.0.2.1", "reason": "核实拦截"}
        self.assertEqual(self.post("ip-review", **params).status_code, 200)
        self.assertEqual(self.post("ip-review", **params).status_code, 400)
        self.assertEqual(
            self.post("ip-review", id=1, status="reviewed").status_code, 400
        )
        self.c.set_cookie("atlas", "approver")
        self.assertEqual(
            self.post("ip-review", id=1, status="reviewed").status_code, 200
        )
        self.assertEqual(self.c.get("/api/report").json["ip"][0]["status"], "reviewed")
        self.assertEqual(self.post("ip-review", id=1, status="closed").status_code, 200)

    def test_upgrade(self):
        self.add()
        with database(True) as db:
            db.execute("DROP TABLE traffic")
            db.execute("PRAGMA user_version=1")
        store.init()
        store.init()
        self.assertEqual(len(self.c.get("/api/report").json["assets"]), 1)

    def test_probe_now(self):
        self.add(authorize=False)
        asset = self.state()["assets"][0]
        aid = asset["id"]
        # Unapproved domain rejected
        self.assertEqual(self.post("probe-now", id=aid).status_code, 403)
        # Approve domain
        self.assertEqual(
            self.post(
                "domains",
                project=asset["project"],
                revision=self.state()["revision"],
                ids=[aid],
                authorize=True,
            ).status_code,
            200,
        )
        # Without ATLAS_SITE_CHECKS=1 -> 409
        with patch.dict(os.environ, {"ATLAS_SITE_CHECKS": "0"}):
            self.assertEqual(self.post("probe-now", id=aid).status_code, 409)
        # With ATLAS_SITE_CHECKS=1 -> 200 and queued in DB
        with patch.dict(os.environ, {"ATLAS_SITE_CHECKS": "1"}):
            res = self.post("probe-now", id=aid)
            self.assertEqual(res.status_code, 200, res.data)
            self.assertEqual(res.json["count"], 1)
            with database() as db:
                self.assertEqual(store.get(db, "probe_now"), [aid])
            # Immediate retry rate-limited
            self.assertEqual(self.post("probe-now", id=aid).status_code, 429)
