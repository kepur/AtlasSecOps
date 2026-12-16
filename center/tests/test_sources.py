import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from test_center import ASSET, app, database, now, prometheus, store, vector, worker

import sources
from probes import ProbeSite, observation_key

BASE = "https://prom.example.org"


class DiscoveryTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        self.root = root / "config"
        self.root.mkdir()
        self.env = patch.dict(
            os.environ,
            {
                "PROM_CONFIG_ROOT": str(self.root),
                "PROM_ORIGINAL_ROOT": "/srv/prom",
                "PROM_URL": "",
                "PROM_ALLOWED_URLS": BASE,
                "ATLAS_CHECKS": "1",
            },
        )
        self.env.start()
        self.addCleanup(self.env.stop)
        store.STATE = root
        store.DB = root / "test.sqlite"
        store.init()
        self.client = app.test_client()
        self.client.set_cookie("atlas", "admin")
        with database(True) as db:
            db.execute(
                "INSERT INTO sessions VALUES(?,?,?,?)",
                (store.digest("admin"), "admin", "admin", now() + 300),
            )
        self.main = self.root / "prometheus.yml"
        self.main.write_text("""scrape_configs:
- job_name: blackbox
  static_configs:
  - targets: ['https://example.org/health','https://example.org/health','https://example.org/path?token=REDACTME']
    labels: {project: 收银台, group: http}
  file_sd_configs:
  - files: [/srv/prom/targets/*.json, targets/other.yml]
""")
        (self.root / "targets").mkdir()
        (self.root / "targets" / "ports.json").write_text(
            json.dumps(
                [
                    {
                        "targets": ["example.net:80"],
                        "labels": {"idc": "DC01", "group": "tcp-port"},
                    }
                ]
            )
        )
        (self.root / "targets" / "other.yml").write_text("- targets: [example.edu:443]")
        self.opts = {
            "mode": "hybrid",
            "method": "both",
            "auto": True,
            "local": True,
            "version": 0,
            "url": BASE,
            "file": "prometheus.yml",
        }

    def post(self, path, data):
        return self.client.post("/api/" + path, json=data, headers={"X-Atlas": "1"})

    def state(self):
        return self.client.get("/api/state").json

    @staticmethod
    def api(url, name, params):
        assert (url, name, params) == (BASE, "targets", {"state": "active"})
        return {
            "activeTargets": [
                {
                    "labels": {
                        "job": "blackbox",
                        "instance": "https://example.org/health",
                        "project": "收银台",
                        "group": "http",
                    }
                },
                {
                    "labels": {"job": "dns", "instance": "example.test"},
                    "scrapeUrl": "REDACTME",
                    "discoveredLabels": {"ignore": "REDACTME"},
                },
            ]
        }

    def test_review_and_publish(self):
        self.assertEqual(self.post("source", self.opts).status_code, 200)
        state = self.state()
        self.assertTrue(state["source"]["pending"])
        opts = state["source"]["options"]
        sources.discover(opts, self.api)
        state = self.state()
        self.assertEqual(state["assets"], [])
        snapshot = state["source"]["discovery"]
        self.assertEqual(
            (snapshot["added"], snapshot["skipped"], snapshot["duplicates"]), (4, 1, 2)
        )
        self.assertNotIn("REDACTME", json.dumps(state))
        self.assertTrue(any(c["idc"] == "DC01" for c in snapshot["candidates"]))
        change = {
            "revision": 1,
            "discovered": [r["id"] for r in snapshot["candidates"]],
            "snapshot": snapshot["stamp"],
        }
        preview = self.post("preview", change)
        self.assertEqual(preview.status_code, 200)
        self.assertEqual(
            self.post("publish", dict(change, stamp=preview.json["stamp"])).status_code,
            200,
        )
        self.assertTrue(all(a["kind"] == "observe" for a in self.state()["assets"]))
        self.main.write_text("scrape_configs: []")
        sources.discover(opts, self.api)
        self.assertEqual(len(self.state()["assets"]), 4)
        self.assertEqual(self.state()["source"]["discovery"]["removed"], 2)
        self.assertEqual(
            self.post("preview", dict(change, revision=2)).status_code, 409
        )

    def test_failed_scan_recovery_and_symlinks(self):
        self.post("source", dict(self.opts, method="file", url=""))
        opts = self.state()["source"]["options"]
        sources.discover(opts)
        self.assertEqual(len(self.state()["source"]["discovery"]["candidates"]), 3)
        secret = self.root.parent / "unrelated.yml"
        secret.write_text("- targets: [private.example.org]")
        (self.root / "hidden.yml").symlink_to(secret)
        self.assertNotIn("hidden.yml", sources.files())
        for pattern in [
            "../unrelated.yml",
            "hidden.yml",
            "/other/unrelated.yml",
            "targets/missing*.yml",
        ]:
            self.main.write_text("file_sd_configs:\n- files: ['" + pattern + "']")
            sources.discover(opts)
            d = self.state()["source"]["discovery"]
            self.assertIn("error", d)
            self.assertEqual(len(d["candidates"]), 3)
            self.assertNotIn("private.example.org", str(d))
        self.main.write_text("- targets: ['sample.example.org:80']")
        sources.discover(opts)
        self.assertNotIn("error", self.state()["source"]["discovery"])

    def test_version_pause_and_late_results(self):
        self.post("source", self.opts)
        old = self.state()["source"]["options"]
        worker.sync(lambda: prometheus.collect(vector(2)), old)
        self.assertEqual(len(self.state()["assets"]), 3)
        self.assertEqual(self.post("source", self.opts).status_code, 409)
        self.post("source", dict(self.opts, mode="standalone", version=1))
        worker.sync(lambda: prometheus.collect(vector(2)), old)
        sources.discover(old, self.api)
        state = self.state()
        self.assertFalse(state["assets"])
        self.assertFalse(state["configured"])
        self.assertTrue(state["checks"])
        self.assertFalse(state["source"]["discovery"]["candidates"])
        self.assertEqual(self.post("discover", {}).status_code, 409)
        self.post("source", dict(self.opts, mode="linked", version=2))
        self.assertFalse(self.state()["checks"])

    def test_disabled_local_task_cannot_dispatch(self):
        self.post("source", self.opts)
        opts = self.state()["source"]["options"]
        self.post("source", dict(self.opts, version=1, mode="linked"))
        with patch("worker.observe") as observe:
            self.assertIsNone(worker.local_task(None, ASSET, 1, opts))
            observe.assert_not_called()

    def test_admin_boundary(self):
        for override in [
            {"file": "../a.yml"},
            {"url": "http://127.0.0.1:3000"},
            {"interval": 0},
            {"period": 1},
            {"method": "api", "url": ""},
        ]:
            self.assertEqual(
                self.post("source", dict(self.opts, **override)).status_code, 400
            )
        with database(True) as db:
            db.execute("UPDATE sessions SET role='operator'")
        self.assertEqual(self.post("source", self.opts).status_code, 403)
        self.assertEqual(self.post("discover", {}).status_code, 403)
        self.assertFalse(self.state()["source"]["urls"])

    def test_api_allowlist(self):
        with (
            patch.dict(
                os.environ,
                {"PROM_TOKEN": "REDACTME", "PROM_URL": "https://primary.example.org"},
            ),
            patch("requests.Session.get") as get,
        ):
            r = get.return_value.__enter__.return_value
            r.status_code = 200
            r.iter_content.return_value = [
                b'{"status":"success","data":{"activeTargets":[]}}'
            ]
            prometheus.request_data(BASE, "targets", {})
            self.assertEqual(get.call_args.kwargs["headers"], {})
            self.assertFalse(get.call_args.kwargs["allow_redirects"])
            with self.assertRaises(ValueError):
                prometheus.request_data("https://untrusted.example.org", "targets", {})
            self.assertEqual(get.call_count, 1)

    def test_standalone_history_and_sites(self):
        asset = dict(ASSET, enabled=True, interval=60)
        with database(True) as db:
            db.execute("UPDATE revisions SET body=?", (json.dumps({"a-test": asset}),))
            for ts, ok in [(now() - 4000, 0), (now() - 60, 0), (now(), 1)]:
                worker.record(db, "a-test", {"ts": ts, "ok": ok})
        self.assertEqual(self.state()["assets"][0]["availability"], 50)
        self.assertEqual(observation_key("a-test", ProbeSite("local")), "a-test")
        self.assertNotEqual(
            observation_key("a-test", ProbeSite("a")),
            observation_key("a-test", ProbeSite("b")),
        )
