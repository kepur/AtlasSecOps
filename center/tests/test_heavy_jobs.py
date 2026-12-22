"""Queue for heavy imports and exports, home counts and the sample statistics."""

import json
import os
import signal
import sqlite3
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

_tmp = tempfile.TemporaryDirectory()
os.environ.update(ATLAS_STATE=_tmp.name, ATLAS_CHECKS="0", ATLAS_LIVE="0", LOCAL_LOGIN="1", PROM_URL="")
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from atlasec.core import db as store  # noqa: E402
from atlasec.cve_poc.payloads import importer  # noqa: E402
from atlasec.main import app  # noqa: E402
from atlasec.modules.assets import projects  # noqa: E402
from atlasec.modules.delivery import heavy  # noqa: E402

TEMPLATE = """id: CVE-2099-%04d
info:
  name: Acme Widget - Version Exposure %d
  severity: high
  classification:
    cve-id: CVE-2099-%04d
http:
  - method: GET
    path:
      - "{{BaseURL}}/version-%d"
    matchers-condition: and
    matchers:
      - type: word
        part: body
        words:
          - "ACME-LEAK-%d"
          - "version"
        condition: and
      - type: status
        status:
          - 200
"""


class Base(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.state = Path(tmp.name)
        for p in (
            patch.object(store, "STATE", self.state),
            patch.object(store, "DB", self.state / "atlas.sqlite"),
            patch.dict(os.environ, ATLAS_SITE_CHECKS="1", ATLAS_CHECKS="0", ATLAS_STATE=str(self.state)),
        ):
            p.start()
            self.addCleanup(p.stop)
        store.init()
        self.now = store.now()
        with store.database(True) as db:
            store.put(db, "worker", self.now)
            for role in ("admin", "security_analyst", "operator", "viewer"):
                db.execute("INSERT INTO sessions VALUES(?,?,?,?)", (store.digest(role), role, role, self.now + 999))
            projects.enroll(db, "admin", True, dict(project="A", create=True, domains="one.example.org\ntwo.example.org",
                                                    authorize=True, revision=store.config(db)[0]))

    def call(self, role, path, data=None):
        c = app.test_client()
        c.set_cookie("atlas", role)
        if data is None:
            return c.get("/api/" + path)
        return c.post("/api/" + path, json=data, headers={"X-Atlas": "1"})

    def queue(self, role="admin", kind="report_csv", args=None, limit=-1):
        """Submit as if the data were large, so the job is queued."""
        with patch.dict(heavy.DIRECT_ROWS, {kind: limit} if kind in heavy.DIRECT_ROWS else {}):
            r = self.call(role, "heavy-jobs", dict(kind=kind, args=args or {}))
        self.assertEqual(r.status_code, 200, r.json)
        return r.json["job"]

    def job(self, key):
        with store.database() as db:
            return dict(heavy._row(db, key))

    def mark(self, key, **fields):
        with store.database(True) as db:
            for k, v in fields.items():
                db.execute(f"UPDATE heavy_jobs SET {k}=? WHERE id=?", (v, key))

    def drain(self, runner, seconds=30):
        until = time.time() + seconds
        while time.time() < until:
            runner.tick()
            with store.database() as db:
                left = db.execute("SELECT COUNT(*) FROM heavy_jobs WHERE state IN ('queued','running')").fetchone()[0]
            if not left and not runner.child:
                return
            time.sleep(0.05)
        self.fail("任务没有在时限内结束")


class Queue(Base):
    def test_small_exports_stay_direct_and_need_no_worker(self):
        r = self.call("viewer", "heavy-jobs", dict(kind="report_csv", args=dict(hours=24, project="A"))).json
        self.assertEqual(r, {"direct": "/api/report?project=A&hours=24&format=csv"})
        self.assertIn("one.example.org", self.call("viewer", r["direct"][5:]).data.decode())

    def test_child_process_writes_the_same_report_one_at_a_time(self):
        runner = heavy.Runner()
        self.addCleanup(runner.stop)
        first = self.queue(args=dict(hours=24))
        second = self.queue(kind="delivery_export", args=dict(project="A", format="html"))
        third = self.queue(kind="delivery_export", args=dict(project="A", format="jsonl"))
        self.assertEqual([first["ahead"], second["ahead"], third["ahead"]], [0, 1, 2])
        runner.tick()
        with store.database() as db:
            states = [r[0] for r in db.execute("SELECT state FROM heavy_jobs ORDER BY id")]
        self.assertEqual(states, ["running", "queued", "queued"])
        self.drain(runner)
        for key in (first["id"], second["id"], third["id"]):
            self.assertEqual((self.job(key)["state"], self.job(key)["error"]), ("done", ""))
        got = self.call("admin", f"heavy-jobs/{first['id']}/file")
        self.assertIn("attachment", got.headers["Content-Disposition"])
        # The first line holds the time range to the second. Everything else must agree.
        self.assertEqual(got.data.decode().splitlines()[1:],
                         self.call("admin", "report?hours=24&format=csv").data.decode().splitlines()[1:])
        got.close()
        got = self.call("admin", f"heavy-jobs/{third['id']}/file")
        self.assertEqual(json.loads(got.data.decode().splitlines()[-1])["object"], "export_end")
        got.close()

    def test_double_click_joins_and_queue_is_bounded(self):
        a = self.queue(args=dict(hours=24))
        self.assertEqual(self.queue(args=dict(hours=24))["id"], a["id"])
        self.assertNotEqual(self.queue("viewer", args=dict(hours=24))["id"], a["id"])
        with patch.object(heavy, "MAX_ACTIVE", 2), patch.dict(heavy.DIRECT_ROWS, report_csv=-1):
            r = self.call("admin", "heavy-jobs", dict(kind="report_csv", args=dict(hours=1)))
        self.assertEqual(r.status_code, 400)
        self.assertIn("排队任务已满", r.json["error"])

    def test_owner_and_role(self):
        job = self.queue("operator", args=dict(hours=24))
        path = f"heavy-jobs/{job['id']}"
        self.assertEqual(self.call("viewer", path).status_code, 404)
        self.assertEqual(self.call("viewer", path + "/cancel", {}).status_code, 404)
        self.assertEqual(self.call("viewer", path + "/file").status_code, 404)
        self.assertEqual(self.call("viewer", "heavy-jobs").json["items"], [])
        self.assertEqual(len(self.call("admin", "heavy-jobs").json["items"]), 1)
        for role, kind, args in (("viewer", "nuclei_import", {}), ("operator", "nuclei_import", {}),
                                 ("viewer", "delivery_export", dict(project="A", format="jsonl")),
                                 ("operator", "delivery_export", dict(project="A", detail="1"))):
            self.assertEqual(self.call(role, "heavy-jobs", dict(kind=kind, args=args)).status_code, 403)
        self.assertEqual(app.test_client().get("/api/heavy-jobs").status_code, 401)

    def test_role_lowered_after_a_detailed_export(self):
        job = self.queue("security_analyst", "delivery_export", dict(project="A", format="jsonl"))
        self.mark(job["id"], state="done", file="1.jsonl", actor="viewer")
        self.assertEqual(self.call("viewer", f"heavy-jobs/{job['id']}/file").status_code, 403)

    def test_bad_input_is_refused_before_queueing(self):
        for kind, args in (("shell", {}), ("report_csv", dict(hours=5)), ("report_csv", dict(hours="1;drop")),
                           ("delivery_export", dict(format="json")), ("delivery_export", dict(project="A", format="exe")),
                           ("nuclei_import", dict(source_dir="/does/not/exist")), ("report_csv", [1])):
            self.assertEqual(self.call("admin", "heavy-jobs", dict(kind=kind, args=args)).status_code, 400, (kind, args))

    def test_cancel_queued_and_running(self):
        runner = heavy.Runner()
        self.addCleanup(runner.stop)
        a, b = self.queue(args=dict(hours=24)), self.queue(args=dict(hours=168))
        with heavy.slot():  # The child waits here, so it is certainly still running.
            with store.database(True) as db:
                db.execute("UPDATE heavy_jobs SET state='running',attempts=1 WHERE id=?", (a["id"],))
            runner.start(a["id"])
            child = runner.child
            self.assertEqual(self.call("admin", f"heavy-jobs/{b['id']}/cancel", {}).json["state"], "cancelled")
            self.assertEqual(self.call("admin", f"heavy-jobs/{a['id']}/cancel", {}).json["state"], "cancelled")
            runner.tick()
            self.assertIsNotNone(child.poll())
        self.assertEqual(self.call("admin", f"heavy-jobs/{a['id']}/cancel", {}).status_code, 400)
        self.assertFalse(list((self.state).glob("exports/*")))

    def test_restart_resumes_then_gives_up(self):
        a = self.queue(args=dict(hours=24))
        self.mark(a["id"], state="running", attempts=1)
        runner = heavy.Runner()  # A new worker knows nothing about the old child.
        self.addCleanup(runner.stop)
        with heavy.slot():  # The old child is still alive: leave its job alone.
            runner.tick()
            self.assertEqual(self.job(a["id"])["state"], "running")
        self.drain(runner)
        self.assertEqual((self.job(a["id"])["state"], self.job(a["id"])["attempts"]), ("done", 2))
        self.mark(a["id"], state="running", attempts=3)
        runner.tick()
        self.assertEqual(self.job(a["id"])["state"], "failed")
        self.assertIn("多次中断", self.job(a["id"])["error"])

    def test_killed_child_is_retried_once_then_explained(self):
        a = self.queue(args=dict(hours=24))
        runner = heavy.Runner()
        self.addCleanup(runner.stop)
        for attempt, state in ((1, "queued"), (2, "failed")):
            with heavy.slot():
                self.mark(a["id"], state="running", attempts=attempt)
                runner.start(a["id"])
                os.kill(runner.child.pid, signal.SIGKILL)
                runner.child.wait(5)
                runner.tick()
            self.assertEqual(self.job(a["id"])["state"], state)
        self.assertIn("内存上限", self.job(a["id"])["error"])

    def test_failure_has_a_reason_and_leaves_no_file(self):
        a = self.queue(args=dict(hours=24))
        self.mark(a["id"], state="running")
        for error, text in ((MemoryError(), "内存上限"), (projects.InputError("范围无效"), "范围无效")):
            self.mark(a["id"], state="running")
            with patch("atlasec.modules.retest_reports.reports.report", side_effect=error):
                heavy.execute(a["id"])
            self.assertEqual(self.job(a["id"])["state"], "failed")
            self.assertIn(text, self.job(a["id"])["error"])
        self.mark(a["id"], state="running")
        with patch.object(heavy, "MAX_TOTAL_BYTES", 10):
            heavy.execute(a["id"])
        self.assertIn("请缩小时间范围", self.job(a["id"])["error"])
        self.assertEqual(list((self.state / "exports").iterdir()), [])

    def test_direct_exports_share_the_slot(self):
        with patch("atlasec.main.HEAVY_WAIT", 0), heavy.slot():
            for path in ("report?format=csv", "delivery/reports/export?project=A&format=html"):
                r = self.call("admin", path)
                self.assertEqual(r.status_code, 429)
                self.assertIn("请稍后再试", r.json["error"])
            self.assertEqual(self.call("admin", "report").status_code, 200)  # Pages stay available.
        self.assertEqual(self.call("admin", "report?format=csv").status_code, 200)

    def test_building_a_report_does_not_block_monitoring(self):
        from atlasec.modules.delivery import exports

        def slow(*args):
            other = sqlite3.connect(store.DB, timeout=0)
            other.execute("INSERT INTO samples VALUES('x',1,1,1)")
            other.commit()
            other.close()
            return real(*args)

        real = exports.build
        with patch.object(exports, "build", slow):
            self.assertEqual(self.call("admin", "delivery/reports/export?project=A").status_code, 200)

    def test_cleanup_is_bounded_and_touches_only_generated_files(self):
        root = self.state / "exports"
        root.mkdir()
        keys = [self.queue(args={"from": 1, "to": n + 2})["id"] for n in range(3)]
        for key, age in zip(keys, (heavy.KEEP_FILE_SECONDS + 5, 20, 10)):
            (root / f"{key}.csv").write_text("x")
            self.mark(key, state="done", file=f"{key}.csv", bytes=100, finished=self.now - age)
        (root / "keep.txt").write_text("用户文件")
        (root / "999.csv").write_text("孤立文件")
        (root / ".998.tmp").write_text("中断的临时文件")
        with patch.object(heavy, "MAX_TOTAL_BYTES", 150), store.database(True) as db:
            heavy.cleanup(db, self.now)
        self.assertEqual({p.name for p in root.iterdir()}, {"keep.txt", f"{keys[2]}.csv"})
        self.assertEqual(self.call("admin", f"heavy-jobs/{keys[0]}/file").json["error"], "文件已过期清理，请重新导出")


class Import(Base):
    def setUp(self):
        super().setUp()
        self.source = self.state / "templates"
        self.source.mkdir()
        for n in range(1, 31):
            (self.source / f"t{n:03d}.yaml").write_text(TEMPLATE % (n, n, n, n, n))
        p = patch.object(importer, "_library_payload_index", return_value={})
        p.start()
        self.addCleanup(p.stop)

    def drafts(self):
        with store.database() as db:
            return [r[0] for r in db.execute("SELECT cve_id FROM cve_template_drafts ORDER BY id")]

    def test_interrupted_import_continues_where_it_stopped(self):
        job = self.queue(kind="nuclei_import", args=dict(source_dir=str(self.source)))
        self.mark(job["id"], state="running", attempts=1)
        real, seen = importer.nuclei.translate_template, []

        def crash(path, **kw):
            seen.append(path.name)
            if len(seen) == 18:
                raise KeyboardInterrupt  # Not caught anywhere, like a killed process.
            return real(path, **kw)

        with patch.object(importer, "BATCH_FILES", 5), patch.object(importer._scan, "__defaults__", (None, 5)):
            with patch.object(importer.nuclei, "translate_template", crash), self.assertRaises(KeyboardInterrupt):
                heavy.execute(job["id"])
            self.assertEqual(len(self.drafts()), 15)
            view = self.call("admin", f"heavy-jobs/{job['id']}").json
            self.assertEqual(view["progress"], dict(done=15, total=30))
            seen.clear()
            with patch.object(importer.nuclei, "translate_template", lambda p, **kw: (seen.append(p.name), real(p, **kw))[1]):
                heavy.execute(job["id"])
        self.assertEqual(seen[0], "t016.yaml")
        self.assertEqual(len(set(self.drafts())), 30)
        result = json.loads(self.job(job["id"])["result"])
        self.assertEqual((result["scanned"], result["imported"], result["duplicates"]), (30, 30, 0))

    def test_killed_process_is_resumed_by_a_new_worker(self):
        for n in range(31, 1501):
            (self.source / f"t{n:04d}.yaml").write_text(TEMPLATE % (n, n, n, n, n))
        job = self.queue(kind="nuclei_import", args=dict(source_dir=str(self.source)))
        first = heavy.Runner()
        self.addCleanup(first.stop)
        first.tick()
        until = time.time() + 30
        while not json.loads(self.job(job["id"])["checkpoint"]) and time.time() < until:
            time.sleep(0.01)
        first.child.kill()
        first.child.wait(5)
        partial = len(self.drafts())
        self.assertTrue(0 < partial < 1500, partial)
        self.assertEqual(json.loads(self.job(job["id"])["checkpoint"])["imported"], partial)
        second = heavy.Runner()
        self.addCleanup(second.stop)
        self.drain(second)
        row = self.job(job["id"])
        self.assertEqual((row["state"], row["attempts"], len(set(self.drafts()))), ("done", 2, 1500))
        result = json.loads(row["result"])
        self.assertEqual((result["scanned"], result["imported"], result["duplicates"]), (1500, 1500, 0))

    def test_same_result_as_the_single_transaction_import(self):
        with store.database(True) as db:
            whole = importer.import_nuclei(db, "x", str(self.source), limit=12)
            db.execute("DELETE FROM cve_template_drafts")
        parts = importer.import_directory("x", str(self.source), limit=12)
        self.assertEqual(whole, parts)
        self.assertEqual(parts["imported"], 12)
        again = importer.import_directory("x", str(self.source))
        self.assertEqual((again["imported"], again["duplicates"]), (18, 12))

    def test_translation_does_not_hold_the_write_lock(self):
        real = importer.nuclei.translate_template

        def check(path, **kw):
            with store.database(True) as db:
                store.put(db, "worker", store.now())
            return real(path, **kw)

        with patch.object(importer.nuclei, "translate_template", check):
            r = self.call("admin", "cve-poc/import/nuclei", dict(source_dir=str(self.source)))
        self.assertEqual(r.json["imported"], 30)


class Counts(Base):
    def test_home_counts_match_the_full_state(self):
        with store.database(True) as db:
            _, assets = store.config(db)
            key = sorted(assets)[0]
            assets[key]["enabled"] = False
            assets["p-2"] = dict(project="B", enabled=False)
            db.execute("INSERT INTO revisions(ts,actor,body) VALUES(?,?,?)", (self.now, "x", store.dump(assets)))
            for name, project in (("p-1", "B"), ("p-2", "旧名"), ("p-3", "C"), ("p-4", "")):
                db.execute("INSERT INTO observations VALUES(?,?,?)", (name, self.now, store.dump(dict(project=project, ok=1))))
            # A leftover observation of a deleted target counts nowhere.
            db.execute("INSERT INTO observations VALUES('a-gone',?,?)", (self.now, store.dump(dict(project="Z", ok=1))))
        home, full = self.call("admin", "state?view=home").json, self.call("admin", "state").json
        self.assertNotIn("assets", home)
        self.assertEqual({p["name"] for p in home["projects"]}, {p["name"] for p in full["projects"]})
        for p in home["projects"]:
            mine = [a for a in full["assets"] if a["project"] == p["name"]]
            self.assertEqual((p["targets"], p["total"]), (sum(a.get("enabled") is not False for a in mine), len(mine)), p["name"])
        self.assertEqual(home["unassigned"], 1)

    def test_home_reads_no_samples_or_observations_of_targets(self):
        with patch("atlasec.main.merged", side_effect=AssertionError):
            self.assertEqual(self.call("admin", "state?view=home").status_code, 200)

    def test_sample_statistics(self):
        with store.database(True) as db:
            _, assets = store.config(db)
            key, other = sorted(assets)
            place = store.sample_id(key, assets[key])
            db.execute("INSERT INTO observations VALUES(?,?,?)",
                       (key, self.now, store.dump(dict(ts=self.now, ok=1, health_path=assets[key].get("health_path", "/")))))
            for age, ok, ms in ((10, 1, 100), (1000, 0, None), (3000, 1, 300), (5000, 0, 900), (90000, 0, 5000)):
                db.execute("INSERT INTO samples VALUES(?,?,?,?)", (place, self.now - age, ok, ms))
        data = self.call("admin", "report?hours=24").json
        up = data["uptime"]
        self.assertEqual(len(up), 1)
        self.assertEqual((up[0]["id"], up[0]["n"], up[0]["good"], up[0]["max_ms"]), (key, 4, 2, 900))
        self.assertAlmostEqual(up[0]["avg_ms"], 1300 / 3)
        self.assertEqual(sum(s[1] for s in data["strip"]["rows"][key]), 4)
        assets = {a["id"]: a for a in self.call("admin", "state").json["assets"]}
        self.assertAlmostEqual(assets[key]["availability"], 200 / 3)
        self.assertNotIn("availability", assets[other])


if __name__ == "__main__":
    unittest.main()
