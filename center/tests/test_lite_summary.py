import os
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
from atlasec.main import app  # noqa: E402
from atlasec.modules.assets import projects  # noqa: E402
from atlasec.modules.delivery import ops  # noqa: E402
from atlasec.modules.retest_reports import snapshots, summary  # noqa: E402

DAY = 86400


class LiteReport(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        state = Path(tmp.name)
        for p in (
            patch.object(store, "STATE", state),
            patch.object(store, "DB", state / "atlas.sqlite"),
            patch.dict(os.environ, ATLAS_SITE_CHECKS="1", ATLAS_CHECKS="0"),
        ):
            p.start()
            self.addCleanup(p.stop)
        store.init()
        self.now = store.now()
        with store.database(True) as db:
            store.put(db, "worker", self.now)
            store.put(db, "source_config", dict(mode="standalone", url="", file="", method="off", auto=False,
                                                interval=60, period=300, version=1, local=True))
            db.execute("INSERT INTO intel(ref,updated) VALUES('CVE-2026-0001',?)", (self.now,))
            for role in ("admin", "operator", "viewer"):
                db.execute("INSERT INTO sessions VALUES(?,?,?,?)", (store.digest(role), role, role, self.now + 999))
        self.ids = {}
        for name, host in (("A", "one"), ("A", "two"), ("B", "three")):
            self.enroll(name, host)

    def enroll(self, project, host, grant=True):
        with store.database(True) as db:
            done = projects.enroll(db, "admin", True, dict(
                project=project, create=True, domains=host + ".example.org", authorize=grant,
                revision=store.config(db)[0]))
        self.ids[host] = done["ids"][0]

    def observe(self, host, ok=1, age=0, expiry=200, **extra):
        body = dict(ts=self.now - age, ok=ok, health_path="/", **extra)
        if expiry is not None:
            body["expiry"] = self.now + expiry * DAY
        with store.database(True) as db:
            db.execute("INSERT OR REPLACE INTO observations VALUES(?,?,?)",
                       (self.ids[host], body["ts"], store.dump(body)))

    def scan(self, host, state="done", passed=5, warn=0, fail=0, age=0, project="A", progress="{}"):
        with store.database(True) as db:
            db.execute(
                """INSERT INTO baseline_scans(ts,asset_id,project,target,actor,layer,state,passed,warn,fail,progress)
                   VALUES(?,?,?,?,'x','all',?,?,?,?,?)""",
                (self.now - age, self.ids[host], project, f"https://{host}.example.org/", state, passed, warn, fail, progress))

    def inventory(self, host, project="A", age=0):
        with store.database(True) as db:
            db.execute("""INSERT OR REPLACE INTO components(asset_id,project,target,name,version,actor,ts)
                          VALUES(?,?,?,'nginx','1.24','x',?)""",
                       (self.ids[host], project, f"https://{host}.example.org/", self.now - age))

    def exposure(self, host, status, component="nginx", project="A"):
        with store.database(True) as db:
            db.execute("INSERT OR REPLACE INTO exposure VALUES('CVE-2026-0001',?,?,?,?,?,'high','private evidence','owner',?)",
                       (self.ids[host], component, project, f"https://{host}.example.org/", status, self.now))

    def config(self, change):
        with store.database(True) as db:
            _, assets = store.config(db)
            change(assets)
            db.execute("INSERT INTO revisions(ts,actor,body) VALUES(?,'x',?)", (self.now, store.dump(assets)))

    def assess(self, project="A"):
        with store.database() as db:
            db.execute("PRAGMA query_only=ON")
            return summary.assess(db, project)

    def item(self, host, project="A"):
        return next(i for i in self.assess(project)["items"] if i["id"] == self.ids[host])

    def save(self, project="A", later=0):
        """Store a report `later` seconds from now, with observations still fresh."""
        data = self.assess(project)
        data["at"] += later
        with store.database(True) as db:
            return snapshots.load(db, snapshots.save(db, "admin", data))

    def client(self, role="admin"):
        c = app.test_client()
        c.set_cookie("atlas", role)
        return c

    def post(self, path, body, role="admin"):
        return self.client(role).post("/api/" + path, json=body, headers={"X-Atlas": "1"})

    def healthy(self, *hosts):
        for h in hosts:
            self.observe(h)
            self.scan(h)
            self.inventory(h)


class States(LiteReport):
    def test_each_missing_state_has_one_next_step(self):
        def check(state, step, signal="monitor"):
            got = self.item("one")[signal]
            self.assertEqual((got["state"], got["step"]), (state, step))

        check("none", "wait")
        self.observe("one", age=4000)
        check("stale", "probe")
        self.observe("one", ok=None)
        check("failed", "probe")
        self.observe("one")
        check("known", "")
        check("none", "baseline", "baseline")
        self.scan("one", state="error", passed=0)
        check("failed", "baseline", "baseline")
        self.scan("one", state="queued", passed=0)
        check("running", "wait", "baseline")
        self.observe("one", expiry=None)
        check("failed", "tls", "certificate")
        with store.database(True) as db:
            db.execute("DELETE FROM observations")
            store.put(db, "worker", self.now - 600)
        check("none", "worker")
        with store.database(True) as db:
            db.execute("DELETE FROM site_grants")
        check("unauthorized", "authorize")
        with patch.dict(os.environ, ATLAS_SITE_CHECKS="0"):
            check("paused", "enable_site")

    def test_one_gap_line_per_target_points_at_the_blocking_step(self):
        with store.database(True) as db:
            db.execute("DELETE FROM site_grants WHERE asset_id=?", (self.ids["one"],))
        gaps = [g for g in self.assess()["gaps"] if "one" in g["target"]]
        self.assertEqual(len(gaps), 1)
        self.assertEqual((gaps[0]["state"], gaps[0]["step"]), ("unauthorized", "authorize"))
        self.assertEqual(gaps[0]["signals"], ["monitor", "certificate", "baseline"])

    def test_disabled_targets_are_paused_and_never_counted(self):
        self.healthy("one", "two")
        self.config(lambda a: a[self.ids["one"]].update(enabled=False))
        d = self.assess()
        self.assertEqual((d["targets"], d["disabled"]), (1, 1))
        self.assertEqual(self.item("one")["monitor"]["step"], "enable")

    def test_not_applicable_is_not_a_gap(self):
        self.config(lambda a: a.update({"a-x": dict(
            target="db.example.org:5432", project="A", kind="observe", enabled=True, interval=60)}))
        item = next(i for i in self.assess()["items"] if i["id"] == "a-x")
        self.assertEqual(item["certificate"]["state"], "na")
        self.assertEqual(item["baseline"]["state"], "na")
        self.assertEqual((item["monitor"]["state"], item["monitor"]["step"]), ("none", "connect"))

    def test_missing_inventory_is_never_no_risk(self):
        self.healthy("one")
        self.observe("two")
        self.scan("two")
        d = self.assess()
        self.assertEqual(d["issues"], [])
        self.assertEqual([(g["signals"], g["covered"], g["total"], g["step"]) for g in d["gaps"]],
                         [(["components"], 1, 2, "sbom")])
        self.inventory("two", age=91 * DAY)
        self.assertEqual(self.assess()["components"][0]["state"], "stale")
        self.inventory("two")
        self.assertEqual(self.assess()["gaps"], [])

    def test_baseline_shows_version_and_validity_and_keeps_old_findings(self):
        self.healthy("one")
        self.scan("one", fail=2, age=31 * DAY, progress='{"version":"0.9.0"}')
        d = self.assess()
        base = next(i for i in d["items"] if i["id"] == self.ids["one"])["baseline"]
        self.assertEqual((base["state"], base["step"], base["version"]), ("stale", "baseline", "0.9.0"))
        self.assertEqual(base["until"], base["ts"] + summary.BASELINE_DAYS * DAY)
        issue = next(i for i in d["issues"] if i["kind"] == "baseline")
        self.assertTrue(issue["stale"])

    def test_scope_latest_attempt_and_empty_result(self):
        self.healthy("one", "two")
        self.scan("one", state="failed", passed=1)  # A newer failure hides the older success.
        self.assertEqual(self.item("one")["baseline"]["state"], "failed")
        self.scan("two", passed=0)  # No checks were recorded, so nothing passed.
        self.assertEqual(self.item("two")["baseline"]["state"], "failed")
        self.exposure("three", "confirmed", project="B")
        self.assertEqual(self.assess()["issues"], [])
        self.assertEqual(len(self.assess("B")["issues"]), 1)
        self.assertEqual({i["project"] for i in self.assess("")["items"]}, {"A", "B"})

    def test_urgent_first(self):
        self.healthy("one", "two")
        self.scan("one", warn=1)
        self.exposure("one", "suspected")
        self.observe("two", ok=0, error="连接或读取超时")
        self.assertEqual([i["kind"] for i in self.assess()["issues"]], ["down", "component", "baseline"])


class Reports(LiteReport):
    def changes(self, report):
        return {k: v for k, v in report["changes"].items() if v}

    def test_new_same_resolved(self):
        self.healthy("one", "two")
        self.observe("one", ok=0)
        first = self.save()
        self.assertEqual(self.changes(first), {})
        self.assertEqual(first["previousAt"], 0)
        self.exposure("two", "confirmed")
        second = self.save(later=20)
        self.assertEqual(self.changes(second), {"new": 1, "same": 1})
        self.assertEqual(second["parts"]["issues"]["rows"][0]["since"], first["at"])
        self.observe("one")
        self.exposure("two", "fixed")
        third = self.save(later=40)
        self.assertEqual(self.changes(third), {"resolved": 2})
        self.assertEqual(third["parts"]["issues"]["total"], 0)

    def test_lost_evidence_and_smaller_scope_do_not_close_a_problem(self):
        self.healthy("one", "two")
        self.scan("one", fail=1)
        self.observe("two", ok=0)
        self.save()
        self.observe("two", ok=0, age=4000)                                       # stale
        self.config(lambda a: a[self.ids["one"]].update(enabled=False))           # paused
        self.assertEqual(self.changes(self.save(later=20)), {"unverified": 2})
        self.config(lambda a: a.pop(self.ids["one"]))                             # removed
        third = self.save(later=40)
        self.assertEqual(self.changes(third), {"unverified": 2}, "carried through every later report")
        self.observe("two")
        self.assertEqual(self.changes(self.save(later=60)), {"unverified": 1, "resolved": 1})
        # A report of another scope has its own history and closes nothing here.
        self.assertEqual(self.save("B", later=80)["previousAt"], 0)

    def test_dismiss_is_explicit_and_reopens_when_seen_again(self):
        self.healthy("one", "two")
        self.observe("two", ok=0)
        live = self.save()["parts"]["issues"]["rows"][0]["key"]
        body = dict(project="A", key=live)
        self.assertEqual(self.post("assessment/dismiss", body).status_code, 400, "a live problem cannot be dismissed")
        self.observe("two", ok=0, age=4000)
        self.save(later=20)
        self.assertEqual(self.post("assessment/dismiss", body, "viewer").status_code, 403)
        self.assertEqual(self.post("assessment/dismiss", body, "operator").status_code, 200)
        self.assertEqual(self.save(later=40)["parts"]["issues"]["total"], 0)
        self.observe("two", ok=0)
        self.assertEqual(self.changes(self.save(later=60)), {"new": 1})

    def test_api_roles_scope_paging_and_restart(self):
        with store.database(True) as db:
            projects.enroll(db, "admin", True, dict(project="C", create=True, authorize=False, revision=store.config(db)[0],
                                                    domains="\n".join(f"h{i}.example.net" for i in range(120))))
        self.assertEqual(self.post("assessment/reports", dict(project="C"), "viewer").status_code, 403)
        self.assertEqual(self.post("assessment/reports", dict(project="missing")).status_code, 400)
        made = self.post("assessment/reports", dict(project="C"), "operator").json
        self.assertEqual(made["parts"]["items"]["total"], 120)
        self.assertEqual(len(made["parts"]["items"]["rows"]), snapshots.PAGE)
        view = self.client("viewer")
        page = view.get(f"/api/assessment/reports/{made['id']}?part=items&offset=100&limit=50").json
        self.assertEqual(len(page["rows"]), 20)
        for bad in ("part=actor", "part=items&offset=-1", "part=items&limit=9999", "part=items&limit=x"):
            self.assertEqual(view.get(f"/api/assessment/reports/{made['id']}?{bad}").status_code, 400)
        store.init()  # What a restart runs.
        again = view.get("/api/assessment/reports?project=C").json
        self.assertEqual(again["latest"], made)
        self.assertEqual(view.get("/api/assessment/reports?project=A").json["latest"], None)
        live = view.get("/api/assessment?project=C").json
        self.assertIsNone(live["id"])
        self.assertEqual(len(live["parts"]["items"]["rows"]), 120)

    def test_repeated_request_stores_one_report(self):
        a, b = (self.post("assessment/reports", dict(project="A")).json["id"] for _ in range(2))
        self.assertEqual(a, b)
        self.observe("one", ok=0)
        self.assertNotEqual(self.post("assessment/reports", dict(project="A")).json["id"], a)

    def test_no_private_text_is_stored(self):
        self.healthy("one")
        self.observe("one", ok=0, error="x token=abc123", headers={"Set-Cookie": "sid"}, dnsAnswers=["203.0.113.9"])
        self.exposure("one", "confirmed", component="lib password=hunter2")
        self.save()
        with store.database() as db:
            text = " ".join(r[0] for r in db.execute("SELECT body FROM assessment_report_rows"))
        for secret in ("abc123", "hunter2", "sid", "203.0.113.9", "private evidence", "owner"):
            self.assertNotIn(secret, text)

    def test_age_count_and_size_limits_keep_the_latest(self):
        for n in range(5):
            self.save(later=n * 20)
        self.save("B")
        with store.database(True) as db, patch.object(snapshots, "MAX_REPORTS", 3):
            self.assertEqual(snapshots.trim(db), 3)
        with store.database(True) as db, patch.object(snapshots, "MAX_BYTES", 1):
            self.assertEqual(snapshots.trim(db), 1)
        with store.database(True) as db:
            db.execute("UPDATE assessment_reports SET ts=1")
            ops.run_retention_cleanup(db, "worker")
            self.assertEqual([r[0] for r in db.execute("SELECT project FROM assessment_reports ORDER BY project")], ["A", "B"])
            self.assertEqual(db.execute("""SELECT COUNT(*) FROM assessment_report_rows WHERE report_id NOT IN
                                           (SELECT id FROM assessment_reports)""").fetchone()[0], 0)

    def test_only_generated_files_are_removed(self):
        folder = store.STATE / "capacity"
        folder.mkdir()
        (store.STATE / "backups").mkdir()
        old = time.time() - 400 * DAY
        names = ["capacity/capacity_1.json", "capacity/notes.txt", "backups/a.sqlite", "backup-1.sqlite"]
        for n in names:
            (store.STATE / n).write_text("{}")
            os.utime(store.STATE / n, (old, old))
        (folder / "capacity_2.json").write_text("{}")
        with store.database(True) as db:
            ops.run_retention_cleanup(db, "worker")
        self.assertEqual([(store.STATE / n).exists() for n in names], [False, True, True, True])
        self.assertTrue((folder / "capacity_2.json").exists())

    def test_reading_does_not_write(self):
        self.healthy("one")

        def written():
            with store.database() as db:
                return [db.execute("SELECT COUNT(*) FROM " + t).fetchone()[0] for t in ("assessment_reports", "audit")]

        before = written()
        self.assertEqual(self.client("viewer").get("/api/assessment?project=A").status_code, 200)
        self.assertEqual(self.client("viewer").get("/api/assessment/reports?project=A").status_code, 200)
        self.assertEqual(written(), before)


if __name__ == "__main__":
    unittest.main()
