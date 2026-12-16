"""Worker-side v3 integration tests: weekly reports, delivery restrictions, scanner dispatch, campaign guard."""

import json
import os
import tempfile
import time
import unittest
from contextlib import ExitStack
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

from test_center import app, database, now, store

from atlasec.core import security
from atlasec.core.db import put
from atlasec.modules.campaigns import engine as campaigns
from atlasec.modules.notify import notifications, weekly as weekly_mod
from atlasec.scanners import dispatch as scanner_dispatch


class V3WorkerBase(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.enterContext(patch.dict(os.environ, ATLAS_LIVE="0", PROM_URL="", TRUSTED_PROXIES=""))
        self.enterContext(patch.object(store, "STATE", Path(tmp.name)))
        self.enterContext(patch.object(store, "DB", Path(tmp.name) / "v3w.sqlite"))
        store.init()

    def make_auth(self, auth_id="AUTH-P", targets=None, project="p1", env="production"):
        with database(True) as db:
            return security.register_authorization(
                db,
                "admin",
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


class WeeklyScheduleTests(V3WorkerBase):
    def test_config_validation_and_schedule_math(self):
        with database(True) as db:
            cfg = weekly_mod.get_config(db)
            self.assertFalse(cfg["enabled"])
            for bad in (
                {"enabled": "yes"},
                {"enabled": True, "mode": "weird"},
                {"enabled": True, "weekday": 9},
                {"enabled": True, "hour": 24},
                {"enabled": True, "channels": []},
                {"enabled": True, "channels": ["sms"]},
            ):
                with self.assertRaises(weekly_mod.WeeklyError):
                    weekly_mod.validate_config(bad)
            saved = weekly_mod.save_config(db, "admin", {"enabled": True, "mode": "complex", "weekday": 0, "hour": 9, "channels": ["telegram", "whatsapp"]})
            self.assertTrue(saved["enabled"])
            self.assertEqual(saved["channels"], ["telegram", "whatsapp"])
        cfg = {"weekday": 0, "hour": 9, "minute": 0, "tz_minutes": 480}
        slot = int(datetime(2026, 12, 14, 1, 0, tzinfo=timezone.utc).timestamp())  # Monday 09:00 UTC+8
        self.assertEqual(weekly_mod.last_slot(cfg, slot), slot)
        self.assertEqual(weekly_mod.last_slot(cfg, slot + 3600), slot)
        self.assertEqual(weekly_mod.last_slot(cfg, slot - 1), slot - weekly_mod.WEEK)
        self.assertEqual(weekly_mod.next_slot(cfg, slot), slot + weekly_mod.WEEK)
        self.assertEqual(weekly_mod.next_slot(cfg, slot - 1), slot)

    def test_run_due_enqueues_once_per_slot(self):
        with database(True) as db:
            put(db, "channels", ["telegram"])
            db.execute(
                "INSERT INTO events(ts,source,fingerprint,project,category,env,severity,target,status,summary,route) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                (now() - 100, "webhook", "fp1", "p1", "XSS", "prd", "warning", "shop.example.org", "confirmed", "x", "telegram"),
            )
        with database(True) as db:
            self.assertIsNone(weekly_mod.run_due(db, now()))
        slot = now()
        with database(True) as db:
            weekly_mod.save_config(
                db,
                "admin",
                {"enabled": True, "mode": "simple", "weekday": weekly_mod._local(slot, 480).weekday(), "hour": weekly_mod._local(slot, 480).hour, "minute": weekly_mod._local(slot, 480).minute, "channels": ["telegram"]},
            )
            res = weekly_mod.run_due(db, slot)
            self.assertEqual(res["state"], "enqueued", res)
            self.assertEqual(res["channels"], ["telegram"])
            self.assertEqual(res["count"], 1)
            rows = db.execute("SELECT channel,body,state FROM outbox").fetchall()
            self.assertEqual(len(rows), 1)
            self.assertIn("周报", rows[0]["body"])
            self.assertEqual(rows[0]["state"], "pending")
            # same slot does not enqueue again
            self.assertIsNone(weekly_mod.run_due(db, slot))
            self.assertEqual(db.execute("SELECT COUNT(*) FROM outbox").fetchone()[0], 1)

    def test_disabled_and_skipped_channels(self):
        with database(True) as db:
            self.assertIsNone(weekly_mod.run_due(db, now()))
            self.assertEqual(weekly_mod.run_weekly(db, ts=now())["state"], "disabled")
        with database(True) as db:
            put(db, "channels", ["whatsapp"])
            weekly_mod.save_config(db, "admin", {"enabled": True, "mode": "simple", "channels": ["telegram"]})
            res = weekly_mod.run_weekly(db, ts=now())
            self.assertEqual(res["state"], "skipped")
            self.assertEqual({s["channel"] for s in res["skipped"]}, {"telegram"})
            self.assertEqual(db.execute("SELECT COUNT(*) FROM outbox").fetchone()[0], 0)


class ChannelRestrictionTests(V3WorkerBase):
    def test_v12_upgrade_preserves_replays(self):
        with database(True) as db:
            db.execute("PRAGMA user_version=12")
            db.execute("DELETE FROM schema_migrations WHERE name='0003_lab_checks.sql'")
            db.execute("DROP TABLE lab_checks")
            db.execute("""INSERT INTO chain_replays(ts,actor,asset_id,project,target,title,conclusion,result)
                          VALUES(1,'user','a-1','test','demo.internal','saved','observed','{}')""")
        store.init()
        store.init()
        with database() as db:
            self.assertEqual(db.execute("PRAGMA user_version").fetchone()[0], 13)
            self.assertEqual(db.execute("SELECT title FROM chain_replays").fetchone()[0], "saved")
            self.assertEqual(db.execute("SELECT count(*) FROM lab_checks").fetchone()[0], 0)
            self.assertEqual(db.execute("PRAGMA integrity_check").fetchone()[0], "ok")

    def test_upgrade_preserves_delivery_history(self):
        with database(True) as db:
            db.execute("PRAGMA user_version=11")
            db.execute("DELETE FROM schema_migrations WHERE name IN ('0002_offline_replay.sql','0003_lab_checks.sql')")
            db.execute("DROP TABLE boundary_snapshots")
            db.execute("DROP TABLE chain_replays")
            db.execute("INSERT INTO notify_channels(name,enabled) VALUES('signal',1)")
            db.executemany("INSERT INTO outbox(channel,state) VALUES(?,?)",
                           [("signal", "sent"), ("signal", "sending"), ("other", "held"), ("telegram", "pending")])
        store.init()
        store.init()
        with database() as db:
            self.assertEqual(db.execute("PRAGMA user_version").fetchone()[0], 13)
            self.assertEqual(db.execute("SELECT enabled FROM notify_channels").fetchone()[0], 0)
            self.assertEqual([r[0] for r in db.execute("SELECT state FROM outbox ORDER BY id")],
                             ["sent", "disabled", "disabled", "pending"])
            self.assertEqual(db.execute("SELECT COUNT(*) FROM chain_replays").fetchone()[0], 0)
            self.assertEqual(db.execute("SELECT COUNT(*) FROM boundary_snapshots").fetchone()[0], 0)

    def test_unsupported_queue_never_delivered(self):
        with database(True) as db:
            for name in ("signal", "mail"):
                db.execute("INSERT INTO outbox(channel,body,state,tries,due,live) VALUES(?, 'old','pending',0,0,1)", (name,))
        with patch.dict(os.environ, ATLAS_LIVE="1"):
            for _ in range(2):
                self.assertTrue(notifications.deliver(sender=lambda *_: self.fail("unexpected send")))
        with database() as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM outbox WHERE state='disabled'").fetchone()[0], 2)
            self.assertEqual(db.execute("SELECT COUNT(*) FROM quotas").fetchone()[0], 0)

    def test_old_settings_do_not_redirect(self):
        with database(True) as db:
            put(db, "channels", ["signal", "telegram"])
            put(db, "weekly_report", {"enabled": True, "channels": ["signal"]})
            self.assertFalse(weekly_mod.get_config(db)["enabled"])
            self.assertEqual(weekly_mod.run_weekly(db, force=True)["channels"], [])
            event = dict(project="p", category="tls", env="test", severity="info")
            self.assertEqual(notifications.choose(db, event), ["telegram"])
            db.execute("INSERT INTO routes VALUES(1,'p','','','','signal',0)")
            self.assertEqual(notifications.choose(db, event), [])
            put(db, "weekly_report", {"enabled": True, "channels": ["signal", "telegram"]})
            self.assertEqual(weekly_mod.run_weekly(db)["channels"], ["telegram"])
            with self.assertRaises(weekly_mod.WeeklyError):
                weekly_mod.enqueue(db, "signal", "x", now())


class ScannerDispatchTests(V3WorkerBase):
    def _insert_task(self, task_id="TASK-1", engine="nuclei", gate="L2", ts=None):
        with database(True) as db:
            db.execute(
                "INSERT INTO scanner_tasks(task_id,project,asset_id,target,capability,engine,profile,gate,authorization_id,state,plan,actor,ts) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (task_id, "p1", "a-1", "https://shop.example.org", "cve_candidates", engine, "cve-detect", gate, "AUTH-P", "planned", "{}", "admin", ts or now()),
            )

    def test_drain_rejects_unverified_engine(self):
        self.make_auth()
        self._insert_task()
        with database(True) as db:
            out = scanner_dispatch.drain(db)
            self.assertEqual(len(out), 1)
            self.assertEqual(out[0]["state"], "rejected")
            self.assertIn("engine_artifact_unverified", out[0]["reasons"])
            row = db.execute("SELECT state,plan FROM scanner_tasks WHERE task_id='TASK-1'").fetchone()
            self.assertEqual(row["state"], "rejected")
            self.assertEqual(json.loads(row["plan"])["execution"]["state"], "rejected")

    def test_dispatch_states_with_patched_plan(self):
        base = {"allowed": True, "reasons": [], "task_id": "TASK-1", "gate": "L1", "effective_mode": "report_import", "environment_issues": [], "limits": {}}
        # import mode completes without executor
        self._insert_task()
        with database(True) as db, patch.object(scanner_dispatch.sandbox_runner, "plan_task", return_value=dict(base)):
            out = scanner_dispatch.drain(db)
            self.assertEqual(out[0]["state"], "completed")
            row = db.execute("SELECT state,plan FROM scanner_tasks WHERE task_id='TASK-1'").fetchone()
            self.assertEqual(json.loads(row["plan"])["execution"]["state"], "import_only")
        # active mode without executor -> awaiting_executor
        with database(True) as db:
            db.execute("DELETE FROM scanner_tasks")
        self._insert_task("TASK-2", gate="L2")
        active = dict(base, gate="L2", effective_mode="sandboxed_active")
        with database(True) as db, patch.object(scanner_dispatch.sandbox_runner, "plan_task", return_value=dict(active)):
            out = scanner_dispatch.drain(db)
            self.assertEqual(out[0]["state"], "awaiting_executor")
        # injected executor with unsafe environment -> failed
        with database(True) as db:
            db.execute("DELETE FROM scanner_tasks")
        self._insert_task("TASK-3", gate="L2")
        unsafe = dict(active, environment_issues=["running_as_root"])
        with database(True) as db, patch.object(scanner_dispatch.sandbox_runner, "plan_task", return_value=unsafe):
            out = scanner_dispatch.drain(db, executor=lambda plan: {"ran": True})
            self.assertEqual(out[0]["state"], "failed")
            self.assertEqual(out[0]["reasons"], ["running_as_root"])
        # injected executor success and exception
        with database(True) as db:
            db.execute("DELETE FROM scanner_tasks")
        self._insert_task("TASK-4", gate="L2")
        with database(True) as db, patch.object(scanner_dispatch.sandbox_runner, "plan_task", return_value=dict(active)):
            out = scanner_dispatch.drain(db, executor=lambda plan: {"findings": 0})
            self.assertEqual(out[0]["state"], "completed")
            row = db.execute("SELECT plan FROM scanner_tasks WHERE task_id='TASK-4'").fetchone()
            self.assertEqual(json.loads(row["plan"])["execution"]["result"], {"findings": 0})
        with database(True) as db:
            db.execute("DELETE FROM scanner_tasks")
        self._insert_task("TASK-5", gate="L2")
        def boom(plan):
            raise RuntimeError("executor crashed")
        with database(True) as db, patch.object(scanner_dispatch.sandbox_runner, "plan_task", return_value=dict(active)):
            out = scanner_dispatch.drain(db, executor=boom)
            self.assertEqual(out[0]["state"], "failed")
            self.assertEqual(out[0]["reasons"], ["executor crashed"])

    def test_stale_running_recovery(self):
        self._insert_task("TASK-S", ts=now() - 1000)
        with database(True) as db:
            db.execute("UPDATE scanner_tasks SET state='running' WHERE task_id='TASK-S'")
            self.assertEqual(scanner_dispatch.recover_stale(db, now()), 1)
            self.assertEqual(db.execute("SELECT state FROM scanner_tasks WHERE task_id='TASK-S'").fetchone()[0], "planned")


class CampaignGuardTests(V3WorkerBase):
    def _campaign(self, stop=None):
        self.make_auth()
        with database(True) as db:
            item = campaigns.create_campaign(
                db,
                "admin",
                {"project": "p1", "target": "shop.example.org", "authorization_id": "AUTH-P", "capabilities": ["recon"], "stop_conditions": stop or {}},
            )
            campaigns.start_campaign(db, "admin", item["campaign_id"])
            return item["campaign_id"]

    def test_revoked_authorization_stops_campaign(self):
        cid = self._campaign()
        with database(True) as db:
            self.assertEqual(campaigns.enforce_running(db, now()), [])
            security.revoke_authorization(db, "AUTH-P", "admin")
            actions = campaigns.enforce_running(db, now())
            self.assertEqual(actions[0]["reason"], "authorization_revoked")
            item = campaigns.get_campaign(db, cid)
            self.assertEqual(item["state"], "stopped")
            self.assertEqual(item["stopped_reason"], "authorization_revoked")

    def test_timeout_stop_condition(self):
        cid = self._campaign({"timeout_seconds": 30})
        with database(True) as db:
            db.execute("UPDATE campaigns SET started=? WHERE campaign_id=?", (now() - 100, cid))
            actions = campaigns.enforce_running(db, now())
            self.assertEqual(actions[0]["reason"], "timeout")
            self.assertEqual(campaigns.get_campaign(db, cid)["state"], "stopped")

    def test_step_needs_authorization_when_scope_changes(self):
        cid = self._campaign()
        with database(True) as db:
            db.execute("UPDATE authorizations SET targets=? WHERE id='AUTH-P'", (json.dumps(["other.example.org"]),))
            actions = campaigns.enforce_running(db, now())
            self.assertEqual(actions[0]["action"], "needs_authorization")
            self.assertEqual(actions[0]["reason"], "target_out_of_scope")
            item = campaigns.get_campaign(db, cid)
            self.assertEqual(item["state"], "running")
            self.assertEqual(item["steps"][0]["state"], "needs_authorization")


class ClaimOrderTests(V3WorkerBase):
    def test_tasks_start_only_after_their_claim_is_committed(self):
        """A run that still reads its task as queued gives up and hangs at 0% forever."""
        from atlasec import worker

        class Enough(Exception):
            pass

        seen = {}

        def started(table):
            def run(task):
                with database() as db:
                    seen[table] = db.execute(
                        f"SELECT state FROM {table} WHERE id=?", (task["id"],)
                    ).fetchone()[0]
                return {"state": "done", "summary": "", "passed": 0, "warn": 0, "fail": 0, "findings": []}

            return run

        def slow_commit(db, ts):
            time.sleep(0.3)

        with database(True) as db:
            db.execute(
                "INSERT INTO trials(ts,profile,asset_id,project,target,method,path,planned,state,samples,reason)"
                " VALUES(?,'p','a','p1','https://shop.example.org/','GET','/health',1,'queued','[]','')",
                (now(),),
            )
            db.execute(
                "INSERT INTO baseline_scans(ts,asset_id,project,target,state,summary,passed,warn,fail,findings,layer)"
                " VALUES(?,'a','p1','https://shop.example.org/','queued','',0,0,0,'[]','all')",
                (now(),),
            )
            db.execute(
                "INSERT INTO lab_runs(ts,profile,asset_id,project,target,kind,state)"
                " VALUES(?,'p','a','p1','https://shop.example.org/','ip','queued')",
                (now(),),
            )
        beats = iter(range(8))

        def nap(_):
            if next(beats, None) is None or len(seen) == 3:
                raise Enough
            time.sleep(0.05)

        clock = type("Clock", (), {"sleep": staticmethod(nap)})
        # Finish all worker threads before reverting the database path and cleaning the fixture.
        executor = worker.futures.ThreadPoolExecutor
        with (
            patch.dict(os.environ, ATLAS_CDN_POOLS="0"),
            patch.object(worker, "STATE", store.STATE),
            patch.object(worker, "time", clock),
            patch.object(worker, "deliver", lambda: None),
            patch.object(worker.intel_feeds, "claim", slow_commit),
            patch.object(worker.endpoint_trials, "run", started("trials")),
            patch.object(worker.lab_probes, "run", started("lab_runs")),
            patch.object(worker.baseline_audit, "execute", started("baseline_scans")),
            ExitStack() as pools,
            patch.object(worker.futures, "ThreadPoolExecutor",
                         lambda *a, **kw: pools.enter_context(executor(*a, **kw))),
            self.assertRaises(Enough),
        ):
            worker.run()
        self.assertEqual(seen, {"trials": "running", "lab_runs": "running", "baseline_scans": "running"})


if __name__ == "__main__":
    unittest.main()
