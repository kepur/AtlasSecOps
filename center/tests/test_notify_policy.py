"""告警与推送策略：按严重度路由、告警时段、每日上限、紧急绕过。"""

import tempfile
import unittest
from datetime import datetime
from pathlib import Path
from unittest.mock import patch

import notifications
import store
from store import database


def ev(**kw):
    base = dict(
        source="test",
        fingerprint="fp",
        project="p",
        category="http",
        env="prod",
        severity="high",
        target="example.org:443",
        status="firing",
        summary="s",
    )
    base.update(kw)
    return base


class NotifyPolicy(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        store.STATE = Path(self.tmp.name)
        store.DB = store.STATE / "test.sqlite"
        store.init()

    def set_policy(self, **kw):
        cfg = dict(
            enabled=True,
            repeat_minutes=60,
            max_repeats=3,
            backoff_hours=12,
            push_min_severity="",
            active_start=0,
            active_end=0,
            max_per_day=0,
            urgent_bypass=True,
        )
        cfg.update(kw)
        with database(True) as db:
            store.put(db, "suppression", cfg)

    def outbox(self):
        with database() as db:
            return db.execute(
                "SELECT event_id,body,due FROM outbox ORDER BY id"
            ).fetchall()

    def events(self):
        with database() as db:
            return db.execute("SELECT severity,route FROM events ORDER BY id").fetchall()

    # ---- validation -------------------------------------------------------

    def test_validate_accepts_new_fields(self):
        cfg = notifications.validate_suppression(
            {
                "enabled": True,
                "repeat_minutes": 60,
                "max_repeats": 3,
                "backoff_hours": 12,
                "push_min_severity": "high",
                "active_start": 9,
                "active_end": 22,
                "max_per_day": 5,
                "urgent_bypass": False,
            }
        )
        self.assertEqual(cfg["push_min_severity"], "high")
        self.assertEqual((cfg["active_start"], cfg["active_end"]), (9, 22))
        self.assertEqual(cfg["max_per_day"], 5)
        self.assertFalse(cfg["urgent_bypass"])

    def test_validate_rejects_bad_values(self):
        base = {"repeat_minutes": 60, "max_repeats": 3, "backoff_hours": 12}
        for bad in (
            {"push_min_severity": "bogus"},
            {"active_start": 25},
            {"active_end": -1},
            {"max_per_day": 2000},
        ):
            with self.assertRaises(ValueError):
                notifications.validate_suppression(dict(base, **bad))

    # ---- helpers ----------------------------------------------------------

    def test_severity_rank(self):
        rank = notifications._severity_rank
        self.assertGreater(rank("critical"), rank("high"))
        self.assertGreater(rank("high"), rank("medium"))
        self.assertGreater(rank("medium"), rank("low"))
        # 未知严重度视为最高（永不低于阈值，照常推送）
        self.assertEqual(rank("weird"), len(notifications.SEVERITY_ORDER))

    def test_window_due(self):
        cfg = dict(active_start=9, active_end=22)
        ts3 = int(datetime(2026, 1, 1, 3, 0, tzinfo=notifications.TZ).timestamp())
        ts10 = int(datetime(2026, 1, 1, 10, 0, tzinfo=notifications.TZ).timestamp())
        open9 = int(datetime(2026, 1, 1, 9, 0, tzinfo=notifications.TZ).timestamp())
        # 时段外：延迟到当天 09:00
        active, due = notifications._window_due(cfg, ts3)
        self.assertFalse(active)
        self.assertEqual(due, open9)
        # 时段内：立即
        active, due = notifications._window_due(cfg, ts10)
        self.assertTrue(active)
        self.assertEqual(due, ts10)
        # 起止相同：全天
        active, due = notifications._window_due(dict(active_start=0, active_end=0), ts3)
        self.assertTrue(active)
        self.assertEqual(due, ts3)

    # ---- severity routing -------------------------------------------------

    def test_below_threshold_is_backend_only(self):
        self.set_policy(push_min_severity="high")
        with database(True) as db:
            notifications.enqueue(db, [ev(severity="medium", fingerprint="m")])
            notifications.enqueue(db, [ev(severity="high", fingerprint="h")])
        rows = {r["severity"]: r["route"] for r in self.events()}
        self.assertEqual(rows["medium"], "")  # 低于阈值只记后台
        self.assertEqual(rows["high"], "whatsapp")  # 达阈值才推送
        self.assertEqual([r["event_id"] for r in self.outbox()].__len__(), 1)

    def test_critical_bypasses_threshold(self):
        self.set_policy(push_min_severity="critical", urgent_bypass=True)
        with database(True) as db:
            # 即便阈值设为仅紧急，low 命中也不会推送，但 critical 必推
            notifications.enqueue(db, [ev(severity="low", fingerprint="l")])
            notifications.enqueue(db, [ev(severity="critical", fingerprint="c")])
        rows = {r["severity"]: r["route"] for r in self.events()}
        self.assertEqual(rows["low"], "")
        self.assertEqual(rows["critical"], "whatsapp")

    def test_daily_cap(self):
        self.set_policy(max_per_day=1, urgent_bypass=False)
        with database(True) as db:
            notifications.enqueue(db, [ev(severity="high", fingerprint="x", summary="a")])
            # 同指纹当天第二次：超上限，只记后台不再推送
            notifications.enqueue(db, [ev(severity="high", fingerprint="x", summary="b")])
        self.assertEqual(len(self.outbox()), 1)

    # ---- alert window -----------------------------------------------------

    # ---- candidate-hit alert ---------------------------------------------

    def test_alert_candidate_hit_pushes(self):
        self.set_policy(push_min_severity="high")
        with database(True) as db:
            notifications.alert_candidate(
                db,
                source="cve-poc",
                project="p",
                target="example.org:443",
                category="cve-probe",
                fingerprint="cve-probe:1:CVE-2021-41773",
                summary="命中候选",
                severity="high",
            )
        rows = self.events()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["route"], "whatsapp")
        self.assertEqual(len(self.outbox()), 1)

    def test_alert_candidate_below_threshold_backend_only(self):
        self.set_policy(push_min_severity="critical")  # 仅紧急才推送
        with database(True) as db:
            notifications.alert_candidate(
                db,
                source="cve-poc",
                project="p",
                target="t",
                category="cve-combo",
                fingerprint="combo:1:x",
                summary="可达候选",
                severity="high",
            )
        self.assertEqual(self.events()[0]["route"], "")  # 只记后台
        self.assertEqual(len(self.outbox()), 0)

    def test_window_defers_non_urgent_push(self):
        self.set_policy(active_start=9, active_end=22, urgent_bypass=True)
        fixed = int(datetime(2026, 1, 1, 3, 0, tzinfo=notifications.TZ).timestamp())
        open9 = int(datetime(2026, 1, 1, 9, 0, tzinfo=notifications.TZ).timestamp())
        with patch.object(notifications, "now", lambda: fixed):
            with database(True) as db:
                notifications.enqueue(db, [ev(severity="high", fingerprint="h")])
                notifications.enqueue(db, [ev(severity="critical", fingerprint="c")])
        due = {}
        with database() as db:
            for r in db.execute(
                "SELECT e.severity sev, o.due due FROM outbox o JOIN events e ON e.id=o.event_id"
            ).fetchall():
                due[r["sev"]] = r["due"]
        self.assertEqual(due["high"], open9)  # 时段外顺延到开窗
        self.assertEqual(due["critical"], fixed)  # 紧急立即推送


class DeleteEventsTests(unittest.TestCase):
    """单条指定删除，或一次批量删除多条，仍在告警中的记录保留。"""

    setUp = NotifyPolicy.setUp

    def ids_by_status(self, status):
        with database() as db:
            return [r["id"] for r in db.execute("SELECT id FROM events WHERE status=?", (status,)).fetchall()]

    def test_deletes_one_resolved_event_and_its_plan(self):
        with database(True) as db:
            notifications.enqueue(db, [ev(status="resolved", fingerprint="r1")])
        (eid,) = self.ids_by_status("resolved")
        with database(True) as db:
            db.execute("INSERT INTO plans(event_id,action,status,author) VALUES(?,?,?,?)", (eid, "a", "待复核", "x"))
        with database(True) as db:
            result = notifications.delete_events(db, "tester", [eid])
        self.assertEqual(result, {"deleted": 1, "skipped": 0})
        with database() as db:
            self.assertFalse(db.execute("SELECT 1 FROM events WHERE id=?", (eid,)).fetchone())
            self.assertFalse(db.execute("SELECT 1 FROM plans WHERE event_id=?", (eid,)).fetchone())

    def test_batch_delete_multiple_and_skips_missing(self):
        with database(True) as db:
            notifications.enqueue(db, [ev(status="resolved", fingerprint="r2")])
            notifications.enqueue(db, [ev(status="resolved", fingerprint="r3")])
        ids = self.ids_by_status("resolved")
        with database(True) as db:
            result = notifications.delete_events(db, "tester", ids + [10**9])
        self.assertEqual(result, {"deleted": 2, "skipped": 1})
        with database() as db:
            self.assertEqual(db.execute("SELECT count(*) n FROM events").fetchone()["n"], 0)

    def test_still_firing_event_cannot_be_deleted(self):
        with database(True) as db:
            notifications.enqueue(db, [ev(fingerprint="f1")])  # status defaults to firing
        (eid,) = self.ids_by_status("firing")
        with database(True) as db:
            with self.assertRaises(notifications.InputError):
                notifications.delete_events(db, "tester", [eid])
        with database() as db:
            self.assertTrue(db.execute("SELECT 1 FROM events WHERE id=?", (eid,)).fetchone())

    def test_rejects_empty_or_oversized_selection(self):
        with database(True) as db:
            with self.assertRaises(notifications.InputError):
                notifications.delete_events(db, "tester", [])
            with self.assertRaises(notifications.InputError):
                notifications.delete_events(db, "tester", list(range(1, 202)))


if __name__ == "__main__":
    unittest.main()
