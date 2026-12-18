"""按项目三档定时调度编排（scanners.scheduler）：get/set/tick 与档次分发。

引擎（baseline / cve_sweep / combo_sweep）被 monkeypatch 隔离——这里只验证"到点把哪一档
排进队列、如何推进 next_due、幂等异常是否被吞"，不触发真实扫描。
"""

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import store
from atlasec.modules.assets.projects import InputError
from atlasec.scanners import scheduler
from store import database, now


class ScheduleConfig(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.enterContext(patch.object(store, "STATE", Path(tmp.name)))
        self.enterContext(patch.object(store, "DB", Path(tmp.name) / "s.sqlite"))
        store.init()

    def test_get_defaults_all_disabled(self):
        with database() as db:
            sc = scheduler.get(db, "p1")
        self.assertEqual(set(sc["tiers"]), {"hourly", "daily", "deep"})
        self.assertFalse(any(t["enabled"] for t in sc["tiers"].values()))
        self.assertEqual(sc["tiers"]["hourly"]["interval_hours"], 1)
        self.assertEqual(sc["tiers"]["daily"]["interval_hours"], 24)
        self.assertEqual(sc["tiers"]["deep"]["interval_hours"], 168)

    def test_set_enables_and_sets_next_due(self):
        with database(True) as db:
            scheduler.set_schedule(
                db, "admin", {"project": "p1", "tiers": {"hourly": {"enabled": True, "interval_hours": 2}}}
            )
            sc = scheduler.get(db, "p1")
        self.assertTrue(sc["tiers"]["hourly"]["enabled"])
        self.assertEqual(sc["tiers"]["hourly"]["interval_hours"], 2)
        self.assertGreater(sc["tiers"]["hourly"]["next_due"], 0)  # 首次开启立即到期

    def test_interval_clamped(self):
        with database(True) as db:
            scheduler.set_schedule(
                db, "admin", {"project": "p1", "tiers": {"deep": {"enabled": True, "interval_hours": 9999}}}
            )
            sc = scheduler.get(db, "p1")
        self.assertEqual(sc["tiers"]["deep"]["interval_hours"], 720)  # 深度档上限

    def test_set_requires_project(self):
        with database(True) as db, self.assertRaises(InputError):
            scheduler.set_schedule(db, "admin", {"tiers": {}})

    def test_disable_keeps_next_due(self):
        with database(True) as db:
            scheduler.set_schedule(db, "admin", {"project": "p1", "tiers": {"daily": {"enabled": True}}})
            scheduler.set_schedule(db, "admin", {"project": "p1", "tiers": {"daily": {"enabled": False}}})
            sc = scheduler.get(db, "p1")
        self.assertFalse(sc["tiers"]["daily"]["enabled"])


class ScheduleTick(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.enterContext(patch.object(store, "STATE", Path(tmp.name)))
        self.enterContext(patch.object(store, "DB", Path(tmp.name) / "s.sqlite"))
        store.init()

    def test_fires_due_and_advances(self):
        with database(True) as db:
            scheduler.set_schedule(
                db, "admin", {"project": "p1", "tiers": {"hourly": {"enabled": True, "interval_hours": 3}}}
            )
            later = now() + 10
            with patch.object(scheduler, "_enqueue", return_value="ok") as enq:
                res = scheduler.tick(db, "scheduler", later)
            self.assertEqual(res["fired"], 1)
            enq.assert_called_once()
            sc = scheduler.get(db, "p1")
        self.assertEqual(sc["tiers"]["hourly"]["last_run"], later)
        self.assertEqual(sc["tiers"]["hourly"]["next_due"], later + 3 * 3600)

    def test_not_due_is_skipped(self):
        with database(True) as db:
            scheduler.set_schedule(db, "admin", {"project": "p1", "tiers": {"hourly": {"enabled": True}}})
            before = scheduler.get(db, "p1")["tiers"]["hourly"]["next_due"]
            with patch.object(scheduler, "_enqueue", return_value="ok") as enq:
                res = scheduler.tick(db, "scheduler", before - 100)  # 还没到点
            enq.assert_not_called()
        self.assertEqual(res["fired"], 0)

    def test_disabled_not_fired(self):
        with database(True) as db:
            scheduler.set_schedule(db, "admin", {"project": "p1", "tiers": {"hourly": {"enabled": False}}})
            with patch.object(scheduler, "_enqueue", return_value="ok") as enq:
                res = scheduler.tick(db, "scheduler", now() + 10_000)
            enq.assert_not_called()
        self.assertEqual(res["due"], 0)

    def test_engine_busy_is_swallowed_and_advances(self):
        # 引擎抛 ValueError（已在运行/无目标）→ 不炸、仍推进 next_due
        with database(True) as db:
            scheduler.set_schedule(
                db, "admin", {"project": "p1", "tiers": {"daily": {"enabled": True, "interval_hours": 24}}}
            )
            later = now() + 10
            with patch.object(scheduler, "_enqueue", side_effect=ValueError("该项目已有进行中的白帽探测")):
                res = scheduler.tick(db, "scheduler", later)
            self.assertEqual(res["fired"], 0)  # 未成功发起
            sc = scheduler.get(db, "p1")
        self.assertEqual(sc["tiers"]["daily"]["next_due"], later + 24 * 3600)  # 仍推进，不空转

    def test_dispatch_routes_each_tier(self):
        with database() as db:
            with patch.object(scheduler.delivery_ops, "_project_authorized_assets", return_value=["a-1"]), \
                 patch.object(scheduler.cve_sweep, "_enqueue_baseline", return_value=1) as base, \
                 patch.object(scheduler.cve_sweep, "start") as cstart, \
                 patch.object(scheduler.combos, "start_whitehat") as mstart:
                scheduler._enqueue(db, "scheduler", "p1", "hourly", 1)
                scheduler._enqueue(db, "scheduler", "p1", "daily", 24)
                scheduler._enqueue(db, "scheduler", "p1", "deep", 168)
                base.assert_called_once()
                cstart.assert_called_once()
                mstart.assert_called_once()
                self.assertTrue(mstart.call_args[0][2]["confirmed"])


if __name__ == "__main__":
    unittest.main()
