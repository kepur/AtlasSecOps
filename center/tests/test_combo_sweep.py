"""Tier 3 深度跨层组合探测（combo_sweep）：跨层生成、高危排序、调度、claim/run、聚合、停止。

用库内两个已核准 CVE 作跨层对：CVE-2016-2183（tls → 网络层）与 CVE-2021-41773（traversal → Web 层）。
外部解析器（项目授权资产、资产配置、cve_probe 执行）被 monkeypatch 隔离。命中告警/复核入队在
test_notify_policy / 复核链路覆盖，这里只验证编排与跨层组合逻辑本身。
"""

import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import store
from atlasec.core import security
from atlasec.scanners import combo_sweep
from store import database, now

NET_CVE = "CVE-2016-2183"  # 库内已核准 payload，tls → 网络层
WEB_CVE = "CVE-2021-41773"  # 库内已核准 payload，traversal → Web 层
TARGET = "shop.example.org"
ASSETS = {"a-1": {"target": TARGET, "project": "p1", "enabled": True}}


class ComboSweep(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.enterContext(patch.object(store, "STATE", Path(tmp.name)))
        self.enterContext(patch.object(store, "DB", Path(tmp.name) / "combo.sqlite"))
        store.init()
        with database(True) as db:
            security.register_authorization(
                db,
                "alice",
                {
                    "id": "AUTH-C",
                    "project": "p1",
                    "targets": [TARGET],
                    "environment": "production",
                    "written_ref": "WO-9",
                    "approved_by": "bob",
                    "expires_at": int(time.time()) + 3600,
                },
            )
            # NET_CVE → 网络层(tls)，WEB_CVE → Web 层(traversal)：构成跨层
            for ref, tag, sev in ((NET_CVE, "tls", "high"), (WEB_CVE, "traversal", "critical")):
                db.execute("INSERT INTO intel(ref,updated,severity) VALUES(?,?,?)", (ref, now(), sev))
                db.execute("INSERT INTO intel_tags(ref,tag,manual) VALUES(?,?,0)", (ref, tag))
                db.execute(
                    """INSERT INTO exposure(ref,asset_id,component,project,target,status,severity,updated)
                       VALUES(?,?,?,?,?,?,?,?)""",
                    (ref, "a-1", "comp", "p1", TARGET, "exposed", sev, now()),
                )
        self.enterContext(
            patch.object(combo_sweep.delivery_ops, "_project_authorized_assets", lambda db, p, a=None: ["a-1"])
        )
        self.enterContext(patch.object(combo_sweep, "config", lambda db: (1, ASSETS)))

    def test_plan_cross_layer(self):
        with database() as db:
            p = combo_sweep.plan(db, "p1", depth=2)
        self.assertEqual(p["assets"], 1)
        self.assertGreaterEqual(p["total"], 1)  # 网络×Web 至少 1 个组合
        self.assertTrue(p["pairs"])

    def test_start_schedules_cross_layer_combo(self):
        with database(True) as db:
            res = combo_sweep.start(db, "admin", {"project": "p1", "depth": 2, "window_hours": 48})
        self.assertEqual(res["state"], "active")
        self.assertEqual(res["tasks"], 1)  # 两层各一 CVE → 1 个组合
        self.assertEqual(res["window_hours"], 48)
        with database() as db:
            row = db.execute("SELECT layers,cve_ids,members,state FROM combo_sweep_tasks").fetchone()
        self.assertEqual(row["members"], 2)
        self.assertIn(",", row["layers"])  # 跨两层
        self.assertEqual(set(row["cve_ids"].split(",")), {NET_CVE, WEB_CVE})
        self.assertEqual(row["state"], "pending")

    def test_needs_two_layers(self):
        # 把两个 CVE 都塞进同一层 → 无法构成跨层组合
        with database(True) as db:
            db.execute("UPDATE intel_tags SET tag='tls'")  # 都归网络层
            res = combo_sweep.start(db, "admin", {"project": "p1"})
        self.assertEqual(res["tasks"], 0)
        self.assertEqual(res["state"], "done")  # 无组合 → 直接完成

    def test_window_and_depth_clamped(self):
        with database(True) as db:
            res = combo_sweep.start(db, "admin", {"project": "p1", "window_hours": 9999, "depth": 9})
        self.assertEqual(res["window_hours"], 168)  # 上限一周
        self.assertEqual(res["depth"], 4)  # 上限 4 层

    def test_one_active_per_project(self):
        with database(True) as db:
            combo_sweep.start(db, "admin", {"project": "p1"})
            with self.assertRaises(ValueError):
                combo_sweep.start(db, "admin", {"project": "p1"})

    def test_claim_run_reachable_candidate(self):
        with database(True) as db:
            sid = combo_sweep.start(db, "admin", {"project": "p1"})["sweep_id"]
        # 两个成员都命中 → observed=2 ≥ MIN_OBSERVED → 跨层可达候选
        with patch.object(
            combo_sweep.cve_probe, "execute", lambda db, actor, b, **k: {"observed": 1, "state": "observed"}
        ):
            with database(True) as db:
                task = combo_sweep.claim(db, now())
            self.assertIsNotNone(task)
            combo_sweep.run(task)
        with database() as db:
            t = db.execute("SELECT state,observed,reachable FROM combo_sweep_tasks WHERE id=?", (task["id"],)).fetchone()
            s = db.execute("SELECT state,done,candidates FROM combo_sweeps WHERE id=?", (sid,)).fetchone()
        self.assertEqual(t["state"], "done")
        self.assertEqual(t["observed"], 2)
        self.assertEqual(t["reachable"], 1)
        self.assertEqual(s["state"], "done")  # 唯一组合完成 → 批次完成
        self.assertEqual(s["candidates"], 1)

    def test_run_skips_without_authorization(self):
        with database(True) as db:
            db.execute("UPDATE authorizations SET revoked=1 WHERE id='AUTH-C'")
            sid = combo_sweep.start(db, "admin", {"project": "p1"})["sweep_id"]
            task = combo_sweep.claim(db, now())
        combo_sweep.run(task)  # 无有效授权 → skipped
        with database() as db:
            t = db.execute("SELECT state,error FROM combo_sweep_tasks WHERE id=?", (task["id"],)).fetchone()
        self.assertEqual(t["state"], "skipped")

    def test_stop_cancels_pending(self):
        with database(True) as db:
            sid = combo_sweep.start(db, "admin", {"project": "p1"})["sweep_id"]
            combo_sweep.stop(db, "admin", sid)
            self.assertIsNone(combo_sweep.claim(db, now()))
            s = db.execute("SELECT state FROM combo_sweeps WHERE id=?", (sid,)).fetchone()
        self.assertEqual(s["state"], "stopped")

    def test_rank_by_severity(self):
        combos = [
            {"layers": ["network"], "cve_ids": ["A"], "score": 1},
            {"layers": ["network", "web"], "cve_ids": ["B"], "score": 5},
            {"layers": ["web"], "cve_ids": ["C"], "score": 3},
        ]
        ranked = combo_sweep.rank_combinations(combos)
        self.assertEqual([c["score"] for c in ranked], [5, 3, 1])  # 高危在前


if __name__ == "__main__":
    unittest.main()
